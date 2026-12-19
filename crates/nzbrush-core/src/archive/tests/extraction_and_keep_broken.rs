use super::*;

#[test]
fn test_rar4_multivolume_direct_unpack_and_encrypted_password() {
    let dir = tempdir().unwrap();
    let payload = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".repeat(40);
    let vols = create_rar4_volumes(
        &[("movie.mkv", &payload)],
        dir.path(),
        &[
            "rel.part1.rar".into(),
            "rel.part2.rar".into(),
            "rel.part3.rar".into(),
        ],
        None,
    )
    .unwrap();

    // Direct Unpack: stream volume 1, verify temp file already appears in _UNPACK_ before volume 3!
    let unpack_dir = dir.path().join("_UNPACK_rel");
    let mut du = DirectUnpacker::new(unpack_dir.clone(), false);
    assert!(du.feed_volume(&vols[0]).unwrap());
    assert!(du.is_started());
    assert!(unpack_dir.join("movie.mkv").exists());
    assert!(du.feed_volume(&vols[1]).unwrap());
    assert!(du.feed_volume(&vols[2]).unwrap());
    let rep = du.finish().unwrap();
    assert_eq!(rep.extracted_files.len(), 1);
    assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);

    // Encrypted multi-volume RAR4 with password candidates
    let enc_dir = tempdir().unwrap();
    let enc_vols = create_rar4_volumes(
        &[("secret.bin", &payload)],
        enc_dir.path(),
        &["enc.part1.rar".into(), "enc.part2.rar".into()],
        Some("s3cr3t"),
    )
    .unwrap();
    let out_dir = enc_dir.path().join("out");
    // Wrong password fails
    let bad_pws = pw_cands(&[("manual", "wrong")]);
    match extract_archive_set(&enc_vols[0], &enc_vols, &out_dir, false, &bad_pws).unwrap() {
        ExtractOutcome::WrongPassword { encrypted: true } => {}
        other => panic!("expected WrongPassword, got {other:?}"),
    }
    // Good password succeeds
    let good_pws = pw_cands(&[("manual", "wrong"), ("nzb_meta", "s3cr3t")]);
    match extract_archive_set(&enc_vols[0], &enc_vols, &out_dir, false, &good_pws).unwrap() {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success, got {other:?}"),
    }
}

#[test]
fn test_rar4_hp_multivolume_streaming_direct_unpack_and_extract() {
    let dir = tempdir().unwrap();
    // 150 KiB payload (larger than 64 KiB streaming chunk size, non-16-byte total length)
    let payload: Vec<u8> = (0..153_613usize)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let vols = create_rar4_hp_test_volumes(
        "stream_hp.bin",
        &payload,
        dir.path(),
        &[
            "hp_set.part1.rar".into(),
            "hp_set.part2.rar".into(),
            "hp_set.part3.rar".into(),
        ],
        "TopSecretHP#42",
    );

    // 1 & 2. DirectUnpacker without password or with wrong password aborts cleanly on `-hp` vol 1
    for (tag, pws) in [
        ("nopw", Vec::new()),
        ("bad", pw_cands(&[("manual", "wrong-pw")])),
    ] {
        assert_direct_unpack_aborts_cleanly(
            &vols[..1],
            &dir.path().join(format!("_UNPACK_{tag}")),
            &pws,
            None,
        );
    }

    // 3. DirectUnpacker with candidate list [wrong, right] decrypts Vol 1 immediately
    //    and writes real plaintext to disk before Vol 2 and Vol 3 arrive!
    let good_pws = pw_cands(&[
        ("password_file:1", "wrong-pw"),
        ("manual", "TopSecretHP#42"),
    ]);
    let unpack_dir = dir.path().join("_UNPACK_hp");
    let mut du = DirectUnpacker::with_passwords(unpack_dir.clone(), false, good_pws.clone());
    assert!(du.feed_volume(&vols[0]).unwrap());
    assert!(du.is_started());
    let vol1_out = std::fs::read(unpack_dir.join("stream_hp.bin")).unwrap();
    assert!(
        vol1_out.len() > 16_384 && vol1_out.len() < payload.len(),
        "DirectUnpacker must flush decrypted Vol 1 plaintext immediately (got {} of {})",
        vol1_out.len(),
        payload.len()
    );
    assert_eq!(vol1_out, payload[..vol1_out.len()]);

    assert!(du.feed_volume(&vols[1]).unwrap());
    assert!(du.feed_volume(&vols[2]).unwrap());
    let rep = du.finish().unwrap();
    assert!(rep.encrypted);
    assert_eq!(rep.used_password_source.as_deref(), Some("manual"));
    assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);

    // 4. Disk-to-disk streaming extract_archive_set also extracts identically
    let out_dir = dir.path().join("extract_out");
    match extract_archive_set(&vols[0], &vols, &out_dir, false, &good_pws).unwrap() {
        ExtractOutcome::Success(r) => {
            assert!(r.encrypted);
            assert_eq!(r.used_password_source.as_deref(), Some("manual"));
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success, got {other:?}"),
    }
}

#[test]
fn test_rar5_encrypted_compressed_multivolume_direct_unpack() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..1800u32)
        .flat_map(|i| {
            format!("Row {i:04}: Encrypted compressed RAR5 streaming Direct Unpack!\n").into_bytes()
        })
        .collect();
    let vols = create_rar5_volumes(
        &[("enc_comp.txt", &payload)],
        dir.path(),
        &["r5enc.part1.rar".into(), "r5enc.part2.rar".into()],
        true,
        Some("Rar5StreamPass!"),
    )
    .unwrap();

    let unpack_dir = dir.path().join("_UNPACK_r5enc");
    let mut du = DirectUnpacker::with_passwords(
        unpack_dir.clone(),
        false,
        pw_cands(&[("wrong", "not-it"), ("nzb_meta", "Rar5StreamPass!")]),
    );
    assert!(du.feed_volume(&vols[0]).unwrap());
    let vol1_bytes = std::fs::read(unpack_dir.join("enc_comp.txt")).unwrap();
    assert!(
        !vol1_bytes.is_empty() && vol1_bytes.len() < payload.len(),
        "Encrypted compressed RAR5 Direct Unpack must emit early blocks on Vol 1 (got {} of {})",
        vol1_bytes.len(),
        payload.len()
    );
    assert_eq!(vol1_bytes, payload[..vol1_bytes.len()]);

    assert!(du.feed_volume(&vols[1]).unwrap());
    let rep = du.finish().unwrap();
    assert!(rep.encrypted);
    assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
    assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
}

#[test]
fn test_extract_zip_cancellable() {
    let dir = tempdir().unwrap();
    let zip_path = dir.path().join("sample.zip");
    let payload = b"cancellable zip archive payload ".repeat(128);
    {
        let f = File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("hello.txt", opts).unwrap();
        zw.write_all(&payload).unwrap();
        zw.finish().unwrap();
    }

    assert_cancellable_extract_pair(
        "zip",
        std::slice::from_ref(&zip_path),
        dir.path(),
        &[],
        ArchiveFormat::Zip,
        &payload,
    );
}

#[test]
fn test_extract_rar_cancellable() {
    let dir = tempdir().unwrap();
    let payload = b"cancellable rar4 and rar5 archive payload data! ".repeat(256);

    for (tag, is_rar5, fmt, pw) in [
        ("r4", false, ArchiveFormat::Rar4, "Rar4CancelPass"),
        ("r5", true, ArchiveFormat::Rar5, "Rar5CancelPass"),
    ] {
        let vdir = dir.path().join(tag);
        let vnames = vec![
            format!("set_{tag}.part1.rar"),
            format!("set_{tag}.part2.rar"),
        ];
        let vols = if is_rar5 {
            create_rar5_volumes(&[("item.bin", &payload)], &vdir, &vnames, true, Some(pw)).unwrap()
        } else {
            create_rar4_volumes_real(&[("item.bin", &payload)], &vdir, &vnames, true, Some(pw))
                .unwrap()
        };
        assert_cancellable_extract_pair(
            tag,
            &vols,
            dir.path(),
            &pw_cands(&[("manual", pw)]),
            fmt,
            &payload,
        );
    }
}

#[test]
fn test_extract_tar_and_midstream_cancellation() {
    let dir = tempdir().unwrap();
    let tar_path = dir.path().join("sample.tar");
    let payload = b"cancellable tar payload data ".repeat(100);
    {
        let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "file.txt", &payload[..])
            .unwrap();
        builder.finish().unwrap();
    }

    assert_cancellable_extract_pair(
        "tar",
        std::slice::from_ref(&tar_path),
        dir.path(),
        &[],
        ArchiveFormat::Tar,
        &payload,
    );

    // Verify mid-stream abort via copy_cancellable + CancellableWriter
    struct FlipAfterOneRead<'a> {
        cancel: &'a AtomicBool,
        reads: usize,
    }
    impl Read for FlipAfterOneRead<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            if self.reads == 1 {
                buf[..16].fill(0xAB);
                self.cancel.store(true, Ordering::Relaxed);
                Ok(16)
            } else {
                buf[..16].fill(0xCD);
                Ok(16)
            }
        }
    }

    let mid_cancel = AtomicBool::new(false);
    let mut src = FlipAfterOneRead {
        cancel: &mid_cancel,
        reads: 0,
    };
    let mut sink_buf = Vec::new();
    {
        let mut sink = CancellableWriter::new(&mut sink_buf, Some(&mid_cancel));
        let mut buf = [0u8; 32];
        let err = copy_cancellable(&mut src, &mut sink, &mut buf, Some(&mid_cancel)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
    }
    assert!(sink_buf.is_empty());
}

#[test]
fn test_extract_7z_cancellable() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("src_7z");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = b"cancellable 7z payload content ".repeat(128);
    std::fs::write(src_dir.join("doc.txt"), &payload).unwrap();

    let sz_path = dir.path().join("sample.7z");
    sevenz_rust::compress_to_path(&src_dir, &sz_path).unwrap();

    assert_cancellable_extract_pair(
        "7z",
        std::slice::from_ref(&sz_path),
        dir.path(),
        &[],
        ArchiveFormat::SevenZ,
        &payload,
    );
}

#[test]
fn test_keep_broken_zip_retains_intact_and_partial_files() {
    let dir = tempdir().unwrap();
    let zip_path = dir.path().join("broken_crc.zip");
    let intact_before = b"INTACT_BEFORE_PAYLOAD_0123456789".repeat(64);
    let corrupt_marker = b"CORRUPT_ZIP_ENTRY_UNIQUE_MARKER_";
    let mut corrupt_payload = Vec::new();
    corrupt_payload.extend_from_slice(corrupt_marker);
    corrupt_payload.extend_from_slice(&b"abcdefghijklmnopqrstuvwxyz012345".repeat(64));
    let intact_after = b"INTACT_AFTER_PAYLOAD_9876543210!".repeat(64);

    {
        let f = File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("intact_before.txt", stored).unwrap();
        zw.write_all(&intact_before).unwrap();
        zw.start_file("corrupt_mid.txt", stored).unwrap();
        zw.write_all(&corrupt_payload).unwrap();
        zw.start_file("intact_after.txt", stored).unwrap();
        zw.write_all(&intact_after).unwrap();
        zw.finish().unwrap();
    }

    // Flip a byte inside `corrupt_mid.txt`'s stored payload to trigger a CRC32 mismatch
    let mut raw = std::fs::read(&zip_path).unwrap();
    let pos = raw
        .windows(corrupt_marker.len())
        .position(|w| w == corrupt_marker)
        .expect("marker not found in zip");
    raw[pos + corrupt_marker.len() + 10] ^= 0xFF;
    std::fs::write(&zip_path, &raw).unwrap();

    let (out_true, _) = assert_keep_broken_clean_corrupt_then_partial(
        "zip_kb",
        std::slice::from_ref(&zip_path),
        dir.path(),
        &[],
        ArchiveFormat::Zip,
        &["intact_before.txt", "corrupt_mid.txt", "intact_after.txt"],
        3,
        &["corrupt_mid.txt"],
    );
    assert_eq!(
        std::fs::read(out_true.join("intact_before.txt")).unwrap(),
        intact_before
    );
    let partial = std::fs::read(out_true.join("corrupt_mid.txt")).unwrap();
    assert_eq!(partial.len(), corrupt_payload.len());
    assert_eq!(&partial[..corrupt_marker.len()], corrupt_marker);
    assert_eq!(
        std::fs::read(out_true.join("intact_after.txt")).unwrap(),
        intact_after
    );
}

#[test]
fn test_keep_broken_tar_truncated_retains_readable_prefix() {
    let dir = tempdir().unwrap();
    let tar_path = dir.path().join("truncated.tar");
    let first_payload = b"FIRST_TAR_ENTRY_INTACT_DATA_1234".repeat(64);
    let second_payload = b"SECOND_TAR_ENTRY_PREFIX_CONTENT!".repeat(128); // 4096 bytes
    let keep_prefix_len = 1500usize;

    {
        let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
        let mut h1 = tar::Header::new_gnu();
        h1.set_size(first_payload.len() as u64);
        h1.set_mode(0o644);
        h1.set_cksum();
        builder
            .append_data(&mut h1, "first.txt", &first_payload[..])
            .unwrap();

        let mut h2 = tar::Header::new_gnu();
        h2.set_size(second_payload.len() as u64);
        h2.set_mode(0o644);
        h2.set_cksum();
        builder
            .append_data(&mut h2, "second.txt", &second_payload[..])
            .unwrap();
        builder.finish().unwrap();
    }

    // Truncate mid-way through `second.txt` (header1=512, data1=2048, header2=512, prefix=1500)
    let first_padded = first_payload.len().div_ceil(512) * 512;
    let trunc_len = 512 + first_padded + 512 + keep_prefix_len;
    let raw = std::fs::read(&tar_path).unwrap();
    assert!(raw.len() > trunc_len);
    std::fs::write(&tar_path, &raw[..trunc_len]).unwrap();

    let (out_true, _) = assert_keep_broken_clean_corrupt_then_partial(
        "tar_kb",
        std::slice::from_ref(&tar_path),
        dir.path(),
        &[],
        ArchiveFormat::Tar,
        &["first.txt", "second.txt"],
        2,
        &["second.txt"],
    );
    assert_eq!(
        std::fs::read(out_true.join("first.txt")).unwrap(),
        first_payload
    );
    assert_eq!(
        std::fs::read(out_true.join("second.txt")).unwrap(),
        &second_payload[..keep_prefix_len]
    );
}

#[test]
fn test_keep_broken_rar_corrupt_crc_retains_partial_output_and_still_honors_cancel() {
    let dir = tempdir().unwrap();

    // 1. Single-volume RAR4 with 2 files where the first file has a CRC mismatch
    let marker = b"RAR_BROKEN_FILE_UNIQUE_MARKER___";
    let mut broken_payload = Vec::new();
    broken_payload.extend_from_slice(marker);
    broken_payload.extend_from_slice(&b"0123456789abcdef".repeat(128));
    let intact_payload = b"RAR_SECOND_INTACT_FILE_CONTENT!!".repeat(96);

    let vols = create_rar4_volumes(
        &[
            ("broken.bin", &broken_payload),
            ("intact.bin", &intact_payload),
        ],
        &dir.path().join("rar_crc"),
        &["crc_test.rar".into()],
        None,
    )
    .unwrap();
    let mut raw = std::fs::read(&vols[0]).unwrap();
    let pos = raw
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("marker not found in RAR volume");
    raw[pos + marker.len() + 16] ^= 0xFF;
    std::fs::write(&vols[0], &raw).unwrap();

    let (out_true, _) = assert_keep_broken_clean_corrupt_then_partial(
        "rar_out",
        &vols,
        dir.path(),
        &[],
        ArchiveFormat::Rar4,
        &["broken.bin", "intact.bin"],
        2,
        &["broken.bin"],
    );
    let broken_out = std::fs::read(out_true.join("broken.bin")).unwrap();
    assert_eq!(broken_out.len(), broken_payload.len());
    assert_eq!(&broken_out[..marker.len()], marker);
    assert_eq!(
        std::fs::read(out_true.join("intact.bin")).unwrap(),
        intact_payload
    );

    // 2. Multi-volume RAR4 missing trailing volume -> keep_broken preserves decoded prefix
    let mv_payload = b"MULTIVOLUME_RAR_PREFIX_PAYLOAD!!".repeat(200);
    let mv_vols = create_rar4_volumes(
        &[("movie.bin", &mv_payload)],
        &dir.path().join("rar_mv"),
        &["mv.part1.rar".into(), "mv.part2.rar".into()],
        None,
    )
    .unwrap();
    let only_first = vec![mv_vols[0].clone()];
    let (mv_out_true, _) = assert_keep_broken_clean_corrupt_then_partial(
        "rar_mv",
        &only_first,
        dir.path(),
        &[],
        ArchiveFormat::Rar4,
        &["movie.bin"],
        1,
        &["movie.bin"],
    );
    let prefix = std::fs::read(mv_out_true.join("movie.bin")).unwrap();
    assert!(!prefix.is_empty() && prefix.len() < mv_payload.len());
    assert_eq!(prefix, &mv_payload[..prefix.len()]);

    // 3. Cancellation MUST still return Err(NzbError::Cancelled) even with keep_broken=true
    let cancel_true = AtomicBool::new(true);
    let out_cancel = dir.path().join("rar_out_cancel");
    let cancel_res = extract_archive_set_with_options(
        &vols[0],
        &vols,
        &out_cancel,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken: true,
        },
        &[],
        Some(&cancel_true),
    );
    assert!(
        matches!(cancel_res, Err(NzbError::Cancelled)),
        "expected Err(NzbError::Cancelled) even when keep_broken=true, got {cancel_res:?}"
    );
    assert!(!out_cancel.join("broken.bin").exists());
    assert!(!out_cancel.join("intact.bin").exists());

    // 4. Wrong password MUST still return WrongPassword even with keep_broken=true
    let enc_vols = create_rar4_volumes(
        &[("secret.bin", &intact_payload)],
        &dir.path().join("rar_enc"),
        &["enc.rar".into()],
        Some("correct-pw"),
    )
    .unwrap();
    let bad_pw = vec![PasswordCandidate {
        source: "manual".into(),
        value: "wrong-pw".into(),
    }];
    let out_pw = dir.path().join("rar_out_pw");
    let pw_res = extract_archive_set_with_options(
        &enc_vols[0],
        &enc_vols,
        &out_pw,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken: true,
        },
        &bad_pw,
        None,
    )
    .unwrap();
    assert!(
        matches!(pw_res, ExtractOutcome::WrongPassword { encrypted: true }),
        "expected WrongPassword even when keep_broken=true, got {pw_res:?}"
    );
    assert!(!out_pw.join("secret.bin").exists());
}

#[test]
fn test_keep_broken_7z_tracks_only_corrupt_files() {
    let dir = tempdir().unwrap();
    let sz_path = dir.path().join("broken_7z.7z");
    let intact_payload = b"SEVENZ_INTACT_ENTRY_DATA_0123456".repeat(64);
    // Use > COPY_CHUNK_BYTES (1 MiB) with an incompressible tail so LZMA2 writes > 1 MiB
    // cleanly on the first read and fails CRC32 cleanly when a tail byte is flipped.
    let mut corrupt_payload = b"SEVENZ_CORRUPT_TAIL_BLOCK_012345".repeat(32 * 1024); // 1 MiB
    let mut state: u32 = 0x1234_5678;
    for _ in 0..(128 * 1024) {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        corrupt_payload.push((state >> 24) as u8);
    }

    let (e1_comp_len, e2_comp_len) = {
        let mut sz = sevenz_rust::SevenZWriter::create(&sz_path).unwrap();
        let mut e1 =
            sevenz_rust::SevenZArchiveEntry::from_path(dir.path(), "intact.txt".to_string());
        e1.is_directory = false;
        e1.has_stream = true;
        e1.size = intact_payload.len() as u64;
        let e1_len = sz
            .push_archive_entry(e1, Some(&intact_payload[..]))
            .unwrap()
            .compressed_size as usize;

        let mut e2 =
            sevenz_rust::SevenZArchiveEntry::from_path(dir.path(), "corrupt.txt".to_string());
        e2.is_directory = false;
        e2.has_stream = true;
        e2.size = corrupt_payload.len() as u64;
        let e2_len = sz
            .push_archive_entry(e2, Some(&corrupt_payload[..]))
            .unwrap()
            .compressed_size as usize;
        sz.finish().unwrap();
        (e1_len, e2_len)
    };

    // Flip a data byte near the end of `corrupt.txt`'s independent packed stream
    // (7z signature header is 32 bytes, followed by stream 0, then stream 1).
    let mut raw = std::fs::read(&sz_path).unwrap();
    let corrupt_off = 32 + e1_comp_len + e2_comp_len - 4;
    raw[corrupt_off] ^= 0xFF;
    std::fs::write(&sz_path, &raw).unwrap();

    let out_true = dir.path().join("sz_keep_broken");
    match extract_archive_set_with_options(
        &sz_path,
        std::slice::from_ref(&sz_path),
        &out_true,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert_eq!(report.format, ArchiveFormat::SevenZ);
            assert!(!reason.is_empty());
            assert_eq!(report.extracted_files.len(), 2);
            assert!(report
                .extracted_files
                .contains(&out_true.join("intact.txt")));
            assert!(!report.corrupt_files.contains(&out_true.join("intact.txt")));
            assert_eq!(report.corrupt_files, vec![out_true.join("corrupt.txt")]);
            assert_eq!(
                std::fs::read(out_true.join("intact.txt")).unwrap(),
                intact_payload
            );
        }
        other => panic!("expected PartialCorrupt for 7z keep_broken=true, got {other:?}"),
    }
}

#[test]
fn test_extract_tar_write_side_error_propagates_err_even_with_keep_broken() {
    struct FailAfterBytesWriter {
        inner: File,
        remaining_ok: usize,
        err_kind: std::io::ErrorKind,
        err_msg: &'static str,
    }

    impl Write for FailAfterBytesWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.remaining_ok == 0 {
                return Err(std::io::Error::new(self.err_kind, self.err_msg));
            }
            let to_write = buf.len().min(self.remaining_ok);
            let n = self.inner.write(&buf[..to_write])?;
            self.remaining_ok -= n;
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    let dir = tempdir().unwrap();
    let tar_path = dir.path().join("valid.tar");
    let first_payload = b"TAR_FIRST_VALID_ENTRY_DATA_12345".repeat(32);
    let second_payload = b"TAR_SECOND_ENTRY_FAILS_ON_WRITE!".repeat(64);
    {
        let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
        let mut h1 = tar::Header::new_gnu();
        h1.set_size(first_payload.len() as u64);
        h1.set_mode(0o644);
        h1.set_cksum();
        builder
            .append_data(&mut h1, "first.txt", &first_payload[..])
            .unwrap();

        let mut h2 = tar::Header::new_gnu();
        h2.set_size(second_payload.len() as u64);
        h2.set_mode(0o644);
        h2.set_cksum();
        builder
            .append_data(&mut h2, "second.txt", &second_payload[..])
            .unwrap();
        builder.finish().unwrap();
    }

    let run_write_err_case = |out_name: &str,
                              limit_bytes: usize,
                              err_kind: std::io::ErrorKind,
                              err_msg: &'static str| {
        let out_dir = dir.path().join(out_name);
        std::fs::create_dir_all(&out_dir).unwrap();
        let res = extract_tar_with_creator(
            File::open(&tar_path).unwrap(),
            &tar_path,
            &out_dir,
            ExtractOptions {
                preserve_rar_mtime: false,
                flat: false,
                keep_broken: true,
            },
            ArchiveFormat::Tar,
            None,
            |target| {
                let (actual, f) = create_unique_extract_file(target)?;
                let limit = if actual.file_name().and_then(|s| s.to_str()) == Some("second.txt") {
                    limit_bytes
                } else {
                    usize::MAX
                };
                Ok((
                    actual,
                    FailAfterBytesWriter {
                        inner: f,
                        remaining_ok: limit,
                        err_kind,
                        err_msg,
                    },
                ))
            },
        );
        assert!(
            !out_dir.join("second.txt").exists(),
            "{out_name}: half-written target must be removed on write-side error"
        );
        res
    };

    // 1. Simulated destination StorageFull (ENOSPC) mid-write on second.txt with keep_broken=true
    let res_full = run_write_err_case(
        "out_full",
        128,
        std::io::ErrorKind::StorageFull,
        "simulated no space left on device",
    );
    assert!(
        matches!(res_full, Err(NzbError::DiskFull(_))),
        "expected Err(NzbError::DiskFull) on write-side ENOSPC even with keep_broken=true, got {res_full:?}"
    );

    // 2. Non-ENOSPC write-side error (PermissionDenied) with keep_broken=true -> Err(NzbError::Io)
    let res_perm = run_write_err_case(
        "out_perm",
        64,
        std::io::ErrorKind::PermissionDenied,
        "simulated write permission error",
    );
    match res_perm {
        Err(NzbError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        other => panic!(
            "expected Err(NzbError::Io(PermissionDenied)) on write-side error, got {other:?}"
        ),
    }

    // 3. Direct verification of CopySideError read vs write classification
    struct FailReader;
    impl Read for FailReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated stream",
            ))
        }
    }
    struct FailWriter;
    impl Write for FailWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "disk full",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut buf = [0u8; 64];
    let mut sink = Vec::new();
    assert!(matches!(
        copy_cancellable_tracked(&mut FailReader, &mut sink, &mut buf, None),
        Err(CopySideError::Read { written: 0, .. })
    ));
    let mut src = std::io::Cursor::new(b"hello world".as_slice());
    assert!(matches!(
        copy_cancellable_tracked(&mut src, &mut FailWriter, &mut buf, None),
        Err(CopySideError::Write(e)) if e.kind() == std::io::ErrorKind::StorageFull
    ));
}

#[test]
fn test_rar_hp_password_candidates_keep_broken_no_error_pollution() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..98_321usize)
        .map(|i| ((i * 29 + 13) & 0xFF) as u8)
        .collect();
    let vols = create_rar4_hp_test_volumes(
        "hp_payload.bin",
        &payload,
        &dir.path().join("hp_intact"),
        &[
            "hp_set.part1.rar".into(),
            "hp_set.part2.rar".into(),
            "hp_set.part3.rar".into(),
        ],
        "RightHeaderPass#99",
    );

    let pws = pw_cands(&[
        ("password_file:1", "wrong-candidate-1"),
        ("password_file:2", "wrong-candidate-2"),
        ("manual", "RightHeaderPass#99"),
    ]);

    // 1 & 3. Intact header-encrypted RAR4 and encrypted RAR5 multi-volume archives with
    //        [wrong, wrong, right] and keep_broken=true MUST succeed cleanly (empty corrupt_files).
    let r5_vols = create_rar5_volumes(
        &[("r5_secret.bin", &payload)],
        &dir.path().join("r5_enc_keep_broken"),
        &["r5kb.part1.rar".into(), "r5kb.part2.rar".into()],
        true,
        Some("RightHeaderPass#99"),
    )
    .unwrap();
    for (out_name, set_vols, expected_fmt, expected_rel) in [
        ("hp_out_ok", &vols, ArchiveFormat::Rar4, "hp_payload.bin"),
        ("r5_out_ok", &r5_vols, ArchiveFormat::Rar5, "r5_secret.bin"),
    ] {
        let out_dir = dir.path().join(out_name);
        match extract_archive_set_with_options(
            &set_vols[0],
            set_vols,
            &out_dir,
            ExtractOptions {
            preserve_rar_mtime:false,
                flat: false,
                keep_broken: true,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(report) => {
                assert_eq!(report.format, expected_fmt);
                assert!(report.encrypted);
                assert_eq!(report.used_password_source.as_deref(), Some("manual"));
                assert!(report.corrupt_files.is_empty());
                assert_eq!(report.extracted_files, vec![out_dir.join(expected_rel)]);
                assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), payload);
            }
            other => panic!(
                "expected ExtractOutcome::Success for {out_name} with keep_broken=true, got {other:?}"
            ),
        }
    }

    // 2. Truncated trailing volume on -hp RAR4 with [wrong, right] and keep_broken=true
    //    retains partial prefix and records the truncated file in corrupt_files.
    let trunc_dir = dir.path().join("hp_trunc");
    let trunc_vols = create_rar4_hp_test_volumes(
        "hp_trunc.bin",
        &payload,
        &trunc_dir,
        &["hpt.part1.rar".into(), "hpt.part2.rar".into()],
        "RightHeaderPass#99",
    );
    std::fs::write(&trunc_vols[1], b"Rar!\x1a\x07\x00\x01\x02").unwrap();
    let out_trunc = dir.path().join("hp_out_trunc");
    match extract_archive_set_with_options(
        &trunc_vols[0],
        &trunc_vols,
        &out_trunc,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken: true,
        },
        &pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert_eq!(report.format, ArchiveFormat::Rar4);
            assert!(!reason.is_empty());
            assert!(report.encrypted);
            assert_eq!(report.extracted_files, vec![out_trunc.join("hp_trunc.bin")]);
            assert_eq!(report.corrupt_files, vec![out_trunc.join("hp_trunc.bin")]);
            let partial = std::fs::read(out_trunc.join("hp_trunc.bin")).unwrap();
            assert!(!partial.is_empty() && partial.len() < payload.len());
            assert_eq!(partial, &payload[..partial.len()]);
        }
        other => {
            panic!("expected PartialCorrupt for truncated trailing -hp RAR4 volume, got {other:?}")
        }
    }
}

#[test]
fn zip_unflagged_unicode_and_cp437_keep_original_member_paths() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("sample.zip");
    for (raw, expected) in [
        ("目录/示例.txt".as_bytes(), "目录/示例.txt"),
        (b"caf\x82.txt", "café.txt"),
    ] {
        // Use an ASCII placeholder to reproduce an Info-ZIP header with no
        // language flag or Unicode Path extra field in either directory.
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let placeholder = "x".repeat(raw.len());
        zip.start_file(&placeholder, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"payload").unwrap();
        let mut bytes = zip.finish().unwrap().into_inner();
        let central = bytes.windows(4).rposition(|b| b == b"PK\x01\x02").unwrap();
        for offset in [30, central + 46] {
            assert_eq!(&bytes[offset..offset + raw.len()], placeholder.as_bytes());
            bytes[offset..offset + raw.len()].copy_from_slice(raw);
        }
        std::fs::write(&path, bytes).unwrap();
        let out = dir.path().join("out");
        assert!(matches!(
            extract_archive_set(&path, std::slice::from_ref(&path), &out, false, &[]).unwrap(),
            ExtractOutcome::Success(_)
        ));
        assert_eq!(std::fs::read(out.join(expected)).unwrap(), b"payload");
    }
}

#[test]
fn long_member_paths_and_flat_collisions_across_archives() {
    let d = tempdir().unwrap();
    let dir = d.path();
    let sub = "season".repeat(45);
    let leaf = format!("{}电影.mkv", "a".repeat(260));
    let name = format!("{sub}/{leaf}");
    let entries = [(name.as_str(), b"movie".as_slice())];
    let path = dir.join("sample.zip");
    let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
    zip.start_file(&name, zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(b"movie").unwrap();
    zip.finish().unwrap();
    let sets = [
        vec![path],
        create_7z_volumes(&entries, dir, "test", 0, None, false).unwrap(),
        create_rar4_volumes(&entries, dir, &["four.rar".into()], None).unwrap(),
        create_rar5_volumes(&entries, dir, &["five.rar".into()], false, None).unwrap(),
    ];
    for (i, vols) in sets.into_iter().enumerate() {
        let out = dir.join(format!("out{i}"));
        for flat in [false, true] {
            let collision = safe_join_extract_path(&out, &name, flat).unwrap();
            let base = collision.parent().unwrap();
            assert_eq!(base == out, flat);
            std::fs::create_dir_all(base).unwrap();
            std::fs::write(&collision, b"original").unwrap();
            let result = extract_archive_set(&vols[0], &vols, &out, flat, &[]).unwrap();
            let ExtractOutcome::Success(report) = result else {
                panic!("{result:?}")
            };
            assert_eq!(report.extracted_files.len(), 1);
            let file = &report.extracted_files[0];
            assert_eq!(file.parent(), Some(base));
            assert_eq!(file.extension().unwrap(), "mkv");
            assert_eq!(std::fs::read(file).unwrap(), b"movie");
            assert_eq!(std::fs::read(&collision).unwrap(), b"original");
        }
    }
    assert!(matches!(
        safe_join_extract_path(dir, &format!("{sub}/../{leaf}"), true),
        Err(NzbError::SecurityBoundary(_))
    ));
}

#[test]
fn long_multibyte_volume_paths_keep_their_shared_stem() {
    let root = Path::new("out");
    let stem = "电影".repeat(135);
    let fit = |name: &str| {
        let path = safe_join_extract_path(root, name, false).unwrap();
        let leaf = path.file_name().unwrap().to_str().unwrap();
        assert!(leaf.len() <= 255);
        leaf.to_string()
    };
    let one = fit(&format!("{stem}.part01.rar"));
    let two = fit(&format!("{stem}.part02.rar"));
    assert_eq!(
        one.strip_suffix(".part01.rar").unwrap(),
        two.strip_suffix(".part02.rar").unwrap()
    );
    assert_ne!(one, fit(&format!("{stem}B.part01.rar")));
    let native = format!("{}.mkv", "a".repeat(251));
    assert_eq!(fit(&native), native);
}
