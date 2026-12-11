use super::formats::extract_tar_with_creator;
use super::io_helpers::{
    copy_cancellable, copy_cancellable_tracked, create_unique_extract_file, CancellableWriter,
    CopySideError,
};
use super::*;
use std::io::{Read, Write};
use std::sync::atomic::Ordering;
use tempfile::tempdir;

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
    let bad_pws = vec![PasswordCandidate {
        source: "manual".into(),
        value: "wrong".into(),
    }];
    match extract_archive_set(&enc_vols[0], &enc_vols, &out_dir, false, &bad_pws).unwrap() {
        ExtractOutcome::WrongPassword { encrypted: true } => {}
        other => panic!("expected WrongPassword, got {other:?}"),
    }
    // Good password succeeds
    let good_pws = vec![
        PasswordCandidate {
            source: "manual".into(),
            value: "wrong".into(),
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: "s3cr3t".into(),
        },
    ];
    match extract_archive_set(&enc_vols[0], &enc_vols, &out_dir, false, &good_pws).unwrap() {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success, got {other:?}"),
    }
}

/// Helper to build genuine RAR4 `-hp` (encrypted headers + encrypted file data) multi-volume archives
/// with arbitrary (including non-16-byte-aligned) split sizes for self-contained unit testing.
fn create_rar4_hp_test_volumes(
    filename: &str,
    plain: &[u8],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Vec<PathBuf> {
    use super::rar::{aes_cbc_encrypt, rar4_derive_aes128_key_iv, RAR4_SIGNATURE};
    std::fs::create_dir_all(output_dir).unwrap();

    let file_crc = crc32fast::hash(plain);
    let file_salt = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let (fkey, fiv) = rar4_derive_aes128_key_iv(password, Some(&file_salt));
    let encrypted_payload = aes_cbc_encrypt(&fkey, &fiv, plain);

    let num_vols = volume_names.len();
    // Deliberately pick a non-16-byte-aligned split boundary when > 1 volume
    let chunk_sz = if num_vols > 1 {
        let base = encrypted_payload.len() / num_vols;
        if base > 32 && base.is_multiple_of(16) {
            base - 5
        } else {
            base.max(1)
        }
    } else {
        encrypted_payload.len()
    };

    let mut out_paths = Vec::new();
    for (vidx, vname) in volume_names.iter().enumerate() {
        let start = (vidx * chunk_sz).min(encrypted_payload.len());
        let end = if vidx + 1 == num_vols {
            encrypted_payload.len()
        } else {
            ((vidx + 1) * chunk_sz).min(encrypted_payload.len())
        };
        let slice = &encrypted_payload[start..end];
        let split_before = vidx > 0;
        let split_after = vidx + 1 < num_vols;

        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        // Main header with MHD_VOLUME (0x0001) | MHD_PASSWORD (0x0080) | optional MHD_FIRSTVOLUME (0x0100)
        let mut mflags: u16 = 0x0080;
        if num_vols > 1 {
            mflags |= 0x0001;
            if vidx == 0 {
                mflags |= 0x0100;
            }
        }
        let mut main_hdr = vec![0u8, 0, 0x73];
        main_hdr.extend_from_slice(&mflags.to_le_bytes());
        main_hdr.extend_from_slice(&13u16.to_le_bytes());
        main_hdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
        main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_hdr);

        // File header (encrypted with header salt + AES-128-CBC)
        let nb = filename.as_bytes();
        let head_size = (32 + nb.len() + 8) as u16;
        let mut flags: u16 = 0x8000 | 0x0004 | 0x0400; // LONG_BLOCK | PASSWORD | SALT
        if split_before {
            flags |= 0x0001;
        }
        if split_after {
            flags |= 0x0002;
        }
        let chunk_crc = if split_after {
            crc32fast::hash(slice)
        } else {
            file_crc
        };
        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0u8, 0]);
        fhdr.push(0x74);
        fhdr.extend_from_slice(&flags.to_le_bytes());
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        fhdr.push(3);
        fhdr.extend_from_slice(&chunk_crc.to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(29);
        fhdr.push(0x30); // Stored
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        fhdr.extend_from_slice(&file_salt);
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

        let hdr_salt = [
            0xA0u8.wrapping_add(vidx as u8),
            0xB1,
            0xC2,
            0xD3,
            0xE4,
            0xF5,
            0x06,
            0x17,
        ];
        let (hkey, hiv) = rar4_derive_aes128_key_iv(password, Some(&hdr_salt));
        let enc_fhdr = aes_cbc_encrypt(&hkey, &hiv, &fhdr);
        buf.extend_from_slice(&hdr_salt);
        buf.extend_from_slice(&enc_fhdr);
        buf.extend_from_slice(slice);

        // Encrypted ENDARC header (with EARC_DATACRC | EARC_REVSPACE | EARC_VOLNUMBER for multi-volume)
        let mut ehdr = if num_vols > 1 {
            let arc_data_crc = crc32fast::hash(&buf);
            let mut eflags: u16 = 0x0002 | 0x0004 | 0x0008; // EARC_DATACRC | EARC_REVSPACE | EARC_VOLNUMBER
            if vidx + 1 < num_vols {
                eflags |= 0x0001; // EARC_NEXT_VOLUME
            }
            let mut h = Vec::with_capacity(20);
            h.extend_from_slice(&[0u8, 0u8, 0x7B]);
            h.extend_from_slice(&eflags.to_le_bytes());
            h.extend_from_slice(&20u16.to_le_bytes());
            h.extend_from_slice(&arc_data_crc.to_le_bytes());
            h.extend_from_slice(&(vidx as u16).to_le_bytes());
            h.extend_from_slice(&[0u8; 7]);
            h
        } else {
            vec![0u8, 0, 0x7B, 0, 0, 7, 0]
        };
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        let end_salt = [
            0x50u8.wrapping_add(vidx as u8),
            0x61,
            0x72,
            0x83,
            0x94,
            0xA5,
            0xB6,
            0xC7,
        ];
        let (ekey, eiv) = rar4_derive_aes128_key_iv(password, Some(&end_salt));
        buf.extend_from_slice(&end_salt);
        buf.extend_from_slice(&aes_cbc_encrypt(&ekey, &eiv, &ehdr));

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        out_paths.push(p);
    }
    out_paths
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

    // 1. DirectUnpacker without password aborts cleanly on `-hp` volume 1
    let no_pw_dir = dir.path().join("_UNPACK_nopw");
    let mut du_nopw = DirectUnpacker::new(no_pw_dir.clone(), false);
    assert!(!du_nopw.feed_volume(&vols[0]).unwrap());
    assert!(du_nopw.is_aborted());
    assert!(du_nopw.finish().is_none());

    // 2. DirectUnpacker with wrong password aborts cleanly
    let bad_dir = dir.path().join("_UNPACK_bad");
    let mut du_bad =
        DirectUnpacker::with_password_strings(bad_dir.clone(), false, vec!["wrong-pw".into()]);
    assert!(!du_bad.feed_volume(&vols[0]).unwrap());
    assert!(du_bad.is_aborted());
    assert!(du_bad.finish().is_none());

    // 3. DirectUnpacker with candidate list [wrong, right] decrypts Vol 1 immediately
    //    and writes real plaintext to disk before Vol 2 and Vol 3 arrive!
    let good_pws = vec![
        PasswordCandidate {
            source: "password_file:1".into(),
            value: "wrong-pw".into(),
        },
        PasswordCandidate {
            source: "manual".into(),
            value: "TopSecretHP#42".into(),
        },
    ];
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
        vec![
            PasswordCandidate {
                source: "wrong".into(),
                value: "not-it".into(),
            },
            PasswordCandidate {
                source: "nzb_meta".into(),
                value: "Rar5StreamPass!".into(),
            },
        ],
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

    // Cancelled flag set -> returns Err(NzbError::Cancelled) immediately
    let cancel_true = AtomicBool::new(true);
    let out_cancelled = dir.path().join("out_cancelled");
    let res = extract_archive_set_cancellable(
        &zip_path,
        std::slice::from_ref(&zip_path),
        &out_cancelled,
        false,
        &[],
        Some(&cancel_true),
    );
    assert!(
        matches!(res, Err(NzbError::Cancelled)),
        "expected Err(NzbError::Cancelled), got {res:?}"
    );

    // Cancelled flag false -> extracts normally
    let cancel_false = AtomicBool::new(false);
    let out_ok = dir.path().join("out_ok");
    match extract_archive_set_cancellable(
        &zip_path,
        std::slice::from_ref(&zip_path),
        &out_ok,
        false,
        &[],
        Some(&cancel_false),
    )
    .unwrap()
    {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.format, ArchiveFormat::Zip);
            assert_eq!(r.extracted_files.len(), 1);
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success, got {other:?}"),
    }
}

#[test]
fn test_extract_rar_cancellable() {
    let dir = tempdir().unwrap();
    let payload = b"cancellable rar4 and rar5 archive payload data! ".repeat(256);

    // 1. RAR4 encrypted compressed multi-volume
    let r4_vols = create_rar4_volumes_real(
        &[("r4_item.bin", &payload)],
        &dir.path().join("r4"),
        &["set4.part1.rar".into(), "set4.part2.rar".into()],
        true,
        Some("Rar4CancelPass"),
    )
    .unwrap();
    let r4_pws = vec![PasswordCandidate {
        source: "manual".into(),
        value: "Rar4CancelPass".into(),
    }];

    let cancel_true = AtomicBool::new(true);
    let res_r4_cancel = extract_archive_set_cancellable(
        &r4_vols[0],
        &r4_vols,
        &dir.path().join("out_r4_cancel"),
        false,
        &r4_pws,
        Some(&cancel_true),
    );
    assert!(
        matches!(res_r4_cancel, Err(NzbError::Cancelled)),
        "expected RAR4 Err(NzbError::Cancelled), got {res_r4_cancel:?}"
    );

    let cancel_false = AtomicBool::new(false);
    match extract_archive_set_cancellable(
        &r4_vols[0],
        &r4_vols,
        &dir.path().join("out_r4_ok"),
        false,
        &r4_pws,
        Some(&cancel_false),
    )
    .unwrap()
    {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.format, ArchiveFormat::Rar4);
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected RAR4 Success, got {other:?}"),
    }

    // 2. RAR5 encrypted compressed multi-volume
    let r5_vols = create_rar5_volumes(
        &[("r5_item.bin", &payload)],
        &dir.path().join("r5"),
        &["set5.part1.rar".into(), "set5.part2.rar".into()],
        true,
        Some("Rar5CancelPass"),
    )
    .unwrap();
    let r5_pws = vec![PasswordCandidate {
        source: "manual".into(),
        value: "Rar5CancelPass".into(),
    }];

    let res_r5_cancel = extract_archive_set_cancellable(
        &r5_vols[0],
        &r5_vols,
        &dir.path().join("out_r5_cancel"),
        false,
        &r5_pws,
        Some(&cancel_true),
    );
    assert!(
        matches!(res_r5_cancel, Err(NzbError::Cancelled)),
        "expected RAR5 Err(NzbError::Cancelled), got {res_r5_cancel:?}"
    );

    match extract_archive_set_cancellable(
        &r5_vols[0],
        &r5_vols,
        &dir.path().join("out_r5_ok"),
        false,
        &r5_pws,
        Some(&cancel_false),
    )
    .unwrap()
    {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.format, ArchiveFormat::Rar5);
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected RAR5 Success, got {other:?}"),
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

    let cancel_true = AtomicBool::new(true);
    let res = extract_archive_set_cancellable(
        &tar_path,
        std::slice::from_ref(&tar_path),
        &dir.path().join("tar_cancel"),
        false,
        &[],
        Some(&cancel_true),
    );
    assert!(matches!(res, Err(NzbError::Cancelled)));

    let cancel_false = AtomicBool::new(false);
    match extract_archive_set_cancellable(
        &tar_path,
        std::slice::from_ref(&tar_path),
        &dir.path().join("tar_ok"),
        false,
        &[],
        Some(&cancel_false),
    )
    .unwrap()
    {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.format, ArchiveFormat::Tar);
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected TAR Success, got {other:?}"),
    }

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
    let mut sink = CancellableWriter::new(Vec::new(), Some(&mid_cancel));
    let mut buf = [0u8; 32];
    let err = copy_cancellable(&mut src, &mut sink, &mut buf, Some(&mid_cancel)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Other);
    assert!(sink.inner.is_empty());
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

    let cancel_true = AtomicBool::new(true);
    let res = extract_archive_set_cancellable(
        &sz_path,
        std::slice::from_ref(&sz_path),
        &dir.path().join("out_7z_cancel"),
        false,
        &[],
        Some(&cancel_true),
    );
    assert!(
        matches!(res, Err(NzbError::Cancelled)),
        "expected 7z Err(NzbError::Cancelled), got {res:?}"
    );

    let cancel_false = AtomicBool::new(false);
    match extract_archive_set_cancellable(
        &sz_path,
        std::slice::from_ref(&sz_path),
        &dir.path().join("out_7z_ok"),
        false,
        &[],
        Some(&cancel_false),
    )
    .unwrap()
    {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.format, ArchiveFormat::SevenZ);
            assert_eq!(r.extracted_files.len(), 1);
            assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected 7z Success, got {other:?}"),
    }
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

    // keep_broken = false -> Corrupt & output directory cleaned
    let out_false = dir.path().join("out_false");
    match extract_archive_set_with_options(
        &zip_path,
        std::slice::from_ref(&zip_path),
        &out_false,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("expected Corrupt when keep_broken=false, got {other:?}"),
    }
    assert!(!out_false.join("intact_before.txt").exists());
    assert!(!out_false.join("corrupt_mid.txt").exists());
    assert!(!out_false.join("intact_after.txt").exists());

    // keep_broken = true -> PartialCorrupt & intact before/after + corrupt entry preserved
    let out_true = dir.path().join("out_true");
    match extract_archive_set_with_options(
        &zip_path,
        std::slice::from_ref(&zip_path),
        &out_true,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert_eq!(report.format, ArchiveFormat::Zip);
            assert!(!reason.is_empty());
            assert_eq!(report.extracted_files.len(), 3);
            assert_eq!(report.corrupt_files, vec![out_true.join("corrupt_mid.txt")]);
            assert!(!report
                .corrupt_files
                .contains(&out_true.join("intact_before.txt")));
            assert!(!report
                .corrupt_files
                .contains(&out_true.join("intact_after.txt")));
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
        other => panic!("expected PartialCorrupt when keep_broken=true, got {other:?}"),
    }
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

    // keep_broken = false -> Corrupt & cleaned
    let out_false = dir.path().join("tar_false");
    match extract_archive_set_with_options(
        &tar_path,
        std::slice::from_ref(&tar_path),
        &out_false,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("expected Corrupt on truncated TAR when keep_broken=false, got {other:?}"),
    }
    assert!(!out_false.join("first.txt").exists());
    assert!(!out_false.join("second.txt").exists());

    // keep_broken = true -> PartialCorrupt retaining intact first.txt + readable prefix of second.txt
    let out_true = dir.path().join("tar_true");
    match extract_archive_set_with_options(
        &tar_path,
        std::slice::from_ref(&tar_path),
        &out_true,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert_eq!(report.format, ArchiveFormat::Tar);
            assert!(!reason.is_empty());
            assert_eq!(report.extracted_files.len(), 2);
            assert_eq!(report.corrupt_files, vec![out_true.join("second.txt")]);
            assert!(!report.corrupt_files.contains(&out_true.join("first.txt")));
            assert_eq!(
                std::fs::read(out_true.join("first.txt")).unwrap(),
                first_payload
            );
            assert_eq!(
                std::fs::read(out_true.join("second.txt")).unwrap(),
                &second_payload[..keep_prefix_len]
            );
        }
        other => {
            panic!("expected PartialCorrupt on truncated TAR when keep_broken=true, got {other:?}")
        }
    }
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

    // keep_broken = false -> Corrupt & cleaned
    let out_false = dir.path().join("rar_out_false");
    match extract_archive_set_with_options(
        &vols[0],
        &vols,
        &out_false,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("expected Corrupt when keep_broken=false, got {other:?}"),
    }
    assert!(!out_false.join("broken.bin").exists());
    assert!(!out_false.join("intact.bin").exists());

    // keep_broken = true -> PartialCorrupt retaining broken.bin + intact.bin
    let out_true = dir.path().join("rar_out_true");
    match extract_archive_set_with_options(
        &vols[0],
        &vols,
        &out_true,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert_eq!(report.format, ArchiveFormat::Rar4);
            assert!(!reason.is_empty());
            assert_eq!(report.extracted_files.len(), 2);
            assert_eq!(report.corrupt_files, vec![out_true.join("broken.bin")]);
            assert!(!report.corrupt_files.contains(&out_true.join("intact.bin")));
            let broken_out = std::fs::read(out_true.join("broken.bin")).unwrap();
            assert_eq!(broken_out.len(), broken_payload.len());
            assert_eq!(&broken_out[..marker.len()], marker);
            assert_eq!(
                std::fs::read(out_true.join("intact.bin")).unwrap(),
                intact_payload
            );
        }
        other => panic!("expected PartialCorrupt when keep_broken=true, got {other:?}"),
    }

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
    let mv_out_false = dir.path().join("rar_mv_false");
    assert!(matches!(
        extract_archive_set_with_options(
            &only_first[0],
            &only_first,
            &mv_out_false,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &[],
            None,
        )
        .unwrap(),
        ExtractOutcome::Corrupt(_)
    ));
    let mv_out_true = dir.path().join("rar_mv_true");
    match extract_archive_set_with_options(
        &only_first[0],
        &only_first,
        &mv_out_true,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert_eq!(report.format, ArchiveFormat::Rar4);
            assert!(!reason.is_empty());
            assert_eq!(report.extracted_files.len(), 1);
            assert_eq!(report.corrupt_files, vec![mv_out_true.join("movie.bin")]);
            let prefix = std::fs::read(mv_out_true.join("movie.bin")).unwrap();
            assert!(!prefix.is_empty() && prefix.len() < mv_payload.len());
            assert_eq!(prefix, &mv_payload[..prefix.len()]);
        }
        other => panic!("expected PartialCorrupt for missing trailing RAR volume, got {other:?}"),
    }

    // 3. Cancellation MUST still return Err(NzbError::Cancelled) even with keep_broken=true
    let cancel_true = AtomicBool::new(true);
    let out_cancel = dir.path().join("rar_out_cancel");
    let cancel_res = extract_archive_set_with_options(
        &vols[0],
        &vols,
        &out_cancel,
        ExtractOptions {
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

    // 1. Simulated destination StorageFull (ENOSPC) mid-write on second.txt with keep_broken=true
    let out_full = dir.path().join("out_full");
    std::fs::create_dir_all(&out_full).unwrap();
    let res_full = extract_tar_with_creator(
        File::open(&tar_path).unwrap(),
        &tar_path,
        &out_full,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        ArchiveFormat::Tar,
        None,
        |target| {
            let (actual, f) = create_unique_extract_file(target)?;
            let limit = if actual.file_name().and_then(|s| s.to_str()) == Some("second.txt") {
                128
            } else {
                usize::MAX
            };
            Ok((
                actual,
                FailAfterBytesWriter {
                    inner: f,
                    remaining_ok: limit,
                    err_kind: std::io::ErrorKind::StorageFull,
                    err_msg: "simulated no space left on device",
                },
            ))
        },
    );
    assert!(
        matches!(res_full, Err(NzbError::DiskFull(_))),
        "expected Err(NzbError::DiskFull) on write-side ENOSPC even with keep_broken=true, got {res_full:?}"
    );
    assert!(
        !out_full.join("second.txt").exists(),
        "half-written target must be removed on write-side error"
    );

    // 2. Non-ENOSPC write-side error (PermissionDenied) with keep_broken=true -> Err(NzbError::Io)
    let out_perm = dir.path().join("out_perm");
    std::fs::create_dir_all(&out_perm).unwrap();
    let res_perm = extract_tar_with_creator(
        File::open(&tar_path).unwrap(),
        &tar_path,
        &out_perm,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        ArchiveFormat::Tar,
        None,
        |target| {
            let (actual, f) = create_unique_extract_file(target)?;
            let limit = if actual.file_name().and_then(|s| s.to_str()) == Some("second.txt") {
                64
            } else {
                usize::MAX
            };
            Ok((
                actual,
                FailAfterBytesWriter {
                    inner: f,
                    remaining_ok: limit,
                    err_kind: std::io::ErrorKind::PermissionDenied,
                    err_msg: "simulated write permission error",
                },
            ))
        },
    );
    match res_perm {
        Err(NzbError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        other => panic!(
            "expected Err(NzbError::Io(PermissionDenied)) on write-side error, got {other:?}"
        ),
    }
    assert!(!out_perm.join("second.txt").exists());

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

    let pws = vec![
        PasswordCandidate {
            source: "password_file:1".into(),
            value: "wrong-candidate-1".into(),
        },
        PasswordCandidate {
            source: "password_file:2".into(),
            value: "wrong-candidate-2".into(),
        },
        PasswordCandidate {
            source: "manual".into(),
            value: "RightHeaderPass#99".into(),
        },
    ];

    // 1. Intact header-encrypted RAR4 multi-volume with [wrong, wrong, right] and keep_broken=true
    //    MUST succeed cleanly (NOT PartialCorrupt) with empty corrupt_files.
    let out_ok = dir.path().join("hp_out_ok");
    match extract_archive_set_with_options(
        &vols[0],
        &vols,
        &out_ok,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(report) => {
            assert_eq!(report.format, ArchiveFormat::Rar4);
            assert!(report.encrypted);
            assert_eq!(report.used_password_source.as_deref(), Some("manual"));
            assert!(report.corrupt_files.is_empty());
            assert_eq!(report.extracted_files, vec![out_ok.join("hp_payload.bin")]);
            assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), payload);
        }
        other => panic!(
            "expected ExtractOutcome::Success for intact -hp RAR4 with keep_broken=true, got {other:?}"
        ),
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
    // Truncate volume 2 inside its main header so header parsing fails on volume 2
    std::fs::write(&trunc_vols[1], b"Rar!\x1a\x07\x00\x01\x02").unwrap();
    let out_trunc = dir.path().join("hp_out_trunc");
    match extract_archive_set_with_options(
        &trunc_vols[0],
        &trunc_vols,
        &out_trunc,
        ExtractOptions {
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

    // 3. Intact encrypted RAR5 multi-volume with [wrong, right] and keep_broken=true -> Success
    let r5_vols = create_rar5_volumes(
        &[("r5_secret.bin", &payload)],
        &dir.path().join("r5_enc_keep_broken"),
        &["r5kb.part1.rar".into(), "r5kb.part2.rar".into()],
        true,
        Some("RightHeaderPass#99"),
    )
    .unwrap();
    let out_r5 = dir.path().join("r5_out_ok");
    match extract_archive_set_with_options(
        &r5_vols[0],
        &r5_vols,
        &out_r5,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(report) => {
            assert_eq!(report.format, ArchiveFormat::Rar5);
            assert!(report.encrypted);
            assert_eq!(report.used_password_source.as_deref(), Some("manual"));
            assert!(report.corrupt_files.is_empty());
            assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), payload);
        }
        other => panic!(
            "expected ExtractOutcome::Success for intact encrypted RAR5 with keep_broken=true, got {other:?}"
        ),
    }
}

fn legacy_rar_volume_names(stem: &str, count: usize, uppercase_boundaries: bool) -> Vec<String> {
    assert!((1..=901).contains(&count));
    let mut names = Vec::with_capacity(count);
    names.push(if uppercase_boundaries {
        format!("{stem}.RAR")
    } else {
        format!("{stem}.rar")
    });
    for idx in 0..(count - 1) {
        let letter = (b'r' + (idx / 100) as u8) as char;
        let num = idx % 100;
        let upper = uppercase_boundaries
            && (num == 0 || num == 99 || idx + 1 == count - 1 || idx == count - 2);
        let ch = if upper {
            letter.to_ascii_uppercase()
        } else {
            letter
        };
        names.push(format!("{stem}.{ch}{num:02}"));
    }
    names
}

#[test]
fn test_rar_legacy_volume_rollover_383_volumes_and_edge_cases() {
    // 0. Exact order mapping across `.rar`, `.r00..r99`, `.s00..s99`, `.t00..t99`, `.u00..u81`, `.z99`,
    //    uppercase variants, `.partNNN.rar`, UTF-8 stems, and invalid non-RAR suffixes.
    assert_eq!(rar_volume_order("rune-control.resonant.rar"), 0);
    assert_eq!(rar_volume_order("rune-control.resonant.RAR"), 0);
    assert_eq!(rar_volume_order("rune-control.resonant.r00"), 1);
    assert_eq!(rar_volume_order("rune-control.resonant.r99"), 100);
    assert_eq!(rar_volume_order("rune-control.resonant.s00"), 101);
    assert_eq!(rar_volume_order("rune-control.resonant.S00"), 101);
    assert_eq!(rar_volume_order("rune-control.resonant.s99"), 200);
    assert_eq!(rar_volume_order("rune-control.resonant.t00"), 201);
    assert_eq!(rar_volume_order("rune-control.resonant.t99"), 300);
    assert_eq!(rar_volume_order("rune-control.resonant.u00"), 301);
    assert_eq!(rar_volume_order("rune-control.resonant.u81"), 382);
    assert_eq!(rar_volume_order("rune-control.resonant.U81"), 382);
    assert_eq!(rar_volume_order("rune-control.resonant.z99"), 900);
    assert_eq!(rar_volume_order("sample.part001.rar"), 1);
    assert_eq!(rar_volume_order("SAMPLE.PART383.RAR"), 383);
    assert_eq!(rar_volume_order("movie.part.rar"), 0);
    assert_eq!(rar_volume_order("电影.s00"), 101);
    assert_eq!(rar_volume_order("sample.q99"), usize::MAX);
    assert_eq!(rar_volume_order("sample.a00"), usize::MAX);
    assert_eq!(rar_volume_order("sample.r0"), usize::MAX);
    assert_eq!(rar_volume_order("sample.r000"), usize::MAX);
    assert_eq!(rar_volume_order("sample.001"), usize::MAX);
    assert_eq!(rar_volume_order(".rar"), usize::MAX);
    assert_eq!(rar_volume_order(".r00"), usize::MAX);

    // 1. Field volume naming reproduction: 6,128 deterministic bytes split across 383 volumes
    //    (16 bytes payload per volume: `.rar`, `.r00..r99`, `.s00..s99`, `.t00..t99`, `.u00..u81`).
    const VOLUME_COUNT: usize = 383;
    const PAYLOAD_LEN: usize = VOLUME_COUNT * 16; // 6,128 bytes
    let payload: Vec<u8> = (0..PAYLOAD_LEN)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17) ^ (i >> 5)) & 0xFF) as u8)
        .collect();

    let dir = tempdir().unwrap();
    let legacy_dir = dir.path().join("legacy_383");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_names = legacy_rar_volume_names("rune-control.resonant", VOLUME_COUNT, false);
    assert_eq!(legacy_names.len(), VOLUME_COUNT);
    assert_eq!(legacy_names[0], "rune-control.resonant.rar");
    assert_eq!(legacy_names[100], "rune-control.resonant.r99");
    assert_eq!(legacy_names[101], "rune-control.resonant.s00");
    assert_eq!(legacy_names[200], "rune-control.resonant.s99");
    assert_eq!(legacy_names[201], "rune-control.resonant.t00");
    assert_eq!(legacy_names[300], "rune-control.resonant.t99");
    assert_eq!(legacy_names[301], "rune-control.resonant.u00");
    assert_eq!(legacy_names[382], "rune-control.resonant.u81");

    let legacy_vols = create_rar4_volumes(
        &[("rune-control.resonant.iso", &payload)],
        &legacy_dir,
        &legacy_names,
        None,
    )
    .unwrap();
    assert_eq!(legacy_vols.len(), VOLUME_COUNT);
    assert!(is_first_rar_volume(&legacy_vols[0]));
    assert!(!is_first_rar_volume(&legacy_vols[1]));
    assert!(!is_first_rar_volume(&legacy_vols[101]));
    assert!(!is_first_rar_volume(&legacy_vols[382]));

    let discovered_legacy = discover_rar_volumes(&legacy_vols[0], &legacy_vols).unwrap();
    assert_eq!(discovered_legacy, legacy_vols);

    let out_legacy = dir.path().join("out_legacy");
    let legacy_extracted = match extract_archive_set(
        &legacy_vols[0],
        &legacy_vols,
        &out_legacy,
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.format, ArchiveFormat::Rar4);
            assert_eq!(
                rep.extracted_files,
                vec![out_legacy.join("rune-control.resonant.iso")]
            );
            std::fs::read(&rep.extracted_files[0]).unwrap()
        }
        other => panic!("expected Success for 383 legacy RAR volumes, got {other:?}"),
    };
    assert_eq!(legacy_extracted, payload);

    // 2. Control comparison: identical 383 volumes renamed to `sample.part001.rar..sample.part383.rar`.
    let part_dir = dir.path().join("part_383");
    std::fs::create_dir_all(&part_dir).unwrap();
    let mut part_vols = Vec::with_capacity(VOLUME_COUNT);
    for (idx, src) in legacy_vols.iter().enumerate() {
        let dst = part_dir.join(format!("sample.part{:03}.rar", idx + 1));
        std::fs::copy(src, &dst).unwrap();
        part_vols.push(dst);
    }
    assert!(is_first_rar_volume(&part_vols[0]));
    assert!(!is_first_rar_volume(&part_vols[1]));
    assert!(!is_first_rar_volume(&part_vols[382]));

    let discovered_parts = discover_rar_volumes(&part_vols[0], &part_vols).unwrap();
    assert_eq!(discovered_parts, part_vols);

    let out_part = dir.path().join("out_part");
    let part_extracted =
        match extract_archive_set(&part_vols[0], &part_vols, &out_part, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.format, ArchiveFormat::Rar4);
                std::fs::read(&rep.extracted_files[0]).unwrap()
            }
            other => panic!("expected Success for 383 .partNNN.rar volumes, got {other:?}"),
        };
    assert_eq!(part_extracted, legacy_extracted);

    // 3. Shuffled input order + adjacent archive in the same directory + same-stem `.part001.rar`
    //    scheme isolation + uppercase extensions across rollover boundaries.
    let mixed_dir = dir.path().join("mixed_383");
    std::fs::create_dir_all(&mixed_dir).unwrap();
    let mixed_names = legacy_rar_volume_names("rune-control.resonant", VOLUME_COUNT, true);
    let mut expected_mixed = Vec::with_capacity(VOLUME_COUNT);
    for (src, name) in legacy_vols.iter().zip(mixed_names.iter()) {
        let dst = mixed_dir.join(name);
        std::fs::copy(src, &dst).unwrap();
        expected_mixed.push(dst);
    }
    // Adjacent unrelated archive sharing rollover letters in the same directory
    let neighbor_payload = vec![0xA5u8; 64];
    let neighbor_vols = create_rar4_volumes(
        &[("neighbor.bin", &neighbor_payload)],
        &mixed_dir,
        &[
            "neighbor.rar".into(),
            "neighbor.r00".into(),
            "neighbor.s00".into(),
            "neighbor.u81".into(),
        ],
        None,
    )
    .unwrap();
    // Same-stem new-style `.part001.rar` archive must NOT contaminate legacy rollover discovery
    let same_stem_part = create_rar4_volumes(
        &[("other_scheme.bin", b"different-scheme-data")],
        &mixed_dir,
        &["rune-control.resonant.part001.rar".into()],
        None,
    )
    .unwrap();

    // Deterministically scramble directory order (stride-coprime permutation + interleaved neighbors)
    let mut shuffled_all: Vec<PathBuf> = Vec::with_capacity(VOLUME_COUNT + 5);
    shuffled_all.extend(neighbor_vols.iter().cloned());
    shuffled_all.extend(same_stem_part.iter().cloned());
    let stride = 97usize; // gcd(97, 383) == 1
    for i in 0..VOLUME_COUNT {
        let idx = (i * stride + 211) % VOLUME_COUNT;
        shuffled_all.push(expected_mixed[idx].clone());
    }

    let discovered_mixed = discover_rar_volumes(&expected_mixed[0], &shuffled_all).unwrap();
    assert_eq!(discovered_mixed.len(), VOLUME_COUNT);
    assert_eq!(discovered_mixed, expected_mixed);
    for (idx, suffix) in [
        (0usize, ".RAR"),
        (100, ".R99"),
        (101, ".S00"),
        (200, ".S99"),
        (201, ".T00"),
        (300, ".T99"),
        (301, ".U00"),
        (382, ".U81"),
    ] {
        let fname = discovered_mixed[idx].file_name().unwrap().to_string_lossy();
        assert!(
            fname.ends_with(suffix),
            "volume index {idx} expected suffix {suffix}, got {fname}"
        );
    }

    let out_mixed = dir.path().join("out_mixed");
    match extract_archive_set(&expected_mixed[0], &shuffled_all, &out_mixed, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success for shuffled uppercase 383 volumes, got {other:?}"),
    }

    // 4. Genuine missing middle volume (`.s00`) and missing trailing volume (`.u81`) MUST fail
    //    and avoid publishing a partial ISO as completed.
    let without_s00: Vec<PathBuf> = legacy_vols
        .iter()
        .filter(|p| !p.to_string_lossy().ends_with(".s00"))
        .cloned()
        .collect();
    assert_eq!(without_s00.len(), VOLUME_COUNT - 1);
    let out_missing_mid = dir.path().join("out_missing_s00");
    match extract_archive_set(&legacy_vols[0], &without_s00, &out_missing_mid, false, &[]).unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("missing middle volume .s00 must report Corrupt, got {other:?}"),
    }
    assert!(
        !out_missing_mid.join("rune-control.resonant.iso").exists(),
        "missing middle volume must not leave a partial ISO published"
    );

    let without_u81: Vec<PathBuf> = legacy_vols
        .iter()
        .filter(|p| !p.to_string_lossy().ends_with(".u81"))
        .cloned()
        .collect();
    assert_eq!(without_u81.len(), VOLUME_COUNT - 1);
    let out_missing_tail = dir.path().join("out_missing_u81");
    match extract_archive_set(&legacy_vols[0], &without_u81, &out_missing_tail, false, &[]).unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing trailing volume"),
                "expected missing trailing volume error, got: {msg}"
            );
        }
        other => panic!("missing trailing volume .u81 must report Corrupt, got {other:?}"),
    }
    assert!(
        !out_missing_tail.join("rune-control.resonant.iso").exists(),
        "missing trailing volume must not leave a partial ISO published"
    );
}

fn write_raw_rar4_multivolume(
    dir: &Path,
    vol_names: &[&str],
    inner_name: &str,
    compressed_stream: &[u8],
    unpacked_len: u64,
    file_crc32: u32,
    method: u8,
) -> Vec<PathBuf> {
    let mut out_paths = Vec::with_capacity(vol_names.len());
    let chunk_sz = compressed_stream.len().div_ceil(vol_names.len()).max(1);
    for (vidx, vname) in vol_names.iter().enumerate() {
        let start = (vidx * chunk_sz).min(compressed_stream.len());
        let end = ((vidx + 1) * chunk_sz).min(compressed_stream.len());
        let slice = &compressed_stream[start..end];
        let split_before = vidx > 0;
        let split_after = vidx + 1 < vol_names.len();

        let mut buf = Vec::new();
        buf.extend_from_slice(b"Rar!\x1a\x07\x00");

        // Main header (0x73)
        let mut main_body = vec![0x73u8];
        let mut mflags: u16 = 0x0001; // MHD_VOLUME
        if vidx == 0 {
            mflags |= 0x0100; // MHD_FIRSTVOLUME
        }
        main_body.extend_from_slice(&mflags.to_le_bytes());
        main_body.extend_from_slice(&13u16.to_le_bytes());
        main_body.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_body) & 0xFFFF) as u16;
        buf.extend_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_body);

        // File header (0x74) with method=0x31 and unp_ver=29
        let name_bytes = inner_name.as_bytes();
        let hsize = (32 + name_bytes.len()) as u16;
        let mut fflags: u16 = 0x8000 | 0x0040; // LHD_LONG_BLOCK | 1 MiB dict
        if split_before {
            fflags |= 0x0001;
        }
        if split_after {
            fflags |= 0x0002;
        }
        let mut fbody = vec![0x74u8];
        fbody.extend_from_slice(&fflags.to_le_bytes());
        fbody.extend_from_slice(&hsize.to_le_bytes());
        fbody.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        fbody.extend_from_slice(&(unpacked_len as u32).to_le_bytes());
        fbody.push(2); // host_os = Win32
        fbody.extend_from_slice(&file_crc32.to_le_bytes());
        fbody.extend_from_slice(&0u32.to_le_bytes()); // ftime
        fbody.push(29); // unp_ver = 29 (RAR 2.9 / RAR4)
        fbody.push(method); // e.g. 0x31 (Fastest)
        fbody.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        fbody.extend_from_slice(&0x20u32.to_le_bytes()); // attr
        fbody.extend_from_slice(name_bytes);
        let fcrc = (crc32fast::hash(&fbody) & 0xFFFF) as u16;
        buf.extend_from_slice(&fcrc.to_le_bytes());
        buf.extend_from_slice(&fbody);
        buf.extend_from_slice(slice);

        // End of archive header (0x7B)
        let mut ebody = vec![0x7Bu8];
        let eflags: u16 = if split_after { 0x0001 } else { 0x0000 };
        ebody.extend_from_slice(&eflags.to_le_bytes());
        ebody.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ebody) & 0xFFFF) as u16;
        buf.extend_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ebody);

        let p = dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        out_paths.push(p);
    }
    out_paths
}

#[test]
fn test_rar4_method_0x31_sym16_multivolume_and_corrupt_control() {
    let (stream, expected) = super::rar::lz::tests::build_rar29_sym16_and_keep_old_fixture();
    let expected_crc = crc32fast::hash(&expected);

    let dir = tempdir().unwrap();
    let ok_dir = dir.path().join("ok_vols");
    std::fs::create_dir_all(&ok_dir).unwrap();
    let vols = write_raw_rar4_multivolume(
        &ok_dir,
        &["sample.rar", "sample.r00", "sample.r01"],
        "payload.iso",
        &stream,
        expected.len() as u64,
        expected_crc,
        0x31,
    );

    let out_ok = dir.path().join("out_ok");
    match extract_archive_set(&vols[0], &vols, &out_ok, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.format, ArchiveFormat::Rar4);
            assert_eq!(rep.extracted_files, vec![out_ok.join("payload.iso")]);
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), expected);
        }
        other => panic!("expected Success for RAR4 method 0x31 sym16 multivolume, got {other:?}"),
    }

    // Corrupt control sample: flip bits inside the compressed stream and verify extraction fails
    // without publishing a partial output file.
    let mut bad_stream = stream.clone();
    bad_stream[20] ^= 0xFF;
    bad_stream[21] ^= 0x55;
    let bad_dir = dir.path().join("bad_vols");
    std::fs::create_dir_all(&bad_dir).unwrap();
    let bad_vols = write_raw_rar4_multivolume(
        &bad_dir,
        &["sample.rar", "sample.r00", "sample.r01"],
        "payload.iso",
        &bad_stream,
        expected.len() as u64,
        expected_crc,
        0x31,
    );
    let out_bad = dir.path().join("out_bad");
    match extract_archive_set(&bad_vols[0], &bad_vols, &out_bad, false, &[]).unwrap() {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("corrupted RAR4 compressed stream must return Corrupt, got {other:?}"),
    }
    assert!(
        !out_bad.join("payload.iso").exists(),
        "corrupted RAR4 archive must not leave a partial payload.iso published"
    );
}

#[test]
fn test_rar_legacy_set_starting_at_r00_is_detected_by_first_volume_flag() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..48u32).map(|i| (i * 7 + 3) as u8).collect();

    // A legacy set posted without `.rar` starts at `.r00`; its main header carries the
    // first-volume flag, so it must still be an entrypoint and extract completely.
    let set_dir = dir.path().join("r00_first");
    std::fs::create_dir_all(&set_dir).unwrap();
    let vols = create_rar4_volumes(
        &[("data.bin", &payload)],
        &set_dir,
        &["noext.r00".into(), "noext.r01".into(), "noext.r02".into()],
        None,
    )
    .unwrap();
    assert!(is_first_rar_volume(&vols[0]));
    assert!(!is_first_rar_volume(&vols[1]));
    assert!(!is_first_rar_volume(&vols[2]));
    let shuffled = vec![vols[2].clone(), vols[0].clone(), vols[1].clone()];
    assert_eq!(discover_rar_volumes(&vols[0], &shuffled).unwrap(), vols);
    let out = dir.path().join("out_r00_first");
    match extract_archive_set(&vols[0], &shuffled, &out, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
        }
        other => panic!("expected Success for a .r00-first legacy set, got {other:?}"),
    }

    // A standalone (non-multivolume) archive named `.r00` is its own entrypoint.
    let solo_dir = dir.path().join("solo");
    std::fs::create_dir_all(&solo_dir).unwrap();
    let solo = create_rar4_volumes(
        &[("solo.bin", b"solo")],
        &solo_dir,
        &["solo.r00".into()],
        None,
    )
    .unwrap();
    assert!(is_first_rar_volume(&solo[0]));

    // A regular `.r00` continuation of a `.rar` set lacks the flag even when it starts a new
    // file, so it is never reported as a second entrypoint.
    let cont_dir = dir.path().join("continuation");
    std::fs::create_dir_all(&cont_dir).unwrap();
    let cont = create_rar4_volumes(
        &[("a.bin", &[0x11u8; 16][..]), ("b.bin", &[0x22u8; 16][..])],
        &cont_dir,
        &["multi.rar".into(), "multi.r00".into()],
        None,
    )
    .unwrap();
    assert!(is_first_rar_volume(&cont[0]));
    assert!(!is_first_rar_volume(&cont[1]));
}

#[test]
fn test_rar_discovery_stays_in_first_volume_dir_and_drops_duplicate_entries() {
    let dir = tempdir().unwrap();
    let make_set = |sub: &str, seed: u32, count: usize| {
        let set_dir = dir.path().join(sub);
        std::fs::create_dir_all(&set_dir).unwrap();
        let mut names = vec!["x.rar".to_string()];
        names.extend((0..count - 1).map(|i| format!("x.r{i:02}")));
        let payload: Vec<u8> = (0..16 * count as u32)
            .map(|i| (i * 13 + seed) as u8)
            .collect();
        let vols = create_rar4_volumes(&[("x.bin", &payload)], &set_dir, &names, None).unwrap();
        (vols, payload)
    };
    // Multi-disc layout with identical volume names; CD2 has more volumes than CD1.
    let (cd1, cd1_payload) = make_set("CD1", 5, 3);
    let (cd2, cd2_payload) = make_set("CD2", 9, 5);

    // A repeated input entry for CD1's `.r00` shares the lowercased name and order.
    let mut all: Vec<PathBuf> = cd2.iter().rev().cloned().collect();
    all.extend(cd1.iter().cloned());
    all.push(cd1[1].clone());

    assert_eq!(discover_rar_volumes(&cd1[0], &all).unwrap(), cd1);
    assert_eq!(discover_rar_volumes(&cd2[0], &all).unwrap(), cd2);

    for (first, payload, out) in [
        (&cd1[0], &cd1_payload, "out_cd1"),
        (&cd2[0], &cd2_payload, "out_cd2"),
    ] {
        match extract_archive_set(first, &all, &dir.path().join(out), false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(&std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
            }
            other => panic!("expected Success for {out}, got {other:?}"),
        }
    }
}

#[test]
fn test_sort_rar_volumes_within_sets_reorders_only_set_slots() {
    let mut items: Vec<(&str, bool)> = vec![
        ("show.par2", true),
        ("show.r00", false),
        ("notes.nfo", false),
        ("show.r99", false),
        ("show.rar", false),
        ("pack.part02.rar", false),
        ("SHOW.S00", false),
        ("pack.part01.rar", false),
        ("show.part01.rar", false),
        ("hidden.r01", true),
        ("hidden.r00", false),
    ];
    sort_rar_volumes_within_sets(&mut items, |(name, skip)| (!*skip).then_some(*name));
    let names: Vec<&str> = items.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        vec![
            "show.par2",
            "show.rar",
            "notes.nfo",
            "show.r00",
            "show.r99",
            "pack.part01.rar",
            "SHOW.S00",
            "pack.part02.rar",
            "show.part01.rar",
            "hidden.r01",
            "hidden.r00",
        ]
    );

    let mut already: Vec<&str> = vec!["a.rar", "a.r00", "a.r01", "b.bin"];
    sort_rar_volumes_within_sets(&mut already, |n| Some(*n));
    assert_eq!(already, vec!["a.rar", "a.r00", "a.r01", "b.bin"]);
}

#[test]
fn test_multivolume_reader_seek_cross_boundary_zero_read_and_premature_eof() {
    use super::sevenz::MultiVolumeReader;
    use std::io::{Read, Seek, SeekFrom};

    let dir = tempdir().unwrap();
    let v1 = dir.path().join("set.7z.001");
    let v2 = dir.path().join("set.7z.002");
    let v3 = dir.path().join("set.7z.003");
    let v4 = dir.path().join("set.7z.004");
    std::fs::write(&v1, b"AAAA").unwrap();
    std::fs::write(&v2, b"").unwrap(); // 0-byte volume
    std::fs::write(&v3, b"BBBBBB").unwrap();
    std::fs::write(&v4, b"CCCC").unwrap();

    let vols = vec![v1.clone(), v2.clone(), v3.clone(), v4.clone()];
    let mut r = MultiVolumeReader::open(&vols).unwrap();
    assert_eq!(r.total_len(), 14);

    // Zero-byte read leaves position unchanged
    let mut empty = [];
    assert_eq!(r.read(&mut empty).unwrap(), 0);
    assert_eq!(r.stream_position().unwrap(), 0);

    // Full cross-volume read skipping 0-byte volume seamlessly
    let mut all = Vec::new();
    r.read_to_end(&mut all).unwrap();
    assert_eq!(all, b"AAAABBBBBBCCCC");
    assert_eq!(r.read(&mut [0u8; 4]).unwrap(), 0);

    // SeekFrom::End, SeekFrom::Current, and SeekFrom::Start across volume boundaries
    assert_eq!(r.seek(SeekFrom::End(-6)).unwrap(), 8);
    let mut tail = [0u8; 6];
    r.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"BBCCCC");

    assert_eq!(r.seek(SeekFrom::Current(-12)).unwrap(), 2);
    let mut mid = [0u8; 5];
    r.read_exact(&mut mid).unwrap();
    assert_eq!(&mid, b"AABBB");

    assert!(r.seek(SeekFrom::End(-15)).is_err());
    assert!(r.seek(SeekFrom::Current(-100)).is_err());

    // Premature EOF: shrink v4 after open -> read must error with UnexpectedEof (not silent EOF)
    let mut r2 = MultiVolumeReader::open(&vols).unwrap();
    std::fs::write(&v4, b"CC").unwrap();
    r2.seek(SeekFrom::Start(10)).unwrap();
    let mut buf = [0u8; 4];
    let err = r2.read_exact(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn test_7z_volume_discovery_entrypoints_and_continuation_magic() {
    let dir = tempdir().unwrap();
    let sub_a = dir.path().join("A");
    let sub_b = dir.path().join("B");
    std::fs::create_dir_all(&sub_a).unwrap();
    std::fs::create_dir_all(&sub_b).unwrap();

    // Create 11 volumes out of order (verifies numeric sort .002 before .010, .011)
    let mut files = Vec::new();
    for i in [11u32, 2, 10, 1, 3, 4, 5, 6, 7, 8, 9] {
        let p = sub_a.join(format!("Release.7z.{i:03}"));
        let body: &[u8] = if i == 1 {
            b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04rest"
        } else if i == 2 {
            // Leading bytes happen to match ZIP magic; continuation volume must stay SevenZ!
            b"PK\x03\x04random_payload"
        } else {
            b"payload"
        };
        std::fs::write(&p, body).unwrap();
        files.push(p);
    }
    let single = sub_a.join("Release.7z");
    std::fs::write(&single, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04single").unwrap();
    files.push(single.clone());

    let sibling = sub_b.join("Release.7z.001");
    std::fs::write(&sibling, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04sib").unwrap();
    files.push(sibling.clone());

    assert_eq!(
        detect_archive_format(&sub_a.join("Release.7z.002")),
        Some(ArchiveFormat::SevenZ),
        "continuation .7z.002 with accidental PK magic must not be misclassified as Zip"
    );

    let eps = select_7z_entrypoints(&files);
    assert_eq!(
        eps,
        vec![
            sub_a.join("Release.7z.001"),
            single.clone(),
            sibling.clone()
        ]
    );

    let discovered = discover_7z_volumes(&sub_a.join("Release.7z.001"), &files).unwrap();
    assert_eq!(discovered.len(), 11);
    assert_eq!(discovered[0], sub_a.join("Release.7z.001"));
    assert_eq!(discovered[9], sub_a.join("Release.7z.010"));
    assert_eq!(discovered[10], sub_a.join("Release.7z.011"));

    // Duplicate volume number (`.01` and `.001`) must error explicitly
    let dup = sub_a.join("Release.7z.01");
    std::fs::write(&dup, b"dup").unwrap();
    let mut with_dup = files.clone();
    with_dup.push(dup);
    assert!(matches!(
        discover_7z_volumes(&sub_a.join("Release.7z.001"), &with_dup),
        Err(SevenZVolumeSetError::DuplicateVolume {
            volume_number: 1,
            ..
        })
    ));
}

#[test]
fn test_encrypted_multivolume_7z_success_wrong_password_and_structural_errors() {
    let dir = tempdir().unwrap();
    let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (s >> 33) as u8
            })
            .collect()
    };
    let payload_a = gen_bytes(0xA11CE, 16_384);
    let payload_b = gen_bytes(0xBEEF, 8_192);

    // Split into small volumes (~4 KiB) so the encrypted archive spans many volumes and the
    // end header sits strictly in the final volume (mirroring the 41-volume 2.66 GiB failure).
    let vol_dir = dir.path().join("vols");
    let vols = create_7z_volumes(
        &[("dir/alpha.txt", &payload_a), ("beta.bin", &payload_b)],
        &vol_dir,
        "pack",
        4096,
        Some("Secret7zPass!"),
        true,
    )
    .unwrap();
    assert!(
        vols.len() >= 4,
        "expected >= 4 split volumes, got {}",
        vols.len()
    );

    let good_pws = vec![
        PasswordCandidate {
            source: "wrong_cand".into(),
            value: "nope".into(),
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: "Secret7zPass!".into(),
        },
    ];
    let bad_pws = vec![PasswordCandidate {
        source: "nzb_meta".into(),
        value: "WrongPass!".into(),
    }];

    // 1. Correct password -> extracts all files and reports ALL source volumes
    let out_ok = dir.path().join("out_ok");
    match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pws).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.format, ArchiveFormat::SevenZ);
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(rep.source_volumes, vols);
            assert_eq!(
                std::fs::read(out_ok.join("dir/alpha.txt")).unwrap(),
                payload_a
            );
            assert_eq!(std::fs::read(out_ok.join("beta.bin")).unwrap(), payload_b);
        }
        other => panic!("expected Success for multi-volume encrypted 7z, got {other:?}"),
    }

    // 2. Wrong password -> WrongPassword (never leaves partial output)
    let out_wrong = dir.path().join("out_wrong");
    match extract_archive_set(&vols[0], &vols, &out_wrong, false, &bad_pws).unwrap() {
        ExtractOutcome::WrongPassword { encrypted: true } => {}
        other => panic!("expected WrongPassword, got {other:?}"),
    }
    assert!(
        std::fs::read_dir(&out_wrong).unwrap().next().is_none(),
        "failed password attempt must not leave partial output files"
    );

    // 3. Missing first volume (.002..N only) WITH candidate password -> Corrupt (NOT WrongPassword!)
    let missing_first = &vols[1..];
    match extract_archive_set(
        &missing_first[0],
        missing_first,
        &dir.path().join("out_mf"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing first volume"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("missing first volume must return Corrupt, got {other:?}"),
    }

    // 4. Missing middle volume WITH candidate password -> Corrupt (NOT WrongPassword!)
    let mut missing_mid = vols.clone();
    missing_mid.remove(1);
    match extract_archive_set(
        &missing_mid[0],
        &missing_mid,
        &dir.path().join("out_mm"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(msg.contains("missing volume"), "unexpected msg: {msg}");
            assert!(msg.contains('2'), "expected missing volume 2 in msg: {msg}");
        }
        other => panic!("missing middle volume must return Corrupt, got {other:?}"),
    }

    // 5. Missing trailing volume (truncated tail) WITH candidate password -> Corrupt (NOT WrongPassword!)
    let truncated_tail = &vols[..vols.len() - 1];
    match extract_archive_set(
        &truncated_tail[0],
        truncated_tail,
        &dir.path().join("out_trunc"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("truncated") || msg.contains("incomplete tail"),
                "unexpected truncated tail msg: {msg}"
            );
        }
        other => panic!("truncated tail must return Corrupt, got {other:?}"),
    }

    // 6. Corrupted start header CRC WITH candidate password -> Corrupt (NOT WrongPassword!)
    let bad_hdr_dir = dir.path().join("bad_start_crc");
    std::fs::create_dir_all(&bad_hdr_dir).unwrap();
    let mut bad_hdr_vols = Vec::new();
    for v in &vols {
        let dst = bad_hdr_dir.join(v.file_name().unwrap());
        std::fs::copy(v, &dst).unwrap();
        bad_hdr_vols.push(dst);
    }
    let mut v1_bytes = std::fs::read(&bad_hdr_vols[0]).unwrap();
    v1_bytes[10] ^= 0xFF; // corrupt start_header_crc
    std::fs::write(&bad_hdr_vols[0], &v1_bytes).unwrap();
    match extract_archive_set(
        &bad_hdr_vols[0],
        &bad_hdr_vols,
        &dir.path().join("out_bad_start"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(msg.contains("start header CRC"), "unexpected msg: {msg}");
        }
        other => panic!("corrupt start header CRC must return Corrupt, got {other:?}"),
    }

    // 7. Corrupted next header CRC (last byte of last volume flipped) WITH candidate password -> Corrupt!
    let bad_next_dir = dir.path().join("bad_next_crc");
    std::fs::create_dir_all(&bad_next_dir).unwrap();
    let mut bad_next_vols = Vec::new();
    for v in &vols {
        let dst = bad_next_dir.join(v.file_name().unwrap());
        std::fs::copy(v, &dst).unwrap();
        bad_next_vols.push(dst);
    }
    let last_path = bad_next_vols.last().unwrap();
    let mut last_bytes = std::fs::read(last_path).unwrap();
    *last_bytes.last_mut().unwrap() ^= 0xFF;
    std::fs::write(last_path, &last_bytes).unwrap();
    match extract_archive_set(
        &bad_next_vols[0],
        &bad_next_vols,
        &dir.path().join("out_bad_next"),
        false,
        &good_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(msg.contains("next header CRC"), "unexpected msg: {msg}");
        }
        other => panic!("corrupt next header CRC must return Corrupt, got {other:?}"),
    }

    // 8. Single-volume encrypted .7z continues to work
    let single_vols = create_7z_volumes(
        &[("solo.txt", &payload_b)],
        &dir.path().join("single"),
        "solo",
        0,
        Some("Secret7zPass!"),
        true,
    )
    .unwrap();
    assert_eq!(single_vols.len(), 1);
    let out_single = dir.path().join("out_single");
    match extract_archive_set(&single_vols[0], &single_vols, &out_single, false, &good_pws).unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.source_volumes, single_vols);
            assert_eq!(
                std::fs::read(out_single.join("solo.txt")).unwrap(),
                payload_b
            );
        }
        other => panic!("single-volume encrypted 7z failed: {other:?}"),
    }

    // 9. Zeroed start header (CRC=0 + 20 zero bytes) preserves `sevenz-rust` end-header recovery
    //    path (`try_to_locale_end_header`): build a minimal valid unencoded-header 7z with 9 empty
    //    files (so the raw header has no interior 0x01/0x17 bytes that confuse sevenz-rust 0.6.1's
    //    backward scanner), zero bytes 8..32, and verify extraction still succeeds end-to-end.
    let zero_hdr_dir = dir.path().join("zero_hdr");
    std::fs::create_dir_all(&zero_hdr_dir).unwrap();
    let zero_hdr_path = zero_hdr_dir.join("zero.7z");
    let mut raw_header = vec![
        0x01, // K_HEADER
        0x05, // K_FILES_INFO
        0x09, // num_files = 9
        0x0e, // K_EMPTY_STREAM
        0x02, // property size = 2 bytes (9 bits)
        0xff, 0x80, // all 9 files have empty stream
        0x0f, // K_EMPTY_FILE
        0x02, // property size = 2 bytes
        0xff, 0x80, // all 9 are empty files (not dirs)
        0x11, // K_NAME
        0x25, // size = 1 (external) + 9 * 4 bytes (UTF-16LE "a\0".."i\0") = 37 (0x25)
        0x00, // external = 0
    ];
    for ch in b'a'..=b'i' {
        raw_header.extend_from_slice(&[ch, 0x00, 0x00, 0x00]);
    }
    raw_header.extend_from_slice(&[0x00, 0x00]); // K_END (FilesInfo), K_END (Header)
    assert!(
        !raw_header[1..].contains(&0x01) && !raw_header[1..].contains(&0x17),
        "test fixture header must not contain interior K_HEADER/K_ENCODED_HEADER bytes"
    );
    let mut zero_raw = Vec::with_capacity(32 + raw_header.len());
    zero_raw.extend_from_slice(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04]);
    zero_raw.extend_from_slice(&[0u8; 24]); // start_header_crc=0 + 20 zero bytes
    zero_raw.extend_from_slice(&raw_header);
    std::fs::write(&zero_hdr_path, &zero_raw).unwrap();
    let zero_hdr_vols = vec![zero_hdr_path];
    let out_zero = dir.path().join("out_zero");
    match extract_archive_set(&zero_hdr_vols[0], &zero_hdr_vols, &out_zero, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.extracted_files.len(), 9);
            assert!(out_zero.join("a").is_file());
            assert!(out_zero.join("i").is_file());
            assert_eq!(rep.source_volumes, zero_hdr_vols);
        }
        other => panic!("zeroed start header recovery path regressed: {other:?}"),
    }
}

#[test]
fn test_parse_7z_volume_name_and_detect_format_unicode_safety() {
    // Non-7z filenames with multi-byte UTF-8 stems + numeric suffix must return None
    // without panicking on UTF-8 char boundaries.
    for name in ["Фильм.001", "Фильм.002", "été.001", "🎬.001"] {
        assert_eq!(
            parse_7z_volume_name(name),
            None,
            "non-7z Unicode filename '{name}' must return None"
        );
    }

    // Valid Unicode split 7z volume parses cleanly.
    let parsed = parse_7z_volume_name("Фильм.7z.001").expect("valid Unicode 7z volume");
    assert_eq!(parsed.stem, "Фильм");
    assert_eq!(parsed.volume_number, 1);
    assert_eq!(parsed.suffix_width, 3);

    // Real temp files with multi-byte UTF-8 + numeric suffix must not panic in detect_archive_format.
    let dir = tempdir().unwrap();
    for name in ["Фильм.001", "Фильм.002", "été.001", "🎬.001"] {
        let p = dir.path().join(name);
        std::fs::write(&p, b"plain non-archive content").unwrap();
        assert_eq!(
            detect_archive_format(&p),
            None,
            "detect_archive_format must return None for non-archive '{name}'"
        );
    }

    let valid_v1 = dir.path().join("Фильм.7z.001");
    let valid_v2 = dir.path().join("Фильм.7z.002");
    std::fs::write(&valid_v1, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04body").unwrap();
    std::fs::write(&valid_v2, b"continuation slice").unwrap();
    assert_eq!(
        detect_archive_format(&valid_v1),
        Some(ArchiveFormat::SevenZ)
    );
    assert_eq!(
        detect_archive_format(&valid_v2),
        Some(ArchiveFormat::SevenZ)
    );
}

#[test]
fn test_7z_discover_and_extract_huge_gap_and_many_gaps_bounded() {
    let dir = tempdir().unwrap();

    // 1. Huge volume-number gap: sparse.7z.001 + sparse.7z.999999999 must run in O(K) time,
    //    report Corrupt (not WrongPassword), include range 2..=999999998, and stay < 512 bytes.
    let sparse_dir = dir.path().join("sparse");
    std::fs::create_dir_all(&sparse_dir).unwrap();
    let v1 = sparse_dir.join("sparse.7z.001");
    let v_huge = sparse_dir.join("sparse.7z.999999999");
    std::fs::write(&v1, b"\x37\x7A\xBC\xAF\x27\x1C\x00\x04sparse").unwrap();
    std::fs::write(&v_huge, b"tail").unwrap();
    let sparse_vols = vec![v1.clone(), v_huge];

    let start = std::time::Instant::now();
    let err = discover_7z_volumes(&v1, &sparse_vols)
        .expect_err("huge gap must return MissingVolumes error");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "discover_7z_volumes took too long: {:?}",
        start.elapsed()
    );
    match &err {
        SevenZVolumeSetError::MissingVolumes {
            archive_name,
            missing_ranges,
            max_volume,
        } => {
            assert_eq!(archive_name, "sparse.7z");
            assert_eq!(missing_ranges, &vec![(2, 999_999_998)]);
            assert_eq!(*max_volume, 999_999_999);
        }
        other => panic!("expected MissingVolumes, got {other:?}"),
    }
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("missing volume"),
        "unexpected msg: {err_msg}"
    );
    assert!(
        err_msg.contains("2..=999999998"),
        "unexpected msg: {err_msg}"
    );
    assert!(
        err_msg.contains("999999997"),
        "expected total missing count: {err_msg}"
    );
    assert!(
        err_msg.len() < 512,
        "error message exceeded 512 bytes ({}): {err_msg}",
        err_msg.len()
    );

    let pws = vec![PasswordCandidate {
        source: "manual".into(),
        value: "candidate".into(),
    }];
    let extract_start = std::time::Instant::now();
    match extract_archive_set(
        &v1,
        &sparse_vols,
        &dir.path().join("out_sparse"),
        false,
        &pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                extract_start.elapsed() < std::time::Duration::from_secs(2),
                "extract_archive_set took too long: {:?}",
                extract_start.elapsed()
            );
            assert!(msg.contains("missing volume"), "unexpected msg: {msg}");
            assert!(msg.contains("2..=999999998"), "unexpected msg: {msg}");
            assert!(
                msg.len() < 512,
                "extract error message exceeded 512 bytes ({}): {msg}",
                msg.len()
            );
        }
        other => panic!("huge gap must return Corrupt (not WrongPassword), got {other:?}"),
    }

    // 2. More than 8 small gaps: Display must cap shown ranges and emit "... (+N more gap(s))".
    let gaps_dir = dir.path().join("many_gaps");
    std::fs::create_dir_all(&gaps_dir).unwrap();
    // Present: 1, 3, 6, 8, 10, 12, 14, 16, 18, 20, 22 -> 10 gaps (11 total missing volumes):
    // 2, 4..=5, 7, 9, 11, 13, 15, 17, 19, 21.
    let present = [1u32, 3, 6, 8, 10, 12, 14, 16, 18, 20, 22];
    let mut gap_vols = Vec::with_capacity(present.len());
    for vol in present {
        let p = gaps_dir.join(format!("gaps.7z.{vol:03}"));
        std::fs::write(&p, b"slice").unwrap();
        gap_vols.push(p);
    }
    let many_err = discover_7z_volumes(&gap_vols[0], &gap_vols)
        .expect_err("many gaps must return MissingVolumes");
    match &many_err {
        SevenZVolumeSetError::MissingVolumes {
            missing_ranges,
            max_volume,
            ..
        } => {
            assert_eq!(missing_ranges.len(), 10);
            assert_eq!(*max_volume, 22);
        }
        other => panic!("expected MissingVolumes, got {other:?}"),
    }
    let many_msg = many_err.to_string();
    assert!(
        many_msg.contains("missing volume"),
        "unexpected msg: {many_msg}"
    );
    assert!(
        many_msg.contains("2, 4..=5, 7, 9, 11, 13, 15, 17"),
        "expected first 8 gaps in msg: {many_msg}"
    );
    assert!(
        many_msg.contains("more gap"),
        "expected bounded overflow indicator in msg: {many_msg}"
    );
    assert!(
        many_msg.contains("+2 more gap"),
        "expected '+2 more gap' in msg: {many_msg}"
    );
    assert!(
        many_msg.contains("11 total missing"),
        "expected total missing count in msg: {many_msg}"
    );
    assert!(
        !many_msg.contains("19") && !many_msg.contains("21"),
        "gaps past the 8-range cap must be omitted: {many_msg}"
    );
    assert!(
        many_msg.len() < 512,
        "many-gap error message exceeded 512 bytes ({}): {many_msg}",
        many_msg.len()
    );
}

#[test]
fn test_rar4_renamed_first_volume_split_continuation_extract_and_direct_unpack() {
    use super::rar_extract::DirectUnpacker;

    type Rar4TestEntry<'a> = (&'a str, &'a [u8], u32, u32, bool, bool);

    fn build_rar4_volume_with_entries(is_first: bool, entries: &[Rar4TestEntry<'_>]) -> Vec<u8> {
        const RAR4_SIG: &[u8] = b"Rar!\x1a\x07\x00";
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIG);

        // Main header: MHD_VOLUME (0x0001) | MHD_NEWNUMBERING (0x0010) | optional MHD_FIRSTVOLUME (0x0100)
        let mut mflags: u16 = 0x0011;
        if is_first {
            mflags |= 0x0100;
        }
        let mut mhdr = vec![0u8, 0, 0x73];
        mhdr.extend_from_slice(&mflags.to_le_bytes());
        mhdr.extend_from_slice(&13u16.to_le_bytes());
        mhdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&mhdr[2..]) & 0xFFFF) as u16;
        mhdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&mhdr);

        for &(name, slice, unp_size, crc, split_before, split_after) in entries {
            let nb = name.as_bytes();
            let head_size = (32 + nb.len()) as u16;
            let mut flags: u16 = 0x8000; // LHD_LONG_BLOCK
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&unp_size.to_le_bytes());
            fhdr.push(3); // host OS Unix
            fhdr.extend_from_slice(&crc.to_le_bytes());
            fhdr.extend_from_slice(&0x5d73_b993u32.to_le_bytes());
            fhdr.push(20); // unp_ver
            fhdr.push(0x30); // Stored
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
            buf.extend_from_slice(&fhdr);
            buf.extend_from_slice(slice);
        }

        // End of archive header (0x7B)
        let mut ehdr = vec![0u8, 0, 0x7B];
        ehdr.extend_from_slice(&0x4000u16.to_le_bytes());
        ehdr.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);
        buf
    }

    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..12_000usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 3) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let full_crc = crc32fast::hash(&payload);
    let extra_notes = b"companion-trailing-file-in-final-volume";
    let extra_crc = crc32fast::hash(extra_notes);

    // 1. Part01 carries renamed filename; parts 02..04 retain original pre-rename filename,
    //    and part04 also carries a trailing non-split file after the continuation.
    let v1_name = "clip-release.1080p.mp4";
    let old_name = "Original Release Title.mp4";
    let vols_dir = dir.path().join("renamed_part01");
    std::fs::create_dir_all(&vols_dir).unwrap();
    let vol_specs: Vec<(&str, Vec<u8>)> = vec![
        (
            "clip.part01.rar",
            build_rar4_volume_with_entries(
                true,
                &[(
                    v1_name,
                    &payload[0..3000],
                    payload.len() as u32,
                    crc32fast::hash(&payload[0..3000]),
                    false,
                    true,
                )],
            ),
        ),
        (
            "clip.part02.rar",
            build_rar4_volume_with_entries(
                false,
                &[(
                    old_name,
                    &payload[3000..6000],
                    payload.len() as u32,
                    crc32fast::hash(&payload[3000..6000]),
                    true,
                    true,
                )],
            ),
        ),
        (
            "clip.part03.rar",
            build_rar4_volume_with_entries(
                false,
                &[(
                    old_name,
                    &payload[6000..9000],
                    payload.len() as u32,
                    crc32fast::hash(&payload[6000..9000]),
                    true,
                    true,
                )],
            ),
        ),
        (
            "clip.part04.rar",
            build_rar4_volume_with_entries(
                false,
                &[
                    (
                        old_name,
                        &payload[9000..12000],
                        payload.len() as u32,
                        full_crc,
                        true,
                        false,
                    ),
                    (
                        "notes.txt",
                        extra_notes,
                        extra_notes.len() as u32,
                        extra_crc,
                        false,
                        false,
                    ),
                ],
            ),
        ),
    ];
    let mut vol_paths = Vec::new();
    for (fname, bytes) in &vol_specs {
        let p = vols_dir.join(fname);
        std::fs::write(&p, bytes).unwrap();
        vol_paths.push(p);
    }

    // (a) Post-processing `extract_archive_set` extracts under part01's filename + trailing file.
    let out_pp = dir.path().join("out_pp");
    match extract_archive_set(&vol_paths[0], &vol_paths, &out_pp, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.extracted_files.len(), 2);
            assert_eq!(std::fs::read(out_pp.join(v1_name)).unwrap(), payload);
            assert_eq!(
                std::fs::read(out_pp.join("notes.txt")).unwrap(),
                extra_notes
            );
            assert!(!out_pp.join(old_name).exists());
        }
        other => panic!("expected Success for renamed part01 RAR4 set, got {other:?}"),
    }

    // (b) Streaming `DirectUnpacker` extracts identically under part01's filename.
    let out_du = dir.path().join("out_du");
    let mut du = DirectUnpacker::new(out_du.clone(), false);
    for vp in &vol_paths {
        assert!(
            du.feed_volume(vp).unwrap(),
            "DirectUnpacker aborted on {:?}: {:?}",
            vp,
            du.abort_reason()
        );
    }
    let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
    assert_eq!(du_rep.extracted_files.len(), 2);
    assert_eq!(std::fs::read(out_du.join(v1_name)).unwrap(), payload);
    assert_eq!(
        std::fs::read(out_du.join("notes.txt")).unwrap(),
        extra_notes
    );
    assert!(!out_du.join(old_name).exists());

    // 2. Truly missing part01 (starting at part02 with split_before=true) MUST still fail.
    match extract_archive_set(
        &vol_paths[1],
        &vol_paths[1..],
        &dir.path().join("out_missing_v1"),
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("Missing first volume"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected Corrupt when part01 is missing, got {other:?}"),
    }

    // 3. Incompatible split continuation (different unpacked_size across volumes) MUST fail.
    let bad_compat_dir = dir.path().join("bad_compat");
    std::fs::create_dir_all(&bad_compat_dir).unwrap();
    let bc1 = bad_compat_dir.join("bad.part01.rar");
    let bc2 = bad_compat_dir.join("bad.part02.rar");
    std::fs::write(
        &bc1,
        build_rar4_volume_with_entries(
            true,
            &[(
                v1_name,
                &payload[0..3000],
                payload.len() as u32,
                crc32fast::hash(&payload[0..3000]),
                false,
                true,
            )],
        ),
    )
    .unwrap();
    std::fs::write(
        &bc2,
        build_rar4_volume_with_entries(
            false,
            &[(
                "different_file.mp4",
                &payload[3000..6000],
                6000, // mismatched unpacked size!
                crc32fast::hash(&payload[3000..6000]),
                true,
                false,
            )],
        ),
    )
    .unwrap();
    let bc_vols = vec![bc1.clone(), bc2.clone()];
    match extract_archive_set(&bc1, &bc_vols, &dir.path().join("out_bc"), false, &[]).unwrap() {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("Missing first volume"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected Corrupt for incompatible continuation, got {other:?}"),
    }
    let mut du_bc = DirectUnpacker::new(dir.path().join("out_du_bc"), false);
    assert!(du_bc.feed_volume(&bc1).unwrap());
    assert!(!du_bc.feed_volume(&bc2).unwrap());
    assert!(du_bc.is_aborted());

    // 4. Dangling split_after followed by a brand-new split_before=false file MUST fail
    //    (and under keep_broken retain the intact trailing file while marking partial error).
    let dangling_dir = dir.path().join("dangling_split");
    std::fs::create_dir_all(&dangling_dir).unwrap();
    let dn1 = dangling_dir.join("dn.part01.rar");
    let dn2 = dangling_dir.join("dn.part02.rar");
    std::fs::write(
        &dn1,
        build_rar4_volume_with_entries(
            true,
            &[(
                v1_name,
                &payload[0..3000],
                payload.len() as u32,
                crc32fast::hash(&payload[0..3000]),
                false,
                true,
            )],
        ),
    )
    .unwrap();
    std::fs::write(
        &dn2,
        build_rar4_volume_with_entries(
            false,
            &[(
                "notes.txt",
                extra_notes,
                extra_notes.len() as u32,
                extra_crc,
                false,
                false,
            )],
        ),
    )
    .unwrap();
    let dn_vols = vec![dn1.clone(), dn2.clone()];
    match extract_archive_set(&dn1, &dn_vols, &dir.path().join("out_dn"), false, &[]).unwrap() {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing continuation"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected Corrupt for dangling split continuation, got {other:?}"),
    }
    let out_dn_kb = dir.path().join("out_dn_kb");
    match extract_archive_set_with_options(
        &dn1,
        &dn_vols,
        &out_dn_kb,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert!(reason.contains("missing continuation"), "{reason}");
            assert_eq!(
                std::fs::read(out_dn_kb.join("notes.txt")).unwrap(),
                extra_notes
            );
            assert!(
                report
                    .corrupt_files
                    .iter()
                    .any(|p| p.file_name().unwrap().to_string_lossy() == v1_name),
                "truncated part01 file must be marked corrupt: {:?}",
                report.corrupt_files
            );
        }
        other => panic!("expected PartialCorrupt under keep_broken, got {other:?}"),
    }
    let mut du_dn = DirectUnpacker::new(dir.path().join("out_du_dn"), false);
    assert!(du_dn.feed_volume(&dn1).unwrap());
    assert!(!du_dn.feed_volume(&dn2).unwrap());
    assert!(du_dn.is_aborted());
}

#[test]
fn test_rar5_open_splits_interleaved_dangling_and_missing_middle_volume() {
    use super::rar_extract::DirectUnpacker;

    fn write_rar5_vint(mut val: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn wrap_rar5_block(body: &[u8]) -> Vec<u8> {
        let mut size_vint = Vec::new();
        write_rar5_vint(body.len() as u64, &mut size_vint);
        let mut to_crc = Vec::with_capacity(size_vint.len() + body.len());
        to_crc.extend_from_slice(&size_vint);
        to_crc.extend_from_slice(body);
        let crc = crc32fast::hash(&to_crc);
        let mut out = Vec::with_capacity(4 + to_crc.len());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&to_crc);
        out
    }

    type Rar5TestEntry<'a> = (&'a str, &'a [u8], u64, u32, bool, bool);

    fn build_rar5_volume_with_entries(
        vol_num: u64,
        has_next_vol: bool,
        entries: &[Rar5TestEntry<'_>],
    ) -> Vec<u8> {
        const RAR5_SIG: &[u8] = b"Rar!\x1a\x07\x01\x00";
        const RAR5_HEAD_MAIN: u64 = 1;
        const RAR5_HEAD_FILE: u64 = 2;
        const RAR5_HEAD_ENDARC: u64 = 5;
        const RAR5_HFL_DATA: u64 = 0x0002;
        const RAR5_HFL_SPLITBEFORE: u64 = 0x0008;
        const RAR5_HFL_SPLITAFTER: u64 = 0x0010;
        const RAR5_MHFL_VOLUME: u64 = 0x0001;
        const RAR5_MHFL_VOLNUMBER: u64 = 0x0002;
        const RAR5_FHFL_CRC32: u64 = 0x0004;

        let mut buf = Vec::new();
        buf.extend_from_slice(RAR5_SIG);

        let mut main_body = Vec::new();
        write_rar5_vint(RAR5_HEAD_MAIN, &mut main_body);
        write_rar5_vint(0, &mut main_body);
        let mut arch_flags = RAR5_MHFL_VOLUME;
        if vol_num > 0 {
            arch_flags |= RAR5_MHFL_VOLNUMBER;
        }
        write_rar5_vint(arch_flags, &mut main_body);
        if vol_num > 0 {
            write_rar5_vint(vol_num, &mut main_body);
        }
        buf.extend_from_slice(&wrap_rar5_block(&main_body));

        for &(name, slice, unpacked_size, crc32, split_before, split_after) in entries {
            let mut hflags = RAR5_HFL_DATA;
            if split_before {
                hflags |= RAR5_HFL_SPLITBEFORE;
            }
            if split_after {
                hflags |= RAR5_HFL_SPLITAFTER;
            }
            let mut fbody = Vec::new();
            write_rar5_vint(RAR5_HEAD_FILE, &mut fbody);
            write_rar5_vint(hflags, &mut fbody);
            write_rar5_vint(slice.len() as u64, &mut fbody);
            let file_flags = if split_after { 0 } else { RAR5_FHFL_CRC32 };
            write_rar5_vint(file_flags, &mut fbody);
            write_rar5_vint(unpacked_size, &mut fbody);
            write_rar5_vint(0o644, &mut fbody);
            if !split_after {
                fbody.extend_from_slice(&crc32.to_le_bytes());
            }
            let comp_info = 1u64 << 10; // stored (method 0), dict 256 KiB
            write_rar5_vint(comp_info, &mut fbody);
            write_rar5_vint(1, &mut fbody); // Unix
            let nb = name.as_bytes();
            write_rar5_vint(nb.len() as u64, &mut fbody);
            fbody.extend_from_slice(nb);
            buf.extend_from_slice(&wrap_rar5_block(&fbody));
            buf.extend_from_slice(slice);
        }

        let mut ebody = Vec::new();
        write_rar5_vint(RAR5_HEAD_ENDARC, &mut ebody);
        write_rar5_vint(0, &mut ebody);
        write_rar5_vint(if has_next_vol { 1 } else { 0 }, &mut ebody);
        buf.extend_from_slice(&wrap_rar5_block(&ebody));
        buf
    }

    let dir = tempdir().unwrap();

    // (a) Interleaved multi-file multi-volume RAR5 archive (`create_rar5_volumes` with 2 files
    //     across 2 volumes: vol 0 opens both files with `split_after=true`, vol 1 closes both
    //     with `split_before=true`) MUST succeed in BOTH `extract_archive_set` and `DirectUnpacker`.
    let alpha: Vec<u8> = (0..9_000usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 2) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let beta: Vec<u8> = (0..7_500usize)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 1) ^ 0x3C) & 0xFF) as u8)
        .collect();
    for (label, compress) in [("stored", false), ("compressed", true)] {
        let vol_dir = dir.path().join(format!("interleaved_{label}"));
        let vols = create_rar5_volumes(
            &[("alpha.bin", &alpha), ("beta.bin", &beta)],
            &vol_dir,
            &[
                format!("interleaved_{label}.part1.rar"),
                format!("interleaved_{label}.part2.rar"),
            ],
            compress,
            None,
        )
        .unwrap();

        let out_pp = dir.path().join(format!("out_interleaved_pp_{label}"));
        match extract_archive_set(&vols[0], &vols, &out_pp, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 2);
                assert_eq!(std::fs::read(out_pp.join("alpha.bin")).unwrap(), alpha);
                assert_eq!(std::fs::read(out_pp.join("beta.bin")).unwrap(), beta);
            }
            other => {
                panic!("interleaved RAR5 ({label}) extract_archive_set must succeed, got {other:?}")
            }
        }

        let out_du = dir.path().join(format!("out_interleaved_du_{label}"));
        let mut du = DirectUnpacker::new(out_du.clone(), false);
        for vp in &vols {
            assert!(
                du.feed_volume(vp).unwrap(),
                "interleaved RAR5 ({label}) DirectUnpacker aborted on {:?}: {:?}",
                vp,
                du.abort_reason()
            );
        }
        let du_rep = du
            .finish()
            .expect("interleaved RAR5 DirectUnpacker must finish cleanly");
        assert_eq!(du_rep.extracted_files.len(), 2);
        assert_eq!(std::fs::read(out_du.join("alpha.bin")).unwrap(), alpha);
        assert_eq!(std::fs::read(out_du.join("beta.bin")).unwrap(), beta);
    }

    // (b) Dangling RAR5 split continuation across volumes (`part1.rar` has `split_after=true`,
    //     `part2.rar` starts a different file with `split_before=false`) MUST be rejected in BOTH
    //     `extract_archive_set` and `DirectUnpacker`, and retain the intact sibling under
    //     `keep_broken = true`.
    let sibling = b"intact-rar5-sibling-file-in-vol2";
    let sibling_crc = crc32fast::hash(sibling);
    let dangling_dir = dir.path().join("rar5_dangling");
    std::fs::create_dir_all(&dangling_dir).unwrap();
    let d_part1 = dangling_dir.join("dangling.part1.rar");
    let d_part2 = dangling_dir.join("dangling.part2.rar");
    std::fs::write(
        &d_part1,
        build_rar5_volume_with_entries(
            0,
            true,
            &[(
                "truncated.bin",
                &alpha[..4_000],
                alpha.len() as u64,
                crc32fast::hash(&alpha),
                false,
                true,
            )],
        ),
    )
    .unwrap();
    std::fs::write(
        &d_part2,
        build_rar5_volume_with_entries(
            1,
            false,
            &[(
                "sibling.txt",
                sibling,
                sibling.len() as u64,
                sibling_crc,
                false,
                false,
            )],
        ),
    )
    .unwrap();
    let d_vols = vec![d_part1.clone(), d_part2.clone()];

    match extract_archive_set(
        &d_part1,
        &d_vols,
        &dir.path().join("out_rar5_dangling"),
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing continuation"),
                "unexpected dangling RAR5 msg: {msg}"
            );
        }
        other => panic!("expected Corrupt for dangling RAR5 split, got {other:?}"),
    }

    let out_d_kb = dir.path().join("out_rar5_dangling_kb");
    match extract_archive_set_with_options(
        &d_part1,
        &d_vols,
        &out_d_kb,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert!(
                reason.contains("missing continuation"),
                "unexpected keep_broken reason: {reason}"
            );
            assert_eq!(
                std::fs::read(out_d_kb.join("sibling.txt")).unwrap(),
                sibling
            );
            assert!(
                report
                    .corrupt_files
                    .iter()
                    .any(|p| p.file_name().unwrap().to_string_lossy() == "truncated.bin"),
                "truncated split member must be flagged corrupt: {:?}",
                report.corrupt_files
            );
        }
        other => panic!("expected PartialCorrupt for dangling RAR5 keep_broken, got {other:?}"),
    }

    let mut du_d = DirectUnpacker::new(dir.path().join("out_rar5_dangling_du"), false);
    assert!(du_d.feed_volume(&d_part1).unwrap());
    assert!(!du_d.feed_volume(&d_part2).unwrap());
    assert!(du_d.is_aborted());
    assert!(du_d.finish().is_none());

    // (c) Missing middle volume in a 3-volume RAR5 set (`[part1, part3]`) MUST be rejected
    //     cleanly in `extract_archive_set` (and `DirectUnpacker`) without publishing partial output.
    let mid_dir = dir.path().join("rar5_missing_mid");
    let three_vols = create_rar5_volumes(
        &[("movie.mkv", &alpha), ("subtitles.srt", &beta)],
        &mid_dir,
        &[
            "release.part1.rar".into(),
            "release.part2.rar".into(),
            "release.part3.rar".into(),
        ],
        false,
        None,
    )
    .unwrap();
    let missing_mid_vols = vec![three_vols[0].clone(), three_vols[2].clone()];
    let out_mid = dir.path().join("out_rar5_missing_mid");
    match extract_archive_set(
        &missing_mid_vols[0],
        &missing_mid_vols,
        &out_mid,
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(
                msg.contains("missing volume") || msg.contains("Incomplete"),
                "expected clear missing-volume message, got: {msg}"
            );
        }
        other => panic!("expected Corrupt for missing middle RAR5 volume, got {other:?}"),
    }
    assert!(
        !out_mid.join("movie.mkv").exists() && !out_mid.join("subtitles.srt").exists(),
        "missing middle volume must not leave partial extracted files"
    );

    let mut du_mid = DirectUnpacker::new(dir.path().join("out_rar5_missing_mid_du"), false);
    assert!(du_mid.feed_volume(&missing_mid_vols[0]).unwrap());
    assert!(!du_mid.feed_volume(&missing_mid_vols[1]).unwrap());
    assert!(du_mid.is_aborted());
    assert!(du_mid.finish().is_none());
}

#[test]
fn test_7z_wrong_password_lzma2_early_eos_never_returns_false_success() {
    let dir = tempdir().unwrap();
    let correct_pw = "correct-7z-pass";
    let mut seed: u64 = 0x5EED_7200_1234_5678;
    let payload: Vec<u8> = (0..2048)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();

    // Build a deterministic encrypted 7z archive (unencrypted header, AES256SHA256 + LZMA2 stream)
    // with `num_cycles_power = 0` (1 SHA-256 round) so finding a wrong password whose decrypted
    // first LZMA2 control byte is 0x00 (immediate EOS) is 100% deterministic and takes <1ms.
    let aes_opts = sevenz_rust::AesEncoderOptions {
        password: sevenz_rust::Password::from(correct_pw),
        iv: [0x11; 16],
        salt: [0x22; 16],
        num_cycles_power: 0,
    };
    let aes_props = aes_opts.properties();
    let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
    {
        let mut writer = sevenz_rust::SevenZWriter::new(&mut cursor).unwrap();
        let lzma2_opts = sevenz_rust::lzma::LZMA2Options::with_preset(0);
        writer.set_content_methods(vec![aes_opts.into(), lzma2_opts.into()]);
        writer.set_encrypt_header(false);
        let mut entry = sevenz_rust::SevenZArchiveEntry::default();
        entry.name = "movie.mkv".to_string();
        entry.is_directory = false;
        entry.has_stream = true;
        entry.size = payload.len() as u64;
        writer
            .push_archive_entry(entry, Some(payload.as_slice()))
            .unwrap();
        writer.finish().unwrap();
    }
    let raw = cursor.into_inner();
    assert!(raw.len() >= 48);
    let first_cipher_block = &raw[32..48];

    // Deterministically locate a wrong password that decrypts byte 0 of the LZMA2 stream to 0x00.
    let poison_pw = (0u32..4096)
        .map(|i| format!("poison_wrong_{i}"))
        .find(|cand| {
            let pw = sevenz_rust::Password::from(cand.as_str());
            let mut slice = first_cipher_block;
            let mut dec =
                sevenz_rust::Aes256Sha256Decoder::new(&mut slice, &aes_props, pw.as_ref()).unwrap();
            let mut first = [0u8; 1];
            dec.read_exact(&mut first).is_ok() && first[0] == 0x00
        })
        .expect("must find deterministic wrong password decrypting LZMA2 byte 0 to 0x00");

    // 1. Self-verify fixture: raw `sevenz-rust` silently returns Ok(()) with 0 bytes extracted.
    let mut raw_bytes = 0u64;
    let raw_probe_dir = dir.path().join("raw_probe");
    let raw_res = sevenz_rust::decompress_with_extract_fn_and_password(
        std::io::Cursor::new(&raw),
        &raw_probe_dir,
        sevenz_rust::Password::from(poison_pw.as_str()),
        |_entry, reader, _| {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf)?;
            raw_bytes += buf.len() as u64;
            Ok(true)
        },
    );
    assert!(
        raw_res.is_ok() && raw_bytes == 0,
        "poison fixture must trigger upstream sevenz-rust 0x00 early-EOS bug: res={raw_res:?}, bytes={raw_bytes}"
    );

    let archive_path = dir.path().join("poison.7z");
    std::fs::write(&archive_path, &raw).unwrap();
    let vols = vec![archive_path.clone()];

    // 2. With ONLY the poison wrong password -> MUST return WrongPassword and leave 0 files.
    let out_wrong = dir.path().join("out_wrong");
    let wrong_only = vec![PasswordCandidate {
        source: "manual".into(),
        value: poison_pw.clone(),
    }];
    match extract_archive_set_with_options(
        &archive_path,
        &vols,
        &out_wrong,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &wrong_only,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::WrongPassword { encrypted: true } => {}
        other => panic!(
            "poison wrong password must return WrongPassword (not false Success!), got {other:?}"
        ),
    }
    assert!(
        std::fs::read_dir(&out_wrong).unwrap().next().is_none(),
        "poison wrong password must not leave any 0-byte or partial output files"
    );

    // 3. With [poison_pw, correct_pw] -> MUST reject poison_pw, advance to correct_pw, and succeed.
    let out_ok = dir.path().join("out_ok");
    let cands = vec![
        PasswordCandidate {
            source: "password_file:1".into(),
            value: poison_pw,
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: correct_pw.into(),
        },
    ];
    match extract_archive_set_with_options(
        &archive_path,
        &vols,
        &out_ok,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &cands,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(std::fs::read(out_ok.join("movie.mkv")).unwrap(), payload);
        }
        other => panic!("expected Success after rejecting poison password, got {other:?}"),
    }
}

#[test]
fn test_7z_unencrypted_truncated_lzma2_and_corrupt_crc_rejection() {
    let dir = tempdir().unwrap();
    let mut seed: u64 = 0xCAFE_B00B_9988_7766;
    let payload: Vec<u8> = (0..2048)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();

    let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
    {
        let mut writer = sevenz_rust::SevenZWriter::new(&mut cursor).unwrap();
        let lzma2_opts = sevenz_rust::lzma::LZMA2Options::with_preset(0);
        writer.set_content_methods(vec![lzma2_opts.into()]);
        writer.set_encrypt_header(false);
        let mut entry = sevenz_rust::SevenZArchiveEntry::default();
        entry.name = "trunc.bin".to_string();
        entry.is_directory = false;
        entry.has_stream = true;
        entry.size = payload.len() as u64;
        writer
            .push_archive_entry(entry, Some(payload.as_slice()))
            .unwrap();
        writer.finish().unwrap();
    }
    let plain_raw = cursor.into_inner();
    let next_hdr_off = u64::from_le_bytes(plain_raw[12..20].try_into().unwrap()) as usize;
    let hdr_start = 32 + next_hdr_off;
    assert!(hdr_start >= 32 + 68, "packed stream too short: {hdr_start}");
    assert_eq!(
        plain_raw[32], 0x01,
        "incompressible 2048B payload should emit uncompressed LZMA2 chunk"
    );

    // (a) Truncated LZMA2 stream: valid 64-byte uncompressed chunk followed immediately by 0x00 EOS
    //     while the 7z header still declares 2048 bytes.
    let mut trunc_raw = plain_raw.clone();
    trunc_raw[32] = 0x01; // LZMA2 uncompressed chunk with dict reset
    trunc_raw[33] = 0x00;
    trunc_raw[34] = 0x3F; // 63 + 1 = 64 bytes
    trunc_raw[35..99].copy_from_slice(&payload[..64]);
    trunc_raw[99] = 0x00; // premature LZMA2 EOS

    // Self-verify upstream `sevenz-rust` silently succeeds with 64/2048 bytes.
    let mut raw_trunc_bytes = 0u64;
    let raw_trunc_res = sevenz_rust::decompress_with_extract_fn(
        std::io::Cursor::new(&trunc_raw),
        dir.path().join("raw_trunc_probe"),
        |_entry, reader, _| {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf)?;
            raw_trunc_bytes += buf.len() as u64;
            Ok(true)
        },
    );
    assert!(
        raw_trunc_res.is_ok() && raw_trunc_bytes == 64,
        "expected upstream sevenz-rust premature EOS of 64 bytes, got res={raw_trunc_res:?}, bytes={raw_trunc_bytes}"
    );

    let trunc_path = dir.path().join("trunc.7z");
    std::fs::write(&trunc_path, &trunc_raw).unwrap();
    let trunc_vols = vec![trunc_path.clone()];

    // With `keep_broken = false` -> Corrupt and 0 files left behind.
    let out_corrupt = dir.path().join("out_trunc_corrupt");
    match extract_archive_set_with_options(
        &trunc_path,
        &trunc_vols,
        &out_corrupt,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(reason) => {
            assert!(
                reason.contains("truncated") || reason.contains("size mismatch"),
                "unexpected truncation reason: {reason}"
            );
        }
        other => panic!("expected Corrupt for truncated LZMA2 stream, got {other:?}"),
    }
    assert!(std::fs::read_dir(&out_corrupt).unwrap().next().is_none());

    // With `keep_broken = true` -> PartialCorrupt retaining the 64-byte partial file in corrupt_files.
    let out_kb = dir.path().join("out_trunc_kb");
    match extract_archive_set_with_options(
        &trunc_path,
        &trunc_vols,
        &out_kb,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert!(
                reason.contains("truncated") || reason.contains("size mismatch"),
                "unexpected PartialCorrupt reason: {reason}"
            );
            let partial = out_kb.join("trunc.bin");
            assert_eq!(report.extracted_files, vec![partial.clone()]);
            assert_eq!(report.corrupt_files, vec![partial.clone()]);
            assert_eq!(std::fs::read(&partial).unwrap(), &payload[..64]);
        }
        other => {
            panic!("expected PartialCorrupt for truncated LZMA2 with keep_broken, got {other:?}")
        }
    }

    // (b) Full-length stream with 1 corrupted byte -> CRC failure returns Corrupt and leaves 0 files.
    let mut bad_crc_raw = plain_raw;
    bad_crc_raw[35] ^= 0xFF;
    let bad_crc_path = dir.path().join("bad_crc.7z");
    std::fs::write(&bad_crc_path, &bad_crc_raw).unwrap();
    let bad_crc_vols = vec![bad_crc_path.clone()];
    let out_bad_crc = dir.path().join("out_bad_crc");
    match extract_archive_set_with_options(
        &bad_crc_path,
        &bad_crc_vols,
        &out_bad_crc,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &[],
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("expected Corrupt for corrupted-CRC 7z entry, got {other:?}"),
    }
    assert!(std::fs::read_dir(&out_bad_crc).unwrap().next().is_none());
}

#[test]
fn test_7z_create_volumes_encrypt_header_truly_encrypts_header() {
    let dir = tempdir().unwrap();
    let pw = "RealHdrPass#9";
    let wrong_pw = "WrongHdrPass#0";
    let mut seed: u64 = 0x1234_ABCD_5678_EF01;
    let payload: Vec<u8> = (0..512)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();

    for (label, vol_size) in [("single", 0usize), ("multi", 128usize)] {
        let vol_dir = dir.path().join(label);
        let vols = create_7z_volumes(
            &[("movie.mkv", payload.as_slice())],
            &vol_dir,
            "hdrtest",
            vol_size,
            Some(pw),
            true,
        )
        .unwrap();
        if vol_size == 0 {
            assert_eq!(vols.len(), 1);
        } else {
            assert!(vols.len() >= 3, "expected >=3 volumes, got {}", vols.len());
        }

        let mut combined = Vec::new();
        for v in &vols {
            combined.extend_from_slice(&std::fs::read(v).unwrap());
        }

        // Plaintext UTF-16LE filename must NOT appear anywhere in the encrypted-header archive.
        let utf16_name: Vec<u8> = "movie.mkv"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(
            !combined
                .windows(utf16_name.len())
                .any(|w| w == utf16_name.as_slice()),
            "{label}: plaintext UTF-16LE filename leaked into encrypted-header 7z"
        );

        // `Archive::read` with empty password must fail with `PasswordRequired`.
        let empty_res = sevenz_rust::Archive::read(
            &mut std::io::Cursor::new(&combined),
            combined.len() as u64,
            &[],
        );
        assert!(
            matches!(empty_res, Err(sevenz_rust::Error::PasswordRequired)),
            "{label}: expected PasswordRequired with empty password, got {empty_res:?}"
        );

        // `Archive::read` with wrong password must fail.
        let wrong_hdr_res = sevenz_rust::Archive::read(
            &mut std::io::Cursor::new(&combined),
            combined.len() as u64,
            sevenz_rust::Password::from(wrong_pw).as_ref(),
        );
        assert!(
            wrong_hdr_res.is_err(),
            "{label}: Archive::read with wrong password must fail, got {wrong_hdr_res:?}"
        );

        // `Archive::read` with right password must succeed and list "movie.mkv".
        let ok_arch = sevenz_rust::Archive::read(
            &mut std::io::Cursor::new(&combined),
            combined.len() as u64,
            sevenz_rust::Password::from(pw).as_ref(),
        )
        .expect("Archive::read with right password must succeed");
        assert_eq!(ok_arch.files.len(), 1);
        assert_eq!(ok_arch.files[0].name(), "movie.mkv");

        // Extraction with wrong password returns WrongPassword and leaves no files.
        let out_wrong = dir.path().join(format!("out_wrong_{label}"));
        let bad_cands = vec![PasswordCandidate {
            source: "manual".into(),
            value: wrong_pw.into(),
        }];
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_wrong,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &bad_cands,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!("{label}: expected WrongPassword, got {other:?}"),
        }
        assert!(std::fs::read_dir(&out_wrong).unwrap().next().is_none());

        // Extraction with right password returns Success and exact payload bytes.
        let out_ok = dir.path().join(format!("out_ok_{label}"));
        let good_cands = vec![
            PasswordCandidate {
                source: "password_file:1".into(),
                value: wrong_pw.into(),
            },
            PasswordCandidate {
                source: "manual".into(),
                value: pw.into(),
            },
        ];
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_ok,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &good_cands,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.format, ArchiveFormat::SevenZ);
                assert!(rep.encrypted);
                assert_eq!(rep.used_password_source.as_deref(), Some("manual"));
                assert_eq!(rep.source_volumes, vols);
                assert_eq!(std::fs::read(out_ok.join("movie.mkv")).unwrap(), payload);
            }
            other => panic!("{label}: expected Success, got {other:?}"),
        }
    }
}

#[test]
fn test_resolve_password_candidates_preserves_whitespace_and_nzb_meta_extract() {
    let dir = tempdir().unwrap();

    // 1. Each source preserves leading/trailing whitespace first, followed by trimmed fallback.
    let pw_file = dir.path().join("passwords.txt");
    std::fs::write(&pw_file, "   \r\n secret \r\n\nplain_pw\n").unwrap();

    let manual_only = resolve_password_candidates(Some(" secret "), None, None, None, None);
    assert_eq!(
        manual_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![("manual", " secret "), ("manual:trimmed", "secret")]
    );

    let name_only = resolve_password_candidates(None, Some(" secret "), None, None, None);
    assert_eq!(
        name_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![("filename", " secret "), ("filename:trimmed", "secret")]
    );

    let meta_only = resolve_password_candidates(None, None, Some(" secret "), None, None);
    assert_eq!(
        meta_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![("nzb_meta", " secret "), ("nzb_meta:trimmed", "secret")]
    );

    let idx_only = resolve_password_candidates(None, None, None, Some(" secret "), None);
    assert_eq!(
        idx_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("indexer_header", " secret "),
            ("indexer_header:trimmed", "secret"),
        ]
    );

    let file_only = resolve_password_candidates(None, None, None, None, Some(&pw_file));
    assert_eq!(
        file_only
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("password_file:2", " secret "),
            ("password_file:2:trimmed", "secret"),
            ("password_file:4", "plain_pw"),
        ]
    );

    // Precedence order across all 5 sources with deduplication.
    let combined = resolve_password_candidates(
        Some(" m_pw "),
        Some(" f_pw "),
        Some(" n_pw "),
        Some(" i_pw "),
        Some(&pw_file),
    );
    assert_eq!(
        combined
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("manual", " m_pw "),
            ("manual:trimmed", "m_pw"),
            ("filename", " f_pw "),
            ("filename:trimmed", "f_pw"),
            ("nzb_meta", " n_pw "),
            ("nzb_meta:trimmed", "n_pw"),
            ("indexer_header", " i_pw "),
            ("indexer_header:trimmed", "i_pw"),
            ("password_file:2", " secret "),
            ("password_file:2:trimmed", "secret"),
            ("password_file:4", "plain_pw"),
        ]
    );

    // 2. `extract_nzb_meta_password` and `parse_nzb` both preserve leading/trailing spaces
    //    inside `<meta type="password">`, ignore blank/empty tags, and stop at `</head>` / `<file>`.
    let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Release</meta>
    <meta type="password"> lead trail </meta>
    <meta type="password">   </meta>
  </head>
  <file poster="p" date="1700000000" subject="&quot;a.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="10" number="1">m1@test</segment></segments>
  </file>
</nzb>"#;
    assert_eq!(
        crate::nzb::extract_nzb_meta_password(nzb_xml).as_deref(),
        Some(" lead trail ")
    );
    let parsed = crate::nzb::parse_nzb(nzb_xml.as_bytes(), false).unwrap();
    assert_eq!(
        parsed.document.meta.password.as_deref(),
        Some(" lead trail ")
    );
    let roundtrip = crate::nzb::parse_nzb(parsed.document.to_xml().as_bytes(), false).unwrap();
    assert_eq!(
        roundtrip.document.meta.password.as_deref(),
        Some(" lead trail ")
    );

    let cdata_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><head><meta TYPE="Password"><![CDATA[ cdata pad ]]></meta></head><file/></nzb>"#;
    assert_eq!(
        crate::nzb::extract_nzb_meta_password(cdata_xml).as_deref(),
        Some(" cdata pad ")
    );

    let empty_pw_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><head><meta type="password">   </meta></head><file/></nzb>"#;
    assert_eq!(crate::nzb::extract_nzb_meta_password(empty_pw_xml), None);

    // 3. End-to-end encrypted 7z extraction with a truly space-padded password AND trimmed fallback.
    let payload = b"space-padded-password-7z-payload";
    let padded_vols = create_7z_volumes(
        &[("padded.txt", payload.as_slice())],
        &dir.path().join("padded_7z"),
        "padded",
        0,
        Some(" secret "),
        true,
    )
    .unwrap();
    let out_padded = dir.path().join("out_padded");
    match extract_archive_set_with_options(
        &padded_vols[0],
        &padded_vols,
        &out_padded,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &manual_only,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.used_password_source.as_deref(), Some("manual"));
            assert_eq!(
                std::fs::read(out_padded.join("padded.txt")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success with space-padded password, got {other:?}"),
    }

    let trimmed_vols = create_7z_volumes(
        &[("trimmed.txt", payload.as_slice())],
        &dir.path().join("trimmed_7z"),
        "trimmed",
        0,
        Some("secret"),
        true,
    )
    .unwrap();
    let out_trimmed = dir.path().join("out_trimmed");
    match extract_archive_set_with_options(
        &trimmed_vols[0],
        &trimmed_vols,
        &out_trimmed,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &manual_only,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.used_password_source.as_deref(), Some("manual:trimmed"));
            assert_eq!(
                std::fs::read(out_trimmed.join("trimmed.txt")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success via trimmed fallback password, got {other:?}"),
    }
}

/// Helper to build genuine RAR5 `-hp` (encrypted headers via `RAR5_HEAD_CRYPT` + encrypted
/// file payloads) multi-volume archives for self-contained unit testing.
fn create_rar5_hp_test_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Vec<PathBuf> {
    use super::rar::{aes_cbc_encrypt, rar5_derive_keys, rar5_mac_crc32, RAR5_SIGNATURE};

    fn write_vint(mut val: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
                out.push(b);
            } else {
                out.push(b);
                break;
            }
        }
    }

    fn wrap_rar5_block(body: &[u8]) -> Vec<u8> {
        let mut size_vint = Vec::new();
        write_vint(body.len() as u64, &mut size_vint);
        let mut to_crc = Vec::with_capacity(size_vint.len() + body.len());
        to_crc.extend_from_slice(&size_vint);
        to_crc.extend_from_slice(body);
        let crc = crc32fast::hash(&to_crc);
        let mut out = Vec::with_capacity(4 + to_crc.len());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&to_crc);
        out
    }

    fn encrypt_rar5_block(hdr_key: &[u8; 32], iv: &[u8; 16], body: &[u8]) -> Vec<u8> {
        let plain = wrap_rar5_block(body);
        let ct = aes_cbc_encrypt(hdr_key, iv, &plain);
        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(iv);
        out.extend_from_slice(&ct);
        out
    }

    std::fs::create_dir_all(output_dir).unwrap();
    let num_vols = volume_names.len().max(1);
    let is_multi = num_vols > 1;
    let lg2_count = 10u8;
    let hdr_salt = [
        0x41u8, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x58,
    ];
    let (hdr_aes_key, _, hdr_chk, hdr_csum) = rar5_derive_keys(password, &hdr_salt, lg2_count);

    struct EncodedFile {
        filename: String,
        unpacked_size: u64,
        stored_crc: u32,
        salt: [u8; 16],
        iv: [u8; 16],
        pw_check: ([u8; 8], [u8; 4]),
        payload: Vec<u8>,
    }

    let mut prepared = Vec::new();
    for (idx, &(fname, raw)) in files.iter().enumerate() {
        let file_crc32 = crc32fast::hash(raw);
        let mut salt = [0u8; 16];
        let mut iv = [0u8; 16];
        for i in 0..16 {
            salt[i] = ((idx * 37 + i * 19 + 11) & 0xFF) as u8;
            iv[i] = ((idx * 53 + i * 23 + 7) & 0xFF) as u8;
        }
        let (fkey, fhash_key, fchk, fcsum) = rar5_derive_keys(password, &salt, lg2_count);
        let payload = aes_cbc_encrypt(&fkey, &iv, raw);
        let stored_crc = rar5_mac_crc32(&fhash_key, file_crc32);
        prepared.push(EncodedFile {
            filename: fname.to_string(),
            unpacked_size: raw.len() as u64,
            stored_crc,
            salt,
            iv,
            pw_check: (fchk, fcsum),
            payload,
        });
    }

    type VolSlice<'a> = (&'a EncodedFile, usize, usize, bool, bool);
    let mut per_vol: Vec<Vec<VolSlice<'_>>> = vec![Vec::new(); num_vols];
    for ef in &prepared {
        let chunk_sz = ef.payload.len().div_ceil(num_vols).max(1);
        for (v, vol) in per_vol.iter_mut().enumerate().take(num_vols) {
            let start = v * chunk_sz;
            if start >= ef.payload.len() && !ef.payload.is_empty() {
                continue;
            }
            let end = ((v + 1) * chunk_sz).min(ef.payload.len());
            vol.push((ef, start, end, v > 0, end < ef.payload.len()));
        }
    }

    let mut out_paths = Vec::new();
    for (vidx, vname) in volume_names.iter().enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR5_SIGNATURE);

        // Plaintext RAR5_HEAD_CRYPT (type 4) with PSWCHECK
        let mut crypt_body = Vec::new();
        write_vint(4, &mut crypt_body); // RAR5_HEAD_CRYPT
        write_vint(0, &mut crypt_body); // head_flags
        write_vint(0, &mut crypt_body); // enc_ver = AES-256
        write_vint(0x0001, &mut crypt_body); // RAR5_FHCRYPT_PSWCHECK
        crypt_body.push(lg2_count);
        crypt_body.extend_from_slice(&hdr_salt);
        crypt_body.extend_from_slice(&hdr_chk);
        crypt_body.extend_from_slice(&hdr_csum);
        buf.extend_from_slice(&wrap_rar5_block(&crypt_body));

        // Encrypted RAR5_HEAD_MAIN (type 1)
        let mut main_body = Vec::new();
        write_vint(1, &mut main_body); // RAR5_HEAD_MAIN
        write_vint(0, &mut main_body); // head_flags
        let mut arch_flags = 0u64;
        if is_multi {
            arch_flags |= 0x0001; // RAR5_MHFL_VOLUME
            if vidx > 0 {
                arch_flags |= 0x0002; // RAR5_MHFL_VOLNUMBER
            }
        }
        write_vint(arch_flags, &mut main_body);
        if is_multi && vidx > 0 {
            write_vint(vidx as u64, &mut main_body);
        }
        let main_iv = [0x10u8.wrapping_add(vidx as u8); 16];
        buf.extend_from_slice(&encrypt_rar5_block(&hdr_aes_key, &main_iv, &main_body));

        // Encrypted RAR5_HEAD_FILE (type 2) + encrypted data slice
        for (fidx, &(ef, start, end, split_before, split_after)) in per_vol[vidx].iter().enumerate()
        {
            let slice = &ef.payload[start..end];
            let mut rec = Vec::new();
            write_vint(0x01, &mut rec); // RAR5_FHEXTRA_CRYPT
            write_vint(0, &mut rec); // AES-256
            write_vint(0x0001 | 0x0002, &mut rec); // PSWCHECK | CHKSUM
            rec.push(lg2_count);
            rec.extend_from_slice(&ef.salt);
            rec.extend_from_slice(&ef.iv);
            rec.extend_from_slice(&ef.pw_check.0);
            rec.extend_from_slice(&ef.pw_check.1);
            let mut extra_buf = Vec::new();
            write_vint(rec.len() as u64, &mut extra_buf);
            extra_buf.extend_from_slice(&rec);

            let mut hflags = 0x0001 | 0x0002; // HFL_EXTRA | HFL_DATA
            if split_before {
                hflags |= 0x0008; // HFL_SPLITBEFORE
            }
            if split_after {
                hflags |= 0x0010; // HFL_SPLITAFTER
            }
            let mut fbody = Vec::new();
            write_vint(2, &mut fbody); // RAR5_HEAD_FILE
            write_vint(hflags, &mut fbody);
            write_vint(extra_buf.len() as u64, &mut fbody);
            write_vint(slice.len() as u64, &mut fbody);
            let file_flags = if split_after { 0 } else { 0x0004 }; // FHFL_CRC32 on final chunk
            write_vint(file_flags, &mut fbody);
            write_vint(ef.unpacked_size, &mut fbody);
            write_vint(0o644, &mut fbody);
            if !split_after {
                fbody.extend_from_slice(&ef.stored_crc.to_le_bytes());
            }
            write_vint(1u64 << 10, &mut fbody); // method 0 (store), dict 256KiB
            write_vint(1, &mut fbody); // Unix
            let nb = ef.filename.as_bytes();
            write_vint(nb.len() as u64, &mut fbody);
            fbody.extend_from_slice(nb);
            fbody.extend_from_slice(&extra_buf);

            let file_iv = [0x40u8.wrapping_add((vidx * 7 + fidx) as u8); 16];
            buf.extend_from_slice(&encrypt_rar5_block(&hdr_aes_key, &file_iv, &fbody));
            buf.extend_from_slice(slice);
        }

        // Encrypted RAR5_HEAD_ENDARC (type 5)
        let mut ebody = Vec::new();
        write_vint(5, &mut ebody); // RAR5_HEAD_ENDARC
        write_vint(0, &mut ebody);
        write_vint(if vidx + 1 < num_vols { 1 } else { 0 }, &mut ebody);
        let end_iv = [0x90u8.wrapping_add(vidx as u8); 16];
        buf.extend_from_slice(&encrypt_rar5_block(&hdr_aes_key, &end_iv, &ebody));

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        out_paths.push(p);
    }

    out_paths
}

#[test]
fn test_obfuscated_rar5_hp_multivolume_discovery_and_extraction_without_par2() {
    let dir = tempdir().unwrap();
    let work = dir.path().join("rar5_obf_hp");
    // Non-16-byte-aligned payload split across 3 volumes
    let payload: Vec<u8> = (0..98_317usize)
        .map(|i| ((i * 29 + 13) & 0xFF) as u8)
        .collect();
    let named = create_rar5_hp_test_volumes(
        &[("secret_movie.bin", &payload)],
        &work,
        &[
            "tmp.part1.rar".into(),
            "tmp.part2.rar".into(),
            "tmp.part3.rar".into(),
        ],
        "ObfHpPass#5",
    );

    // Rename all 3 volumes to shuffled extensionless obfuscated names
    let obf_vol1 = work.join("mmm_vol1");
    let obf_vol2 = work.join("aaa_vol2");
    let obf_vol3 = work.join("zzz_vol3");
    std::fs::rename(&named[0], &obf_vol1).unwrap();
    std::fs::rename(&named[1], &obf_vol2).unwrap();
    std::fs::rename(&named[2], &obf_vol3).unwrap();
    let shuffled = vec![obf_vol3.clone(), obf_vol2.clone(), obf_vol1.clone()];

    let good_pws = vec![
        PasswordCandidate {
            source: "manual".into(),
            value: "wrong_first".into(),
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: "ObfHpPass#5".into(),
        },
    ];

    // (a) Entrypoint selection with passwords returns ONLY the true first volume (`mmm_vol1`)
    let eps = select_rar_entrypoints_with_passwords(&shuffled, &good_pws, None).unwrap();
    assert_eq!(eps, vec![obf_vol1.clone()]);

    // (b) Volume discovery returns all 3 volumes in exact volume order
    let ordered =
        discover_rar_volumes_with_passwords(&obf_vol1, &shuffled, &good_pws, None).unwrap();
    assert_eq!(
        ordered,
        vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
    );
    // Even starting from a continuation volume discovers and orders all 3 volumes accurately
    let ordered_from_v2 =
        discover_rar_volumes_with_passwords(&obf_vol2, &shuffled, &good_pws, None).unwrap();
    assert_eq!(
        ordered_from_v2,
        vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
    );

    // (c) End-to-end extraction succeeds with byte-exact payload and tracks all 3 source volumes
    let out_good = dir.path().join("out_good");
    match extract_archive_set_with_options(
        &eps[0],
        &shuffled,
        &out_good,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &good_pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(
                rep.source_volumes,
                vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
            );
            assert_eq!(
                std::fs::read(out_good.join("secret_movie.bin")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success for obfuscated RAR5 -hp set, got {other:?}"),
    }

    // (d) With WRONG or EMPTY passwords, entrypoint selection returns 1 representative and
    //     extraction returns `WrongPassword { encrypted: true }` (never `"Missing first volume"`).
    let wrong_pws = [PasswordCandidate {
        source: "manual".into(),
        value: "totally_wrong".into(),
    }];
    for (label, pws) in [("empty", &[][..]), ("wrong", &wrong_pws[..])] {
        let locked_eps = select_rar_entrypoints_with_passwords(&shuffled, pws, None).unwrap();
        assert_eq!(
            locked_eps.len(),
            1,
            "locked obfuscated RAR5 -hp ({label}) must emit exactly 1 representative entrypoint"
        );
        let out_locked = dir.path().join(format!("out_locked_{label}"));
        match extract_archive_set_with_options(
            &locked_eps[0],
            &shuffled,
            &out_locked,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!(
                "expected WrongPassword {{ encrypted: true }} for locked RAR5 -hp ({label}), got {other:?}"
            ),
        }
    }
}

#[test]
fn test_obfuscated_rar4_hp_multivolume_discovery_and_extraction_without_par2() {
    let dir = tempdir().unwrap();
    let work = dir.path().join("rar4_obf_hp");
    let payload: Vec<u8> = (0..112_345usize)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let named = create_rar4_hp_test_volumes(
        "stream_obf_r4.bin",
        &payload,
        &work,
        &[
            "r4tmp.part1.rar".into(),
            "r4tmp.part2.rar".into(),
            "r4tmp.part3.rar".into(),
        ],
        "Rar4ObfHp#9",
    );

    // Deliberately make vol 3 alphabetically FIRST and vol 2 alphabetically LAST to prove
    // ordering uses RAR4 first/middle/last header markers instead of filename order.
    let obf_vol1 = work.join("mmm_vol1");
    let obf_vol2 = work.join("zzz_vol2");
    let obf_vol3 = work.join("aaa_vol3");
    std::fs::rename(&named[0], &obf_vol1).unwrap();
    std::fs::rename(&named[1], &obf_vol2).unwrap();
    std::fs::rename(&named[2], &obf_vol3).unwrap();
    let shuffled = vec![obf_vol3.clone(), obf_vol2.clone(), obf_vol1.clone()];

    let good_pws = vec![PasswordCandidate {
        source: "nzb_meta".into(),
        value: "Rar4ObfHp#9".into(),
    }];

    // (a) Entrypoint selection returns ONLY vol 1
    let eps = select_rar_entrypoints_with_passwords(&shuffled, &good_pws, None).unwrap();
    assert_eq!(eps, vec![obf_vol1.clone()]);

    // (b) Volume discovery returns [vol1, vol2, vol3] in exact order
    let ordered =
        discover_rar_volumes_with_passwords(&obf_vol1, &shuffled, &good_pws, None).unwrap();
    assert_eq!(
        ordered,
        vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
    );

    // (c) Extraction succeeds byte-for-byte
    let out_good = dir.path().join("out_r4_good");
    match extract_archive_set_with_options(
        &eps[0],
        &shuffled,
        &out_good,
        ExtractOptions {
            flat: false,
            keep_broken: false,
        },
        &good_pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert!(rep.encrypted);
            assert_eq!(rep.used_password_source.as_deref(), Some("nzb_meta"));
            assert_eq!(
                rep.source_volumes,
                vec![obf_vol1.clone(), obf_vol2.clone(), obf_vol3.clone()]
            );
            assert_eq!(
                std::fs::read(out_good.join("stream_obf_r4.bin")).unwrap(),
                payload
            );
        }
        other => panic!("expected Success for obfuscated RAR4 -hp set, got {other:?}"),
    }

    // (d) With WRONG or EMPTY passwords, entrypoint selection returns 1 representative (vol 1 via
    //     RAR4 plaintext MHD_FIRSTVOLUME) and extraction yields `WrongPassword { encrypted: true }`.
    let wrong_pws = [PasswordCandidate {
        source: "manual".into(),
        value: "bad_pw".into(),
    }];
    for (label, pws) in [("empty", &[][..]), ("wrong", &wrong_pws[..])] {
        let locked_eps = select_rar_entrypoints_with_passwords(&shuffled, pws, None).unwrap();
        assert_eq!(locked_eps, vec![obf_vol1.clone()]);
        let out_locked = dir.path().join(format!("out_r4_locked_{label}"));
        match extract_archive_set_with_options(
            &locked_eps[0],
            &shuffled,
            &out_locked,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!(
                "expected WrongPassword {{ encrypted: true }} for locked RAR4 -hp ({label}), got {other:?}"
            ),
        }
    }
}

/// Strip `EARC_VOLNUMBER (0x0008)` from a multi-volume RAR4 file's trailing `HEAD_ENDARC`
/// (re-computing header CRC16 and re-encrypting when `hp_password` is `Some`), simulating
/// legacy pre-RAR3.6 archives whose volumes have `volume_number == None`.
fn strip_rar4_endarc_volnumber(path: &Path, hp_password: Option<&str>) {
    use super::rar::{aes_cbc_decrypt, aes_cbc_encrypt, rar4_derive_aes128_key_iv};
    let mut data = std::fs::read(path).unwrap();
    if let Some(pw) = hp_password {
        // Multi-volume `create_rar4_hp_test_volumes` writes 8-byte salt + 32-byte encrypted 20B ENDARC
        assert!(data.len() >= 40, "expected 40-byte encrypted HEAD_ENDARC");
        let end_off = data.len() - 40;
        let salt: [u8; 8] = data[end_off..end_off + 8].try_into().unwrap();
        let (key, iv) = rar4_derive_aes128_key_iv(pw, Some(&salt));
        let pt = aes_cbc_decrypt(&key, &iv, &data[end_off + 8..]);
        assert_eq!(pt[2], 0x7B, "expected decrypted HEAD_ENDARC");
        let flags = u16::from_le_bytes([pt[3], pt[4]]);
        assert_ne!(flags & 0x0008, 0, "expected EARC_VOLNUMBER before strip");

        data.truncate(end_off);
        let mut minimal_ehdr = vec![0u8, 0, 0x7B, 0, 0, 7, 0];
        let ecrc = (crc32fast::hash(&minimal_ehdr[2..]) & 0xFFFF) as u16;
        minimal_ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        data.extend_from_slice(&salt);
        data.extend_from_slice(&aes_cbc_encrypt(&key, &iv, &minimal_ehdr));
    } else {
        // `create_rar4_volumes_real` writes a 20-byte HEAD_ENDARC with DATACRC | VOLNUMBER | REVSPACE
        assert!(data.len() >= 20, "expected 20-byte HEAD_ENDARC");
        let end_off = data.len() - 20;
        assert_eq!(data[end_off + 2], 0x7B, "expected HEAD_ENDARC");
        let orig_flags = u16::from_le_bytes([data[end_off + 3], data[end_off + 4]]);
        assert_ne!(
            orig_flags & 0x0008,
            0,
            "expected EARC_VOLNUMBER before strip"
        );
        let orig_size = u16::from_le_bytes([data[end_off + 5], data[end_off + 6]]);
        assert_eq!(orig_size, 20);

        data.truncate(end_off);
        let arc_data_crc = crc32fast::hash(&data);
        let new_flags = orig_flags & !0x0008;
        let mut ehdr = Vec::with_capacity(18);
        ehdr.extend_from_slice(&[0u8, 0u8, 0x7B]);
        ehdr.extend_from_slice(&new_flags.to_le_bytes());
        ehdr.extend_from_slice(&18u16.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
        ehdr.extend_from_slice(&[0u8; 7]);
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        data.extend_from_slice(&ehdr);
    }
    std::fs::write(path, &data).unwrap();
}

#[test]
fn test_obfuscated_rar4_5_volumes_ordered_by_earc_volnumber() {
    let dir = tempdir().unwrap();
    // Deliberately scrambled lexical names so lexical order (`aaa_v5, bbb_v3, kkk_v4, mmm_v1,
    // zzz_v2`) and middle-only lexical order (`bbb_v3, kkk_v4, zzz_v2`) differ from true order.
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];
    let tmp_names: Vec<String> = (1..=5).map(|i| format!("r4set.part{i}.rar")).collect();

    // Plaintext with varied pattern (compressible for `-m3` yet distinct per volume)
    let payload: Vec<u8> = (0..131_085usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 7)) & 0xFF) as u8)
        .collect();

    enum Mode<'a> {
        PlainStored,
        PlainCompressed,
        FileEncrypted(&'a str),
        HeaderEncrypted(&'a str),
    }

    let modes = [
        ("plain_stored", Mode::PlainStored),
        ("plain_m3", Mode::PlainCompressed),
        ("file_p", Mode::FileEncrypted("Rar4Obf5Pass#P")),
        ("header_hp", Mode::HeaderEncrypted("Rar4Obf5Pass#HP")),
    ];

    for (label, mode) in modes {
        let work = dir.path().join(format!("work_{label}"));
        let named = match mode {
            Mode::PlainStored => create_rar4_volumes_real(
                &[("movie_5vol.bin", &payload)],
                &work,
                &tmp_names,
                false,
                None,
            )
            .unwrap(),
            Mode::PlainCompressed => create_rar4_volumes_real(
                &[("movie_5vol.bin", &payload)],
                &work,
                &tmp_names,
                true,
                None,
            )
            .unwrap(),
            Mode::FileEncrypted(pw) => create_rar4_volumes_real(
                &[("movie_5vol.bin", &payload)],
                &work,
                &tmp_names,
                false,
                Some(pw),
            )
            .unwrap(),
            Mode::HeaderEncrypted(pw) => {
                create_rar4_hp_test_volumes("movie_5vol.bin", &payload, &work, &tmp_names, pw)
            }
        };

        let mut expected_order = Vec::with_capacity(5);
        for (src, name) in named.iter().zip(obf_names.iter()) {
            let dst = work.join(name);
            std::fs::rename(src, &dst).unwrap();
            expected_order.push(dst);
        }
        // Input listing in reversed/scrambled order
        let shuffled = vec![
            expected_order[4].clone(),
            expected_order[2].clone(),
            expected_order[3].clone(),
            expected_order[1].clone(),
            expected_order[0].clone(),
        ];

        let pws: Vec<PasswordCandidate> = match mode {
            Mode::PlainStored | Mode::PlainCompressed => Vec::new(),
            Mode::FileEncrypted(pw) | Mode::HeaderEncrypted(pw) => vec![
                PasswordCandidate {
                    source: "password_file:1".into(),
                    value: "wrong_candidate".into(),
                },
                PasswordCandidate {
                    source: "nzb_meta".into(),
                    value: pw.to_string(),
                },
            ],
        };

        // (a) Entrypoint selection returns ONLY `mmm_v1`
        let eps = select_rar_entrypoints_with_passwords(&shuffled, &pws, None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "mode={label}: entrypoint must be mmm_v1 only"
        );

        // (b) Discovery returns exact [v1, v2, v3, v4, v5] starting from v1 OR middle volume v3
        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "mode={label}: discovered volume order mismatch"
        );
        let discovered_from_mid =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "mode={label}: discovered order from middle volume mismatch"
        );

        // (c) End-to-end extraction succeeds with byte-exact payload
        let out_dir = dir.path().join(format!("out_{label}"));
        match extract_archive_set_with_options(
            &eps[0],
            &shuffled,
            &out_dir,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "mode={label}: source_volumes mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("movie_5vol.bin")).unwrap(),
                    payload,
                    "mode={label}: extracted payload mismatch"
                );
            }
            other => panic!("mode={label}: expected Success, got {other:?}"),
        }
    }
}

#[test]
fn test_obfuscated_rar4_5_volumes_legacy_without_earc_volnumber_crc_fallback() {
    use super::rar::parse_rar_volume_headers_from_file;
    let dir = tempdir().unwrap();
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];
    let tmp_names: Vec<String> = (1..=5).map(|i| format!("legacy.part{i}.rar")).collect();

    // Non-16-byte-aligned payload length (131_085 -> AES padded 131_088 -> div_ceil(5) = 26_218,
    // 26_218 % 16 == 10!) so BOTH `-p` and `-hp` exercise unaligned cross-volume AES-128-CBC boundaries!
    let payload: Vec<u8> = (0..131_085usize)
        .map(|i| ((i.wrapping_mul(41) ^ (i >> 6) ^ 0xA5) & 0xFF) as u8)
        .collect();

    enum LegacyMode<'a> {
        Plain,
        FileEncrypted(&'a str),
        HeaderEncrypted(&'a str),
    }

    for (label, mode) in [
        ("legacy_plain", LegacyMode::Plain),
        ("legacy_p", LegacyMode::FileEncrypted("LegacyP5#Pass")),
        ("legacy_hp", LegacyMode::HeaderEncrypted("LegacyHp5#Pass")),
    ] {
        let work = dir.path().join(format!("work_{label}"));
        let named = match mode {
            LegacyMode::Plain => create_rar4_volumes_real(
                &[("legacy_split.bin", &payload)],
                &work,
                &tmp_names,
                false,
                None,
            )
            .unwrap(),
            LegacyMode::FileEncrypted(pw) => create_rar4_volumes_real(
                &[("legacy_split.bin", &payload)],
                &work,
                &tmp_names,
                false,
                Some(pw),
            )
            .unwrap(),
            LegacyMode::HeaderEncrypted(pw) => {
                create_rar4_hp_test_volumes("legacy_split.bin", &payload, &work, &tmp_names, pw)
            }
        };

        let hp_pw = match mode {
            LegacyMode::HeaderEncrypted(pw) => Some(pw),
            LegacyMode::Plain | LegacyMode::FileEncrypted(_) => None,
        };

        let mut expected_order = Vec::with_capacity(5);
        for (src, name) in named.iter().zip(obf_names.iter()) {
            strip_rar4_endarc_volnumber(src, hp_pw);
            let dst = work.join(name);
            std::fs::rename(src, &dst).unwrap();
            let hdr = parse_rar_volume_headers_from_file(&dst, hp_pw).unwrap();
            assert_eq!(
                hdr.volume_number, None,
                "mode={label}: EARC_VOLNUMBER must be stripped on {name}"
            );
            expected_order.push(dst);
        }

        let shuffled = vec![
            expected_order[4].clone(),
            expected_order[2].clone(),
            expected_order[3].clone(),
            expected_order[1].clone(),
            expected_order[0].clone(),
        ];

        let pws: Vec<PasswordCandidate> = match mode {
            LegacyMode::Plain => Vec::new(),
            LegacyMode::FileEncrypted(pw) | LegacyMode::HeaderEncrypted(pw) => vec![
                PasswordCandidate {
                    source: "password_file:1".into(),
                    value: "wrong_pw_first".into(),
                },
                PasswordCandidate {
                    source: "nzb_meta".into(),
                    value: pw.to_string(),
                },
            ],
        };

        let eps = select_rar_entrypoints_with_passwords(&shuffled, &pws, None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "mode={label}: entrypoint must be mmm_v1"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "mode={label}: CRC fallback must recover exact [v1, v2, v3, v4, v5]"
        );
        let discovered_from_mid =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "mode={label}: CRC fallback from middle volume must recover exact [v1, v2, v3, v4, v5]"
        );

        let out_dir = dir.path().join(format!("out_{label}"));
        match extract_archive_set_with_options(
            &eps[0],
            &shuffled,
            &out_dir,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "mode={label}: source_volumes mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("legacy_split.bin")).unwrap(),
                    payload,
                    "mode={label}: extracted payload mismatch"
                );
            }
            other => panic!("mode={label}: expected Success via CRC fallback, got {other:?}"),
        }
    }
}

#[test]
fn test_rar4_earc_volnumber_parsing_and_partial_volnumber_ordering() {
    use super::rar::{
        parse_rar4_unified, parse_rar4_unified_with_password, parse_rar_volume_headers_from_file,
    };
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..65_537usize)
        .map(|i| ((i * 19 + 3) & 0xFF) as u8)
        .collect();

    // 1. Plain multi-volume RAR4: both file parser and in-memory parser extract volume_number 0, 1, 2
    let plain_vols = create_rar4_volumes_real(
        &[("sample.bin", &payload)],
        &dir.path().join("plain3"),
        &[
            "vol.part1.rar".into(),
            "vol.part2.rar".into(),
            "vol.part3.rar".into(),
        ],
        false,
        None,
    )
    .unwrap();
    for (idx, p) in plain_vols.iter().enumerate() {
        let info = parse_rar_volume_headers_from_file(p, None).unwrap();
        assert_eq!(info.volume_number, Some(idx as u64));
        let mem = parse_rar4_unified(&std::fs::read(p).unwrap()).unwrap();
        assert_eq!(mem.volume_number, Some(idx as u64));
    }

    // 2. Real WinRAR-style HEAD_ENDARC flags 0x400f (SKIP_IF_UNKNOWN | NEXT_VOLUME | DATACRC | REVSPACE | VOLNUMBER)
    let mut winrar_style = std::fs::read(&plain_vols[1]).unwrap();
    let end_off = winrar_style.len() - 20;
    assert_eq!(winrar_style[end_off + 2], 0x7B);
    winrar_style[end_off + 3..end_off + 5].copy_from_slice(&0x400fu16.to_le_bytes());
    let new_crc = (crc32fast::hash(&winrar_style[end_off + 2..]) & 0xFFFF) as u16;
    winrar_style[end_off..end_off + 2].copy_from_slice(&new_crc.to_le_bytes());
    let winrar_path = dir.path().join("winrar_style_v1.rar");
    std::fs::write(&winrar_path, &winrar_style).unwrap();
    assert_eq!(
        parse_rar_volume_headers_from_file(&winrar_path, None)
            .unwrap()
            .volume_number,
        Some(1)
    );
    assert_eq!(
        parse_rar4_unified(&winrar_style).unwrap().volume_number,
        Some(1)
    );

    // 3. `-hp` encrypted-header RAR4: both file parser and in-memory parser extract volume_number 0, 1, 2
    let hp_pw = "EndArcHpVol#3";
    let hp_vols = create_rar4_hp_test_volumes(
        "hp_sample.bin",
        &payload,
        &dir.path().join("hp3"),
        &[
            "hp.part1.rar".into(),
            "hp.part2.rar".into(),
            "hp.part3.rar".into(),
        ],
        hp_pw,
    );
    for (idx, p) in hp_vols.iter().enumerate() {
        let info = parse_rar_volume_headers_from_file(p, Some(hp_pw)).unwrap();
        assert_eq!(info.volume_number, Some(idx as u64));
        let mem =
            parse_rar4_unified_with_password(&std::fs::read(p).unwrap(), Some(hp_pw)).unwrap();
        assert_eq!(mem.volume_number, Some(idx as u64));
    }

    // 4. Partial volume_number edge case: last volume (`aaa_v5`, lexically first!) lacks EARC_VOLNUMBER
    //    while v1..v4 carry Some(0..3) -> last volume must sort at the end (usize::MAX), never first/middle.
    let partial_dir = dir.path().join("partial_vn");
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];
    let named5 = create_rar4_volumes_real(
        &[("partial.bin", &payload)],
        &partial_dir,
        &(1..=5)
            .map(|i| format!("p.part{i}.rar"))
            .collect::<Vec<_>>(),
        false,
        None,
    )
    .unwrap();
    let mut expected5 = Vec::with_capacity(5);
    for (i, (src, name)) in named5.iter().zip(obf_names.iter()).enumerate() {
        if i == 4 {
            strip_rar4_endarc_volnumber(src, None);
        }
        let dst = partial_dir.join(name);
        std::fs::rename(src, &dst).unwrap();
        expected5.push(dst);
    }
    assert_eq!(
        parse_rar_volume_headers_from_file(&expected5[4], None)
            .unwrap()
            .volume_number,
        None
    );
    let shuffled5 = vec![
        expected5[4].clone(),
        expected5[2].clone(),
        expected5[3].clone(),
        expected5[1].clone(),
        expected5[0].clone(),
    ];
    let discovered5 =
        discover_rar_volumes_with_passwords(&expected5[0], &shuffled5, &[], None).unwrap();
    assert_eq!(discovered5, expected5);

    // 5. Pass 2 grouping for RAR4: 3 obfuscated multi-volume RAR4 files whose members do NOT span
    //    volume boundaries still group and sort cleanly via distinct EARC_VOLNUMBER (0, 1, 2).
    let non_split_dir = dir.path().join("rar4_pass2_distinct_vn");
    std::fs::create_dir_all(&non_split_dir).unwrap();
    let pass2_names = ["mmm_ns0", "zzz_ns1", "aaa_ns2"];
    let mut pass2_paths = Vec::with_capacity(3);
    for (vidx, vname) in pass2_names.iter().enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(super::rar::RAR4_SIGNATURE);
        let mut mflags: u16 = 0x0001; // MHD_VOLUME
        if vidx == 0 {
            mflags |= 0x0100; // MHD_FIRSTVOLUME
        }
        let mut main_hdr = vec![0u8, 0, 0x73];
        main_hdr.extend_from_slice(&mflags.to_le_bytes());
        main_hdr.extend_from_slice(&13u16.to_le_bytes());
        main_hdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
        main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_hdr);

        let fname = format!("independent_{vidx}.txt");
        let fdata = format!("volume-{vidx}-payload").into_bytes();
        let nb = fname.as_bytes();
        let head_size = (32 + nb.len()) as u16;
        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0u8, 0, 0x74]);
        fhdr.extend_from_slice(&0x8000u16.to_le_bytes()); // LONG_BLOCK only (not split)
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(fdata.len() as u32).to_le_bytes());
        fhdr.push(3);
        fhdr.extend_from_slice(&crc32fast::hash(&fdata).to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(29);
        fhdr.push(0x30);
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
        buf.extend_from_slice(&fhdr);
        buf.extend_from_slice(&fdata);

        let arc_data_crc = crc32fast::hash(&buf);
        let mut eflags: u16 = 0x0002 | 0x0004 | 0x0008;
        if vidx + 1 < 3 {
            eflags |= 0x0001;
        }
        let mut ehdr = Vec::with_capacity(20);
        ehdr.extend_from_slice(&[0u8, 0, 0x7B]);
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&20u16.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
        ehdr.extend_from_slice(&(vidx as u16).to_le_bytes());
        ehdr.extend_from_slice(&[0u8; 7]);
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);

        let p = non_split_dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        pass2_paths.push(p);
    }
    let shuffled_ns = vec![
        pass2_paths[2].clone(),
        pass2_paths[1].clone(),
        pass2_paths[0].clone(),
    ];
    let eps_ns = select_rar_entrypoints_with_passwords(&shuffled_ns, &[], None).unwrap();
    assert_eq!(eps_ns, vec![pass2_paths[0].clone()]);
    let disc_ns =
        discover_rar_volumes_with_passwords(&pass2_paths[0], &shuffled_ns, &[], None).unwrap();
    assert_eq!(disc_ns, pass2_paths);
}

#[test]
fn test_obfuscated_rar4_legacy_encrypted_padding_only_last_volume() {
    use super::rar::{
        aes_cbc_encrypt, parse_rar_volume_headers_from_file, rar4_derive_aes128_key_iv,
        RAR4_SIGNATURE,
    };

    #[allow(clippy::too_many_arguments)]
    fn build_custom_split_legacy_rar4_encrypted(
        filename: &str,
        plain: &[u8],
        extra_padding_block: bool,
        split_sizes: &[usize],
        output_dir: &Path,
        volume_names: &[&str],
        password: &str,
        encrypt_headers: bool,
    ) -> Vec<PathBuf> {
        assert_eq!(split_sizes.len(), volume_names.len());
        std::fs::create_dir_all(output_dir).unwrap();

        let file_crc = crc32fast::hash(plain);
        let file_salt = [0x21u8, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98];
        let (fkey, fiv) = rar4_derive_aes128_key_iv(password, Some(&file_salt));
        let encrypted_payload = if extra_padding_block {
            let mut padded = Vec::with_capacity(plain.len() + 16);
            padded.extend_from_slice(plain);
            padded.extend_from_slice(&[0u8; 16]);
            aes_cbc_encrypt(&fkey, &fiv, &padded)
        } else {
            aes_cbc_encrypt(&fkey, &fiv, plain)
        };
        assert_eq!(
            split_sizes.iter().sum::<usize>(),
            encrypted_payload.len(),
            "split_sizes must sum to encrypted ciphertext length"
        );

        let num_vols = volume_names.len();
        let hdr_salts: [[u8; 8]; 2] = [
            [0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07],
            [0x91, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07],
        ];
        let end_salts: [[u8; 8]; 2] = [
            [0x40, 0x51, 0x62, 0x73, 0x84, 0x95, 0xA6, 0xB7],
            [0x41, 0x51, 0x62, 0x73, 0x84, 0x95, 0xA6, 0xB7],
        ];
        let hdr_keys: Option<[([u8; 16], [u8; 16]); 2]> = encrypt_headers.then(|| {
            [
                rar4_derive_aes128_key_iv(password, Some(&hdr_salts[0])),
                rar4_derive_aes128_key_iv(password, Some(&hdr_salts[1])),
            ]
        });
        let end_keys: Option<[([u8; 16], [u8; 16]); 2]> = encrypt_headers.then(|| {
            [
                rar4_derive_aes128_key_iv(password, Some(&end_salts[0])),
                rar4_derive_aes128_key_iv(password, Some(&end_salts[1])),
            ]
        });
        let mut offset = 0usize;
        let mut out_paths = Vec::with_capacity(num_vols);
        for (vidx, (&vname, &sz)) in volume_names.iter().zip(split_sizes.iter()).enumerate() {
            let slice = &encrypted_payload[offset..offset + sz];
            offset += sz;
            let split_before = vidx > 0;
            let split_after = vidx + 1 < num_vols;

            let mut buf = Vec::new();
            buf.extend_from_slice(RAR4_SIGNATURE);

            let mut mflags: u16 = 0x0001; // MHD_VOLUME
            if vidx == 0 {
                mflags |= 0x0100; // MHD_FIRSTVOLUME
            }
            if encrypt_headers {
                mflags |= 0x0080; // MHD_PASSWORD
            }
            let mut main_hdr = vec![0u8, 0, 0x73];
            main_hdr.extend_from_slice(&mflags.to_le_bytes());
            main_hdr.extend_from_slice(&13u16.to_le_bytes());
            main_hdr.extend_from_slice(&[0u8; 6]);
            let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
            main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
            buf.extend_from_slice(&main_hdr);

            let nb = filename.as_bytes();
            let head_size = (32 + nb.len() + 8) as u16;
            let mut flags: u16 = 0x8000 | 0x0004 | 0x0400; // LONG_BLOCK | PASSWORD | SALT
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            let chunk_crc = if split_after {
                crc32fast::hash(slice)
            } else {
                file_crc
            };
            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&(plain.len() as u32).to_le_bytes());
            fhdr.push(3);
            fhdr.extend_from_slice(&chunk_crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(0x30); // Stored
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            fhdr.extend_from_slice(&file_salt);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

            if let Some(ref hkeys) = hdr_keys {
                let (ref hkey, ref hiv) = hkeys[vidx & 1];
                buf.extend_from_slice(&hdr_salts[vidx & 1]);
                buf.extend_from_slice(&aes_cbc_encrypt(hkey, hiv, &fhdr));
            } else {
                buf.extend_from_slice(&fhdr);
            }
            buf.extend_from_slice(slice);

            // Legacy pre-RAR3.6 minimal HEAD_ENDARC (no EARC_VOLNUMBER)
            let eflags: u16 = if split_after { 0x0001 } else { 0x0000 };
            let mut ehdr = vec![0u8, 0, 0x7B];
            ehdr.extend_from_slice(&eflags.to_le_bytes());
            ehdr.extend_from_slice(&7u16.to_le_bytes());
            let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
            ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
            if let Some(ref ekeys) = end_keys {
                let (ref ekey, ref eiv) = ekeys[vidx & 1];
                buf.extend_from_slice(&end_salts[vidx & 1]);
                buf.extend_from_slice(&aes_cbc_encrypt(ekey, eiv, &ehdr));
            } else {
                buf.extend_from_slice(&ehdr);
            }

            let p = output_dir.join(vname);
            std::fs::write(&p, &buf).unwrap();
            out_paths.push(p);
        }
        out_paths
    }

    let dir = tempdir().unwrap();
    let obf_names = ["mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "aaa_v5"];

    struct PaddingOnlyCase<'a> {
        label: &'a str,
        unpacked_len: usize,
        extra_pad: bool,
        split_sizes: [usize; 5],
        pw: &'a str,
        encrypt_headers: bool,
    }

    // Case 1: unpacked_size % 16 != 0 (200_005 -> total_packed = 200_016, last_vol = 8 -> last_offset = 200_008 > 200_005)
    // Case 2: unpacked_size % 16 == 0 with full 16-byte padding block split across vol4 + vol5
    //         (200_000 -> total_packed = 200_016, last_vol = 6 -> last_offset = 200_010 > 200_000)
    let cases = [
        PaddingOnlyCase {
            label: "unaligned_p",
            unpacked_len: 200_005,
            extra_pad: false,
            split_sizes: [50_003, 50_001, 50_005, 49_999, 8],
            pw: "PadOnlyP#Unaligned",
            encrypt_headers: false,
        },
        PaddingOnlyCase {
            label: "unaligned_hp",
            unpacked_len: 200_005,
            extra_pad: false,
            split_sizes: [50_003, 50_001, 50_005, 49_999, 8],
            pw: "PadOnlyHP#Unaligned",
            encrypt_headers: true,
        },
        PaddingOnlyCase {
            label: "aligned16_fullpad_p",
            unpacked_len: 200_000,
            extra_pad: true,
            split_sizes: [50_003, 50_001, 50_005, 50_001, 6],
            pw: "PadOnlyP#Aligned16",
            encrypt_headers: false,
        },
        PaddingOnlyCase {
            label: "aligned16_fullpad_hp",
            unpacked_len: 200_000,
            extra_pad: true,
            split_sizes: [50_003, 50_001, 50_005, 50_001, 6],
            pw: "PadOnlyHP#Aligned16",
            encrypt_headers: true,
        },
    ];

    for PaddingOnlyCase {
        label,
        unpacked_len,
        extra_pad,
        split_sizes,
        pw,
        encrypt_headers,
    } in cases
    {
        let payload: Vec<u8> = (0..unpacked_len)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 5) ^ 0x5C) & 0xFF) as u8)
            .collect();
        let last_offset: usize = split_sizes[..4].iter().sum();
        assert!(
            last_offset > unpacked_len,
            "case={label}: last_offset ({last_offset}) must exceed unpacked_size ({unpacked_len})"
        );

        let work = dir.path().join(format!("work_{label}"));
        let expected_order = build_custom_split_legacy_rar4_encrypted(
            "pad_only_last.bin",
            &payload,
            extra_pad,
            &split_sizes,
            &work,
            &obf_names,
            pw,
            encrypt_headers,
        );
        let hdr_pw = encrypt_headers.then_some(pw);
        for (i, p) in expected_order.iter().enumerate() {
            let hdr = parse_rar_volume_headers_from_file(p, hdr_pw).unwrap();
            assert_eq!(
                hdr.volume_number, None,
                "case={label}: legacy volume {i} must lack EARC_VOLNUMBER"
            );
            assert_eq!(
                hdr.chunks[0].pack_size, split_sizes[i] as u64,
                "case={label}: volume {i} pack_size mismatch"
            );
        }

        let shuffled = vec![
            expected_order[4].clone(),
            expected_order[2].clone(),
            expected_order[3].clone(),
            expected_order[1].clone(),
            expected_order[0].clone(),
        ];
        let pws = vec![
            PasswordCandidate {
                source: "password_file:1".into(),
                value: "wrong_pw_first".into(),
            },
            PasswordCandidate {
                source: "nzb_meta".into(),
                value: pw.to_string(),
            },
        ];

        let eps = select_rar_entrypoints_with_passwords(&shuffled, &pws, None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "case={label}: entrypoint must be mmm_v1 only"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "case={label}: CRC fallback must recover exact [mmm_v1, zzz_v2, bbb_v3, kkk_v4, aaa_v5]"
        );

        let discovered_from_mid =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "case={label}: CRC fallback from middle volume must recover exact order"
        );

        let out_dir = dir.path().join(format!("out_{label}"));
        match extract_archive_set_with_options(
            &eps[0],
            &shuffled,
            &out_dir,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "case={label}: source_volumes mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("pad_only_last.bin")).unwrap(),
                    payload,
                    "case={label}: extracted payload mismatch"
                );
            }
            other => panic!("case={label}: expected Success, got {other:?}"),
        }
    }

    // Safety guard: when `last_vol.pack_size == 0` pushes a full padded AES block (`200_016`)
    // into the middle chunks (`(last_offset / 16) * 16 > unpacked_size`), CRC reordering must
    // cleanly bail out (`Ok(None)`) instead of over-hashing padding bytes in `tail_hasher`.
    let guard_payload: Vec<u8> = (0..200_005usize)
        .map(|i| ((i.wrapping_mul(17) ^ 0x3A) & 0xFF) as u8)
        .collect();
    let guard_pw = "GuardZeroLast#Pass";
    let guard_work = dir.path().join("work_zero_last_guard");
    let guard_vols = build_custom_split_legacy_rar4_encrypted(
        "zero_last_guard.bin",
        &guard_payload,
        false,
        &[50_003, 50_001, 50_005, 50_007, 0],
        &guard_work,
        &obf_names,
        guard_pw,
        false,
    );
    let guard_shuffled = vec![
        guard_vols[4].clone(),
        guard_vols[2].clone(),
        guard_vols[3].clone(),
        guard_vols[1].clone(),
        guard_vols[0].clone(),
    ];
    let guard_pws = vec![PasswordCandidate {
        source: "nzb_meta".into(),
        value: guard_pw.to_string(),
    }];
    let guard_discovered =
        discover_rar_volumes_with_passwords(&guard_vols[0], &guard_shuffled, &guard_pws, None)
            .unwrap();
    // Falls back to lexical middle ordering (`bbb_v3`, `kkk_v4`, `zzz_v2`) without panic.
    assert_eq!(
        guard_discovered,
        vec![
            guard_vols[0].clone(),
            guard_vols[2].clone(),
            guard_vols[3].clone(),
            guard_vols[1].clone(),
            guard_vols[4].clone(),
        ]
    );
}

#[test]
fn test_obfuscated_rar4_legacy_multifile_continuation_before_closing() {
    use super::rar::{parse_rar_volume_headers_from_file, RAR4_SIGNATURE};

    type LegacyChunkSpec<'a> = (&'a str, &'a [u8], u32, u32, bool, bool);

    fn build_legacy_rar4_volume(
        is_first: bool,
        has_next_volume: bool,
        chunks: &[LegacyChunkSpec<'_>],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        // MHD_VOLUME (0x0001) | optional MHD_FIRSTVOLUME (0x0100), legacy (no EARC_VOLNUMBER)
        let mut mflags: u16 = 0x0001;
        if is_first {
            mflags |= 0x0100;
        }
        let mut mhdr = vec![0u8, 0, 0x73];
        mhdr.extend_from_slice(&mflags.to_le_bytes());
        mhdr.extend_from_slice(&13u16.to_le_bytes());
        mhdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&mhdr[2..]) & 0xFFFF) as u16;
        mhdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&mhdr);

        for &(name, slice, unp_size, crc, split_before, split_after) in chunks {
            let nb = name.as_bytes();
            let head_size = (32 + nb.len()) as u16;
            let mut flags: u16 = 0x8000; // LHD_LONG_BLOCK
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&unp_size.to_le_bytes());
            fhdr.push(3); // Unix
            fhdr.extend_from_slice(&crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(0x30); // Stored
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
            buf.extend_from_slice(&fhdr);
            buf.extend_from_slice(slice);
        }

        // Legacy minimal HEAD_ENDARC (no EARC_VOLNUMBER)
        let eflags: u16 = if has_next_volume { 0x0001 } else { 0x0000 };
        let mut ehdr = vec![0u8, 0, 0x7B];
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);
        buf
    }

    let dir = tempdir().unwrap();

    let file1: Vec<u8> = (0..10_000usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 4) ^ 0x11) & 0xFF) as u8)
        .collect();
    let file2: Vec<u8> = (0..7_000usize)
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 3) ^ 0x22) & 0xFF) as u8)
        .collect();
    let file3: Vec<u8> = (0..6_000usize)
        .map(|i| ((i.wrapping_mul(59) ^ (i >> 5) ^ 0x33) & 0xFF) as u8)
        .collect();
    let crc1 = crc32fast::hash(&file1);
    let crc2 = crc32fast::hash(&file2);
    let crc3 = crc32fast::hash(&file3);

    // 1. Exact-filename and renamed-first-volume 3-file, 5-volume obfuscated legacy RAR4 sets:
    //    - mmm_v1: file1 part 1 (first volume)
    //    - zzz_v2: file1 part 2 (continuation-only middle; sorts AFTER aaa_v3!)
    //    - aaa_v3: file1 part 3 (closing) + file2 part 1 (sorts BEFORE zzz_v2!)
    //    - kkk_v4: file2 part 2 (closing) + file3 part 1
    //    - bbb_v5: file3 part 2 (terminal volume)
    for (label, f1_first_name, f1_cont_name) in [
        ("exact_name", "alpha.bin", "alpha.bin"),
        ("renamed_first", "alpha_renamed.bin", "alpha_orig.bin"),
    ] {
        let work = dir.path().join(format!("work_{label}"));
        std::fs::create_dir_all(&work).unwrap();

        let vol_specs: [(&str, Vec<u8>); 5] = [
            (
                "mmm_v1",
                build_legacy_rar4_volume(
                    true,
                    true,
                    &[(
                        f1_first_name,
                        &file1[0..4_000],
                        file1.len() as u32,
                        crc32fast::hash(&file1[0..4_000]),
                        false,
                        true,
                    )],
                ),
            ),
            (
                "zzz_v2",
                build_legacy_rar4_volume(
                    false,
                    true,
                    &[(
                        f1_cont_name,
                        &file1[4_000..8_000],
                        file1.len() as u32,
                        crc32fast::hash(&file1[4_000..8_000]),
                        true,
                        true,
                    )],
                ),
            ),
            (
                "aaa_v3",
                build_legacy_rar4_volume(
                    false,
                    true,
                    &[
                        (
                            f1_cont_name,
                            &file1[8_000..],
                            file1.len() as u32,
                            crc1,
                            true,
                            false,
                        ),
                        (
                            "beta.bin",
                            &file2[0..3_000],
                            file2.len() as u32,
                            crc32fast::hash(&file2[0..3_000]),
                            false,
                            true,
                        ),
                    ],
                ),
            ),
            (
                "kkk_v4",
                build_legacy_rar4_volume(
                    false,
                    true,
                    &[
                        (
                            "beta.bin",
                            &file2[3_000..],
                            file2.len() as u32,
                            crc2,
                            true,
                            false,
                        ),
                        (
                            "gamma.bin",
                            &file3[0..2_500],
                            file3.len() as u32,
                            crc32fast::hash(&file3[0..2_500]),
                            false,
                            true,
                        ),
                    ],
                ),
            ),
            (
                "bbb_v5",
                build_legacy_rar4_volume(
                    false,
                    false,
                    &[(
                        "gamma.bin",
                        &file3[2_500..],
                        file3.len() as u32,
                        crc3,
                        true,
                        false,
                    )],
                ),
            ),
        ];

        let mut expected_order = Vec::with_capacity(5);
        for (name, bytes) in vol_specs {
            let path = work.join(name);
            std::fs::write(&path, bytes).unwrap();
            let hdr = parse_rar_volume_headers_from_file(&path, None).unwrap();
            assert_eq!(
                hdr.volume_number, None,
                "case={label}: legacy volume {name} must lack EARC_VOLNUMBER"
            );
            expected_order.push(path);
        }

        // Deliberately present in alphabetical order (`aaa_v3`, `bbb_v5`, `kkk_v4`, `mmm_v1`, `zzz_v2`)
        let shuffled = vec![
            expected_order[2].clone(),
            expected_order[4].clone(),
            expected_order[3].clone(),
            expected_order[0].clone(),
            expected_order[1].clone(),
        ];

        let eps = select_rar_entrypoints_with_passwords(&shuffled, &[], None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "case={label}: entrypoint must be mmm_v1 only"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &[], None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "case={label}: continuation-only zzz_v2 must precede closing aaa_v3"
        );

        let discovered_from_closing =
            discover_rar_volumes_with_passwords(&expected_order[2], &shuffled, &[], None).unwrap();
        assert_eq!(
            discovered_from_closing, expected_order,
            "case={label}: discovery starting from aaa_v3 must still recover exact order"
        );

        let out_dir = dir.path().join(format!("out_{label}"));
        match extract_archive_set_with_options(
            &eps[0],
            &shuffled,
            &out_dir,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &[],
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "case={label}: source_volumes mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join(f1_first_name)).unwrap(),
                    file1,
                    "case={label}: extracted file1 mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("beta.bin")).unwrap(),
                    file2,
                    "case={label}: extracted beta.bin mismatch"
                );
                assert_eq!(
                    std::fs::read(out_dir.join("gamma.bin")).unwrap(),
                    file3,
                    "case={label}: extracted gamma.bin mismatch"
                );
            }
            other => panic!("case={label}: expected Success, got {other:?}"),
        }
    }

    // 2. Clean file-boundary fallback (`!last.split_after`): when volume 1 ends cleanly at a file
    //    boundary, prefer a middle volume starting a new file (`!first.split_before`, `zzz_v2`)
    //    ahead of an alphabetically earlier continuation volume (`first.split_before`, `aaa_v3`).
    let clean_work = dir.path().join("work_clean_boundary");
    std::fs::create_dir_all(&clean_work).unwrap();
    let clean_specs: [(&str, Vec<u8>); 4] = [
        (
            "mmm_v1",
            build_legacy_rar4_volume(
                true,
                true,
                &[(
                    "series.bin",
                    &file3[0..1_000],
                    1_000,
                    crc32fast::hash(&file3[0..1_000]),
                    false,
                    false,
                )],
            ),
        ),
        (
            "zzz_v2",
            build_legacy_rar4_volume(
                false,
                true,
                &[(
                    "series.bin",
                    &file2[0..2_000],
                    file2.len() as u32,
                    crc32fast::hash(&file2[0..2_000]),
                    false,
                    true,
                )],
            ),
        ),
        (
            "aaa_v3",
            build_legacy_rar4_volume(
                false,
                true,
                &[(
                    "series.bin",
                    &file2[2_000..4_500],
                    file2.len() as u32,
                    crc32fast::hash(&file2[2_000..4_500]),
                    true,
                    true,
                )],
            ),
        ),
        (
            "bbb_v4",
            build_legacy_rar4_volume(
                false,
                false,
                &[(
                    "series.bin",
                    &file2[4_500..],
                    file2.len() as u32,
                    crc2,
                    true,
                    false,
                )],
            ),
        ),
    ];
    let mut clean_expected = Vec::with_capacity(4);
    for (name, bytes) in clean_specs {
        let path = clean_work.join(name);
        std::fs::write(&path, bytes).unwrap();
        clean_expected.push(path);
    }
    let clean_shuffled = vec![
        clean_expected[2].clone(),
        clean_expected[3].clone(),
        clean_expected[0].clone(),
        clean_expected[1].clone(),
    ];
    let clean_discovered =
        discover_rar_volumes_with_passwords(&clean_expected[0], &clean_shuffled, &[], None)
            .unwrap();
    assert_eq!(
        clean_discovered, clean_expected,
        "after a clean file boundary, new-file volume zzz_v2 must precede continuation aaa_v3"
    );
}

#[derive(Clone, Copy)]
enum LegacyMultiMode<'a> {
    Plain,
    FileEncrypted(&'a str),
    HeaderEncrypted(&'a str),
}

fn build_multifile_legacy_rar4_volumes(
    files: &[(&str, &[u8], u8)],
    vol_names: &[&str],
    vol_plan: &[&[(usize, Option<usize>)]],
    output_dir: &Path,
    mode: LegacyMultiMode<'_>,
) -> Vec<PathBuf> {
    use super::rar::{
        aes_cbc_encrypt, lz::compress_rar29_stream, parse_rar_volume_headers_from_file,
        rar4_derive_aes128_key_iv, RAR4_SIGNATURE,
    };

    assert_eq!(vol_names.len(), vol_plan.len());
    std::fs::create_dir_all(output_dir).unwrap();

    let pw_opt = match mode {
        LegacyMultiMode::Plain => None,
        LegacyMultiMode::FileEncrypted(pw) | LegacyMultiMode::HeaderEncrypted(pw) => Some(pw),
    };
    let encrypt_headers = matches!(mode, LegacyMultiMode::HeaderEncrypted(_));

    struct EncodedEntry<'a> {
        name: &'a str,
        method: u8,
        unp_size: u32,
        file_crc: u32,
        file_salt: Option<[u8; 8]>,
        payload: Vec<u8>,
        offset: usize,
    }

    let mut entries: Vec<EncodedEntry<'_>> = files
        .iter()
        .enumerate()
        .map(|(idx, &(name, raw, method))| {
            let file_crc = crc32fast::hash(raw);
            let encoded = if method == 0x33 {
                compress_rar29_stream(raw)
            } else {
                raw.to_vec()
            };
            let (file_salt, payload) = if let Some(pw) = pw_opt {
                let salt = [
                    0x21u8.wrapping_add((idx as u8).wrapping_mul(0x13)),
                    0x32,
                    0x43,
                    0x54,
                    0x65,
                    0x76,
                    0x87,
                    0x98,
                ];
                let (fkey, fiv) = rar4_derive_aes128_key_iv(pw, Some(&salt));
                (Some(salt), aes_cbc_encrypt(&fkey, &fiv, &encoded))
            } else {
                (None, encoded)
            };
            EncodedEntry {
                name,
                method,
                unp_size: raw.len() as u32,
                file_crc,
                file_salt,
                payload,
                offset: 0,
            }
        })
        .collect();

    // Reuse one header salt (distinct from every per-file salt) so real RAR4 AES-128-CBC + SHA-1
    // header derivation is exercised while keeping debug-build RarKeyCache hit rate high.
    let hdr_salt: [u8; 8] = [0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07];
    let hdr_key_iv: Option<([u8; 16], [u8; 16])> = match mode {
        LegacyMultiMode::HeaderEncrypted(pw) => {
            Some(rar4_derive_aes128_key_iv(pw, Some(&hdr_salt)))
        }
        LegacyMultiMode::Plain | LegacyMultiMode::FileEncrypted(_) => None,
    };

    let num_vols = vol_names.len();
    let mut out_paths = Vec::with_capacity(num_vols);
    for (vidx, (&vname, plan)) in vol_names.iter().zip(vol_plan.iter()).enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        let mut mflags: u16 = 0x0001; // MHD_VOLUME
        if vidx == 0 {
            mflags |= 0x0100; // MHD_FIRSTVOLUME
        }
        if encrypt_headers {
            mflags |= 0x0080; // MHD_PASSWORD
        }
        let mut mhdr = vec![0u8, 0, 0x73];
        mhdr.extend_from_slice(&mflags.to_le_bytes());
        mhdr.extend_from_slice(&13u16.to_le_bytes());
        mhdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&mhdr[2..]) & 0xFFFF) as u16;
        mhdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&mhdr);

        for &(file_idx, len_opt) in *plan {
            let entry = &mut entries[file_idx];
            let start = entry.offset;
            let end = match len_opt {
                Some(n) => (start + n).min(entry.payload.len()),
                None => entry.payload.len(),
            };
            assert!(
                end > start,
                "empty chunk slice for file {file_idx} in {vname}"
            );
            let slice = &entry.payload[start..end];
            let split_before = start > 0;
            let split_after = end < entry.payload.len();
            entry.offset = end;

            let nb = entry.name.as_bytes();
            let salt_len = if entry.file_salt.is_some() { 8 } else { 0 };
            let head_size = (32 + nb.len() + salt_len) as u16;
            let mut flags: u16 = 0x8000; // LHD_LONG_BLOCK
            if split_before {
                flags |= 0x0001;
            }
            if split_after {
                flags |= 0x0002;
            }
            if entry.file_salt.is_some() {
                flags |= 0x0004 | 0x0400; // LHD_PASSWORD | LHD_SALT
            }
            let chunk_crc = if split_after {
                crc32fast::hash(slice)
            } else {
                entry.file_crc
            };

            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&entry.unp_size.to_le_bytes());
            fhdr.push(3); // Unix
            fhdr.extend_from_slice(&chunk_crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(entry.method);
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            if let Some(salt) = entry.file_salt {
                fhdr.extend_from_slice(&salt);
            }
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

            if let Some((ref hkey, ref hiv)) = hdr_key_iv {
                buf.extend_from_slice(&hdr_salt);
                buf.extend_from_slice(&aes_cbc_encrypt(hkey, hiv, &fhdr));
            } else {
                buf.extend_from_slice(&fhdr);
            }
            buf.extend_from_slice(slice);
        }

        // Legacy minimal HEAD_ENDARC (no EARC_VOLNUMBER)
        let eflags: u16 = if vidx + 1 < num_vols { 0x0001 } else { 0x0000 };
        let mut ehdr = vec![0u8, 0, 0x7B];
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&7u16.to_le_bytes());
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        if let Some((ref hkey, ref hiv)) = hdr_key_iv {
            buf.extend_from_slice(&hdr_salt);
            buf.extend_from_slice(&aes_cbc_encrypt(hkey, hiv, &ehdr));
        } else {
            buf.extend_from_slice(&ehdr);
        }

        let path = output_dir.join(vname);
        std::fs::write(&path, &buf).unwrap();
        let hp_pw = match mode {
            LegacyMultiMode::HeaderEncrypted(pw) => Some(pw),
            LegacyMultiMode::Plain | LegacyMultiMode::FileEncrypted(_) => None,
        };
        let hdr = parse_rar_volume_headers_from_file(&path, hp_pw).unwrap();
        assert_eq!(
            hdr.volume_number, None,
            "legacy volume {vname} must lack EARC_VOLNUMBER"
        );
        out_paths.push(path);
    }

    for entry in &entries {
        assert_eq!(
            entry.offset,
            entry.payload.len(),
            "file {} was not completely consumed across volumes",
            entry.name
        );
    }
    out_paths
}

fn assert_multifile_legacy_rar4_shape(
    dir: &Path,
    shape_label: &str,
    files: &[(&str, &[u8], u8)],
    vol_names: &[&str],
    vol_plan: &[&[(usize, Option<usize>)]],
    mid_probe_idx: usize,
) {
    for (mode_label, mode) in [
        ("plain", LegacyMultiMode::Plain),
        ("p", LegacyMultiMode::FileEncrypted("MultiSpanP#Pass")),
        ("hp", LegacyMultiMode::HeaderEncrypted("MultiSpanHp#Pass")),
    ] {
        let label = format!("{shape_label}_{mode_label}");
        let work = dir.join(format!("work_{label}"));
        let expected_order =
            build_multifile_legacy_rar4_volumes(files, vol_names, vol_plan, &work, mode);

        // Present volumes in alphabetical filename order (maximally breaking reverse-named spans).
        let mut shuffled = expected_order.clone();
        shuffled.sort();

        let pws: Vec<PasswordCandidate> = match mode {
            LegacyMultiMode::Plain => Vec::new(),
            LegacyMultiMode::FileEncrypted(pw) | LegacyMultiMode::HeaderEncrypted(pw) => vec![
                PasswordCandidate {
                    source: "password_file:1".into(),
                    value: "wrong_pw_first".into(),
                },
                PasswordCandidate {
                    source: "nzb_meta".into(),
                    value: pw.to_string(),
                },
            ],
        };

        let eps = select_rar_entrypoints_with_passwords(&shuffled, &pws, None).unwrap();
        assert_eq!(
            eps,
            vec![expected_order[0].clone()],
            "case={label}: entrypoint must be only vol 0"
        );

        let discovered =
            discover_rar_volumes_with_passwords(&expected_order[0], &shuffled, &pws, None).unwrap();
        assert_eq!(
            discovered, expected_order,
            "case={label}: discovery from vol 0 must recover exact multi-span order"
        );

        let discovered_from_mid = discover_rar_volumes_with_passwords(
            &expected_order[mid_probe_idx],
            &shuffled,
            &pws,
            None,
        )
        .unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "case={label}: discovery from middle volume must recover exact multi-span order"
        );

        let out_dir = dir.join(format!("out_{label}"));
        match extract_archive_set_with_options(
            &eps[0],
            &shuffled,
            &out_dir,
            ExtractOptions {
                flat: false,
                keep_broken: false,
            },
            &pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::Success(rep) => {
                assert_eq!(
                    rep.source_volumes, expected_order,
                    "case={label}: source_volumes mismatch"
                );
                for &(fname, expected_bytes, _) in files {
                    assert_eq!(
                        std::fs::read(out_dir.join(fname)).unwrap(),
                        expected_bytes,
                        "case={label}: extracted {fname} mismatch"
                    );
                }
            }
            other => panic!(
                "case={label}: expected Success (never Corrupt or false WrongPassword), got {other:?}"
            ),
        }
    }
}

#[test]
fn test_obfuscated_rar4_legacy_multifile_crc_reorder_spans() {
    let dir = tempdir().unwrap();

    // Non-16-byte-aligned payloads so AES-128-CBC spans exercise cross-volume phase transitions.
    let file_a: Vec<u8> = (0..11_117usize)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 4) ^ 0x11) & 0xFF) as u8)
        .collect();
    let file_b: Vec<u8> = (0..9_509usize)
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 3) ^ 0x22) & 0xFF) as u8)
        .collect();
    let file_c: Vec<u8> = (0..1_237usize)
        .map(|i| ((i.wrapping_mul(59) ^ (i >> 5) ^ 0x33) & 0xFF) as u8)
        .collect();
    let file_mid3: Vec<u8> = (0..14_117usize)
        .map(|i| ((i.wrapping_mul(67) ^ (i >> 5) ^ 0x44) & 0xFF) as u8)
        .collect();

    // 1. multi3_n7: 3 files, 7 volumes, two independent stored spans each with 2 pure middles:
    //    - a_first.bin: vols [0, 1, 2, 3] (middles zzz_v2 & bbb_v3 deliberately reverse-sorted)
    //    - b_second.bin: vols [3, 4, 5, 6] (middles yyy_v5 & ccc_v6 deliberately reverse-sorted)
    //    - c_third.bin: complete in vol 6 (aaa_v7)
    let multi3_n7_files: [(&str, &[u8], u8); 3] = [
        ("a_first.bin", &file_a, 0x30),
        ("b_second.bin", &file_b, 0x30),
        ("c_third.bin", &file_c, 0x30),
    ];
    let multi3_n7_names = [
        "mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "yyy_v5", "ccc_v6", "aaa_v7",
    ];
    let multi3_n7_plan: [&[(usize, Option<usize>)]; 7] = [
        &[(0, Some(3_003))],
        &[(0, Some(3_005))],
        &[(0, Some(3_007))],
        &[(0, None), (1, Some(2_503))],
        &[(1, Some(2_505))],
        &[(1, Some(2_507))],
        &[(1, None), (2, None)],
    ];
    assert_multifile_legacy_rar4_shape(
        dir.path(),
        "multi3_n7",
        &multi3_n7_files,
        &multi3_n7_names,
        &multi3_n7_plan,
        4,
    );

    // 2. c9_mid3: 3 files, 6 volumes, file1 spans 3 pure continuation middles [v1, v2, v3]:
    //    - alpha.bin: vols [0, 1, 2, 3, 4] (middles zzz_v2, ddd_v3, bbb_v4 reverse-sorted)
    //    - beta.bin: vols [4, 5]
    //    - gamma.bin: complete in vol 5 (aaa_v6)
    let c9_mid3_files: [(&str, &[u8], u8); 3] = [
        ("alpha.bin", &file_mid3, 0x30),
        ("beta.bin", &file_b, 0x30),
        ("gamma.bin", &file_c, 0x30),
    ];
    let c9_mid3_names = ["mmm_v1", "zzz_v2", "ddd_v3", "bbb_v4", "kkk_v5", "aaa_v6"];
    let c9_mid3_plan: [&[(usize, Option<usize>)]; 6] = [
        &[(0, Some(3_003))],
        &[(0, Some(3_005))],
        &[(0, Some(3_007))],
        &[(0, Some(3_009))],
        &[(0, None), (1, Some(4_503))],
        &[(1, None), (2, None)],
    ];
    assert_multifile_legacy_rar4_shape(
        dir.path(),
        "c9_mid3",
        &c9_mid3_files,
        &c9_mid3_names,
        &c9_mid3_plan,
        2,
    );

    // 3. Edge case: span1 with >6 pure middles (7) is skipped cleanly without hang while span2
    //    with 2 pure middles in the same archive is still CRC-reordered.
    let file_gt6: Vec<u8> = (0..25_000usize)
        .map(|i| ((i.wrapping_mul(83) ^ (i >> 4) ^ 0x66) & 0xFF) as u8)
        .collect();
    let gt6_files: [(&str, &[u8], u8); 2] = [
        ("over_cap.bin", &file_gt6, 0x30),
        ("resolvable.bin", &file_b, 0x30),
    ];
    let gt6_names = [
        "mmm_v01", "v_m7", "v_m6", "v_m5", "v_m4", "v_m3", "v_m2", "v_m1", "kkk_v09", "yyy_v10",
        "ccc_v11", "aaa_v12",
    ];
    let gt6_plan: [&[(usize, Option<usize>)]; 12] = [
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, Some(2_700))],
        &[(0, None), (1, Some(2_503))],
        &[(1, Some(2_505))],
        &[(1, Some(2_507))],
        &[(1, None)],
    ];
    let gt6_work = dir.path().join("work_gt6_then_mid2");
    let gt6_vols = build_multifile_legacy_rar4_volumes(
        &gt6_files,
        &gt6_names,
        &gt6_plan,
        &gt6_work,
        LegacyMultiMode::Plain,
    );
    let mut gt6_shuffled = gt6_vols.clone();
    gt6_shuffled.sort();
    let gt6_discovered =
        discover_rar_volumes_with_passwords(&gt6_vols[0], &gt6_shuffled, &[], None).unwrap();
    assert_eq!(
        &gt6_discovered[8..12],
        &gt6_vols[8..12],
        "2-middle span following a 7-middle over-cap span must still be CRC-reordered"
    );

    // 4. Edge case: compressed file1 (-m3, method 0x33) with 2 middles is skipped cleanly while
    //    stored file2 (-m0, method 0x30) with 2 reverse-named middles in the same archive is resolved.
    let file_comp: Vec<u8> = (0..12_000usize)
        .map(|i| ((i / 7).wrapping_mul(19) ^ (i % 13)) as u8)
        .collect();
    let mixed_files: [(&str, &[u8], u8); 2] = [
        ("compressed.bin", &file_comp, 0x33),
        ("stored.bin", &file_b, 0x30),
    ];
    let mixed_names = [
        "mmm_v1", "zzz_v2", "bbb_v3", "kkk_v4", "yyy_v5", "ccc_v6", "aaa_v7",
    ];
    let mixed_plan: [&[(usize, Option<usize>)]; 7] = [
        &[(0, Some(800))],
        &[(0, Some(800))],
        &[(0, Some(800))],
        &[(0, None), (1, Some(2_503))],
        &[(1, Some(2_505))],
        &[(1, Some(2_507))],
        &[(1, None)],
    ];
    let mixed_work = dir.path().join("work_mixed_comp_then_stored");
    let mixed_vols = build_multifile_legacy_rar4_volumes(
        &mixed_files,
        &mixed_names,
        &mixed_plan,
        &mixed_work,
        LegacyMultiMode::Plain,
    );
    let mut mixed_shuffled = mixed_vols.clone();
    mixed_shuffled.sort();
    let mixed_discovered =
        discover_rar_volumes_with_passwords(&mixed_vols[0], &mixed_shuffled, &[], None).unwrap();
    assert_eq!(
        &mixed_discovered[3..7],
        &mixed_vols[3..7],
        "stored span following a compressed span must still be CRC-reordered"
    );
}

#[test]
fn test_obfuscated_rar4_legacy_multifile_crc_reorder_eq6_cap() {
    let dir = tempdir().unwrap();

    let file_eq6: Vec<u8> = (0..22_117usize)
        .map(|i| ((i.wrapping_mul(73) ^ (i >> 6) ^ 0x55) & 0xFF) as u8)
        .collect();
    let file_b: Vec<u8> = (0..9_509usize)
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 3) ^ 0x22) & 0xFF) as u8)
        .collect();
    let file_c: Vec<u8> = (0..1_237usize)
        .map(|i| ((i.wrapping_mul(59) ^ (i >> 5) ^ 0x33) & 0xFF) as u8)
        .collect();

    // c9_eq6: 3 files, 9 volumes, file1 spans 6 pure continuation middles [v1..=v6] (exact cap):
    let c9_eq6_files: [(&str, &[u8], u8); 3] = [
        ("big6.bin", &file_eq6, 0x30),
        ("next.bin", &file_b, 0x30),
        ("tail.bin", &file_c, 0x30),
    ];
    let c9_eq6_names = [
        "mmm_v1", "zzz_v2", "www_v3", "ttt_v4", "qqq_v5", "ddd_v6", "bbb_v7", "kkk_v8", "aaa_v9",
    ];
    let c9_eq6_plan: [&[(usize, Option<usize>)]; 9] = [
        &[(0, Some(2_701))],
        &[(0, Some(2_703))],
        &[(0, Some(2_705))],
        &[(0, Some(2_707))],
        &[(0, Some(2_709))],
        &[(0, Some(2_711))],
        &[(0, Some(2_713))],
        &[(0, None), (1, Some(4_503))],
        &[(1, None), (2, None)],
    ];
    assert_multifile_legacy_rar4_shape(
        dir.path(),
        "c9_eq6",
        &c9_eq6_files,
        &c9_eq6_names,
        &c9_eq6_plan,
        3,
    );
}

#[test]
fn test_strip_dedup_numeric_suffix_patterns_and_rejections() {
    assert_eq!(
        strip_dedup_numeric_suffix("nr.part1.1.rar"),
        Some(("nr.part1.rar".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("nr.part2.2.rar"),
        Some(("nr.part2.rar".to_string(), 2))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("nr.part01.10.rar"),
        Some(("nr.part01.rar".to_string(), 10))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("foo.1.rar"),
        Some(("foo.rar".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("foo.1.r00"),
        Some(("foo.r00".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("foo.2.s05"),
        Some(("foo.s05".to_string(), 2))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("obf_hash.1.bin"),
        Some(("obf_hash.bin".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix("obf_noext.1"),
        Some(("obf_noext".to_string(), 1))
    );
    assert_eq!(
        strip_dedup_numeric_suffix(".hidden.1"),
        Some((".hidden".to_string(), 1))
    );

    // Leading-zero tokens and ordinary RAR / 7z split names must NEVER be stripped.
    assert_eq!(strip_dedup_numeric_suffix("nr.part1.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("nr.part01.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.r00"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.001.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.01.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.0.rar"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.7z.001"), None);
    assert_eq!(strip_dedup_numeric_suffix("foo.001"), None);
    assert_eq!(strip_dedup_numeric_suffix(".hidden"), None);
    assert_eq!(strip_dedup_numeric_suffix("plain"), None);
}

#[test]
fn test_duplicate_rar_d1_d1b_identical_part1_suppressed_and_in_source_volumes() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..16_384usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 5) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();

    for (label, use_rar5) in [("rar5", true), ("rar4", false)] {
        let work = dir.path().join(label);
        let vols = if use_rar5 {
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap()
        } else {
            create_rar4_volumes(&[("payload.bin", &payload)], &work, &names, None).unwrap()
        };

        let dup_p1 = work.join("nr.part1.1.rar");
        let dup_p2 = work.join("nr.part2.1.rar");
        std::fs::copy(&vols[0], &dup_p1).unwrap();
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        assert!(
            !is_first_rar_volume(&dup_p2),
            "{label}: nr.part2.1.rar must not be classified as first volume"
        );

        let mut all = vols.clone();
        all.push(dup_p1.clone());
        all.push(dup_p2.clone());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(
            eps,
            vec![vols[0].clone()],
            "{label}: duplicate part1/part2 must not spawn extra entrypoints"
        );

        let discovered = discover_rar_volumes(&vols[0], &all).unwrap();
        assert_eq!(
            discovered, vols,
            "{label}: primary volume discovery must keep exact 4 unique volumes"
        );

        let out_dir = dir.path().join(format!("out_{label}"));
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 1);
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                for expected_src in &all {
                    assert!(
                        rep.source_volumes.contains(expected_src),
                        "{label}: source_volumes must include {}",
                        expected_src.display()
                    );
                }
            }
            other => panic!("{label}: expected Success, got {other:?}"),
        }

        // DirectUnpacker must also skip confirmed duplicate volumes and include them in source_volumes.
        let du_dir = dir.path().join(format!("du_{label}"));
        let mut du = DirectUnpacker::new(du_dir, false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&dup_p1).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        assert!(du.feed_volume(&dup_p2).unwrap());
        assert!(du.feed_volume(&vols[2]).unwrap());
        assert!(du.feed_volume(&vols[3]).unwrap());
        assert!(
            !du.is_aborted(),
            "{label}: DirectUnpacker must not abort on duplicate volume"
        );
        let du_rep = du.finish().expect("DirectUnpacker should finish cleanly");
        assert_eq!(du_rep.extracted_files.len(), 1);
        assert_eq!(std::fs::read(&du_rep.extracted_files[0]).unwrap(), payload);
        assert!(du_rep.source_volumes.contains(&dup_p1));
        assert!(du_rep.source_volumes.contains(&dup_p2));
    }
}

#[test]
fn test_duplicate_rar_d2_damaged_primary_falls_back_to_intact_duplicate() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..20_000usize)
        .map(|i| ((i.wrapping_mul(53) ^ (i >> 4) ^ 0x3C) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();

    // Case A: `nr.part2.rar` has a zeroed missing-segment hole in the middle, `nr.part2.1.rar` is intact.
    {
        let work = dir.path().join("d2_mid_hole");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p2 = work.join("nr.part2.1.rar");
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        let mut p2_bytes = std::fs::read(&vols[1]).unwrap();
        let hole_start = p2_bytes.len() / 2;
        let hole_end = (hole_start + 512).min(p2_bytes.len());
        p2_bytes[hole_start..hole_end].fill(0);
        std::fs::write(&vols[1], &p2_bytes).unwrap();

        let mut all = vols.clone();
        all.push(dup_p2.clone());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, vec![vols[0].clone()]);

        for keep_broken in [false, true] {
            let out_dir = dir.path().join(format!("out_mid_kb_{keep_broken}"));
            let outcome = extract_archive_set_with_options(
                &vols[0],
                &all,
                &out_dir,
                ExtractOptions {
                    flat: false,
                    keep_broken,
                },
                &[],
                None,
            )
            .unwrap();
            match outcome {
                ExtractOutcome::Success(rep) => {
                    assert_eq!(rep.extracted_files.len(), 1);
                    assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                    assert!(rep.source_volumes.contains(&vols[1]));
                    assert!(rep.source_volumes.contains(&dup_p2));
                    assert_eq!(rep.source_volumes.len(), 5);
                }
                other => panic!(
                    "d2 middle hole (keep_broken={keep_broken}): expected Success, got {other:?}"
                ),
            }
        }
    }

    // Case B: `nr.part2.rar` has a leading-zero missing-seg0 hole (no RAR magic!), `nr.part2.1.rar` is intact.
    {
        let work = dir.path().join("d2_seg0_part2");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p2 = work.join("nr.part2.1.rar");
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        let mut p2_bytes = std::fs::read(&vols[1]).unwrap();
        p2_bytes[..256].fill(0);
        std::fs::write(&vols[1], &p2_bytes).unwrap();
        assert_eq!(detect_archive_format(&vols[1]), None);

        let mut all = vols.clone();
        all.push(dup_p2.clone());
        let rar_detected: Vec<PathBuf> = all
            .iter()
            .filter(|p| {
                matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                )
            })
            .cloned()
            .collect();

        let eps = select_rar_entrypoints_with_passwords(&rar_detected, &[], None).unwrap();
        assert_eq!(eps, vec![vols[0].clone()]);

        let out_dir = dir.path().join("out_seg0_part2");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert!(rep.source_volumes.contains(&vols[1]));
                assert!(rep.source_volumes.contains(&dup_p2));
                assert_eq!(rep.source_volumes.len(), 5);
            }
            other => panic!("d2 seg0 part2: expected Success, got {other:?}"),
        }
    }

    // Case C: `nr.part1.rar` has a leading-zero seg0 hole (no RAR magic!), `nr.part1.1.rar` is intact.
    {
        let work = dir.path().join("d2_seg0_part1");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p1 = work.join("nr.part1.1.rar");
        std::fs::copy(&vols[0], &dup_p1).unwrap();

        let mut p1_bytes = std::fs::read(&vols[0]).unwrap();
        p1_bytes[..256].fill(0);
        std::fs::write(&vols[0], &p1_bytes).unwrap();
        assert_eq!(detect_archive_format(&vols[0]), None);

        let mut all = vols.clone();
        all.push(dup_p1.clone());
        let rar_detected: Vec<PathBuf> = all
            .iter()
            .filter(|p| {
                matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                )
            })
            .cloned()
            .collect();

        let eps = select_rar_entrypoints_with_passwords(&rar_detected, &[], None).unwrap();
        assert_eq!(eps, vec![dup_p1.clone()]);

        let out_dir = dir.path().join("out_seg0_part1");
        match extract_archive_set(&dup_p1, &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert!(rep.source_volumes.contains(&vols[0]));
                assert!(rep.source_volumes.contains(&dup_p1));
                assert_eq!(rep.source_volumes.len(), 5);
            }
            other => panic!("d2 seg0 part1: expected Success, got {other:?}"),
        }
    }

    // Case D: TWO damaged primary volumes (`part1` and `part3`) rescued simultaneously by `.1` copies.
    {
        let work = dir.path().join("d2_multi_slot");
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p1 = work.join("nr.part1.1.rar");
        let dup_p3 = work.join("nr.part3.1.rar");
        std::fs::copy(&vols[0], &dup_p1).unwrap();
        std::fs::copy(&vols[2], &dup_p3).unwrap();

        for idx in [0usize, 2] {
            let mut b = std::fs::read(&vols[idx]).unwrap();
            let mid = b.len() / 2;
            let end = (mid + 256).min(b.len());
            b[mid..end].fill(0);
            std::fs::write(&vols[idx], &b).unwrap();
        }

        let mut all = vols.clone();
        all.push(dup_p1.clone());
        all.push(dup_p3.clone());
        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
            vec![vols[0].clone()]
        );

        let out_dir = dir.path().join("out_multi_slot");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 6);
                assert!(rep.source_volumes.contains(&dup_p1));
                assert!(rep.source_volumes.contains(&dup_p3));
            }
            other => panic!("d2 multi-slot: expected Success, got {other:?}"),
        }
    }
}

#[test]
fn test_duplicate_rar_d2b_r5_damaged_duplicate_suppressed_and_in_source_volumes() {
    let dir = tempdir().unwrap();
    let payload: Vec<u8> = (0..18_000usize)
        .map(|i| ((i.wrapping_mul(71) ^ (i >> 3) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();

    for mode in ["mid_hole", "seg0_hole", "all_zero"] {
        let work = dir.path().join(mode);
        let vols =
            create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_p2 = work.join("nr.part2.1.rar");
        let mut dup_bytes = std::fs::read(&vols[1]).unwrap();
        match mode {
            "mid_hole" => {
                let mid = dup_bytes.len() / 2;
                let end = (mid + 512).min(dup_bytes.len());
                dup_bytes[mid..end].fill(0);
            }
            "seg0_hole" => {
                dup_bytes[..256].fill(0);
            }
            "all_zero" => {
                dup_bytes.fill(0);
            }
            _ => unreachable!(),
        }
        std::fs::write(&dup_p2, &dup_bytes).unwrap();

        let mut all = vols.clone();
        all.push(dup_p2.clone());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(
            eps,
            vec![vols[0].clone()],
            "r5/d2b ({mode}): damaged nr.part2.1.rar must not spawn an entrypoint"
        );

        let out_dir = dir.path().join(format!("out_{mode}"));
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 1);
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert!(
                    rep.source_volumes.contains(&dup_p2),
                    "r5/d2b ({mode}): source_volumes must include damaged duplicate nr.part2.1.rar"
                );
                assert_eq!(rep.source_volumes.len(), 5);
            }
            other => panic!("r5/d2b ({mode}): expected Success, got {other:?}"),
        }
    }
}

#[test]
fn test_duplicate_rar_d4_rar5_with_recovery_record_and_duplicate_part1() {
    let dir = tempdir().unwrap();
    let work = dir.path().join("d4_rr");
    let payload: Vec<u8> = (0..16_384usize)
        .map(|i| ((i.wrapping_mul(19) ^ (i >> 2) ^ 0xC3) & 0xFF) as u8)
        .collect();
    let names: Vec<String> = (1..=4).map(|i| format!("rr.part{i}.rar")).collect();
    let vols =
        create_rar5_volumes(&[("payload.bin", &payload)], &work, &names, false, None).unwrap();
    for v in &vols {
        rar_recovery::append_rar5_recovery_record(v, 2).unwrap();
    }

    let dup_p1 = work.join("rr.part1.1.rar");
    std::fs::copy(&vols[0], &dup_p1).unwrap();

    // Corrupt a sector in `rr.part2.rar` (with no `rr.part2.1.rar`), verify RR repairs it, and
    // verify `rr.part1.1.rar` never spawns a bogus set and lands in `source_volumes`.
    let mut p2 = std::fs::read(&vols[1]).unwrap();
    let flip_off = (p2.len() / 4).max(128);
    p2[flip_off] ^= 0xFF;
    std::fs::write(&vols[1], &p2).unwrap();

    let mut all = vols.clone();
    all.push(dup_p1.clone());

    assert_eq!(
        select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
        vec![vols[0].clone()]
    );

    // Before RR repair, extraction should fail cleanly (without wasting retries on identical rr.part1.1.rar).
    let out_before = dir.path().join("out_before");
    assert!(matches!(
        extract_archive_set(&vols[0], &all, &out_before, false, &[]).unwrap(),
        ExtractOutcome::Corrupt(_)
    ));

    // After RR repair, extraction succeeds and records `rr.part1.1.rar` in `source_volumes`.
    let rrep = rar_recovery::attempt_rar_recovery(&work, &all, None).unwrap();
    assert!(rrep.did_repair(), "RAR5 RR should repair rr.part2.rar");

    let out_after = dir.path().join("out_after");
    match extract_archive_set(&vols[0], &all, &out_after, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
            assert!(rep.source_volumes.contains(&dup_p1));
            assert_eq!(rep.source_volumes.len(), 5);
        }
        other => panic!("d4 after RR repair: expected Success, got {other:?}"),
    }
}

#[test]
fn test_duplicate_rar_single_volume_distinct_preserved_and_identical_deduplicated() {
    let dir = tempdir().unwrap();

    // Case 1: Two genuinely distinct single-volume archives (`pack.rar` with `a.txt` and
    // `pack.1.rar` with `b.txt`) MUST BOTH be selected and extracted!
    {
        let work = dir.path().join("distinct_names");
        let a_vol = create_rar5_volumes(
            &[("a.txt", b"alpha content")],
            &work,
            &["pack.rar".into()],
            false,
            None,
        )
        .unwrap();
        let b_vol = create_rar5_volumes(
            &[("b.txt", b"beta content")],
            &work,
            &["pack.1.rar".into()],
            false,
            None,
        )
        .unwrap();
        let all = vec![a_vol[0].clone(), b_vol[0].clone()];

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(
            eps, all,
            "distinct single-volume pack.rar and pack.1.rar must BOTH be entrypoints"
        );

        let out_dir = dir.path().join("out_distinct_names");
        for (idx, ep) in eps.iter().enumerate() {
            match extract_archive_set(ep, &all, &out_dir, false, &[]).unwrap() {
                ExtractOutcome::Success(rep) => {
                    assert_eq!(
                        rep.source_volumes,
                        vec![ep.clone()],
                        "distinct archive {idx} must not claim sibling as its source_volume"
                    );
                }
                other => panic!("distinct single-volume {idx}: expected Success, got {other:?}"),
            }
        }
        assert_eq!(
            std::fs::read(out_dir.join("a.txt")).unwrap(),
            b"alpha content"
        );
        assert_eq!(
            std::fs::read(out_dir.join("b.txt")).unwrap(),
            b"beta content"
        );

        // DirectUnpacker must also extract both distinct single-volume archives.
        let du_dir = dir.path().join("du_distinct");
        let mut du = DirectUnpacker::new(du_dir.clone(), false);
        assert!(du.feed_volume(&a_vol[0]).unwrap());
        assert!(du.feed_volume(&b_vol[0]).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker distinct single-volume");
        assert_eq!(du_rep.extracted_files.len(), 2);
        assert_eq!(
            std::fs::read(du_dir.join("a.txt")).unwrap(),
            b"alpha content"
        );
        assert_eq!(
            std::fs::read(du_dir.join("b.txt")).unwrap(),
            b"beta content"
        );
    }

    // Case 2: Two distinct single-volume archives sharing the SAME member name & size but
    // differing in 1 byte of content MUST BOTH be preserved!
    {
        let work = dir.path().join("distinct_same_member");
        let a_vol = create_rar5_volumes(
            &[("same.txt", b"payload-version-A")],
            &work,
            &["pack.rar".into()],
            false,
            None,
        )
        .unwrap();
        let b_vol = create_rar5_volumes(
            &[("same.txt", b"payload-version-B")],
            &work,
            &["pack.1.rar".into()],
            false,
            None,
        )
        .unwrap();
        let all = vec![a_vol[0].clone(), b_vol[0].clone()];
        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, all);
    }

    // Case 3: Exact byte-identical single-volume `pack.rar` + `pack.1.rar` MUST deduplicate
    // cleanly with `pack.1.rar` recorded in `source_volumes`.
    {
        let work = dir.path().join("identical_single");
        let a_vol = create_rar5_volumes(
            &[("a.txt", b"exact duplicate payload")],
            &work,
            &["pack.rar".into()],
            false,
            None,
        )
        .unwrap();
        let dup = work.join("pack.1.rar");
        std::fs::copy(&a_vol[0], &dup).unwrap();
        let all = vec![a_vol[0].clone(), dup.clone()];

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, vec![a_vol[0].clone()]);

        let out_dir = dir.path().join("out_identical_single");
        match extract_archive_set(&a_vol[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.extracted_files.len(), 1);
                assert_eq!(rep.collision_renames, 0);
                assert_eq!(
                    std::fs::read(&rep.extracted_files[0]).unwrap(),
                    b"exact duplicate payload"
                );
                assert!(rep.source_volumes.contains(&a_vol[0]));
                assert!(rep.source_volumes.contains(&dup));
            }
            other => panic!("identical single-volume: expected Success, got {other:?}"),
        }

        // DirectUnpacker must also deduplicate byte-identical single-volume `pack.1.rar`.
        let du_dir = dir.path().join("du_identical_single");
        let mut du = DirectUnpacker::new(du_dir, false);
        assert!(du.feed_volume(&a_vol[0]).unwrap());
        assert!(du.feed_volume(&dup).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker identical single-volume");
        assert_eq!(du_rep.extracted_files.len(), 1);
        assert_eq!(du_rep.collision_renames, 0);
        assert!(du_rep.source_volumes.contains(&dup));
    }
}

#[test]
fn test_duplicate_rar_legacy_obfuscated_and_hp_encrypted_sets() {
    let dir = tempdir().unwrap();

    // 1. Two genuinely distinct legacy multi-volume sets (`foo.rar`+`foo.r00` vs
    //    `foo.1.rar`+`foo.1.r00`) MUST BOTH be extracted.
    {
        let work = dir.path().join("distinct_legacy");
        let payload_a = vec![0x11u8; 4096];
        let payload_b = vec![0x22u8; 4096];
        let set_a = create_rar4_volumes(
            &[("disc_a.bin", &payload_a)],
            &work,
            &["foo.rar".into(), "foo.r00".into()],
            None,
        )
        .unwrap();
        let set_b = create_rar4_volumes(
            &[("disc_b.bin", &payload_b)],
            &work,
            &["foo.1.rar".into(), "foo.1.r00".into()],
            None,
        )
        .unwrap();
        let mut all = set_a.clone();
        all.extend(set_b.iter().cloned());

        let eps = select_rar_entrypoints_with_passwords(&all, &[], None).unwrap();
        assert_eq!(eps, vec![set_a[0].clone(), set_b[0].clone()]);

        let out_dir = dir.path().join("out_distinct_legacy");
        for ep in &eps {
            assert!(matches!(
                extract_archive_set(ep, &all, &out_dir, false, &[]).unwrap(),
                ExtractOutcome::Success(_)
            ));
        }
        assert_eq!(
            std::fs::read(out_dir.join("disc_a.bin")).unwrap(),
            payload_a
        );
        assert_eq!(
            std::fs::read(out_dir.join("disc_b.bin")).unwrap(),
            payload_b
        );
    }

    // 2. Legacy multi-volume set with orphan duplicate `.1.rar` and `.1.r00`.
    {
        let work = dir.path().join("dup_legacy");
        let payload = vec![0x42u8; 6144];
        let vols = create_rar4_volumes(
            &[("movie.bin", &payload)],
            &work,
            &["foo.rar".into(), "foo.r00".into(), "foo.r01".into()],
            None,
        )
        .unwrap();
        let dup_rar = work.join("foo.1.rar");
        let dup_r00 = work.join("foo.1.r00");
        std::fs::copy(&vols[0], &dup_rar).unwrap();
        std::fs::copy(&vols[1], &dup_r00).unwrap();

        let mut all = vols.clone();
        all.push(dup_rar.clone());
        all.push(dup_r00.clone());

        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
            vec![vols[0].clone()]
        );
        let out_dir = dir.path().join("out_dup_legacy");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 5);
                assert!(rep.source_volumes.contains(&dup_rar));
                assert!(rep.source_volumes.contains(&dup_r00));
            }
            other => panic!("dup legacy: expected Success, got {other:?}"),
        }
    }

    // 3. Encrypted `-hp` RAR5 multi-volume set with damaged `enc.part2.rar` + intact `enc.part2.1.rar`.
    {
        let work = dir.path().join("hp_dup");
        let payload: Vec<u8> = (0..12_288usize)
            .map(|i| ((i.wrapping_mul(29) ^ 0x77) & 0xFF) as u8)
            .collect();
        let names: Vec<String> = (1..=3).map(|i| format!("enc.part{i}.rar")).collect();
        let vols =
            create_rar5_hp_test_volumes(&[("secret.bin", &payload)], &work, &names, "s3cr3t");
        let dup_p2 = work.join("enc.part2.1.rar");
        std::fs::copy(&vols[1], &dup_p2).unwrap();

        // Zero out a middle slice of `enc.part2.rar`.
        let mut p2_bytes = std::fs::read(&vols[1]).unwrap();
        let mid = p2_bytes.len() / 2;
        let end = (mid + 256).min(p2_bytes.len());
        p2_bytes[mid..end].fill(0);
        std::fs::write(&vols[1], &p2_bytes).unwrap();

        let mut all = vols.clone();
        all.push(dup_p2.clone());
        let pws = vec![PasswordCandidate {
            source: "manual".into(),
            value: "s3cr3t".into(),
        }];

        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &pws, None).unwrap(),
            vec![vols[0].clone()]
        );
        let out_dir = dir.path().join("out_hp_dup");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &pws).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 4);
                assert!(rep.source_volumes.contains(&vols[1]));
                assert!(rep.source_volumes.contains(&dup_p2));
            }
            other => panic!("hp dup fallback: expected Success, got {other:?}"),
        }
    }

    // 4. Obfuscated multi-volume set (`aaa111.bin`, `bbb222.bin`, `ccc333.bin`) + duplicate `bbb222.1.bin`.
    {
        let work = dir.path().join("obf_dup");
        let payload: Vec<u8> = (0..12_000usize)
            .map(|i| ((i.wrapping_mul(41) ^ (i >> 2)) & 0xFF) as u8)
            .collect();
        let names = vec![
            "aaa111.bin".to_string(),
            "bbb222.bin".to_string(),
            "ccc333.bin".to_string(),
        ];
        let vols =
            create_rar5_volumes(&[("obf.bin", &payload)], &work, &names, false, None).unwrap();
        let dup_mid = work.join("bbb222.1.bin");
        std::fs::copy(&vols[1], &dup_mid).unwrap();

        let all = vec![
            vols[2].clone(),
            dup_mid.clone(),
            vols[0].clone(),
            vols[1].clone(),
        ];
        assert_eq!(
            select_rar_entrypoints_with_passwords(&all, &[], None).unwrap(),
            vec![vols[0].clone()]
        );
        let out_dir = dir.path().join("out_obf_dup");
        match extract_archive_set(&vols[0], &all, &out_dir, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);
                assert_eq!(rep.source_volumes.len(), 4);
                assert!(rep.source_volumes.contains(&dup_mid));
            }
            other => panic!("obf dup: expected Success, got {other:?}"),
        }
    }
}
