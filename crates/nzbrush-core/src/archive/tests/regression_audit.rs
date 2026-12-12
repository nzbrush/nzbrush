use super::*;
use crate::archive::rar::{
    aes_cbc_decrypt, aes_cbc_encrypt, parse_any_rar_volume, parse_any_rar_volume_with_password,
    parse_rar_volume_headers_from_file, rar4_derive_aes128_key_iv, RAR4_SIGNATURE, RAR5_SIGNATURE,
};
use std::io::Write;

fn gen_incompressible(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 33) as u8
        })
        .collect()
}

fn build_zip_bytes(entries: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::<u8>::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        for &(name, data) in entries {
            let mut opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            if let Some(pw) = password {
                opts = opts.with_aes_encryption(zip::AesMode::Aes256, pw);
            }
            zw.start_file(name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

/// Convert a single-file ZIP into a genuine PKWARE multi-disk split ZIP (`[.z01, .z02, ..., .zip]`)
/// with `PK\x07\x08` split signature at byte 0 of `.z01` (when `prepend_split_sig` is true),
/// per-entry `disk_number_start` + disk-relative `relative_offset_of_local_header`, and EOCD
/// `number_of_this_disk` / `disk_where_cd_starts` / disk-relative `cd_offset`.
fn write_pkware_split_zip_volumes(
    entries: &[(&str, &[u8])],
    dir: &Path,
    stem: &str,
    split_size: usize,
    prepend_split_sig: bool,
) -> Vec<PathBuf> {
    std::fs::create_dir_all(dir).unwrap();
    let single = build_zip_bytes(entries, None);

    // Locate EOCD in single-file ZIP
    let eocd_pos = (0..=single.len() - 22)
        .rev()
        .find(|&i| single[i..i + 4] == *b"PK\x05\x06")
        .expect("single zip must have EOCD");
    let total_entries = u16::from_le_bytes([single[eocd_pos + 10], single[eocd_pos + 11]]) as usize;
    let cd_size =
        u32::from_le_bytes(single[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;
    let cd_off =
        u32::from_le_bytes(single[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;

    let sig_pad = if prepend_split_sig { 4usize } else { 0usize };
    let mut data_stream = Vec::with_capacity(sig_pad + cd_off);
    if prepend_split_sig {
        data_stream.extend_from_slice(b"PK\x07\x08");
    }
    data_stream.extend_from_slice(&single[..cd_off]);

    let mut disks: Vec<Vec<u8>> = data_stream.chunks(split_size).map(|c| c.to_vec()).collect();
    if disks.len() < 2 {
        let last = disks.pop().unwrap_or_default();
        let half = (last.len() / 2).max(1);
        disks.push(last[..half].to_vec());
        disks.push(last[half..].to_vec());
    }

    let mut disk_starts = Vec::with_capacity(disks.len());
    let mut acc = 0usize;
    for d in &disks {
        disk_starts.push(acc);
        acc += d.len();
    }

    let find_disk = |abs_off: usize| -> (u16, u32) {
        let mut d_idx = 0usize;
        for (i, &st) in disk_starts.iter().enumerate() {
            if st <= abs_off {
                d_idx = i;
            }
        }
        (d_idx as u16, (abs_off - disk_starts[d_idx]) as u32)
    };

    // Rewrite Central Directory entries with per-disk `disk_number_start` and disk-relative offsets
    let mut split_cd = single[cd_off..cd_off + cd_size].to_vec();
    let mut cur = 0usize;
    for _ in 0..total_entries {
        assert_eq!(&split_cd[cur..cur + 4], b"PK\x01\x02");
        let fname_len = u16::from_le_bytes([split_cd[cur + 28], split_cd[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([split_cd[cur + 30], split_cd[cur + 31]]) as usize;
        let cmt_len = u16::from_le_bytes([split_cd[cur + 32], split_cd[cur + 33]]) as usize;
        let orig_local_off =
            u32::from_le_bytes(split_cd[cur + 42..cur + 46].try_into().unwrap()) as usize;
        let shifted_abs = orig_local_off + sig_pad;
        let (d_num, rel_off) = find_disk(shifted_abs);
        split_cd[cur + 34..cur + 36].copy_from_slice(&d_num.to_le_bytes());
        split_cd[cur + 42..cur + 46].copy_from_slice(&rel_off.to_le_bytes());
        cur += 46 + fname_len + extra_len + cmt_len;
    }

    let final_disk_idx = (disks.len() - 1) as u16;
    let cd_rel_on_final = disks.last().unwrap().len() as u32;
    disks.last_mut().unwrap().extend_from_slice(&split_cd);

    let mut eocd = single[eocd_pos..].to_vec();
    eocd[4..6].copy_from_slice(&final_disk_idx.to_le_bytes());
    eocd[6..8].copy_from_slice(&final_disk_idx.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_rel_on_final.to_le_bytes());
    disks.last_mut().unwrap().extend_from_slice(&eocd);

    let num_disks = disks.len();
    let mut paths = Vec::with_capacity(num_disks);
    for (idx, bytes) in disks.into_iter().enumerate() {
        let p = if idx + 1 < num_disks {
            dir.join(format!("{stem}.z{:02}", idx + 1))
        } else {
            dir.join(format!("{stem}.zip"))
        };
        std::fs::write(&p, bytes).unwrap();
        paths.push(p);
    }
    paths
}

#[test]
fn test_appledouble_split_7z_and_zip_continuations_ignored_in_detect_format() {
    let dir = tempdir().unwrap();
    let macosx = dir.path().join("__MACOSX");
    std::fs::create_dir_all(&macosx).unwrap();

    let payload = gen_incompressible(0xA991_ED00_B1E5, 6000);
    let sevenz_vols = create_7z_volumes(
        &[("payload.bin", &payload)],
        dir.path(),
        "bundle",
        2048,
        None,
        false,
    )
    .unwrap();
    assert!(sevenz_vols.len() >= 2);

    let zip_raw = build_zip_bytes(&[("doc.txt", &payload)], None);
    let mid = zip_raw.len() / 2;
    let zip_v1 = dir.path().join("bundle.zip.001");
    let zip_v2 = dir.path().join("bundle.zip.002");
    std::fs::write(&zip_v1, &zip_raw[..mid]).unwrap();
    std::fs::write(&zip_v2, &zip_raw[mid..]).unwrap();

    let appledouble_bytes = [
        0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00, b'm', b'a', b'c',
    ];
    let mut ad_paths = Vec::new();
    for ad_name in [
        "._bundle.7z.001",
        "._bundle.7z.002",
        "._bundle.7z.1.002",
        "._bundle.zip.001",
        "._bundle.zip.002",
        "._bundle.zip.1.002",
    ] {
        let p1 = macosx.join(ad_name);
        let p2 = dir.path().join(ad_name);
        std::fs::write(&p1, appledouble_bytes).unwrap();
        std::fs::write(&p2, appledouble_bytes).unwrap();
        assert_eq!(
            detect_archive_format(&p1),
            None,
            "AppleDouble {p1:?} must return None"
        );
        assert_eq!(
            detect_archive_format(&p2),
            None,
            "AppleDouble {p2:?} must return None"
        );
        ad_paths.push(p1);
        ad_paths.push(p2);
    }

    let mut all_files = sevenz_vols.clone();
    all_files.extend_from_slice(&ad_paths);
    let detected_7z: Vec<PathBuf> = all_files
        .iter()
        .filter(|p| detect_archive_format(p) == Some(ArchiveFormat::SevenZ))
        .cloned()
        .collect();
    let eps = select_7z_entrypoints(&detected_7z);
    assert_eq!(eps, vec![sevenz_vols[0].clone()]);

    let out_7z = dir.path().join("out_7z");
    match extract_archive_set(&eps[0], &all_files, &out_7z, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(out_7z.join("payload.bin")).unwrap(), payload);
            assert_eq!(rep.source_volumes, sevenz_vols);
        }
        other => panic!("expected Success for 7z with AppleDouble siblings, got {other:?}"),
    }
}

#[test]
fn test_split_zip_2digit_dedup_siblings_nonexistent_candidates_and_7z_dedup_fallback() {
    // 1. Unit cases for `strip_split_volume_dedup_suffix`
    assert_eq!(
        strip_split_volume_dedup_suffix("archive.7z.1.001"),
        Some(("archive.7z.001".into(), 1))
    );
    assert_eq!(
        strip_split_volume_dedup_suffix("archive.7z.001.2"),
        Some(("archive.7z.001".into(), 2))
    );
    assert_eq!(
        strip_split_volume_dedup_suffix("sub/archive.zip.3.01"),
        Some(("sub/archive.zip.01".into(), 3))
    );
    assert_eq!(
        strip_split_volume_dedup_suffix("archive.zip.002.1"),
        Some(("archive.zip.002".into(), 1))
    );
    assert_eq!(
        strip_split_volume_dedup_suffix("movie.1.z01"),
        Some(("movie.z01".into(), 1))
    );
    assert_eq!(
        strip_split_volume_dedup_suffix("movie.z02.4"),
        Some(("movie.z02".into(), 4))
    );
    for neg in [
        "Release.7z.01",
        "Release.7z.001",
        "archive.7z.0.001",
        "archive.7z.01.001",
        "single.1.zip",
        "single.1.7z",
    ] {
        assert_eq!(
            strip_split_volume_dedup_suffix(neg),
            None,
            "{neg} must NOT strip as split dedup volume"
        );
    }

    let dir = tempdir().unwrap();
    let payload = gen_incompressible(0x5117_2190_7200, 12_000);

    // 2. 2-digit byte-split ZIP (`.zip.01`, `.zip.02`) + stale non-existent candidate in `all_files`
    let zip2_dir = dir.path().join("zip2digit");
    std::fs::create_dir_all(&zip2_dir).unwrap();
    let zip_bytes = build_zip_bytes(&[("alpha.bin", &payload)], None);
    let mid = zip_bytes.len() / 2;
    let z01 = zip2_dir.join("pack.zip.01");
    let z02 = zip2_dir.join("pack.zip.02");
    let stale_z03 = zip2_dir.join("pack.zip.03"); // NOT written to disk!
    std::fs::write(&z01, &zip_bytes[..mid]).unwrap();
    std::fs::write(&z02, &zip_bytes[mid..]).unwrap();
    assert_eq!(detect_archive_format(&z01), Some(ArchiveFormat::Zip));
    assert_eq!(detect_archive_format(&z02), Some(ArchiveFormat::Zip));

    let out_z2 = dir.path().join("out_z2");
    let all_with_stale = vec![z01.clone(), z02.clone(), stale_z03];
    match extract_archive_set(&z01, &all_with_stale, &out_z2, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(out_z2.join("alpha.bin")).unwrap(), payload);
            assert_eq!(rep.source_volumes, vec![z01, z02]);
        }
        other => panic!("expected Success for 2-digit split ZIP with stale path, got {other:?}"),
    }

    // Missing volume 2 on disk (only in `all_files`) -> Corrupt (NEVER Err(Io(NotFound))!)
    let missing_dir = dir.path().join("zip_missing_on_disk");
    std::fs::create_dir_all(&missing_dir).unwrap();
    let m1 = missing_dir.join("miss.zip.001");
    let m2_absent = missing_dir.join("miss.zip.002");
    let m3 = missing_dir.join("miss.zip.003");
    std::fs::write(&m1, &zip_bytes[..100]).unwrap();
    std::fs::write(&m3, &zip_bytes[100..]).unwrap();
    match extract_archive_set(
        &m1,
        &[m1.clone(), m2_absent, m3],
        &dir.path().join("out_miss"),
        false,
        &[],
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => assert!(msg.contains("missing volume 2"), "{msg}"),
        other => panic!("expected Corrupt for non-existent volume 2, got {other:?}"),
    }

    // 3. Dedup-suffixed split ZIP (`archive.zip.1.001`, `archive.zip.1.002`) with damaged primary `.002`
    let zdedup_dir = dir.path().join("zip_dedup");
    std::fs::create_dir_all(&zdedup_dir).unwrap();
    let zp1 = zdedup_dir.join("archive.zip.001");
    let zp2_bad = zdedup_dir.join("archive.zip.002");
    let zd1 = zdedup_dir.join("archive.zip.1.001");
    let zd2_good = zdedup_dir.join("archive.zip.1.002");
    std::fs::write(&zp1, &zip_bytes[..mid]).unwrap();
    std::fs::write(&zp2_bad, vec![0u8; zip_bytes.len() - mid]).unwrap(); // damaged primary!
    std::fs::write(&zd1, &zip_bytes[..mid]).unwrap();
    std::fs::write(&zd2_good, &zip_bytes[mid..]).unwrap();
    assert_eq!(detect_archive_format(&zd2_good), Some(ArchiveFormat::Zip));
    assert_eq!(parse_zip_volume_path(&zd2_good), Some(("archive.zip", 2)));

    let zdedup_all = vec![zp1.clone(), zp2_bad.clone(), zd1.clone(), zd2_good.clone()];
    let out_zd = dir.path().join("out_zd");
    match extract_archive_set(&zp1, &zdedup_all, &out_zd, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(out_zd.join("alpha.bin")).unwrap(), payload);
            for expected_src in &zdedup_all {
                assert!(
                    rep.source_volumes.contains(expected_src),
                    "source_volumes must include {expected_src:?}"
                );
            }
        }
        other => panic!("expected Success via dedup split ZIP fallback, got {other:?}"),
    }

    // 4. Dedup-suffixed split 7z (`archive.7z.1.001`, `archive.7z.1.002`) grouping & fallback
    let s7_dir = dir.path().join("sevenz_dedup");
    let s7_vols = create_7z_volumes(
        &[("beta.bin", &payload)],
        &s7_dir,
        "archive",
        3000,
        None,
        false,
    )
    .unwrap();
    assert!(s7_vols.len() >= 2);
    let s7_dup1 = s7_dir.join("archive.7z.1.001");
    let s7_dup2 = s7_dir.join("archive.7z.1.002");
    std::fs::copy(&s7_vols[0], &s7_dup1).unwrap();
    std::fs::copy(&s7_vols[1], &s7_dup2).unwrap();
    // Corrupt primary `.002` so extraction must fall back to `archive.7z.1.002`
    std::fs::write(&s7_vols[1], b"corrupted-primary-vol2").unwrap();

    assert_eq!(detect_archive_format(&s7_dup2), Some(ArchiveFormat::SevenZ));
    let mut s7_all = s7_vols.clone();
    s7_all.push(s7_dup1.clone());
    s7_all.push(s7_dup2.clone());

    assert_eq!(
        select_7z_entrypoints(&s7_all),
        vec![s7_vols[0].clone()],
        "dedup sibling .7z.1.001 must NEVER be emitted as a separate entrypoint"
    );

    let out_s7 = dir.path().join("out_s7");
    match extract_archive_set(&s7_vols[0], &s7_all, &out_s7, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(std::fs::read(out_s7.join("beta.bin")).unwrap(), payload);
            for expected_src in &s7_all {
                assert!(
                    rep.source_volumes.contains(expected_src),
                    "7z source_volumes must include {expected_src:?}"
                );
            }
        }
        other => panic!("expected Success via dedup split 7z fallback, got {other:?}"),
    }
}

#[test]
fn test_pkware_multidisk_z01_z02_zip_extraction_and_missing_volumes() {
    let dir = tempdir().unwrap();
    let f1 = gen_incompressible(0x1111_2222, 9_000);
    let f2 = gen_incompressible(0x3333_4444, 8_500);
    let f3 = gen_incompressible(0x5555_6666, 4_000);

    for (tag, prepend_sig) in [("with_pk0708", true), ("raw_pk0304", false)] {
        let sub = dir.path().join(tag);
        let vols = write_pkware_split_zip_volumes(
            &[("one.bin", &f1), ("sub/two.bin", &f2), ("three.bin", &f3)],
            &sub,
            "spanned",
            3000,
            prepend_sig,
        );
        assert!(
            vols.len() >= 3,
            "expected >=3 volumes (.z01, .z02, ..., .zip)"
        );
        let zip_ep = vols.last().unwrap();
        for companion in &vols[..vols.len() - 1] {
            assert_eq!(
                detect_archive_format(companion),
                None,
                "{tag}: companion {companion:?} must not be treated as standalone archive"
            );
        }
        assert_eq!(detect_archive_format(zip_ep), Some(ArchiveFormat::Zip));

        let out_ok = dir.path().join(format!("out_{tag}"));
        match extract_archive_set(zip_ep, &vols, &out_ok, false, &[]).unwrap() {
            ExtractOutcome::Success(rep) => {
                assert_eq!(rep.source_volumes, vols);
                assert_eq!(std::fs::read(out_ok.join("one.bin")).unwrap(), f1);
                assert_eq!(std::fs::read(out_ok.join("sub/two.bin")).unwrap(), f2);
                assert_eq!(std::fs::read(out_ok.join("three.bin")).unwrap(), f3);
            }
            other => panic!("{tag}: expected Success for PKWARE split ZIP, got {other:?}"),
        }

        // Missing `.z01` -> Corrupt
        let no_z01 = vols[1..].to_vec();
        assert!(matches!(
            extract_archive_set(
                zip_ep,
                &no_z01,
                &dir.path().join(format!("m1_{tag}")),
                false,
                &[]
            )
            .unwrap(),
            ExtractOutcome::Corrupt(_)
        ));

        // Missing last `.zNN` right before `.zip` -> caught by EOCD disk count check -> Corrupt!
        let mut no_last_z = vols.clone();
        no_last_z.remove(vols.len() - 2);
        assert!(matches!(
            extract_archive_set(
                zip_ep,
                &no_last_z,
                &dir.path().join(format!("ml_{tag}")),
                false,
                &[],
            )
            .unwrap(),
            ExtractOutcome::Corrupt(_)
        ));
    }
}

/// Build multi-volume RAR4 or RAR5 archives where EACH volume holds its own complete file
/// (`!split_before && !split_after`), placing every volume boundary cleanly on a file boundary!
fn build_file_boundary_rar_volumes(
    dir: &Path,
    vol_names: &[&str],
    is_rar5: bool,
    include_rar4_volnumber: bool,
) -> (Vec<PathBuf>, Vec<(String, Vec<u8>)>) {
    std::fs::create_dir_all(dir).unwrap();
    let num_vols = vol_names.len();
    let mut paths = Vec::with_capacity(num_vols);
    let mut files = Vec::with_capacity(num_vols);

    let write_vint = |mut val: u64, out: &mut Vec<u8>| loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    };
    let wrap_r5 = |body: &[u8]| -> Vec<u8> {
        let mut sz = Vec::new();
        write_vint(body.len() as u64, &mut sz);
        let mut full = Vec::with_capacity(4 + sz.len() + body.len());
        let mut to_crc = Vec::with_capacity(sz.len() + body.len());
        to_crc.extend_from_slice(&sz);
        to_crc.extend_from_slice(body);
        full.extend_from_slice(&crc32fast::hash(&to_crc).to_le_bytes());
        full.extend_from_slice(&to_crc);
        full
    };

    for (vidx, &vname) in vol_names.iter().enumerate() {
        let member_name = format!("member_{vidx}.bin");
        let data: Vec<u8> = (0..512)
            .map(|i| (((vidx + 1) * 41 + i * 17) & 0xFF) as u8)
            .collect();
        let crc = crc32fast::hash(&data);
        let has_next = vidx + 1 < num_vols;

        let mut buf = Vec::new();
        if is_rar5 {
            buf.extend_from_slice(RAR5_SIGNATURE);
            let mut mbody = Vec::new();
            write_vint(1, &mut mbody); // HEAD_MAIN
            write_vint(0, &mut mbody);
            let aflags = if vidx > 0 { 0x0001 | 0x0002 } else { 0x0001 };
            write_vint(aflags, &mut mbody);
            if vidx > 0 {
                write_vint(vidx as u64, &mut mbody);
            }
            buf.extend_from_slice(&wrap_r5(&mbody));

            let mut fbody = Vec::new();
            write_vint(2, &mut fbody); // HEAD_FILE
            write_vint(0x0002, &mut fbody); // HFL_DATA (NOT split!)
            write_vint(data.len() as u64, &mut fbody);
            write_vint(0x0004, &mut fbody); // FHFL_CRC32
            write_vint(data.len() as u64, &mut fbody);
            write_vint(0o644, &mut fbody);
            fbody.extend_from_slice(&crc.to_le_bytes());
            write_vint(1u64 << 10, &mut fbody); // stored
            write_vint(1, &mut fbody);
            write_vint(member_name.len() as u64, &mut fbody);
            fbody.extend_from_slice(member_name.as_bytes());
            buf.extend_from_slice(&wrap_r5(&fbody));
            buf.extend_from_slice(&data);

            let mut ebody = Vec::new();
            write_vint(5, &mut ebody); // HEAD_ENDARC
            write_vint(0, &mut ebody);
            write_vint(if has_next { 0x0001 } else { 0 }, &mut ebody);
            buf.extend_from_slice(&wrap_r5(&ebody));
        } else {
            buf.extend_from_slice(RAR4_SIGNATURE);
            let mut mflags: u16 = 0x0001; // MHD_VOLUME
            if vidx == 0 {
                mflags |= 0x0100; // MHD_FIRSTVOLUME
            }
            let mut mhdr = vec![0u8, 0, 0x73];
            mhdr.extend_from_slice(&mflags.to_le_bytes());
            mhdr.extend_from_slice(&13u16.to_le_bytes());
            mhdr.extend_from_slice(&[0u8; 6]);
            let mcrc = (crc32fast::hash(&mhdr[2..]) & 0xFFFF) as u16;
            mhdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
            buf.extend_from_slice(&mhdr);

            let nb = member_name.as_bytes();
            let hsize = (32 + nb.len()) as u16;
            let mut fhdr = Vec::with_capacity(hsize as usize);
            fhdr.extend_from_slice(&[0u8, 0, 0x74]);
            fhdr.extend_from_slice(&0x8000u16.to_le_bytes()); // LONG_BLOCK only (NOT split!)
            fhdr.extend_from_slice(&hsize.to_le_bytes());
            fhdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
            fhdr.push(3);
            fhdr.extend_from_slice(&crc.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(29);
            fhdr.push(0x30);
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
            buf.extend_from_slice(&fhdr);
            buf.extend_from_slice(&data);

            let mut eflags: u16 = if has_next { 0x0001 } else { 0x0000 };
            let mut ehdr = Vec::new();
            ehdr.extend_from_slice(&[0u8, 0, 0x7B]);
            if include_rar4_volnumber {
                eflags |= 0x0008; // EARC_VOLNUMBER
                ehdr.extend_from_slice(&eflags.to_le_bytes());
                ehdr.extend_from_slice(&9u16.to_le_bytes());
                ehdr.extend_from_slice(&(vidx as u16).to_le_bytes());
            } else {
                ehdr.extend_from_slice(&eflags.to_le_bytes());
                ehdr.extend_from_slice(&7u16.to_le_bytes());
            }
            let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
            ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
            buf.extend_from_slice(&ehdr);
        }

        let p = dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        paths.push(p);
        files.push((member_name, data));
    }
    (paths, files)
}

#[test]
fn test_rar_missing_volumes_at_file_boundaries_direct_unpack_multiset_and_hp_crc16_guard() {
    let dir = tempdir().unwrap();

    for (label, is_rar5, has_vn, names) in [
        ("rar5_obf", true, true, ["obf_a", "obf_b", "obf_c"]),
        ("rar4_vn_obf", false, true, ["obf_a", "obf_b", "obf_c"]),
        (
            "rar4_unnumbered_named",
            false,
            false,
            ["rel.part1.rar", "rel.part2.rar", "rel.part3.rar"],
        ),
    ] {
        let sub = dir.path().join(label);
        let (vols, expected_files) = build_file_boundary_rar_volumes(&sub, &names, is_rar5, has_vn);

        // Verify `has_next_volume` parsed in both `parse_any_rar_volume` and `parse_rar_volume_headers_from_file`
        for (idx, vp) in vols.iter().enumerate() {
            let mem = parse_any_rar_volume(&std::fs::read(vp).unwrap()).unwrap();
            let disk = parse_rar_volume_headers_from_file(vp, None).unwrap();
            assert_eq!(mem.has_next_volume, idx < 2, "{label} vol {idx}");
            assert_eq!(disk.has_next_volume, idx < 2, "{label} vol {idx}");
        }

        // 1. Missing first volume at file boundary (`!split_before`):
        assert!(is_first_rar_volume(&vols[0]), "{label}: vol 0 is first");
        assert!(
            !is_first_rar_volume(&vols[1]),
            "{label}: vol 1 at file boundary MUST NOT be classified as first volume"
        );
        let mut du_no_first = DirectUnpacker::new(dir.path().join(format!("du_nf_{label}")), false);
        assert!(
            !du_no_first.feed_volume(&vols[1]).unwrap(),
            "{label}: DirectUnpacker must abort on vol 1 missing vol 0"
        );
        match extract_archive_set(
            &vols[1],
            &vols[1..],
            &dir.path().join(format!("ext_nf_{label}")),
            false,
            &[],
        )
        .unwrap()
        {
            ExtractOutcome::Corrupt(msg) => {
                assert!(msg.contains("Missing first volume"), "{label}: {msg}");
            }
            other => panic!("{label}: missing vol 0 must return Corrupt, got {other:?}"),
        }

        // 2. Missing middle volume (`[v0, v2]`) and out-of-order (`[v0, v2, v1]`) at file boundary:
        let mut du_gap = DirectUnpacker::new(dir.path().join(format!("du_gap_{label}")), false);
        assert!(du_gap.feed_volume(&vols[0]).unwrap());
        assert!(
            !du_gap.feed_volume(&vols[2]).unwrap(),
            "{label}: DirectUnpacker must abort on missing middle volume at file boundary"
        );

        let gap_vols = vec![vols[0].clone(), vols[2].clone()];
        assert!(
            matches!(
                extract_archive_set(
                    &vols[0],
                    &gap_vols,
                    &dir.path().join(format!("ext_gap_{label}")),
                    false,
                    &[],
                )
                .unwrap(),
                ExtractOutcome::Corrupt(_)
            ),
            "{label}: missing middle volume at file boundary must report Corrupt"
        );

        // 3. Missing final volume (`[v0, v1]`, `v1.has_next_volume == true`) at file boundary:
        let mut du_tail = DirectUnpacker::new(dir.path().join(format!("du_tail_{label}")), false);
        assert!(du_tail.feed_volume(&vols[0]).unwrap());
        assert!(du_tail.feed_volume(&vols[1]).unwrap());
        assert!(
            du_tail.finish().is_none(),
            "{label}: DirectUnpacker::finish must return None when final volume is missing"
        );

        assert!(
            matches!(
                extract_archive_set(
                    &vols[0],
                    &vols[..2],
                    &dir.path().join(format!("ext_tail_{label}")),
                    false,
                    &[],
                )
                .unwrap(),
                ExtractOutcome::Corrupt(ref msg) if msg.contains("missing trailing volume")
            ),
            "{label}: missing trailing volume must return Corrupt"
        );

        let out_kb = dir.path().join(format!("ext_tail_kb_{label}"));
        match extract_archive_set_with_options(
            &vols[0],
            &vols[..2],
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
                assert!(reason.contains("missing trailing volume"), "{reason}");
                assert_eq!(report.extracted_files.len(), 2);
                assert_eq!(
                    std::fs::read(out_kb.join(&expected_files[0].0)).unwrap(),
                    expected_files[0].1
                );
            }
            other => panic!("{label}: expected PartialCorrupt with keep_broken, got {other:?}"),
        }
    }

    // 4. DirectUnpacker must cleanly unpack multiple independent RAR sets in one session
    let multi_set_dir = dir.path().join("multi_set_du");
    let (set_a, files_a) = build_file_boundary_rar_volumes(
        &multi_set_dir,
        &["setA.part1.rar", "setA.part2.rar"],
        true,
        true,
    );
    let (set_b, files_b) = build_file_boundary_rar_volumes(
        &multi_set_dir,
        &["setB.part1.rar", "setB.part2.rar"],
        true,
        true,
    );
    let du_two_out = dir.path().join("du_two_sets");
    let mut du_two = DirectUnpacker::new(du_two_out.clone(), false);
    assert!(du_two.feed_volume(&set_a[0]).unwrap());
    assert!(du_two.feed_volume(&set_a[1]).unwrap());
    assert!(du_two.feed_volume(&set_b[0]).unwrap());
    assert!(du_two.feed_volume(&set_b[1]).unwrap());
    let rep_two = du_two
        .finish()
        .expect("multi-set DirectUnpacker must finish cleanly");
    assert_eq!(rep_two.source_volumes.len(), 4);
    assert_eq!(rep_two.extracted_files.len(), files_a.len() + files_b.len());
    assert_eq!(
        std::fs::read(du_two_out.join(&files_a[0].0)).unwrap(),
        files_a[0].1
    );

    // 5. Obfuscated Pass 2 grouping: complete RAR5 Set A (`vn=0, 1`, `has_next_volume=false`)
    //    must NOT absorb an orphan file-boundary volume (`vn=2`) from incomplete Set B!
    let pass2_dir = dir.path().join("pass2_separate");
    let (obf_a, files_a) =
        build_file_boundary_rar_volumes(&pass2_dir, &["a_zero", "a_one"], true, true);
    let (obf_b, _) =
        build_file_boundary_rar_volumes(&pass2_dir, &["b_zero", "b_one", "b_two"], true, true);
    let _ = std::fs::remove_file(&obf_b[0]);
    let _ = std::fs::remove_file(&obf_b[1]);
    let mixed = vec![obf_a[0].clone(), obf_a[1].clone(), obf_b[2].clone()];
    let out_p2 = dir.path().join("out_pass2_a");
    match extract_archive_set(&obf_a[0], &mixed, &out_p2, false, &[]).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.source_volumes, obf_a);
            assert_eq!(rep.extracted_files.len(), 2);
            assert_eq!(
                std::fs::read(out_p2.join(&files_a[0].0)).unwrap(),
                files_a[0].1
            );
        }
        other => panic!("complete Set A must not absorb orphan vol 2 from Set B: {other:?}"),
    }

    // 6. RAR4 `-hp` CRC16 false-positive guard against wrong passwords from `password_file`:
    //    Craft a valid RAR4 `-hp` archive with `real_pw`, then deterministically construct a
    //    synthetic salt/archive or search a wrong password? Even faster (<1ms!): build a valid
    //    RAR4 `-hp` archive under `real_pw`, and ALSO test a RAR4 `-hp` volume where `wrong_pw`
    //    decrypts block 1 to an exact 16-bit CRC16 match (`calc_crc == head_crc`, `head_size = 32`)
    //    with implausible `HEAD_FILE` fields (`method = 0x99`, `unp_ver = 5`), verifying
    //    `parse_rar_volume_headers_from_file` & `is_header_unlocked` reject `wrong_pw`!
    let hp_dir = dir.path().join("rar4_hp_crc16");
    std::fs::create_dir_all(&hp_dir).unwrap();
    let wrong_pw = "wrong_from_pwlist";
    let salt = [0x33u8, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA];
    let (wkey, wiv) = rar4_derive_aes128_key_iv(wrong_pw, Some(&salt));

    // Construct a 32-byte block with VALID CRC16 (`calc_crc == head_crc`) and `head_type = 0x74`,
    // `head_size = 32`, `pack_size = 0`, but implausible `unp_ver = 99`, `method = 0x77`, `name_size = 0`!
    let mut fake_pt = vec![0u8; 32];
    fake_pt[2] = 0x74; // RAR4_HEAD_FILE
    fake_pt[3..5].copy_from_slice(&0x8000u16.to_le_bytes());
    fake_pt[5..7].copy_from_slice(&32u16.to_le_bytes());
    fake_pt[24] = 99; // implausible unp_ver (outside 15..=50)
    fake_pt[25] = 0x77; // implausible method (outside 0x30..=0x35)
    let fake_crc16 = (crc32fast::hash(&fake_pt[2..32]) & 0xFFFF) as u16;
    fake_pt[0..2].copy_from_slice(&fake_crc16.to_le_bytes());
    let colliding_ct = aes_cbc_encrypt(&wkey, &wiv, &fake_pt);
    // Sanity-check that under `wrong_pw`, decrypting `colliding_ct` really produces a 16-bit CRC16 match!
    let check_pt = aes_cbc_decrypt(&wkey, &wiv, &colliding_ct);
    assert_eq!(
        u16::from_le_bytes([check_pt[0], check_pt[1]]),
        (crc32fast::hash(&check_pt[2..32]) & 0xFFFF) as u16
    );

    let mut fake_hp_vol = Vec::new();
    fake_hp_vol.extend_from_slice(RAR4_SIGNATURE);
    let mut mhdr = vec![0u8, 0, 0x73];
    mhdr.extend_from_slice(&0x0080u16.to_le_bytes()); // MHD_PASSWORD
    mhdr.extend_from_slice(&13u16.to_le_bytes());
    mhdr.extend_from_slice(&[0u8; 6]);
    let mcrc = (crc32fast::hash(&mhdr[2..]) & 0xFFFF) as u16;
    mhdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
    fake_hp_vol.extend_from_slice(&mhdr);
    fake_hp_vol.extend_from_slice(&salt);
    fake_hp_vol.extend_from_slice(&colliding_ct);

    let fake_hp_path = hp_dir.join("collision.rar");
    std::fs::write(&fake_hp_path, &fake_hp_vol).unwrap();
    let parsed_mem = parse_any_rar_volume_with_password(&fake_hp_vol, Some(wrong_pw)).unwrap();
    assert!(
        !parsed_mem.header_decrypted_ok && parsed_mem.chunks.is_empty(),
        "CRC16 collision with implausible RAR4 HEAD_FILE fields must be rejected in memory parser"
    );
    let parsed_disk = parse_rar_volume_headers_from_file(&fake_hp_path, Some(wrong_pw)).unwrap();
    assert!(
        !parsed_disk.header_decrypted_ok && parsed_disk.chunks.is_empty(),
        "CRC16 collision with implausible RAR4 HEAD_FILE fields must be rejected in disk parser"
    );
}

#[test]
fn test_encrypted_rar_zip_7z_body_corruption_vs_wrong_password() {
    let dir = tempdir().unwrap();
    let pw = "ConfirmedSecret#42";
    let right_pws = vec![PasswordCandidate {
        source: "manual".into(),
        value: pw.into(),
    }];
    let wrong_pws = vec![PasswordCandidate {
        source: "manual".into(),
        value: "WrongGuess#00".into(),
    }];
    let data_a = gen_incompressible(0xAAAA_1111_BBBB_2222, 4096);
    let data_b = gen_incompressible(0xCCCC_3333_DDDD_4444, 4096);

    // 1. RAR4 `-p` & RAR5 `-p`: Entry 1 intact (confirms password!), Entry 2 corrupted on disk
    for (tag, is_rar5) in [("rar4_p", false), ("rar5_p", true)] {
        let sub = dir.path().join(tag);
        let vnames = vec!["part1.rar".to_string(), "part2.rar".to_string()];
        let vols = if is_rar5 {
            create_rar5_volumes(
                &[("alpha.bin", &data_a), ("beta.bin", &data_b)],
                &sub,
                &vnames,
                false,
                Some(pw),
            )
            .unwrap()
        } else {
            create_rar4_volumes_real(
                &[("alpha.bin", &data_a), ("beta.bin", &data_b)],
                &sub,
                &vnames,
                false,
                Some(pw),
            )
            .unwrap()
        };

        // Locate `beta.bin` second-half slice in `part2.rar` and flip payload bytes
        let info2 = parse_rar_volume_headers_from_file(&vols[1], None).unwrap();
        let beta_chunk = info2
            .chunks
            .iter()
            .find(|c| c.filename == "beta.bin")
            .unwrap();
        let mut v2_bytes = std::fs::read(&vols[1]).unwrap();
        let corrupt_off = beta_chunk.data_offset as usize + 16;
        v2_bytes[corrupt_off] ^= 0xFF;
        std::fs::write(&vols[1], &v2_bytes).unwrap();

        // Wrong password -> WrongPassword
        assert!(matches!(
            extract_archive_set(
                &vols[0],
                &vols,
                &dir.path().join(format!("wp_{tag}")),
                false,
                &wrong_pws
            )
            .unwrap(),
            ExtractOutcome::WrongPassword { encrypted: true }
        ));

        // Right password, keep_broken = false -> Corrupt (NEVER WrongPassword!)
        match extract_archive_set(
            &vols[0],
            &vols,
            &dir.path().join(format!("corrupt_{tag}")),
            false,
            &right_pws,
        )
        .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => panic!("{tag}: expected Corrupt (not WrongPassword!), got {other:?}"),
        }

        // Right password, keep_broken = true -> PartialCorrupt preserving intact `alpha.bin`!
        let out_kb = dir.path().join(format!("kb_{tag}"));
        match extract_archive_set_with_options(
            &vols[0],
            &vols,
            &out_kb,
            ExtractOptions {
                flat: false,
                keep_broken: true,
            },
            &right_pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::PartialCorrupt { report, .. } => {
                assert_eq!(std::fs::read(out_kb.join("alpha.bin")).unwrap(), data_a);
                assert!(report.extracted_files.contains(&out_kb.join("alpha.bin")));
            }
            other => panic!("{tag}: expected PartialCorrupt preserving alpha.bin, got {other:?}"),
        }
    }

    // 2. Encrypted ZIP:
    //    (a) Entry 1 intact, Entry 2 body corrupted -> Corrupt / PartialCorrupt (not WrongPassword!)
    let zip_dir = dir.path().join("enc_zip");
    std::fs::create_dir_all(&zip_dir).unwrap();
    let mut enc_zip = build_zip_bytes(&[("alpha.bin", &data_a), ("beta.bin", &data_b)], Some(pw));
    // Locate second local file header (`PK\x03\x04`) and corrupt ciphertext inside `beta.bin`
    let second_lfh = (4..enc_zip.len() - 4)
        .find(|&i| enc_zip[i..i + 4] == *b"PK\x03\x04")
        .expect("second LFH");
    enc_zip[second_lfh + 120] ^= 0xFF;
    let enc_zip_path = zip_dir.join("corrupt_body.zip");
    std::fs::write(&enc_zip_path, &enc_zip).unwrap();

    assert!(matches!(
        extract_archive_set(
            &enc_zip_path,
            std::slice::from_ref(&enc_zip_path),
            &dir.path().join("zip_wp"),
            false,
            &wrong_pws,
        )
        .unwrap(),
        ExtractOutcome::WrongPassword { encrypted: true }
    ));

    match extract_archive_set(
        &enc_zip_path,
        std::slice::from_ref(&enc_zip_path),
        &dir.path().join("zip_corrupt"),
        false,
        &right_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("encrypted ZIP body corruption must return Corrupt, got {other:?}"),
    }

    let zip_kb = dir.path().join("zip_kb");
    match extract_archive_set_with_options(
        &enc_zip_path,
        std::slice::from_ref(&enc_zip_path),
        &zip_kb,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &right_pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, .. } => {
            assert_eq!(std::fs::read(zip_kb.join("alpha.bin")).unwrap(), data_a);
            assert!(report.extracted_files.contains(&zip_kb.join("alpha.bin")));
        }
        other => panic!("encrypted ZIP keep_broken must return PartialCorrupt, got {other:?}"),
    }

    //    (b) Encrypted ZIP with unsupported compression method (method 14 = LZMA) -> Corrupt!
    let mut unsup_zip = build_zip_bytes(&[("only.bin", &data_a)], None);
    // Set encrypted bit (flag 0x0001) and compression method 14 (LZMA) in both LFH and CD!
    unsup_zip[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
    unsup_zip[8..10].copy_from_slice(&14u16.to_le_bytes());
    let cd_pos = (4..unsup_zip.len() - 4)
        .find(|&i| unsup_zip[i..i + 4] == *b"PK\x01\x02")
        .expect("CD header");
    unsup_zip[cd_pos + 8..cd_pos + 10].copy_from_slice(&0x0001u16.to_le_bytes());
    unsup_zip[cd_pos + 10..cd_pos + 12].copy_from_slice(&14u16.to_le_bytes());
    let unsup_path = zip_dir.join("unsupported_lzma.zip");
    std::fs::write(&unsup_path, &unsup_zip).unwrap();
    match extract_archive_set(
        &unsup_path,
        std::slice::from_ref(&unsup_path),
        &dir.path().join("zip_unsup"),
        false,
        &right_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(msg) => {
            assert!(msg.contains("unsupported"), "unexpected msg: {msg}");
        }
        other => panic!("unsupported ZIP codec must return Corrupt, got {other:?}"),
    }

    // 3. Encrypted 7z: Entry 1 (`alpha.bin`) intact, Entry 2 (`beta.bin`) stream corrupted on disk
    let s7_dir = dir.path().join("enc_7z");
    let s7_vols = create_7z_volumes(
        &[("alpha.bin", &data_a), ("beta.bin", &data_b)],
        &s7_dir,
        "twofiles",
        0,
        Some(pw),
        false,
    )
    .unwrap();
    let mut s7_raw = std::fs::read(&s7_vols[0]).unwrap();
    // Stream 0 (`alpha.bin`) occupies ~4112 bytes starting at offset 32; stream 1 (`beta.bin`)
    // occupies ~4112 bytes starting around offset 4144 (before the encoded 7z header).
    s7_raw[32 + 5000] ^= 0xFF;
    std::fs::write(&s7_vols[0], &s7_raw).unwrap();

    assert!(matches!(
        extract_archive_set(
            &s7_vols[0],
            &s7_vols,
            &dir.path().join("s7_wp"),
            false,
            &wrong_pws,
        )
        .unwrap(),
        ExtractOutcome::WrongPassword { encrypted: true }
    ));

    match extract_archive_set(
        &s7_vols[0],
        &s7_vols,
        &dir.path().join("s7_corrupt"),
        false,
        &right_pws,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("encrypted 7z 2nd-entry corruption must return Corrupt, got {other:?}"),
    }

    let s7_kb = dir.path().join("s7_kb");
    match extract_archive_set_with_options(
        &s7_vols[0],
        &s7_vols,
        &s7_kb,
        ExtractOptions {
            flat: false,
            keep_broken: true,
        },
        &right_pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, .. } => {
            assert_eq!(std::fs::read(s7_kb.join("alpha.bin")).unwrap(), data_a);
            assert!(report.extracted_files.contains(&s7_kb.join("alpha.bin")));
        }
        other => panic!("encrypted 7z keep_broken must return PartialCorrupt, got {other:?}"),
    }

    // 4. Premature disk EOF on Entry 1 (`!pw_confirmed`) in RAR (`MultiVolumeChunkReader`) and
    //    encrypted ZIP (`MultiVolumeReader` EOF) must report `Corrupt`, NEVER `WrongPassword`!
    let r4_eof_dir = dir.path().join("rar4_eof");
    let r4_eof_vols = create_rar4_volumes_real(
        &[("alpha.bin", &data_a)],
        &r4_eof_dir,
        &["only.rar".to_string()],
        false,
        Some(pw),
    )
    .unwrap();
    let r4_hdr = parse_rar_volume_headers_from_file(&r4_eof_vols[0], None).unwrap();
    let ch0 = &r4_hdr.chunks[0];
    // Truncate disk file inside packed payload after header was parsed
    let trunc_file = std::fs::OpenOptions::new()
        .write(true)
        .open(&r4_eof_vols[0])
        .unwrap();
    trunc_file.set_len(ch0.data_offset + 32).unwrap();
    drop(trunc_file);
    let spec0 = crate::archive::rar::RarFileStreamSpec {
        is_rar5: false,
        unpacked_size: ch0.unpacked_size,
        unp_unknown: false,
        expected_crc32: ch0.file_crc32,
        has_crc32: ch0.has_crc32,
        expected_blake2sp: None,
        method: ch0.method,
        unp_ver: ch0.unp_ver,
        is_solid: false,
        use_large_dc: false,
        dict_size: ch0.dict_size,
        encrypted: true,
        rar4_salt: ch0.rar4_salt,
        rar5_crypt: None,
        confirmed_rar350_mode: None,
    };
    let slice0 = [crate::archive::rar::RarChunkDiskSlice {
        volume_path: r4_eof_vols[0].clone(),
        data_offset: ch0.data_offset,
        pack_size: ch0.pack_size,
    }];
    let mut dec_state = crate::archive::rar::RarArchiveDecoderState::new();
    let eof_res = crate::archive::rar::decode_rar_file_to_file_with_options(
        &slice0,
        &spec0,
        Some(pw),
        &dir.path().join("rar4_eof_out.bin"),
        &mut dec_state,
        None,
        false,
    );
    assert!(
        matches!(
            eof_res,
            Err(crate::archive::rar::RarDecodeFailure::Corrupt(_))
        ),
        "premature disk EOF on RAR4 encrypted chunk must return Corrupt, got {eof_res:?}"
    );
}
