use super::*;
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use std::io::Read;

#[test]
fn test_bad_utf8_rejected_in_both_strict_and_tolerant_modes() {
    let with_utf8_decl = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <nzb><file poster=\"p\" date=\"1\" subject=\"bad \xff name\">\
        <groups><group>alt.test</group></groups>\
        <segments><segment bytes=\"100\" number=\"1\">a@b</segment></segments>\
        </file></nzb>";
    assert!(parse_nzb(with_utf8_decl, false).is_err());
    assert!(parse_nzb(with_utf8_decl, true).is_err());

    // No explicit encoding declaration defaults to UTF-8 per XML 1.0
    let without_decl = b"<nzb><file poster=\"p\" date=\"1\" subject=\"bad \xfe\xff name\">\
        <groups><group>alt.test</group></groups>\
        <segments><segment bytes=\"100\" number=\"1\">a@b</segment></segments>\
        </file></nzb>";
    assert!(parse_nzb(without_decl, false).is_err());
    assert!(parse_nzb(without_decl, true).is_err());

    // Explicit ISO-8859-1 declaration is decoded cleanly
    let latin1_decl = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\
        <nzb><file poster=\"p\" date=\"1\" subject='\"caf\xe9.bin\" yEnc (1/1)'>\
        <groups><group>alt.test</group></groups>\
        <segments><segment bytes=\"100\" number=\"1\">a@b</segment></segments>\
        </file></nzb>";
    let ok = parse_nzb(latin1_decl, false).unwrap();
    assert_eq!(ok.document.files.len(), 1);
    assert_eq!(ok.document.files[0].filename, "caf\u{00E9}.bin");
    assert!(!ok.incomplete);
}

#[test]
fn test_seg_without_number_dropped_and_marked_incomplete() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject='"part1.dat" yEnc (1/1)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="500000">no-num@test</segment>
</segments>
  </file>
  <file poster="p" date="1700000000" subject='"part2.dat" yEnc (1/2)'>
<groups><group>alt.test</group></groups>
<segments>
  <segment bytes="500000" number="1">p2-1@test</segment>
  <segment bytes="500000" number="0">zero-num@test</segment>
  <segment bytes="500000" number="2">p2-2@test</segment>
</segments>
  </file>
</nzb>"#;

    for allow in [false, true] {
        let rep = parse_nzb(xml, allow).unwrap();
        assert!(
            rep.incomplete,
            "missing/zero segment number must set incomplete=true"
        );
        assert!(
            !rep.recovered_incomplete,
            "well-formed XML with skipped segment should not set recovered_incomplete"
        );
        assert!(!rep.warnings.is_empty());
        // part1.dat had 0 valid segments and was dropped; part2.dat kept only segments 1 and 2
        assert_eq!(rep.document.files.len(), 1);
        assert_eq!(rep.document.files[0].filename, "part2.dat");
        assert_eq!(rep.document.files[0].segments.len(), 2);
        assert_eq!(rep.document.files[0].segments[0].number, 1);
        assert_eq!(rep.document.files[0].segments[1].number, 2);
    }

    // If every segment lacks a valid number, the NZB has 0 valid files and must error
    let all_missing_num = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><file poster="p" date="1" subject='"only.bin"'>
  <segments><segment bytes="100">m1@test</segment></segments>
</file></nzb>"#;
    assert!(parse_nzb(all_missing_num, false).is_err());
    assert!(parse_nzb(all_missing_num, true).is_err());
}

#[test]
fn test_segment_gap_sets_incomplete() {
    let gap_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><file poster="p" date="1" subject='"gap.bin" yEnc (1/3)'>
  <groups><group>alt.test</group></groups>
  <segments>
<segment bytes="100" number="1">s1@test</segment>
<segment bytes="100" number="3">s3@test</segment>
  </segments>
</file></nzb>"#;
    let rep = parse_nzb(gap_xml, false).unwrap();
    assert!(rep.incomplete);
    assert!(!rep.recovered_incomplete);
}

struct CountingReader<R> {
    inner: R,
    bytes_read: usize,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read += n;
        Ok(n)
    }
}

#[test]
fn test_zero_byte_bzip2_bomb_rejected_immediately() {
    use bzip2::write::BzEncoder;
    use bzip2::Compression;
    use std::io::Write;
    use std::time::Instant;

    // Build a 10 MiB all-zero bzip2 bomb
    let mut enc = BzEncoder::new(Vec::new(), Compression::best());
    let zeros = vec![0u8; 64 * 1024];
    for _ in 0..(10 * 1024 * 1024 / zeros.len()) {
        enc.write_all(&zeros).unwrap();
    }
    let bomb = enc.finish().unwrap();
    assert!(bomb.len() < 4096, "bomb should compress tightly");

    // Verify CountingReader stops before reading 64 KiB
    let mut counting = CountingReader {
        inner: BzDecoder::new(bomb.as_slice()),
        bytes_read: 0,
    };
    let t0 = Instant::now();
    let err = read_bounded_nzb_stream(&mut counting, MAX_NZB_DECOMPRESSED_BYTES).unwrap_err();
    let elapsed = t0.elapsed();
    assert!(
        matches!(err, NzbError::Parse(ref m) if m.contains("NUL")),
        "expected NUL rejection, got {err:?}"
    );
    assert!(
        counting.bytes_read <= 64 * 1024,
        "must abort within 64 KiB, read {} bytes",
        counting.bytes_read
    );
    assert!(
        elapsed.as_millis() < 100,
        "bomb rejection took too long: {elapsed:?}"
    );

    // End-to-end through extract_nzbs_from_container
    let t1 = Instant::now();
    let err2 = extract_nzbs_from_container("bomb.nzb.bz2", &bomb).unwrap_err();
    assert!(matches!(err2, NzbError::Parse(_)));
    assert!(t1.elapsed().as_millis() < 100);
}

#[test]
fn test_non_xml_and_oversized_xml_bombs_rejected() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    // 1) Non-XML repeating spaces exceeding 64 KiB rejected early
    let mut space_enc = GzEncoder::new(Vec::new(), Compression::fast());
    let spaces = vec![b' '; 32 * 1024];
    for _ in 0..8 {
        space_enc.write_all(&spaces).unwrap();
    }
    let space_gz = space_enc.finish().unwrap();
    let mut counting = CountingReader {
        inner: GzDecoder::new(space_gz.as_slice()),
        bytes_read: 0,
    };
    let err = read_bounded_nzb_stream(&mut counting, MAX_NZB_DECOMPRESSED_BYTES).unwrap_err();
    assert!(
        matches!(err, NzbError::Parse(ref m) if m.contains("XML")),
        "expected non-XML rejection, got {err:?}"
    );
    assert!(counting.bytes_read <= 64 * 1024);

    // 2) Valid-looking repeating XML exceeding custom cap rejected cleanly
    let mut xml_enc = GzEncoder::new(Vec::new(), Compression::fast());
    xml_enc
        .write_all(b"<?xml version=\"1.0\"?><nzb><file poster=\"p\" date=\"1\" subject=\"a.bin\"><segments>")
        .unwrap();
    let seg_chunk = "<segment bytes=\"100\" number=\"1\">seg@test</segment>\n".repeat(1024);
    for _ in 0..10 {
        xml_enc.write_all(seg_chunk.as_bytes()).unwrap();
    }
    xml_enc.write_all(b"</segments></file></nzb>").unwrap();
    let xml_gz = xml_enc.finish().unwrap();

    let cap = 256 * 1024;
    let err = read_bounded_nzb_stream(GzDecoder::new(xml_gz.as_slice()), cap).unwrap_err();
    assert!(
        matches!(err, NzbError::Parse(ref m) if m.contains("exceeds maximum allowed size")),
        "expected size-cap rejection, got {err:?}"
    );

    // 3) Oversized valid-looking XML exceeding MAX_NZB_DECOMPRESSED_BYTES in gzip container
    let mut big_gz_enc = GzEncoder::new(Vec::new(), Compression::fast());
    big_gz_enc
        .write_all(b"<?xml version=\"1.0\"?><nzb>")
        .unwrap();
    let xml_pad = "<segment bytes=\"1\" number=\"1\">a@b</segment>\n".repeat(2048); // ~90 KiB
    let needed = (MAX_NZB_DECOMPRESSED_BYTES / xml_pad.len()) + 2;
    for _ in 0..needed {
        big_gz_enc.write_all(xml_pad.as_bytes()).unwrap();
    }
    let big_gz = big_gz_enc.finish().unwrap();
    let err = extract_nzbs_from_container("huge.nzb.gz", &big_gz).unwrap_err();
    assert!(
        matches!(err, NzbError::Parse(ref m) if m.contains("exceeds maximum allowed size")),
        "expected MAX_NZB_DECOMPRESSED_BYTES rejection, got {err:?}"
    );

    // 4) ZIP bomb with zero-filled .nzb rejected immediately
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("bomb.nzb", opts).unwrap();
        let zeros = vec![0u8; 64 * 1024];
        for _ in 0..16 {
            zw.write_all(&zeros).unwrap();
        }
        zw.finish().unwrap();
    }
    let err = extract_nzbs_from_container("bomb.zip", zip_buf.get_ref()).unwrap_err();
    assert!(matches!(err, NzbError::Parse(ref m) if m.contains("NUL")));
}

#[test]
fn test_legitimate_10mib_nzb_uncompressed_gzip_and_bzip2() {
    use bzip2::write::BzEncoder;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut xml = String::with_capacity(11 * 1024 * 1024);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n");
    xml.push_str("<file poster=\"p\" date=\"1700000000\" subject='\"big.bin\" yEnc (1/140000)'>\n");
    xml.push_str("<groups><group>alt.binaries.test</group></groups>\n<segments>\n");
    let mut seg_num = 1u32;
    while xml.len() < 10 * 1024 * 1024 {
        use std::fmt::Write as _;
        let _ = writeln!(
            xml,
            "<segment bytes=\"750000\" number=\"{seg_num}\">seg{seg_num:07}@example.test</segment>"
        );
        seg_num += 1;
    }
    xml.push_str("</segments>\n</file>\n</nzb>\n");
    let expected_segs = (seg_num - 1) as usize;
    let raw = xml.as_bytes();
    assert!(raw.len() >= 10 * 1024 * 1024);

    // Uncompressed
    let rep_raw = parse_nzb(raw, false).unwrap();
    assert_eq!(rep_raw.document.files.len(), 1);
    assert_eq!(rep_raw.document.files[0].segments.len(), expected_segs);

    // Gzipped
    let mut gz_enc = GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz_enc.write_all(raw).unwrap();
    let gz_bytes = gz_enc.finish().unwrap();
    let gz_entries = extract_nzbs_from_container("big.nzb.gz", &gz_bytes).unwrap();
    assert_eq!(gz_entries.len(), 1);
    assert_eq!(gz_entries[0].bytes.len(), raw.len());

    // Bzip2
    let mut bz_enc = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    bz_enc.write_all(raw).unwrap();
    let bz_bytes = bz_enc.finish().unwrap();
    let bz_entries = extract_nzbs_from_container("big.nzb.bz2", &bz_bytes).unwrap();
    assert_eq!(bz_entries.len(), 1);
    assert_eq!(bz_entries[0].bytes.len(), raw.len());
}

#[test]
fn test_strict_par2_volume_parser_plus_range_and_edge_cases() {
    // Standard plus syntax (count)
    assert_eq!(
        parse_par2_volume_spec("proof.vol00+01.par2"),
        Some(Par2VolumeSpec {
            base_stem: "proof".into(),
            start_slice: 0,
            slice_count: 1,
        })
    );
    assert_eq!(
        parse_par2_volume_spec("My-Show.2026.VOL0031+0032.PAR2"),
        Some(Par2VolumeSpec {
            base_stem: "my-show.2026".into(),
            start_slice: 31,
            slice_count: 32,
        })
    );

    // Half-open range syntax (right-exclusive: [start, end), so 31-63 => 32 slices)
    assert_eq!(
        parse_par2_volume_spec("proof.vol31-63.par2"),
        Some(Par2VolumeSpec {
            base_stem: "proof".into(),
            start_slice: 31,
            slice_count: 32,
        })
    );
    assert_eq!(
        parse_par2_volume_spec("proof.VOL0000-0001.PAR2"),
        Some(Par2VolumeSpec {
            base_stem: "proof".into(),
            start_slice: 0,
            slice_count: 1,
        })
    );
    assert_eq!(
        parse_par2_volume_spec("my-release-part-1.vol07-15.Par2"),
        Some(Par2VolumeSpec {
            base_stem: "my-release-part-1".into(),
            start_slice: 7,
            slice_count: 8,
        })
    );

    // Ordinary index .par2 files are classified as PAR2 but NOT recovery volumes
    for idx_name in [
        "proof.par2",
        "My-Show-2026.PAR2",
        "archive.vol1.par2",
        "obfuscated-name.par2",
    ] {
        assert!(is_par2_filename(idx_name), "{idx_name} should be PAR2");
        assert!(
            !is_par2_recovery_filename(idx_name),
            "{idx_name} must NOT be recovery volume"
        );
        assert_eq!(par2_volume_slice_count(idx_name), None);
        assert!(par2_base_stem(idx_name).is_some());
    }

    // Invalid ranges, malformed volume tokens, empty stems, overflow, non-.par2 extensions
    for bad in [
        "proof.vol0+0.par2",
        "proof.vol00+00.par2",
        "proof.vol10-10.par2",
        "proof.vol10-5.par2",
        "proof.vol0031-0030.par2",
        ".vol0+1.par2",
        ".vol0-1.par2",
        "proof.vol+1.par2",
        "proof.vol0+.par2",
        "proof.vol-1.par2",
        "proof.vol0-.par2",
        "proof.vol1+2-3.par2",
        "proof.vol1-2+3.par2",
        "proof.vol1-2-3.par2",
        "proof.vol1+2+3.par2",
        "proof.volabc+1.par2",
        "proof.vol18446744073709551615+1.par2",
        "proof.vol0-999999999999999999999999999999.par2",
        "proof.vol0+1.par2.rar",
        "proof.vol0-1.par2.txt",
        ".par2",
    ] {
        assert!(
            parse_par2_volume_spec(bad).is_none(),
            "expected None for invalid volume name '{bad}'"
        );
        assert!(!is_par2_recovery_filename(bad));
    }

    // Base stem consistency between index, plus volume, and range volume
    assert_eq!(par2_base_stem("Show-Name.PAR2"), Some("show-name".into()));
    assert_eq!(
        par2_base_stem("Show-Name.vol00+04.par2"),
        Some("show-name".into())
    );
    assert_eq!(
        par2_base_stem("Show-Name.VOL0031-0063.PAR2"),
        Some("show-name".into())
    );
    assert_eq!(par2_base_stem("payload.bin"), None);
    assert_eq!(par2_base_stem(".par2"), None);

    // NzbFile helper methods use the exact same parser
    let mk = |name: &str| NzbFile {
        poster: "p".into(),
        date: 0,
        subject: name.into(),
        filename: name.into(),
        groups: vec![],
        segments: vec![],
    };
    assert!(mk("set.par2").is_par2());
    assert!(!mk("set.par2").is_par2_recovery_volume());
    assert!(mk("set.vol31-63.par2").is_par2());
    assert!(mk("set.vol31-63.par2").is_par2_recovery_volume());
    assert!(mk("set.vol31+32.par2").is_par2_recovery_volume());
    assert!(!mk("set.vol31-31.par2").is_par2_recovery_volume());
}

#[test]
fn test_orphan_release_name_and_title_conflict_helpers() {
    assert!(is_internal_job_id("NZBrush_nzo_0123456789abcdefaccc16e2"));
    assert!(!is_internal_job_id("My.Release.2026.1080p"));
    assert!(is_internal_saved_nzb_filename("__nzbrush_job.nzb"));
    assert!(is_internal_saved_nzb_filename("NZBrush_nzo_accc16e2.nzb"));
    assert!(!is_internal_saved_nzb_filename("My.Release.2026.nzb"));

    // Safe vs unsafe titles
    assert_eq!(
        is_trusted_orphan_title("My.Release.2026.1080p"),
        Some("My.Release.2026.1080p".to_string())
    );
    for bad in [
        "",
        "   ",
        ".",
        "..",
        "...",
        "../escape",
        "../../etc/passwd",
        "nested/subdir",
        r"win\path",
        "bad\0null",
        "bad\nline",
        "NZBrush_nzo_accc16e2",
        "__nzbrush_job",
    ] {
        assert!(
            is_trusted_orphan_title(bad).is_none(),
            "expected None for untrusted title '{bad:?}'"
        );
    }

    let mk_file = |subj: &str| NzbFile {
        poster: "p".into(),
        date: 1_700_000_000,
        subject: subj.into(),
        filename: "part.rar".into(),
        groups: vec!["alt.binaries.test".into()],
        segments: vec![NzbSegment {
            number: 1,
            bytes: 1024,
            message_id: "m1@example".into(),
        }],
    };

    // Consistent bracketed release name across 54 files with [01/54] counters
    let many: Vec<NzbFile> = (1..=54)
        .map(|i| {
            mk_file(&format!(
                "[Sample.Release.2026.1080p.WEB-DL] - [{i:02}/54] - \"sample.part{i:02}.rar\" yEnc (1/20)"
            ))
        })
        .collect();
    assert_eq!(
        extract_consistent_subject_release_name(&many),
        Some("Sample.Release.2026.1080p.WEB-DL".to_string())
    );

    // Single file does not qualify as multi-subject consensus
    assert_eq!(extract_consistent_subject_release_name(&many[..1]), None);

    // Conflicting bracketed subjects must return None
    let conflicting = vec![
        mk_file("[Release.Alpha.2026] - [1/2] - \"a.rar\" yEnc (1/1)"),
        mk_file("[Release.Beta.2026] - [2/2] - \"b.rar\" yEnc (1/1)"),
    ];
    assert_eq!(extract_consistent_subject_release_name(&conflicting), None);

    // Shared site tag + conflicting release names must also return None
    let partial_conflict = vec![
        mk_file("[PRiVATE] [Release.Alpha] - [1/2] - \"a.rar\" yEnc (1/1)"),
        mk_file("[PRiVATE] [Release.Beta] - [2/2] - \"b.rar\" yEnc (1/1)"),
    ];
    assert_eq!(
        extract_consistent_subject_release_name(&partial_conflict),
        None
    );

    // Path traversal inside bracketed subjects must be rejected
    let traversal = vec![
        mk_file("[../../escape] - [1/2] - \"a.rar\" yEnc (1/1)"),
        mk_file("[../../escape] - [2/2] - \"b.rar\" yEnc (1/1)"),
    ];
    assert_eq!(extract_consistent_subject_release_name(&traversal), None);

    // Conflicting <meta type="title"> tags set title_conflict=true
    let conflict_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
<meta type="title">Release.One</meta>
<meta type="title">Release.Two</meta>
  </head>
  <file poster="p" date="1700000000" subject="&quot;a.bin&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments><segment bytes="10" number="1">m1@test</segment></segments>
  </file>
</nzb>"#;
    let parsed = parse_nzb(conflict_xml, true).unwrap();
    assert!(parsed.document.meta.title_conflict);
}

#[test]
fn test_sanitize_filename_preserves_valid_255_and_disambiguates_overlong() {
    // Valid 236..239-byte multi-volume filenames (<= 255 bytes) MUST be preserved verbatim
    let prefix212 = "Z".repeat(212);
    let rar1 = format!("Long.Release.{prefix212}.part01.rar");
    let rar2 = format!("Long.Release.{prefix212}.part02.rar");
    let par1 = format!("Long.Release.{prefix212}.vol00+01.par2");
    assert!(rar1.len() > 220 && rar1.len() <= 255);
    assert_eq!(sanitize_filename(&rar1), rar1);
    assert_eq!(sanitize_filename(&rar2), rar2);
    assert_eq!(sanitize_filename(&par1), par1);

    // Overlong (> 255-byte) sibling filenames MUST stay <= 255 bytes, preserve compound
    // suffixes, and remain distinct via their deterministic hash tag
    let prefix230 = "Y".repeat(230);
    let cd1 = format!("Very.Long.Release.Name.{prefix230}.CD1.mkv");
    let cd2 = format!("Very.Long.Release.Name.{prefix230}.CD2.mkv");
    let par_long = format!("Very.Long.Release.Name.{prefix230}.vol01-05.par2");
    assert!(cd1.len() > 255);
    let s_cd1 = sanitize_filename(&cd1);
    let s_cd2 = sanitize_filename(&cd2);
    let s_par = sanitize_filename(&par_long);
    assert!(s_cd1.len() <= 255);
    assert!(s_cd2.len() <= 255);
    assert!(s_par.len() <= 255);
    assert!(s_cd1.ends_with(".CD1.mkv"), "got {s_cd1}");
    assert!(s_cd2.ends_with(".CD2.mkv"), "got {s_cd2}");
    assert!(s_par.ends_with(".vol01-05.par2"), "got {s_par}");
    assert_ne!(s_cd1, s_cd2);

    // Overlong multi-byte UTF-8 filename truncates cleanly without panicking
    let utf8_long = format!("{}.part01.rar", "中".repeat(100));
    let s_utf8 = sanitize_filename(&utf8_long);
    assert!(s_utf8.len() <= 255);
    assert!(s_utf8.ends_with(".part01.rar"));

    // Directory name sanitizer caps <= 220 bytes along UTF-8 boundaries
    let dir_long = format!("Dir.{}", "汉".repeat(100));
    let s_dir = sanitize_dir_name(&dir_long);
    assert!(s_dir.len() <= 220);
    assert!(!s_dir.is_empty());
}

#[test]
fn test_multiple_meta_categories_preserve_order_and_roundtrip() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
<meta type="category">Unmapped &gt; Misc</meta>
<meta type="category">   </meta>
<meta type="category">MOVIE &gt; HD</meta>
  </head>
  <file poster="a@b.com" date="1700000000" subject='test "a.bin" yEnc (1/1)'>
<groups><group>alt.binaries.test</group></groups>
<segments><segment bytes="100" number="1">m1@test</segment></segments>
  </file>
</nzb>"#;
    let parsed = parse_nzb(xml, false).unwrap();
    assert_eq!(
        parsed.document.meta.category.as_deref(),
        Some("Unmapped > Misc")
    );
    assert_eq!(
        parsed.document.meta.all_categories(),
        vec!["Unmapped > Misc", "MOVIE > HD"]
    );

    let rt = parse_nzb(parsed.document.to_xml().as_bytes(), false).unwrap();
    assert_eq!(
        rt.document.meta.all_categories(),
        vec!["Unmapped > Misc", "MOVIE > HD"]
    );
}

#[test]
fn test_strip_ascii_suffix_ignore_case_utf8_safe() {
    use super::container::strip_ascii_suffix_ignore_case;

    assert_eq!(
        strip_ascii_suffix_ignore_case("release.nzb.gz", ".gz"),
        Some("release.nzb")
    );
    assert_eq!(
        strip_ascii_suffix_ignore_case("release.NZB.GZ", ".gz"),
        Some("release.NZB")
    );
    assert_eq!(
        strip_ascii_suffix_ignore_case("release.nzb.GZIP", ".gzip"),
        Some("release.nzb")
    );
    assert_eq!(
        strip_ascii_suffix_ignore_case("测试.gz", ".gz"),
        Some("测试")
    );
    assert_eq!(
        strip_ascii_suffix_ignore_case("测试.GZIP", ".gzip"),
        Some("测试")
    );
    assert_eq!(strip_ascii_suffix_ignore_case("测试", ".gz"), None);
    assert_eq!(strip_ascii_suffix_ignore_case("中", ".gzip"), None);
    assert_eq!(strip_ascii_suffix_ignore_case(".gz", ".gz"), Some(""));
}

#[test]
fn test_looks_like_plain_nzb_xml_detection() {
    use super::container::looks_like_plain_nzb_xml;

    assert!(looks_like_plain_nzb_xml(
        b"<?xml version=\"1.0\"?><nzb></nzb>"
    ));
    assert!(looks_like_plain_nzb_xml(
        b"\xEF\xBB\xBF \t\r\n<?XML version=\"1.0\"?><nzb/>"
    ));
    assert!(looks_like_plain_nzb_xml(b"\n  <NZB xmlns=\"x\">"));
    assert!(looks_like_plain_nzb_xml(
        b"<!DOCTYPE nzb PUBLIC \"-//newzBin//DTD NZB 1.1//EN\" \"http://www.newzbin.com/DTD/nzb/nzb-1.1.dtd\"><nzb/>"
    ));

    assert!(!looks_like_plain_nzb_xml(b""));
    assert!(!looks_like_plain_nzb_xml(b"   \r\n\t "));
    assert!(!looks_like_plain_nzb_xml(b"not valid gzip garbage"));
    assert!(!looks_like_plain_nzb_xml(b"<html><body>404</body></html>"));
    assert!(!looks_like_plain_nzb_xml(b"<?xml\0<nzb/>"));
    assert!(!looks_like_plain_nzb_xml(&[0x1F, 0x8B, 0x08, 0x00]));
    assert!(!looks_like_plain_nzb_xml(b"BZh91AY&SY"));
    assert!(!looks_like_plain_nzb_xml(b"<!-- <nzb/> --> <html/>"));
    assert!(!looks_like_plain_nzb_xml(b"<!-- unfinished <nzb/>"));
    assert!(!looks_like_plain_nzb_xml(b"<?index unfinished <nzb/>"));
    let long_comment = format!("<!--{}--><nzb/>", "x".repeat(64 * 1024));
    assert!(!looks_like_plain_nzb_xml(long_comment.as_bytes()));
}

#[test]
fn test_plain_nzb_xml_with_compressed_extension_not_double_decompressed() {
    let base_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject='"sample.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="1234" number="1">seg1@test</segment></segments>
  </file>
</nzb>"#;

    let mut bom_ws_xml = Vec::from(b"\xEF\xBB\xBF\r\n  ".as_slice());
    bom_ws_xml.extend_from_slice(base_xml);
    let mut commented = b"<!-- generated by indexer -->\n<?index id='1'?>\n<!-- NZB -->\n".to_vec();
    commented.extend_from_slice(&base_xml[base_xml.iter().position(|&b| b == b'\n').unwrap()..]);

    let root_only_xml = br#"  <NZB>
  <file poster="p" date="1700000000" subject='"root.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="100" number="1">r1@test</segment></segments>
  </file>
</NZB>"#;

    let doctype_xml = br#"<!DOCTYPE nzb PUBLIC "-//newzBin//DTD NZB 1.1//EN" "http://www.newzbin.com/DTD/nzb/nzb-1.1.dtd">
<nzb>
  <file poster="p" date="1700000000" subject='"doc.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="100" number="1">d1@test</segment></segments>
  </file>
</nzb>"#;

    let prefixed = br#"<?xml version="1.0"?>
<x:nzb xmlns:x="http://www.newzbin.com/DTD/2003/nzb">
  <x:file poster="p" date="1700000000" subject="test.bin">
    <x:groups><x:group>alt.test</x:group></x:groups>
    <x:segments><x:segment bytes="100" number="1">p@test</x:segment></x:segments>
  </x:file>
</x:nzb>"#;
    let cases: &[(&str, &[u8], &str)] = &[
        ("release.nzb.gz", base_xml, "release.nzb"),
        ("release.nzb.gzip", base_xml, "release.nzb"),
        ("release.NZB.GZ", &bom_ws_xml, "release.NZB"),
        ("测试.gz", root_only_xml, "测试"),
        (".gz", doctype_xml, "archive.nzb"),
        ("release.nzb.bz2", base_xml, "release.nzb"),
        ("prefixed.nzb.gz", prefixed, "prefixed.nzb"),
        ("prefixed.nzb.bz2", prefixed, "prefixed.nzb"),
        ("comment.nzb.gz", &commented, "comment.nzb"),
        ("comment.nzb.bz2", &commented, "comment.nzb"),
    ];

    for &(filename, payload, expected_name) in cases {
        let entries = extract_nzbs_from_container(filename, payload).unwrap();
        assert_eq!(entries.len(), 1, "case {filename}");
        assert_eq!(entries[0].name, expected_name, "case {filename}");
        assert_eq!(entries[0].bytes, payload, "case {filename}");
        let parsed = parse_nzb(&entries[0].bytes, false).unwrap();
        assert_eq!(parsed.document.files.len(), 1, "case {filename}");

        let owned = extract_nzbs_from_container_owned(filename, payload.to_vec()).unwrap();
        assert_eq!(owned.len(), 1, "owned case {filename}");
        assert_eq!(owned[0].name, expected_name, "owned case {filename}");
        assert_eq!(owned[0].bytes, payload, "owned case {filename}");
    }
}

#[test]
fn test_real_gzip_and_corrupt_gzip_containers() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><file poster="p" date="1700000000" subject='"ok.bin" yEnc (1/1)'>
  <groups><group>alt.binaries.test</group></groups>
  <segments><segment bytes="512" number="1">ok1@test</segment></segments>
</file></nzb>"#;

    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(xml).unwrap();
    let gz_bytes = enc.finish().unwrap();

    for (filename, expected_name) in [
        ("release.nzb.gz", "release.nzb"),
        ("release.nzb.gzip", "release.nzb"),
        ("release.NZB.GZIP", "release.NZB"),
        ("测试.gz", "测试"),
        ("download.bin", "download.bin.nzb"),
        (
            "{{movies}}Release{{Secret}}.nzb",
            "{{movies}}Release{{Secret}}.nzb",
        ),
        (
            "{{movies}}Release{{Secret}}",
            "{{movies}}Release{{Secret}}.nzb",
        ),
        ("", "archive.nzb"),
        ("   ", "archive.nzb"),
    ] {
        let entries = extract_nzbs_from_container(filename, &gz_bytes).unwrap();
        assert_eq!(entries.len(), 1, "gzip case {filename}");
        assert_eq!(entries[0].name, expected_name, "gzip case {filename}");
        assert_eq!(entries[0].bytes, xml, "gzip case {filename}");

        let owned = extract_nzbs_from_container_owned(filename, gz_bytes.clone()).unwrap();
        assert_eq!(owned[0].name, expected_name, "owned gzip case {filename}");
        assert_eq!(owned[0].bytes, xml, "owned gzip case {filename}");
    }

    for corrupt_gz_name in ["broken.nzb.gz", "broken.nzb.gzip"] {
        let err =
            extract_nzbs_from_container(corrupt_gz_name, b"corrupt non-xml bytes").unwrap_err();
        assert!(
            matches!(err, NzbError::Archive(ref m) if m.contains("Corrupt gzip container")),
            "expected corrupt gzip error for {corrupt_gz_name}, got {err:?}"
        );
    }

    let bz_err =
        extract_nzbs_from_container("broken.nzb.bz2", b"corrupt non-xml bytes").unwrap_err();
    assert!(
        matches!(bz_err, NzbError::Archive(ref m) if m.contains("Corrupt bzip2 container")),
        "expected corrupt bzip2 error, got {bz_err:?}"
    );
}

#[test]
fn zip_nzb_skips_appledouble_without_hiding_real_dot_prefixed_entries() {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in [
        ("__MACOSX/._one.nzb", b"\0\x05\x16\x07\0\x02\0\0".as_slice()),
        ("one.nzb", b"<nzb/>"),
        ("._two.nzb", b"<nzb></nzb>"),
    ] {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(data).unwrap();
    }
    let bytes = zip.finish().unwrap().into_inner();
    let entries = extract_nzbs_from_container("pack.zip", &bytes).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].bytes, b"<nzb/>");
    assert_eq!(entries[1].bytes, b"<nzb></nzb>");
}

#[test]
fn test_unescaped_ampersand_and_html_entities_in_file_and_meta_attributes() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title &amp; info">Simon & Garfunkel &nbsp; &amp; Friends</meta>
    <meta type="password">p}ass&amp;123 & more</meta>
  </head>
  <file poster="Bob &amp; Alice &lt;bob&alice@example.com&gt;" date="1700000000" subject="[Simon & Garfunkel] &nbsp; &amp; &unknown; &bar&quot;track&#48;&#x31;.rar&quot; yEnc (1/10)">
    <groups><group>alt.binaries.music</group></groups>
    <segments><segment bytes="1024" number="1">m1@test</segment></segments>
  </file>
</nzb>"#;

    for allow in [false, true] {
        let rep = parse_nzb(xml, allow).unwrap();
        assert_eq!(rep.document.files.len(), 1);
        let f = &rep.document.files[0];
        assert_eq!(f.filename, "track01.rar");
        assert!(f.subject.contains("[Simon & Garfunkel]"));
        assert!(f.subject.contains("\"track01.rar\""));
        assert!(f.subject.contains("&unknown;"));
        assert_eq!(f.poster, "Bob & Alice <bob&alice@example.com>");
        assert_eq!(
            rep.document.meta.extra.get("title & info").map(String::as_str),
            Some("Simon & Garfunkel   & Friends")
        );
        assert_eq!(
            rep.document.meta.password.as_deref(),
            Some("p}ass&123 & more")
        );
    }
    assert_eq!(
        extract_nzb_meta_password(std::str::from_utf8(xml).unwrap()).as_deref(),
        Some("p}ass&123 & more")
    );
}

#[test]
fn test_extract_and_strip_braced_password_with_interior_brace() {
    assert_eq!(
        extract_braced_password("Release.Name{{p}ass123}}").as_deref(),
        Some("p}ass123")
    );
    assert_eq!(
        extract_braced_password("Release.Name{{p}ass123}}.nzb").as_deref(),
        Some("p}ass123")
    );
    assert_eq!(
        extract_braced_password("Release.Name{{a}b}c}}").as_deref(),
        Some("a}b}c")
    );
    assert_eq!(
        extract_braced_password("Release.Name{{end}}}").as_deref(),
        Some("end}")
    );
    assert_eq!(
        extract_braced_password("Release.Name{{}}}").as_deref(),
        Some("}")
    );
    assert_eq!(extract_braced_password("Release.Name{{}}"), None);
    assert_eq!(extract_braced_password("Release.Name"), None);
    assert_eq!(
        strip_braced_password("Release.Name{{p}ass123}}"),
        "Release.Name"
    );
    assert_eq!(
        strip_braced_password("{{movies}}Release.Name{{p}ass123}}"),
        "Release.Name"
    );
}

#[test]
fn test_7z_and_rar_containers_skip_appledouble_and_enforce_rar_bounds() {
    use tempfile::tempdir;

    let valid_nzb = br#"<?xml version="1.0"?><nzb><file poster="p" date="1" subject='"ok.rar" yEnc (1/1)'><groups><group>alt.test</group></groups><segments><segment bytes="100" number="1">m1@test</segment></segments></file></nzb>"#;
    let appledouble = b"\0\x05\x16\x07\0\x02\0\0macos resource fork";

    // 1. 7z container skips AppleDouble `._*.nzb` while keeping real dot-prefixed `.nzb`.
    let dir = tempdir().unwrap();
    let src_7z = dir.path().join("src7z");
    std::fs::create_dir_all(src_7z.join("__MACOSX")).unwrap();
    std::fs::write(src_7z.join("__MACOSX/._one.nzb"), appledouble).unwrap();
    std::fs::write(src_7z.join("one.nzb"), valid_nzb).unwrap();
    std::fs::write(src_7z.join("._two.nzb"), valid_nzb).unwrap();
    let sevenz_path = dir.path().join("pack.7z");
    sevenz_rust::compress_to_path(&src_7z, &sevenz_path).unwrap();
    let sevenz_bytes = std::fs::read(&sevenz_path).unwrap();
    let entries_7z = extract_nzbs_from_container("pack.7z", &sevenz_bytes).unwrap();
    assert_eq!(entries_7z.len(), 2);
    assert!(entries_7z.iter().any(|e| e.name == "one.nzb"));
    assert!(entries_7z.iter().any(|e| e.name == "._two.nzb"));

    // 2. RAR5 container skips AppleDouble `._*.nzb` and non-.nzb files.
    let rar_vols = crate::archive::create_rar5_volumes(
        &[
            ("__MACOSX/._one.nzb", appledouble),
            ("readme.nfo", &[0u8; 1024]),
            ("one.nzb", valid_nzb),
            ("._two.nzb", valid_nzb),
        ],
        dir.path(),
        &["pack.rar".to_string()],
        true,
        None,
    )
    .unwrap();
    let rar_bytes = std::fs::read(&rar_vols[0]).unwrap();
    let entries_rar = extract_nzbs_from_container("pack.rar", &rar_bytes).unwrap();
    assert_eq!(entries_rar.len(), 2);
    assert_eq!(entries_rar[0].name, "one.nzb");
    assert_eq!(entries_rar[0].bytes, valid_nzb);
    assert_eq!(entries_rar[1].name, "._two.nzb");

    // 3. RAR container with NUL binary `.nzb` is rejected by `read_bounded_nzb_stream`.
    let bad_rar_vols = crate::archive::create_rar5_volumes(
        &[("bomb.nzb", &[0u8; 4096])],
        dir.path(),
        &["nul_bomb.rar".to_string()],
        true,
        None,
    )
    .unwrap();
    let bad_rar_bytes = std::fs::read(&bad_rar_vols[0]).unwrap();
    let err = extract_nzbs_from_container("nul_bomb.rar", &bad_rar_bytes).unwrap_err();
    assert!(
        matches!(err, NzbError::Parse(ref m) if m.contains("NUL")),
        "expected NUL rejection, got {err:?}"
    );

    // 4. RAR5 container declaring unpacked_size > MAX_NZB_DECOMPRESSED_BYTES on `.nzb` is rejected
    //    before allocating/decompressing, whereas an oversized or encrypted non-`.nzb` sibling in a
    //    non-solid RAR container is skipped cleanly!
    let enc_sibling_vols = crate::archive::create_rar5_volumes(
        &[("secret.bin", b"encrypted payload")],
        dir.path(),
        &["enc_only.rar".to_string()],
        false,
        Some("pw123"),
    )
    .unwrap();
    let enc_only_bytes = std::fs::read(&enc_sibling_vols[0]).unwrap();
    // Combine an encrypted non-.nzb file block from `enc_only_bytes` with a plain `.nzb` block:
    // verify `extract_rar_container` ignores the encrypted non-.nzb entry!
    let plain_nzb_vols = crate::archive::create_rar5_volumes(
        &[("good.nzb", valid_nzb)],
        dir.path(),
        &["plain_good.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let plain_good_bytes = std::fs::read(&plain_nzb_vols[0]).unwrap();
    // Splice RAR5 file block of `good.nzb` right before ENDARC of `enc_only_bytes`.
    // In RAR5, signature is 8 bytes, main header is next block, then file block, then 8-byte ENDARC.
    let endarc_len = 8usize;
    let mut mixed_rar5 = enc_only_bytes[..enc_only_bytes.len() - endarc_len].to_vec();
    // Find file header offset in `plain_good_bytes` (after 8-byte sig + main header).
    let main_vint_off = 8 + 4; // crc32 (4B), then head_size vint (1B for small main hdr)
    let main_hdr_size = plain_good_bytes[main_vint_off] as usize;
    let file_block_start = main_vint_off + 1 + main_hdr_size;
    mixed_rar5.extend_from_slice(&plain_good_bytes[file_block_start..]);
    let mixed_entries = extract_nzbs_from_container("mixed.rar", &mixed_rar5).unwrap();
    assert_eq!(mixed_entries.len(), 1);
    assert_eq!(mixed_entries[0].name, "good.nzb");
    assert_eq!(mixed_entries[0].bytes, valid_nzb);

    // 5. RAR4 oversized `.nzb` header (`LHD_LARGE` with unpacked_size > MAX_NZB_DECOMPRESSED_BYTES)
    //    is rejected immediately before allocating!
    let rar4_vols = crate::archive::create_rar4_volumes(
        &[("huge.nzb", valid_nzb)],
        dir.path(),
        &["huge4.rar".to_string()],
        None,
    )
    .unwrap();
    let mut rar4_bytes = std::fs::read(&rar4_vols[0]).unwrap();
    // RAR4 signature (7B) + Main header (13B) = offset 20 for File header.
    // Patch UNP_SIZE (offset 20 + 11..15) to MAX_NZB_DECOMPRESSED_BYTES + 1024 and recompute header CRC16.
    let fhdr = 20usize;
    assert_eq!(rar4_bytes[fhdr + 2], 0x74);
    let fhdr_size = u16::from_le_bytes([rar4_bytes[fhdr + 5], rar4_bytes[fhdr + 6]]) as usize;
    let fake_unp = (MAX_NZB_DECOMPRESSED_BYTES as u32) + 1024;
    rar4_bytes[fhdr + 11..fhdr + 15].copy_from_slice(&fake_unp.to_le_bytes());
    let new_crc = (crc32fast::hash(&rar4_bytes[fhdr + 2..fhdr + fhdr_size]) & 0xFFFF) as u16;
    rar4_bytes[fhdr..fhdr + 2].copy_from_slice(&new_crc.to_le_bytes());
    let huge_err = extract_nzbs_from_container("huge4.rar", &rar4_bytes).unwrap_err();
    assert!(
        matches!(huge_err, NzbError::Parse(ref m) if m.contains("exceeds maximum allowed size")),
        "expected size-cap rejection on RAR bomb, got {huge_err:?}"
    );
}

#[test]
fn test_strip_container_suffix_trims_leading_and_trailing_whitespace_on_fallbacks() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    assert_eq!(
        container::strip_container_suffix("  {{movies}}Release{{pw}}.nzb  ", &[".gz", ".gzip"]),
        "{{movies}}Release{{pw}}.nzb"
    );
    assert_eq!(
        container::strip_container_suffix("  Release  ", &[".gz", ".gzip"]),
        "Release.nzb"
    );

    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><file poster="p" date="1700000000" subject='"ok.bin" yEnc (1/1)'>
  <groups><group>alt.binaries.test</group></groups>
  <segments><segment bytes="512" number="1">ok1@test</segment></segments>
</file></nzb>"#;

    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(xml).unwrap();
    let gz_bytes = enc.finish().unwrap();

    for (raw_name, expected) in [
        (
            "  {{movies}}Release{{pw}}.nzb  ",
            "{{movies}}Release{{pw}}.nzb",
        ),
        ("  Release  ", "Release.nzb"),
    ] {
        let entries = extract_nzbs_from_container(raw_name, &gz_bytes).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, expected);
        assert_eq!(entries[0].bytes, xml);

        let owned = extract_nzbs_from_container_owned(raw_name, gz_bytes.clone()).unwrap();
        assert_eq!(owned.len(), 1);
        assert_eq!(owned.first().unwrap().name, expected);
        assert_eq!(owned[0].bytes, xml);
    }
}

#[test]
fn test_corrupt_deflate_zip_entry_returns_archive_error_not_io_error() {
    // Construct an in-memory ZIP archive with a single Deflate (method 8) `.nzb` entry
    // declaring uncompressed_size = 64 (>= 32) whose compressed deflate stream bytes are
    // corrupted (`0xFF, 0xFF, ...`, invalid RFC 1951 BTYPE=0b11).
    let entry_name = b"corrupt.nzb";
    let corrupt_payload = [0xFFu8; 16];
    let comp_size = corrupt_payload.len() as u32;
    let uncomp_size = 64u32;
    let crc32 = 0x1234_5678u32;
    let name_len = entry_name.len() as u16;

    let mut zip_bytes = Vec::new();
    // Local file header (PK\x03\x04)
    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    zip_bytes.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip_bytes.extend_from_slice(&8u16.to_le_bytes()); // method 8 = Deflate
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // mod date
    zip_bytes.extend_from_slice(&crc32.to_le_bytes());
    zip_bytes.extend_from_slice(&comp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&uncomp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip_bytes.extend_from_slice(entry_name);
    zip_bytes.extend_from_slice(&corrupt_payload);

    // Central directory header (PK\x01\x02)
    let cd_offset = zip_bytes.len() as u32;
    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    zip_bytes.extend_from_slice(&20u16.to_le_bytes()); // version made by
    zip_bytes.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip_bytes.extend_from_slice(&8u16.to_le_bytes()); // method 8 = Deflate
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // mod date
    zip_bytes.extend_from_slice(&crc32.to_le_bytes());
    zip_bytes.extend_from_slice(&comp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&uncomp_size.to_le_bytes());
    zip_bytes.extend_from_slice(&name_len.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // comment len
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // disk start
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    zip_bytes.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    zip_bytes.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip_bytes.extend_from_slice(entry_name);
    let cd_size = (zip_bytes.len() as u32) - cd_offset;

    // End of central directory record (PK\x05\x06)
    zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // disk num
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    zip_bytes.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    zip_bytes.extend_from_slice(&1u16.to_le_bytes()); // total entries
    zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // comment len

    // Verify ZipArchive parses headers and fails only when reading entry payload bytes.
    let mut za = zip::ZipArchive::new(std::io::Cursor::new(&zip_bytes)).unwrap();
    {
        let entry = za.by_index(0).unwrap();
        assert_eq!(entry.compression(), zip::CompressionMethod::Deflated);
        assert!(entry.size() >= 32);
    }

    let err = extract_nzbs_from_container("corrupt_deflate.zip", &zip_bytes).unwrap_err();
    assert!(
        matches!(err, NzbError::Archive(ref m) if m.contains("ZIP read error on 'corrupt.nzb'")),
        "expected NzbError::Archive (not NzbError::Io), got {err:?}"
    );

    let owned_err = extract_nzbs_from_container_owned("corrupt_deflate.zip", zip_bytes).unwrap_err();
    assert!(
        matches!(owned_err, NzbError::Archive(_)),
        "expected NzbError::Archive from owned variant, got {owned_err:?}"
    );
}
