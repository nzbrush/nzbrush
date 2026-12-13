use bzip2::write::BzEncoder;
use bzip2::Compression as BzCompression;
use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
use nzbrush_core::config::ServerConfig;
use nzbrush_core::nzb::{parse_nzb, NzbDocument, NzbFile, NzbMeta, NzbSegment};
use nzbrush_core::rar::{aes_cbc_encrypt, rar4_derive_aes128_key_iv_ex};
use nzbrush_core::yenc::encode_yenc;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const THREE_PART_SHA256: &str =
    "10fc3c51a152e90e5b90319b601d92ccf37290ef53c35ff92507687d8a911a08";
pub const THREE_PART_CRC32: u32 = 0x9f5edd58;
pub const PART1_CRC32: u32 = 0x2e185bd1;
pub const PART2_CRC32: u32 = 0xe4260696;
pub const PART3_CRC32: u32 = 0x3f14bdf8;

/// Deterministic three-part 2048-byte fixture with fixed CRC32 and SHA-256 vectors.
pub struct ThreePartFixture {
    pub payload: Vec<u8>,
    pub nzb_xml: String,
    pub articles: HashMap<String, Vec<u8>>,
}

pub fn build_three_part_fixture() -> ThreePartFixture {
    let mut payload = Vec::with_capacity(2048);
    for _ in 0..8 {
        for b in 0u8..=255u8 {
            payload.push(b);
        }
    }
    assert_eq!(payload.len(), 2048);
    let p1 = &payload[0..700];
    let p2 = &payload[700..1500];
    let p3 = &payload[1500..2048];
    assert_eq!(crc32fast::hash(p1), PART1_CRC32);
    assert_eq!(crc32fast::hash(p2), PART2_CRC32);
    assert_eq!(crc32fast::hash(p3), PART3_CRC32);
    assert_eq!(crc32fast::hash(&payload), THREE_PART_CRC32);
    assert_eq!(hex::encode(Sha256::digest(&payload)), THREE_PART_SHA256);

    let y1 = encode_yenc(p1, "payload.bin", 128, Some((1, 3, 1, 700, 2048, None)));
    let y2 = encode_yenc(p2, "payload.bin", 128, Some((2, 3, 701, 1500, 2048, None)));
    let y3 = encode_yenc(
        p3,
        "payload.bin",
        128,
        Some((3, 3, 1501, 2048, 2048, Some(THREE_PART_CRC32))),
    );

    let mut articles = HashMap::new();
    articles.insert("part1@nzbrush.invalid".to_string(), y1.clone());
    articles.insert("part2@nzbrush.invalid".to_string(), y2.clone());
    articles.insert("part3@nzbrush.invalid".to_string(), y3.clone());

    let doc = NzbDocument {
        meta: NzbMeta {
            title: Some("three-part-v1".into()),
            ..Default::default()
        },
        files: vec![NzbFile {
            poster: "tester@nzbrush.invalid".into(),
            date: 1_700_000_000,
            subject: r#"Test Release "payload.bin" yEnc (1/3)"#.into(),
            filename: "payload.bin".into(),
            groups: vec!["alt.binaries.test".into()],
            segments: vec![
                NzbSegment {
                    number: 1,
                    bytes: y1.len() as u64,
                    message_id: "part1@nzbrush.invalid".into(),
                },
                NzbSegment {
                    number: 2,
                    bytes: y2.len() as u64,
                    message_id: "part2@nzbrush.invalid".into(),
                },
                NzbSegment {
                    number: 3,
                    bytes: y3.len() as u64,
                    message_id: "part3@nzbrush.invalid".into(),
                },
            ],
        }],
        content_hash: String::new(),
    };
    let nzb_xml = doc.to_xml();

    ThreePartFixture {
        payload,
        nzb_xml,
        articles,
    }
}

/// Package arbitrary files `(filename, bytes)` into an NZB XML and yEnc article map.
pub fn build_nzb_for_files(
    title: &str,
    files: &[(&str, &[u8])],
    segment_size: usize,
    meta: NzbMeta,
    group: &str,
    post_date: i64,
) -> (String, HashMap<String, Vec<u8>>) {
    let seg_sz = segment_size.max(64);
    let mut articles = HashMap::new();
    let mut nzb_files = Vec::new();
    let prefix = uuid::Uuid::new_v4().simple().to_string();

    for (fidx, &(fname, data)) in files.iter().enumerate() {
        let total_size = data.len() as u64;
        let file_crc = crc32fast::hash(data);
        let num_segs = data.len().div_ceil(seg_sz).max(1);
        let mut segments = Vec::with_capacity(num_segs);

        for sidx in 0..num_segs {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(data.len());
            let chunk = &data[start..end];
            let seg_num = (sidx + 1) as u32;
            let msg_id = format!("{prefix}-f{fidx}-s{seg_num}@nzbrush.invalid");
            let yenc = if num_segs == 1 {
                encode_yenc(chunk, fname, 128, None)
            } else {
                let final_crc = if sidx + 1 == num_segs {
                    Some(file_crc)
                } else {
                    None
                };
                encode_yenc(
                    chunk,
                    fname,
                    128,
                    Some((
                        seg_num,
                        num_segs as u32,
                        (start + 1) as u64,
                        end as u64,
                        total_size,
                        final_crc,
                    )),
                )
            };
            segments.push(NzbSegment {
                number: seg_num,
                bytes: yenc.len() as u64,
                message_id: msg_id.clone(),
            });
            articles.insert(msg_id, yenc);
        }

        nzb_files.push(NzbFile {
            poster: "tester@nzbrush.invalid".into(),
            date: post_date,
            subject: format!(r#"{title} "{fname}" yEnc (1/{num_segs})"#),
            filename: fname.to_string(),
            groups: vec![group.to_string()],
            segments,
        });
    }

    let mut m = meta;
    if m.title.is_none() {
        m.title = Some(title.to_string());
    }
    let doc = NzbDocument {
        meta: m,
        files: nzb_files,
        content_hash: String::new(),
    };
    (doc.to_xml(), articles)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), GzCompression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

pub fn bzip2_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = BzEncoder::new(Vec::new(), BzCompression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

pub fn zip_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for &(name, bytes) in entries {
            zw.start_file(name, opts).unwrap();
            zw.write_all(bytes).unwrap();
        }
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

pub fn tar_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for &(name, bytes) in entries {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(bytes.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append_data(&mut hdr, name, bytes).unwrap();
    }
    builder.into_inner().unwrap()
}

pub fn sevenz_from_dir(src_dir: &Path, out_path: &Path) {
    sevenz_rust::compress_to_path(src_dir, out_path).unwrap();
}

pub fn stored_zip_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for &(name, bytes) in entries {
            zw.start_file(name, opts).unwrap();
            zw.write_all(bytes).unwrap();
        }
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

/// Build a default localhost `ServerConfig` (`name = "local"`, `connections = 2`, `priority = 0`).
pub fn local_server_cfg(port: u16) -> ServerConfig {
    named_server_cfg("local", port, 2, 0)
}

/// Build a localhost `ServerConfig` with custom `name`, `connections`, and `priority`.
pub fn named_server_cfg(
    name: &str,
    port: u16,
    connections: usize,
    priority: u8,
) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections,
        priority,
        enabled: true,
        timeout_secs: 10,
        ..ServerConfig::default()
    }
}

/// Fast deterministic byte generator (64-bit xorshift, 8 bytes/iter).
pub fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    if s == 0 {
        s = 0x9E37_79B9_7F4A_7C15;
    }
    let (chunks, tail) = out.as_chunks_mut::<8>();
    for chunk in chunks {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *chunk = s.to_le_bytes();
    }
    if !tail.is_empty() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let rem = s.to_le_bytes();
        tail.copy_from_slice(&rem[..tail.len()]);
    }
    out
}

/// Convenience wrapper over `build_nzb_for_files` with default meta/group/date.
pub fn build_nzb_simple(
    title: &str,
    files: &[(&str, &[u8])],
    segment_size: usize,
) -> (String, HashMap<String, Vec<u8>>) {
    build_nzb_for_files(
        title,
        files,
        segment_size,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    )
}

/// Read on-disk files from `paths` (using each path's basename) and package into NZB XML + yEnc articles.
pub fn build_nzb_from_paths<I, P>(
    title: &str,
    paths: I,
    segment_size: usize,
) -> (String, HashMap<String, Vec<u8>>)
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    build_nzb_from_paths_with_meta(
        title,
        paths,
        segment_size,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    )
}

/// Read on-disk files from `paths` with custom `NzbMeta`, newsgroup, and post date.
pub fn build_nzb_from_paths_with_meta<I, P>(
    title: &str,
    paths: I,
    segment_size: usize,
    meta: NzbMeta,
    group: &str,
    post_date: i64,
) -> (String, HashMap<String, Vec<u8>>)
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let owned: Vec<(String, Vec<u8>)> = paths
        .into_iter()
        .map(|p| {
            let p = p.as_ref();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let bytes = std::fs::read(p).unwrap();
            (name, bytes)
        })
        .collect();
    let refs: Vec<(&str, &[u8])> = owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    build_nzb_for_files(title, &refs, segment_size, meta, group, post_date)
}

/// Return all segment Message-IDs belonging to `filename` inside `nzb_xml`.
pub fn file_segment_message_ids(nzb_xml: &str, filename: &str) -> Vec<String> {
    let parsed = parse_nzb(nzb_xml.as_bytes(), false).unwrap();
    parsed
        .document
        .files
        .into_iter()
        .find(|f| f.filename == filename)
        .map(|f| f.segments.into_iter().map(|s| s.message_id).collect())
        .unwrap_or_default()
}

/// Mutate a single non-escape, non-line-ending payload byte inside a yEnc article so `pcrc32`
/// verification deterministically fails without breaking NNTP framing or yEnc syntax.
pub fn corrupt_yenc_payload_crc(raw: &[u8]) -> Vec<u8> {
    let mut bad = raw.to_vec();
    let hdr_pos = bad
        .windows(6)
        .position(|w| w == b"=ypart")
        .or_else(|| bad.windows(7).position(|w| w == b"=ybegin"))
        .expect("yEnc header must be present");
    let nl = bad[hdr_pos..]
        .iter()
        .position(|&b| b == b'\n')
        .expect("yEnc header newline must be present");
    let body_start = hdr_pos + nl + 1;
    let yend_pos = bad[body_start..]
        .windows(5)
        .position(|w| w == b"=yend")
        .map(|off| body_start + off)
        .expect("=yend trailer must be present");

    let mut mutated = false;
    let mut i = body_start;
    while i < yend_pos {
        let b = bad[i];
        if b == b'=' {
            i += 2;
            continue;
        }
        if b != b'\r' && b != b'\n' && b != b'.' {
            bad[i] = if b == b'A' { b'B' } else { b'A' };
            mutated = true;
            break;
        }
        i += 1;
    }
    assert!(mutated, "must find a safe yEnc payload byte to corrupt");
    bad
}

/// Recursively locate a file named `name` inside `dir`.
pub fn find_published_file(dir: &Path, name: &str) -> Option<PathBuf> {
    if !dir.exists() {
        return None;
    }
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|s| s.to_str()) == Some(name) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_published_file(&p, name) {
                return Some(found);
            }
        }
    }
    None
}

/// Collect all files recursively under `dir`.
pub fn collect_all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            } else if p.is_dir() {
                out.extend(collect_all_files(&p));
            }
        }
    }
    out
}

/// Read `dir.join(preferred)` if it exists, otherwise read the sole `.bin` file in `dir`.
pub fn read_published_file_or_single_bin(dir: &Path, preferred: &str) -> Vec<u8> {
    let direct = dir.join(preferred);
    if direct.exists() {
        return std::fs::read(&direct).unwrap();
    }
    let bins: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read final_dir {}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    assert_eq!(
        bins.len(),
        1,
        "expected exactly one published .bin payload in {}, got {:?}",
        dir.display(),
        bins
    );
    std::fs::read(&bins[0]).unwrap()
}

/// Read `payload.bin` or the sole `.bin` file published in `final_dir`.
pub fn read_published_payload(final_dir: &Path) -> Vec<u8> {
    read_published_file_or_single_bin(final_dir, "payload.bin")
}

/// Resolve a history `storage` path (which may be either a single file or a directory) to `filename`.
pub fn published_file_path(storage: &str, filename: &str) -> PathBuf {
    let p = Path::new(storage);
    if p.is_file() {
        p.to_path_buf()
    } else {
        p.join(filename)
    }
}

/// Build a real RAR4 archive with `-hp` encrypted headers (`MHD_PASSWORD | MHD_ENCRYPTVER`)
/// and encrypted file payloads using `rar4_derive_aes128_key_iv_ex` for a given `rar350_mode`.
pub fn write_rar4_encrypted_header_archive(
    dest: &Path,
    files: &[(&str, &[u8])],
    password: &str,
    rar350_mode: bool,
    encrypt_ver: u8,
) {
    let mut out = Vec::new();
    out.extend_from_slice(b"Rar!\x1a\x07\x00");

    let mut main_hdr = Vec::with_capacity(14);
    main_hdr.extend_from_slice(&[0u8; 2]);
    main_hdr.push(0x73);
    main_hdr.extend_from_slice(&(0x0080u16 | 0x0200u16).to_le_bytes());
    main_hdr.extend_from_slice(&14u16.to_le_bytes());
    main_hdr.extend_from_slice(&[0u8; 6]);
    main_hdr.push(encrypt_ver);
    let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
    main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
    out.extend_from_slice(&main_hdr);

    for (idx, &(fname, raw)) in files.iter().enumerate() {
        let mut file_salt = [0u8; 8];
        for (i, b) in file_salt.iter_mut().enumerate() {
            *b = ((idx * 31 + i * 19 + 7) & 0xFF) as u8;
        }
        let (fkey, fiv) = rar4_derive_aes128_key_iv_ex(password, Some(&file_salt), rar350_mode);
        let enc_data = aes_cbc_encrypt(&fkey, &fiv, raw);

        let nb = fname.as_bytes();
        let head_size = (32 + nb.len() + 8) as u16;
        let flags: u16 = 0x8000 | 0x0004 | 0x0400;
        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0, 0]);
        fhdr.push(0x74);
        fhdr.extend_from_slice(&flags.to_le_bytes());
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(enc_data.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        fhdr.push(3);
        fhdr.extend_from_slice(&crc32fast::hash(raw).to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(29);
        fhdr.push(0x30);
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        fhdr.extend_from_slice(&file_salt);
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

        let mut hdr_salt = [0u8; 8];
        for (i, b) in hdr_salt.iter_mut().enumerate() {
            *b = ((idx * 43 + i * 13 + 3) & 0xFF) as u8;
        }
        let (hkey, hiv) = rar4_derive_aes128_key_iv_ex(password, Some(&hdr_salt), rar350_mode);
        let enc_hdr = aes_cbc_encrypt(&hkey, &hiv, &fhdr);

        out.extend_from_slice(&hdr_salt);
        out.extend_from_slice(&enc_hdr);
        out.extend_from_slice(&enc_data);
    }

    let mut ehdr = vec![0u8, 0, 0x7B, 0, 0, 7, 0];
    let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
    ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
    let end_salt = [0xA1u8, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x17, 0x28];
    let (ekey, eiv) = rar4_derive_aes128_key_iv_ex(password, Some(&end_salt), rar350_mode);
    out.extend_from_slice(&end_salt);
    out.extend_from_slice(&aes_cbc_encrypt(&ekey, &eiv, &ehdr));

    std::fs::write(dest, out).unwrap();
}

#[cfg(unix)]
pub fn write_exec_script(dir: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    let mut perms = std::fs::metadata(&p).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&p, perms).unwrap();
}
