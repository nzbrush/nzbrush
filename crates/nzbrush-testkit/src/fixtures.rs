use bzip2::write::BzEncoder;
use bzip2::Compression as BzCompression;
use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
use nzbrush_core::yenc::encode_yenc;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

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
