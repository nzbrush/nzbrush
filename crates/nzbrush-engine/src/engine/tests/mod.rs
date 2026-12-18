use super::*;
use nzbrush_core::config::{NotificationChannel, NotificationChannelKind};
use nzbrush_core::yenc::encode_yenc;

mod async_disk_writer;
mod download_admission_lookahead;
mod download_budget_db_and_finalize;
mod file_admission;
mod ingest_categories;
mod lifecycle_streaming;
mod mock_servers;
mod perf_telemetry_and_du_drain;
mod pipeline_concurrency;
mod postproc_fast_lane;
mod queue_retry_transport;
mod retry_supplemental;
mod retry_supplemental_sets;

pub(in crate::engine) use mock_servers::*;
pub(in crate::engine) type BuiltYencNzb = (String, HashMap<String, Vec<u8>>, Vec<Vec<String>>);

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub(in crate::engine) struct NzbFileSpec<'a> {
    filename: &'a str,
    data: &'a [u8],
    seg_size: usize,
    date: Option<i64>,
    custom_subject: Option<String>,
    unframed_single_part: bool,
    last_part_file_crc_override: Option<Option<u32>>,
    drop_articles: Vec<usize>,
    omit_segments: Vec<usize>,
}

impl<'a> NzbFileSpec<'a> {
    pub(in crate::engine) fn new(filename: &'a str, data: &'a [u8], seg_size: usize) -> Self {
        Self {
            filename,
            data,
            seg_size,
            date: None,
            custom_subject: None,
            unframed_single_part: false,
            last_part_file_crc_override: None,
            drop_articles: Vec::new(),
            omit_segments: Vec::new(),
        }
    }

    pub(in crate::engine) fn date(mut self, date: i64) -> Self {
        self.date = Some(date);
        self
    }

    pub(in crate::engine) fn subject(mut self, subject: impl Into<String>) -> Self {
        self.custom_subject = Some(subject.into());
        self
    }

    pub(in crate::engine) fn unframed_single_part(mut self) -> Self {
        self.unframed_single_part = true;
        self
    }

    pub(in crate::engine) fn last_part_file_crc(mut self, file_crc: Option<u32>) -> Self {
        self.last_part_file_crc_override = Some(file_crc);
        self
    }

    pub(in crate::engine) fn drop_articles(mut self, indices: &[usize]) -> Self {
        self.drop_articles.extend_from_slice(indices);
        self
    }

    pub(in crate::engine) fn omit_segments(mut self, indices: &[usize]) -> Self {
        self.omit_segments.extend_from_slice(indices);
        self
    }
}

pub(in crate::engine) struct BuiltNzbFixture {
    xml: String,
    bodies: HashMap<String, Vec<u8>>,
    file_mids: Vec<Vec<String>>,
}

impl BuiltNzbFixture {
    pub(in crate::engine) fn into_parts(self) -> BuiltYencNzb {
        (self.xml, self.bodies, self.file_mids)
    }

    pub(in crate::engine) fn into_xml_and_bodies(self) -> (String, HashMap<String, Vec<u8>>) {
        (self.xml, self.bodies)
    }
}

pub(in crate::engine) struct NzbFixtureBuilder<'a> {
    tag: &'a str,
    poster: &'a str,
    default_date: i64,
    group: &'a str,
    mid_domain: &'a str,
    metas: Vec<(String, String)>,
    files: Vec<NzbFileSpec<'a>>,
}

impl<'a> NzbFixtureBuilder<'a> {
    pub(in crate::engine) fn new(tag: &'a str) -> Self {
        Self {
            tag,
            poster: "t@engine.test",
            default_date: 1_700_000_000,
            group: "alt.binaries.test",
            mid_domain: "engine.test",
            metas: Vec::new(),
            files: Vec::new(),
        }
    }

    pub(in crate::engine) fn meta(
        mut self,
        meta_type: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.metas.push((meta_type.into(), value.into()));
        self
    }

    pub(in crate::engine) fn password(self, pw: impl Into<String>) -> Self {
        self.meta("password", pw)
    }

    pub(in crate::engine) fn file(
        mut self,
        filename: &'a str,
        data: &'a [u8],
        seg_size: usize,
    ) -> Self {
        self.files.push(NzbFileSpec::new(filename, data, seg_size));
        self
    }

    pub(in crate::engine) fn add_file(mut self, spec: NzbFileSpec<'a>) -> Self {
        self.files.push(spec);
        self
    }

    pub(in crate::engine) fn build(self) -> BuiltNzbFixture {
        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut file_mids: Vec<Vec<String>> = Vec::with_capacity(self.files.len());
        let mut head_xml = String::new();
        if !self.metas.is_empty() {
            head_xml.push_str("  <head>\n");
            for (k, v) in &self.metas {
                head_xml.push_str(&format!(
                    "    <meta type=\"{}\">{}</meta>\n",
                    xml_escape(k),
                    xml_escape(v)
                ));
            }
            head_xml.push_str("  </head>\n");
        }

        let mut files_xml = String::new();
        for (fidx, spec) in self.files.iter().enumerate() {
            let chunk_sz = spec.seg_size.max(1);
            let chunks: Vec<&[u8]> = if spec.data.is_empty() {
                vec![&[]]
            } else {
                spec.data.chunks(chunk_sz).collect()
            };
            let total_parts = chunks.len();
            let total_len = spec.data.len() as u64;
            let full_crc = crc32fast::hash(spec.data);
            let mut mids = Vec::with_capacity(total_parts);
            let mut segs_xml = String::new();
            let mut offset = 1u64;

            for (sidx, chunk) in chunks.into_iter().enumerate() {
                let seg_num = (sidx + 1) as u32;
                let plen = chunk.len() as u64;
                let end = offset + plen.saturating_sub(1);
                let mid = format!("{}_f{fidx}_s{seg_num}@{}", self.tag, self.mid_domain);
                let bracketed = format!("<{mid}>");
                let yenc = if spec.unframed_single_part && total_parts == 1 {
                    encode_yenc(chunk, spec.filename, 128, None)
                } else {
                    let last_crc = if sidx + 1 == total_parts {
                        spec.last_part_file_crc_override.unwrap_or(Some(full_crc))
                    } else {
                        None
                    };
                    encode_yenc(
                        chunk,
                        spec.filename,
                        128,
                        Some((
                            seg_num,
                            total_parts as u32,
                            offset,
                            end,
                            total_len,
                            last_crc,
                        )),
                    )
                };
                if !spec.drop_articles.contains(&sidx) {
                    bodies.insert(bracketed.clone(), yenc);
                }
                mids.push(bracketed);
                if !spec.omit_segments.contains(&sidx) {
                    segs_xml.push_str(&format!(
                        "      <segment bytes=\"{plen}\" number=\"{seg_num}\">{mid}</segment>\n"
                    ));
                }
                offset += plen;
            }

            let date = spec.date.unwrap_or(self.default_date);
            let subject_escaped = match &spec.custom_subject {
                Some(subj) => xml_escape(subj),
                None => format!(
                    "{} - &quot;{}&quot; yEnc (1/{total_parts})",
                    xml_escape(self.tag),
                    xml_escape(spec.filename)
                ),
            };
            files_xml.push_str(&format!(
                "  <file poster=\"{}\" date=\"{date}\" subject=\"{subject_escaped}\">\n\
                 \x20   <groups><group>{}</group></groups>\n\
                 \x20   <segments>\n{segs_xml}    </segments>\n\
                 \x20 </file>\n",
                xml_escape(self.poster),
                xml_escape(self.group),
            ));
            file_mids.push(mids);
        }

        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{head_xml}{files_xml}</nzb>"
        );
        BuiltNzbFixture {
            xml,
            bodies,
            file_mids,
        }
    }
}

pub(in crate::engine) fn build_yenc_nzb(tag: &str, files: &[(&str, &[u8], usize)]) -> BuiltYencNzb {
    let mut builder = NzbFixtureBuilder::new(tag);
    for &(fname, raw, seg_size) in files {
        builder = builder.file(fname, raw, seg_size);
    }
    builder.build().into_parts()
}

pub(in crate::engine) fn build_single_yenc_nzb(
    tag: &str,
    filename: &str,
    payload: &[u8],
) -> (String, HashMap<String, Vec<u8>>) {
    NzbFixtureBuilder::new(tag)
        .add_file(NzbFileSpec::new(filename, payload, payload.len().max(1)).unframed_single_part())
        .build()
        .into_xml_and_bodies()
}

pub(in crate::engine) fn build_multipart_file_xml_fragment(
    filename: &str,
    date: i64,
    parts: &[(&str, &[u8])],
    skip_articles: &[usize],
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    let total_size: u64 = parts.iter().map(|(_, p)| p.len() as u64).sum();
    let mut full_data = Vec::with_capacity(total_size as usize);
    for (_, p) in parts {
        full_data.extend_from_slice(p);
    }
    let full_crc = crc32fast::hash(&full_data);
    let total_parts = parts.len() as u32;

    let mut seg_xml = String::new();
    let mut begin = 1u64;
    for (idx, (mid, chunk)) in parts.iter().enumerate() {
        let part_num = (idx + 1) as u32;
        let end = begin + chunk.len() as u64 - 1;
        let file_crc = (part_num == total_parts).then_some(full_crc);
        let yenc = encode_yenc(
            chunk,
            filename,
            128,
            Some((part_num, total_parts, begin, end, total_size, file_crc)),
        );
        seg_xml.push_str(&format!(
            "      <segment bytes=\"{}\" number=\"{part_num}\">{mid}</segment>\n",
            yenc.len()
        ));
        if !skip_articles.contains(&idx) {
            articles.insert(format!("<{mid}>"), yenc);
        }
        begin = end + 1;
    }

    format!(
        "  <file poster=\"t@test\" date=\"{date}\" subject=\"&quot;{filename}&quot; yEnc (1/{total_parts})\">\n\
           <groups><group>alt.binaries.test</group></groups>\n\
           <segments>\n{seg_xml}    </segments>\n\
         </file>\n"
    )
}

pub(in crate::engine) fn build_multipart_file_nzb(
    filename: &str,
    date: i64,
    parts: &[(&str, &[u8])],
    skip_articles: &[usize],
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    let fragment =
        build_multipart_file_xml_fragment(filename, date, parts, skip_articles, articles);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{fragment}</nzb>"
    )
}

pub(in crate::engine) fn make_watch_nzb(title: &str, seg_id: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <head><meta type=\"title\">{title}</meta></head>\n\
           <file poster=\"p@test\" date=\"1700000000\" subject='\"{title}.bin\" yEnc (1/1)'>\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"512\" number=\"1\">{seg_id}@watch.test</segment></segments>\n\
           </file>\n\
         </nzb>"
    )
    .into_bytes()
}

pub(in crate::engine) fn deterministic_payload(seed: u64, len: usize) -> Vec<u8> {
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

pub(in crate::engine) fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip_bytes = Vec::new();
    let mut central_dir = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32fast::hash(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;
        let local_offset = zip_bytes.len() as u32;

        zip_bytes.extend_from_slice(b"PK\x03\x04");
        zip_bytes.extend_from_slice(&20u16.to_le_bytes());
        zip_bytes.extend_from_slice(&[0u8; 8]);
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&size.to_le_bytes());
        zip_bytes.extend_from_slice(&name_len.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(name_bytes);
        zip_bytes.extend_from_slice(data);

        central_dir.extend_from_slice(b"PK\x01\x02");
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&[0u8; 8]);
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&[0u8; 12]);
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = zip_bytes.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    zip_bytes.extend_from_slice(&central_dir);

    zip_bytes.extend_from_slice(b"PK\x05\x06");
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&count.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
    zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    zip_bytes.extend_from_slice(&0u16.to_le_bytes());
    zip_bytes
}

pub(in crate::engine) fn build_stored_zip_single(entry_name: &str, payload: &[u8]) -> Vec<u8> {
    build_stored_zip(&[(entry_name, payload)])
}

pub(in crate::engine) fn build_ustar_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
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
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let csum_oct = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_oct.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

pub(in crate::engine) fn split_chunks(data: &[u8], parts: usize) -> Vec<&[u8]> {
    let base = data.len() / parts;
    let rem = data.len() % parts;
    let mut out = Vec::with_capacity(parts);
    let mut off = 0usize;
    for i in 0..parts {
        let len = base + usize::from(i < rem);
        out.push(&data[off..off + len]);
        off += len;
    }
    out
}

pub(in crate::engine) fn read_published_file(storage: &str, file_name: &str) -> Vec<u8> {
    let p = Path::new(storage);
    let target = if p.is_file() {
        p.to_path_buf()
    } else {
        p.join(file_name)
    };
    std::fs::read(target).unwrap()
}

pub(in crate::engine) fn sorted_active_job_names(engine: &NzbEngine) -> Vec<String> {
    let mut names: Vec<String> = engine
        .store
        .list_active_jobs()
        .unwrap()
        .into_iter()
        .map(|j| j.name)
        .collect();
    names.sort();
    names
}

pub(in crate::engine) fn synth_bytes(len: usize, mul: usize, add: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * mul + add) & 0xFF) as u8).collect()
}

pub(in crate::engine) fn wrap_nzb(password: Option<&str>, body: &str) -> String {
    let head = match password {
        Some(pw) => format!("  <head><meta type=\"password\">{pw}</meta></head>\n"),
        None => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{head}{body}</nzb>"
    )
}

pub(in crate::engine) fn single_file_frag(
    filename: &str,
    date: i64,
    data: &[u8],
    mid: &str,
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    build_multipart_file_xml_fragment(filename, date, &[(mid, data)], &[], articles)
}

pub(in crate::engine) fn chunked_file_frag(
    filename: &str,
    date: i64,
    data: &[u8],
    num_parts: usize,
    mid_stem: &str,
    skip_articles: &[usize],
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    let (prefix, domain) = mid_stem.split_once('@').expect("mid_stem must contain '@'");
    let chunks = split_chunks(data, num_parts);
    let mids: Vec<String> = (1..=num_parts)
        .map(|i| format!("{prefix}-{i}@{domain}"))
        .collect();
    let parts: Vec<(&str, &[u8])> = mids
        .iter()
        .zip(chunks)
        .map(|(m, c)| (m.as_str(), c))
        .collect();
    build_multipart_file_xml_fragment(filename, date, &parts, skip_articles, articles)
}

pub(in crate::engine) type ChunkedFileSpec<'a> = (&'a str, &'a [u8], usize, &'a str, &'a [usize]);

pub(in crate::engine) fn chunked_files_body(
    date: i64,
    specs: &[ChunkedFileSpec<'_>],
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    let mut out = String::new();
    for &(filename, data, num_parts, mid_stem, skip_articles) in specs {
        out.push_str(&chunked_file_frag(
            filename,
            date,
            data,
            num_parts,
            mid_stem,
            skip_articles,
            articles,
        ));
    }
    out
}

pub(in crate::engine) fn chunked_files_nzb(
    password: Option<&str>,
    date: i64,
    specs: &[ChunkedFileSpec<'_>],
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    wrap_nzb(password, &chunked_files_body(date, specs, articles))
}

pub(in crate::engine) fn par2_set_frags(
    par2_paths: &[PathBuf],
    date: i64,
    mid_stem: &str,
    articles: &mut HashMap<String, Vec<u8>>,
) -> (String, Vec<String>) {
    let (prefix, domain) = mid_stem.split_once('@').expect("mid_stem must contain '@'");
    let mut xml = String::new();
    let mut names = Vec::with_capacity(par2_paths.len());
    for (idx, p) in par2_paths.iter().enumerate() {
        let fname = p.file_name().unwrap().to_string_lossy().into_owned();
        let raw = std::fs::read(p).unwrap();
        let suffix = match idx {
            0 => "idx".to_string(),
            1 => "vol".to_string(),
            n => format!("vol{n}"),
        };
        let mid = format!("{prefix}-{suffix}@{domain}");
        xml.push_str(&single_file_frag(&fname, date, &raw, &mid, articles));
        names.push(fname);
    }
    (xml, names)
}

pub(in crate::engine) fn make_rar5_vols(
    dir: &Path,
    inner_name: &str,
    payload: &[u8],
    vol_names: &[&str],
) -> (Vec<PathBuf>, Vec<Vec<u8>>) {
    let names: Vec<String> = vol_names.iter().map(|&s| s.to_string()).collect();
    let paths = nzbrush_core::archive::create_rar5_volumes(
        &[(inner_name, payload)],
        dir,
        &names,
        false,
        None,
    )
    .unwrap();
    let bytes = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    (paths, bytes)
}

pub(in crate::engine) fn make_rar4_vols(
    dir: &Path,
    inner_name: &str,
    payload: &[u8],
    vol_names: &[&str],
    password: Option<&str>,
) -> (Vec<PathBuf>, Vec<Vec<u8>>) {
    let names: Vec<String> = vol_names.iter().map(|&s| s.to_string()).collect();
    let paths = nzbrush_core::archive::create_rar4_volumes_real(
        &[(inner_name, payload)],
        dir,
        &names,
        false,
        password,
    )
    .unwrap();
    let bytes = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    (paths, bytes)
}

pub(in crate::engine) struct SupplementalHarness {
    pub(in crate::engine) srv: MockNntpTestServer,
    pub(in crate::engine) eng: TestEngine,
    pub(in crate::engine) orig_id: String,
    pub(in crate::engine) work_dir: PathBuf,
}

impl SupplementalHarness {
    pub(in crate::engine) async fn run_initial_failure(
        articles: HashMap<String, Vec<u8>>,
        nzb_name: &str,
        orig_xml: &str,
    ) -> Self {
        let srv = MockNntpTestServer::spawn(articles).await;
        let eng = TestEngine::builder()
            .server(&srv, 1)
            .configure(|c| c.fail_hopeless_jobs = false)
            .build();
        let orig_id = eng
            .add_nzb(nzb_name, orig_xml.as_bytes(), AddJobOptions::default())
            .await;
        tokio::time::timeout(Duration::from_secs(10), eng.run_until_idle())
            .await
            .expect("initial failing attempt should finish")
            .unwrap();
        eng.assert_history_failed(&orig_id);
        let work_dir = eng.job(&orig_id).work_dir;
        srv.clear_requested_mids();
        Self {
            srv,
            eng,
            orig_id,
            work_dir,
        }
    }

    pub(in crate::engine) fn begin_retry(&self, sup_xml: &str) -> String {
        self.eng
            .retry_job(&self.orig_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started()
            .expect("retry must start")
            .to_string()
    }

    pub(in crate::engine) async fn finish_retry(&self, new_id: &str) -> HistoryRecord {
        tokio::time::timeout(Duration::from_secs(10), self.eng.run_until_idle())
            .await
            .expect("retried attempt should finish")
            .unwrap();
        self.eng.assert_history_completed(new_id)
    }

    pub(in crate::engine) async fn retry_to_completed(&self, sup_xml: &str) -> HistoryRecord {
        let new_id = self.begin_retry(sup_xml);
        self.finish_retry(&new_id).await
    }
}

pub(in crate::engine) fn read_published_single_file(storage: &str, expected_ext: &str) -> Vec<u8> {
    let storage_path = PathBuf::from(storage);
    let final_path = if storage_path.is_file() {
        assert_eq!(
            storage_path.extension().and_then(|e| e.to_str()),
            Some(expected_ext),
            "unexpected published file at {storage}"
        );
        storage_path
    } else {
        assert!(
            storage_path.is_dir(),
            "expected published file or directory at {storage}"
        );
        let published_entries: Vec<PathBuf> = std::fs::read_dir(&storage_path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(
            published_entries.len(),
            1,
            "expected exactly one published file in {storage}: {published_entries:?}"
        );
        assert_eq!(
            published_entries[0].extension().and_then(|e| e.to_str()),
            Some(expected_ext),
            "unexpected published file in {storage}: {:?}",
            published_entries[0]
        );
        published_entries[0].clone()
    };
    std::fs::read(&final_path).unwrap()
}

pub(in crate::engine) fn read_published_files_map(storage: &str) -> HashMap<String, Vec<u8>> {
    let storage_path = PathBuf::from(storage);
    let mut out = HashMap::new();
    if storage_path.is_file() {
        let name = storage_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        out.insert(name, std::fs::read(&storage_path).unwrap());
        return out;
    }
    assert!(
        storage_path.is_dir(),
        "expected published file or directory at {storage}"
    );
    for entry in std::fs::read_dir(&storage_path).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            out.insert(name, std::fs::read(&p).unwrap());
        }
    }
    out
}

#[cfg(unix)]
pub(in crate::engine) struct RestoreDirModeOnDrop {
    path: PathBuf,
}

#[cfg(unix)]
impl RestoreDirModeOnDrop {
    pub(in crate::engine) fn guard(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub(in crate::engine) fn set_read_only(path: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o555)).unwrap();
        Self {
            path: path.to_path_buf(),
        }
    }
}

#[cfg(unix)]
impl Drop for RestoreDirModeOnDrop {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755));
    }
}

pub(in crate::engine) fn write_executable_script(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[derive(Default)]
struct TracingEventCollector {
    fields: BTreeMap<String, String>,
}

impl tracing::field::Visit for TracingEventCollector {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let rendered = format!("{value:?}");
        let stored = if field.name() == "message" {
            rendered.trim_matches('"').to_string()
        } else {
            rendered
        };
        self.fields.insert(field.name().to_string(), stored);
    }
}

#[derive(Clone)]
pub(in crate::engine) struct CapturingTracingSubscriber {
    next_id: Arc<AtomicU64>,
    events: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

impl CapturingTracingSubscriber {
    pub(in crate::engine) fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(in crate::engine) fn set_default(&self) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(self.clone())
    }

    pub(in crate::engine) fn events(&self) -> Vec<BTreeMap<String, String>> {
        self.events.lock().clone()
    }

    pub(in crate::engine) fn events_matching(
        &self,
        msg_substr: &str,
    ) -> Vec<BTreeMap<String, String>> {
        self.events
            .lock()
            .iter()
            .filter(|e| e.get("message").is_some_and(|m| m.contains(msg_substr)))
            .cloned()
            .collect()
    }
}

impl tracing::Subscriber for CapturingTracingSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut collector = TracingEventCollector::default();
        event.record(&mut collector);
        self.events.lock().push(collector.fields);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

pub(in crate::engine) struct TestEngineBuilder {
    temp_dir: Option<tempfile::TempDir>,
    base_dir: PathBuf,
    config_path: Option<PathBuf>,
    cfg: Config,
}

impl TestEngineBuilder {
    pub(in crate::engine) fn server(
        mut self,
        srv: &MockNntpTestServer,
        connections: usize,
    ) -> Self {
        self.cfg.servers = vec![srv.sim_server("sim", 0, connections)];
        self
    }

    pub(in crate::engine) fn serial_server(mut self, srv: &MockNntpTestServer) -> Self {
        self.cfg.articles_per_request = 1;
        self.cfg.max_inflight_articles = 1;
        self.cfg.servers = vec![srv.sim_server("sim", 0, 1)];
        self
    }

    pub(in crate::engine) fn add_server(mut self, server: ServerConfig) -> Self {
        self.cfg.servers.push(server);
        self
    }

    pub(in crate::engine) fn default_pp(mut self, pp: PostProcessLevel) -> Self {
        self.cfg.default_pp = pp;
        self
    }

    pub(in crate::engine) fn direct_unpack(mut self, enabled: bool) -> Self {
        self.cfg.direct_unpack = enabled;
        self
    }

    pub(in crate::engine) fn direct_write(mut self, enabled: bool) -> Self {
        self.cfg.direct_write = enabled;
        self
    }

    pub(in crate::engine) fn pre_check(mut self, enabled: bool) -> Self {
        self.cfg.pre_check = enabled;
        self
    }

    pub(in crate::engine) fn no_proxy_loopback(mut self) -> Self {
        self.cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        self
    }

    pub(in crate::engine) fn config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    pub(in crate::engine) fn configure<F>(mut self, f: F) -> Self
    where
        F: FnOnce(&mut Config),
    {
        f(&mut self.cfg);
        self
    }

    pub(in crate::engine) fn config_ref(&self) -> &Config {
        &self.cfg
    }

    pub(in crate::engine) fn build(self) -> TestEngine {
        let template_cfg = self.cfg.clone();
        let engine = match &self.config_path {
            Some(path) => NzbEngine::with_config_path(self.cfg, path.clone()).unwrap(),
            None => NzbEngine::new(self.cfg).unwrap(),
        };
        TestEngine {
            temp_dir: self.temp_dir,
            base_dir: self.base_dir,
            template_cfg,
            engine,
        }
    }
}

pub(in crate::engine) struct TestEngine {
    temp_dir: Option<tempfile::TempDir>,
    base_dir: PathBuf,
    template_cfg: Config,
    engine: Arc<NzbEngine>,
}

impl TestEngine {
    pub(in crate::engine) fn builder() -> TestEngineBuilder {
        let temp_dir = tempfile::tempdir().unwrap();
        let base_dir = temp_dir.path().join("data");
        let cfg = Config::with_base_dir(&base_dir);
        TestEngineBuilder {
            temp_dir: Some(temp_dir),
            base_dir,
            config_path: None,
            cfg,
        }
    }

    pub(in crate::engine) fn at(base_dir: impl Into<PathBuf>) -> TestEngineBuilder {
        let base_dir = base_dir.into();
        let cfg = Config::with_base_dir(&base_dir);
        TestEngineBuilder {
            temp_dir: None,
            base_dir,
            config_path: None,
            cfg,
        }
    }

    pub(in crate::engine) fn new_default() -> Self {
        Self::builder().build()
    }

    pub(in crate::engine) fn with_nntp(srv: &MockNntpTestServer) -> Self {
        Self::builder()
            .default_pp(PostProcessLevel::Delete)
            .server(srv, 2)
            .build()
    }

    pub(in crate::engine) fn with_serial_nntp(srv: &MockNntpTestServer) -> Self {
        Self::builder()
            .default_pp(PostProcessLevel::Delete)
            .serial_server(srv)
            .build()
    }

    pub(in crate::engine) fn root_dir(&self) -> &Path {
        self.temp_dir
            .as_ref()
            .map(|t| t.path())
            .unwrap_or(&self.base_dir)
    }

    pub(in crate::engine) fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub(in crate::engine) fn complete_dir(&self) -> &Path {
        &self.template_cfg.complete_dir
    }

    pub(in crate::engine) async fn add_nzb(
        &self,
        filename: &str,
        xml: impl AsRef<[u8]>,
        opts: AddJobOptions,
    ) -> String {
        let out = self
            .engine
            .add_nzb_bytes(filename, xml.as_ref(), opts)
            .await
            .unwrap();
        assert!(
            out.accepted,
            "expected {filename} to be accepted, rejected={:?}",
            out.rejected_reason
        );
        out.nzo_ids[0].clone()
    }

    pub(in crate::engine) async fn add_nzb_simple(
        &self,
        filename: &str,
        xml: impl AsRef<[u8]>,
        name: &str,
        pp: PostProcessLevel,
    ) -> String {
        self.add_nzb(
            filename,
            xml,
            AddJobOptions {
                name: Some(name.into()),
                pp: Some(pp),
                ..Default::default()
            },
        )
        .await
    }

    pub(in crate::engine) async fn add_and_run_idle(
        &self,
        filename: &str,
        xml: impl AsRef<[u8]>,
        opts: AddJobOptions,
    ) -> String {
        let nzo_id = self.add_nzb(filename, xml, opts).await;
        self.engine.run_until_idle().await.unwrap();
        nzo_id
    }

    pub(in crate::engine) async fn add_simple_and_run_idle(
        &self,
        filename: &str,
        xml: impl AsRef<[u8]>,
        name: &str,
        pp: PostProcessLevel,
    ) -> String {
        let nzo_id = self.add_nzb_simple(filename, xml, name, pp).await;
        self.engine.run_until_idle().await.unwrap();
        nzo_id
    }

    pub(in crate::engine) fn job(&self, nzo_id: &str) -> JobRecord {
        self.engine.get_job(nzo_id).unwrap().unwrap()
    }

    pub(in crate::engine) fn history_item(&self, nzo_id: &str) -> HistoryRecord {
        self.engine.store.get_history_item(nzo_id).unwrap().unwrap()
    }

    pub(in crate::engine) fn assert_completed(&self, nzo_id: &str) -> JobRecord {
        let done = self.job(nzo_id);
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "expected job {nzo_id} Completed: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(
            done.fail_message.is_empty(),
            "completed job {nzo_id} must have empty fail_message, got {:?}",
            done.fail_message
        );
        done
    }

    pub(in crate::engine) fn assert_published(&self, nzo_id: &str) -> (JobRecord, PathBuf) {
        let done = self.assert_completed(nzo_id);
        assert!(done.published, "completed job {nzo_id} must be published");
        let final_dir = done
            .final_dir
            .clone()
            .expect("published job must have final_dir");
        (done, final_dir)
    }

    pub(in crate::engine) fn assert_failed(&self, nzo_id: &str) -> JobRecord {
        let failed = self.job(nzo_id);
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "expected job {nzo_id} Failed, got {:?}: stage_log={:?}",
            failed.status,
            failed.stage_log
        );
        failed
    }

    pub(in crate::engine) fn assert_history_completed(&self, nzo_id: &str) -> HistoryRecord {
        let hist = self.history_item(nzo_id);
        assert_eq!(
            hist.status, "Completed",
            "expected history {nzo_id} Completed, got {}: fail_message={:?}, stage_log={:?}",
            hist.status, hist.fail_message, hist.stage_log
        );
        hist
    }

    pub(in crate::engine) fn assert_history_failed(&self, nzo_id: &str) -> HistoryRecord {
        let hist = self.history_item(nzo_id);
        assert_eq!(
            hist.status, "Failed",
            "expected history {nzo_id} Failed, got {}: stage_log={:?}",
            hist.status, hist.stage_log
        );
        hist
    }
}

impl std::ops::Deref for TestEngine {
    type Target = Arc<NzbEngine>;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}
