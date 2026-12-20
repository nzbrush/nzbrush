use super::fs_ops::{
    copy_file_cancellable, move_dir_contents, paths_on_different_filesystems, sanitize_error_paths,
    sanitize_error_paths_with_roots, stage_file_for_publish, stage_file_hardlink_or_copy,
    StagingDirGuard,
};
use super::*;
use nzbrush_core::config::Priority;
use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
use nzbrush_core::state::{HistoryRecord, JobSource, SegmentState};
use std::time::Duration;

mod completeness_dedup;
mod completeness_gate;
mod cross_fs_staging;
mod direct_unpack_reuse;
mod fs_publish;
mod multi_set_direct_unpack;
mod nested_par2_cache;
mod orchestration_regressions;
mod par2_detection;
mod par2_verify_and_unpack;
mod sfv_advanced;
mod sfv_fallback;
mod snapshot_and_async_gc;

pub(super) fn build_test_tar_archive(entries: &[(&str, &[u8])], ustar: bool) -> Vec<u8> {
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
    out.resize(out.len() + 1024, 0);
    out
}

/// Single shared Stored-ZIP archive builder for all postproc and parallel-unpack unit tests.
pub(super) fn build_test_stored_zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let local_off = out.len() as u32;
        let crc = crc32fast::hash(data);
        let nb = name.as_bytes();
        let len = data.len() as u32;

        // Local file header (`PK\x03\x04`)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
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
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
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
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);

    // End of central directory (`PK\x05\x06`)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Standard FIPS 180-4 SHA-256 digest shared across postproc payload integrity tests.
pub(super) fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (st, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *st = st.wrapping_add(add);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Deterministic pseudo-random payload generator (64-bit LCG, 8 bytes/iter).
pub(super) fn deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        s = s
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_007 | 1);
        let bytes = s.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

/// Strip `PAR 2.0\0IFSC\0\0\0\0` packets from raw PAR2 bytes.
pub(super) fn strip_ifsc_packets_from_par2_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut off = 0usize;
    while off + 64 <= raw.len() {
        if &raw[off..off + 8] != b"PAR2\0PKT" {
            break;
        }
        let pkt_len = u64::from_le_bytes(raw[off + 8..off + 16].try_into().unwrap()) as usize;
        if pkt_len < 64 || off + pkt_len > raw.len() {
            break;
        }
        if &raw[off + 48..off + 64] != b"PAR 2.0\0IFSC\0\0\0\0" {
            out.extend_from_slice(&raw[off..off + pkt_len]);
        }
        off += pkt_len;
    }
    out
}

/// Build multi-segment yEnc articles and an NZB XML document for a list of `(filename, path)` entries,
/// optionally omitting message IDs listed in `missing_mids` (`430` simulation).
pub(super) fn build_e2e_nzb_and_yenc_articles(
    tag: &str,
    files: &[(String, PathBuf)],
    max_seg_bytes: usize,
    missing_mids: &HashSet<String>,
) -> (String, HashMap<String, Vec<u8>>) {
    use nzbrush_core::yenc::encode_yenc;

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut nzb = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    for (fidx, (fname, fpath)) in files.iter().enumerate() {
        let data = std::fs::read(fpath).unwrap();
        let total_len = data.len().max(1);
        let seg_size = max_seg_bytes.max(1024);
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(seg_size).collect()
        };
        let total_parts = chunks.len() as u32;
        nzb.push_str(&format!(
            "  <file poster=\"test@nzbrush\" date=\"1700000000\" subject=\"{tag} - &quot;{fname}&quot; yEnc (1/{total_parts})\">\n    <groups><group>alt.binaries.test</group></groups>\n    <segments>\n"
        ));
        let mut offset = 0usize;
        for (pidx, chunk) in chunks.iter().enumerate() {
            let part_no = (pidx + 1) as u32;
            let mid = format!("{tag}-f{fidx}-p{part_no}@postproc-e2e.test");
            let bracket_mid = format!("<{mid}>");
            let begin_1 = (offset + 1) as u64;
            let end_1 = (offset + chunk.len()) as u64;
            let encoded = encode_yenc(
                chunk,
                fname,
                128,
                Some((
                    part_no,
                    total_parts,
                    begin_1,
                    end_1,
                    total_len as u64,
                    Some(crc32fast::hash(chunk)),
                )),
            );
            if !missing_mids.contains(&bracket_mid) && !missing_mids.contains(&mid) {
                bodies.insert(bracket_mid, encoded);
            }
            nzb.push_str(&format!(
                "      <segment bytes=\"{}\" number=\"{part_no}\">{mid}</segment>\n",
                chunk.len().max(1)
            ));
            offset += chunk.len();
        }
        nzb.push_str("    </segments>\n  </file>\n");
    }
    nzb.push_str("</nzb>\n");
    (nzb, bodies)
}

/// Spawn a lightweight local NNTP server serving pre-encoded yEnc article bodies with optional
/// message-id gate (`gated_mid`) for deterministic concurrency tests.
pub(super) async fn spawn_mock_e2e_nntp_server(
    bodies: Arc<HashMap<String, Vec<u8>>>,
    gated_mid: Option<(String, Arc<AtomicBool>)>,
) -> (u16, tokio::task::JoinHandle<()>) {
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let bmap = Arc::clone(&bodies);
            let gate_cfg = gated_mid.clone();
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"200 mock nntp ready\r\n").await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    if cmd.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        break;
                    }
                    if cmd.eq_ignore_ascii_case("CAPABILITIES") {
                        let _ = w
                            .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                            .await;
                        let _ = w.flush().await;
                        continue;
                    }
                    if let Some(rest) = cmd
                        .strip_prefix("GROUP ")
                        .or_else(|| cmd.strip_prefix("group "))
                    {
                        let grp = rest.trim();
                        let _ = w.write_all(format!("211 1 1 1 {grp}\r\n").as_bytes()).await;
                        let _ = w.flush().await;
                        continue;
                    }
                    if let Some(mid_raw) = cmd
                        .strip_prefix("BODY ")
                        .or_else(|| cmd.strip_prefix("body "))
                        .or_else(|| cmd.strip_prefix("ARTICLE "))
                        .or_else(|| cmd.strip_prefix("article "))
                    {
                        let mid = mid_raw.trim();
                        if let Some((ref target_mid, ref gate)) = gate_cfg {
                            if mid == target_mid {
                                let polling = nzbrush_test_support::Poll::within(
                                    std::time::Duration::from_secs(30),
                                );
                                while !gate.load(Ordering::Acquire) {
                                    assert!(!polling.expired(), "condition did not settle");
                                    polling.retry().await;
                                }
                            }
                        }
                        if let Some(raw) = bmap.get(mid) {
                            let is_article = cmd.len() >= 7
                                && cmd.as_bytes()[..7].eq_ignore_ascii_case(b"ARTICLE");
                            let code = if is_article { "220" } else { "222" };
                            let mut resp = format!("{code} 0 {mid}\r\n").into_bytes();
                            if is_article {
                                resp.extend_from_slice(
                                    format!("Message-ID: {mid}\r\n\r\n").as_bytes(),
                                );
                            }
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"430 No such article\r\n").await;
                            let _ = w.flush().await;
                        }
                    } else {
                        let _ = w.write_all(b"500 Unknown command\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });
    (port, handle)
}

/// Poll `eng.list_history` until `nzo_id` finishes.
pub(super) async fn await_e2e_job_history(
    eng: &crate::engine::NzbEngine,
    nzo_id: &str,
    timeout_secs: u64,
) -> HistoryRecord {
    let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(timeout_secs));
    while !deadline.expired() {
        let hist = eng.list_history(false, false, None, None).unwrap();
        if let Some(h) = hist.into_iter().find(|h| h.nzo_id == nzo_id) {
            return h;
        }
        deadline.retry().await;
    }
    let job_state = eng.get_job(nzo_id).ok().flatten();
    panic!("timed out waiting for job {nzo_id} in history; active state: {job_state:?}");
}

pub(super) struct NoopPar2Fetcher;

impl Par2VolumeFetcher for NoopPar2Fetcher {
    async fn fetch_recovery_volumes(
        &self,
        _target_set_id: [u8; 16],
        _needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport> {
        Ok(Par2RecoveryFetchReport::default())
    }
}

/// Flexible test harness wrapping `(Config, Arc<StateStore>, JobRecord, FaultInjector, cancel)`
/// and eliminating 16-argument `run_post_processing(...)` and 35-field `JobRecord` boilerplate.
pub(super) struct PostProcTestHarness {
    pub cfg: Config,
    pub store: Arc<StateStore>,
    pub job: JobRecord,
    pub primary_group: String,
    pub download_time: u64,
    pub download_duration_ms: u64,
    pub bytes_tried: u64,
    pub streaming_par2: Option<Arc<StreamingPar2Verifier>>,
    pub direct_unpack_report: Option<ExtractReport>,
    pub indexer_header_pw: Option<String>,
    pub faults: FaultInjector,
    pub cancel: Arc<AtomicBool>,
}

impl PostProcTestHarness {
    pub fn new(base: &Path, name: &str, nzb_filenames: &[&str]) -> Self {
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
        Self::with_custom_nzb(
            base,
            name,
            PostProcessLevel::Delete,
            NzbMeta::default(),
            files,
        )
    }

    pub fn with_file_segments(
        base: &Path,
        name: &str,
        pp_level: PostProcessLevel,
        file_specs: &[(&str, &[u32])],
    ) -> Self {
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
                        message_id: format!("{name}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        Self::with_custom_nzb(base, name, pp_level, NzbMeta::default(), files)
    }

    pub fn with_custom_nzb(
        base: &Path,
        name: &str,
        pp_level: PostProcessLevel,
        meta: NzbMeta,
        files: Vec<NzbFile>,
    ) -> Self {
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
            nzo_id,
            name: name.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{name}.nzb")),
            },
            category: "Default".to_string(),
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
        let nzb = NzbDocument {
            meta,
            files,
            content_hash: format!("hash_{name}"),
        };
        store.insert_job(&job, &nzb).unwrap();

        Self {
            cfg,
            store,
            job,
            primary_group: "alt.binaries.test".into(),
            download_time: 1,
            download_duration_ms: 10,
            bytes_tried: 1024,
            streaming_par2: None,
            direct_unpack_report: None,
            indexer_header_pw: None,
            faults: FaultInjector::new(),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn work_dir(&self) -> &Path {
        &self.job.work_dir
    }

    pub fn nzo_id(&self) -> &str {
        &self.job.nzo_id
    }

    pub fn no_deobfuscate(&mut self) -> &mut Self {
        self.cfg.deobfuscate_final_filenames = false;
        self
    }

    pub fn set_pp(&mut self, level: PostProcessLevel) -> &mut Self {
        self.job.pp_level = level;
        self.sync_job();
        self
    }

    pub fn sync_job(&self) {
        self.store.update_job(&self.job).unwrap();
    }

    pub fn bytes_tried(&mut self, bytes: u64) -> &mut Self {
        self.bytes_tried = bytes;
        self
    }

    pub fn download_timing(&mut self, download_time: u64, duration_ms: u64) -> &mut Self {
        self.download_time = download_time;
        self.download_duration_ms = duration_ms;
        self
    }

    pub fn streaming_par2(&mut self, v: Arc<StreamingPar2Verifier>) -> &mut Self {
        self.streaming_par2 = Some(v);
        self
    }

    pub fn direct_unpack_report(&mut self, rep: ExtractReport) -> &mut Self {
        self.direct_unpack_report = Some(rep);
        self
    }

    pub fn write_work_file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let p = self.job.work_dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
        p
    }

    pub fn mark_all_completed(&self, nzb_files: &[&str]) {
        mark_all_nzb_files_completed(&self.store, &self.job.nzo_id, &self.job.work_dir, nzb_files);
    }

    pub fn mark_file_completed(&self, fidx: usize, len: u64) {
        self.store
            .mark_segments_verified_batch(&self.job.nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        self.store
            .update_job_file_meta(&self.job.nzo_id, fidx, Some(len), None, true)
            .unwrap();
    }

    pub fn mark_segment_missing(&self, fidx: usize, seg_num: u32) {
        self.store
            .mark_segments_state_batch(
                &self.job.nzo_id,
                fidx,
                &[(seg_num, SegmentState::Missing, 1)],
            )
            .unwrap();
    }

    pub fn mark_verified_segments_completed(
        &self,
        fidx: usize,
        verified: &[(u32, u64, u64, u32)],
        total_len: u64,
    ) {
        self.store
            .mark_segments_verified_batch(&self.job.nzo_id, fidx, verified, total_len)
            .unwrap();
        self.store
            .update_job_file_meta(&self.job.nzo_id, fidx, Some(total_len), None, true)
            .unwrap();
    }

    pub fn mark_partial_file(
        &self,
        fidx: usize,
        verified: &[(u32, u64, u64, u32)],
        missing: &[u32],
        total_len: u64,
    ) {
        if !verified.is_empty() {
            let verified_bytes: u64 = verified.iter().map(|&(_, _, len, _)| len).sum();
            self.store
                .mark_segments_verified_batch(&self.job.nzo_id, fidx, verified, verified_bytes)
                .unwrap();
        }
        for &seg in missing {
            self.mark_segment_missing(fidx, seg);
        }
        self.store
            .update_job_file_meta(&self.job.nzo_id, fidx, Some(total_len), None, false)
            .unwrap();
    }

    pub fn has_stage_action(&self, stage_name: &str, needle: &str) -> bool {
        self.job
            .stage_log
            .iter()
            .any(|s| s.name == stage_name && s.actions.iter().any(|a| a.contains(needle)))
    }

    pub fn assert_stage_action(&self, stage_name: &str, needle: &str, ctx: &str) {
        assert!(
            self.has_stage_action(stage_name, needle),
            "{ctx}: expected '{needle}' in stage '{stage_name}', got {:?}",
            self.job.stage_log
        );
    }

    pub fn seed_direct_unpack(
        &self,
        vols: &[PathBuf],
        sentinel: Option<(&str, &[u8])>,
    ) -> (PathBuf, ExtractReport) {
        use nzbrush_core::archive::DirectUnpacker;

        let unpack_staging = self
            .job
            .work_dir
            .join(format!("_UNPACK_{}", self.job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        for v in vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let rep = du.finish().expect("DirectUnpacker must finish cleanly");
        if let Some((name, bytes)) = sentinel {
            std::fs::write(unpack_staging.join(name), bytes).unwrap();
        }
        (unpack_staging, rep)
    }

    pub async fn run(&mut self) -> Result<PostProcResult> {
        self.run_with_fetcher(&NoopPar2Fetcher).await
    }

    pub async fn run_ok(&mut self) -> PostProcResult {
        self.run().await.unwrap()
    }

    pub async fn run_with_fetcher<F: Par2VolumeFetcher>(
        &mut self,
        fetcher: &F,
    ) -> Result<PostProcResult> {
        run_post_processing(
            &self.cfg,
            &self.store,
            &mut self.job,
            &self.primary_group,
            self.download_time,
            self.download_duration_ms,
            self.bytes_tried,
            self.streaming_par2.clone(),
            self.direct_unpack_report.clone(),
            self.indexer_header_pw.as_deref(),
            fetcher,
            &self.faults,
            Arc::clone(&self.cancel),
        )
        .await
    }

    pub async fn run_with_fetcher_ok<F: Par2VolumeFetcher>(
        &mut self,
        fetcher: &F,
    ) -> PostProcResult {
        self.run_with_fetcher(fetcher).await.unwrap()
    }
}

pub(super) fn mark_all_nzb_files_completed(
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

pub(super) fn assert_no_hidden_nzbrush_staging_dirs(dir: &Path) {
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

pub(super) fn e2e_article_mid(tag: &str, fidx: usize, part_no: u32) -> String {
    format!("<{tag}-f{fidx}-p{part_no}@postproc-e2e.test>")
}

pub(super) fn e2e_sim_server_cfg(
    port: u16,
    connections: usize,
) -> nzbrush_core::config::ServerConfig {
    nzbrush_core::config::ServerConfig {
        name: "sim".into(),
        display_name: "sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }
}

pub(super) async fn run_e2e_direct_unpack_job(
    base_dir: PathBuf,
    bodies: Arc<HashMap<String, Vec<u8>>>,
    connections: usize,
    nzb_filename: &str,
    nzb_xml: &str,
    opts: crate::engine::AddJobOptions,
    configure: impl FnOnce(&mut Config),
) -> (Arc<crate::engine::NzbEngine>, String, HistoryRecord) {
    let (port, srv) = spawn_mock_e2e_nntp_server(bodies, None).await;
    let mut cfg = Config::with_base_dir(base_dir);
    cfg.direct_unpack = true;
    cfg.direct_write = true;
    cfg.deobfuscate_final_filenames = false;
    cfg.servers = vec![e2e_sim_server_cfg(port, connections)];
    configure(&mut cfg);

    let eng = crate::engine::NzbEngine::new(cfg).unwrap();
    let loops = eng.spawn_background_loops();
    let add = eng
        .add_nzb_bytes(nzb_filename, nzb_xml.as_bytes(), opts)
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let hist = await_e2e_job_history(&eng, &nzo_id, 25).await;
    loops.abort_all();
    srv.abort();
    (eng, nzo_id, hist)
}
