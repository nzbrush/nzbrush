use super::pipeline::{parse_par2_volume_slice_count, select_recovery_volume_batch};
use super::*;
use nzbrush_core::config::ServerConfig;

mod legacy_resume_and_part_crc;
mod obfuscated_containers;
mod obfuscated_par2;
mod par2_index_and_collisions;
mod rar_rr_and_duplicates;
mod restart_recovery;
mod segment_gating_and_aux;
mod sfv_fallback;
mod sfv_round19_and_crc;
mod unpack_and_passwords;

fn test_deterministic_payload(seed: u64, len: usize) -> Vec<u8> {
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

fn make_7z_test_config(
    data_dir: &Path,
    port: u16,
    pause_on_pwrar: nzbrush_core::config::EncryptedArchivePolicy,
) -> Config {
    let mut cfg = Config::with_base_dir(data_dir);
    cfg.pause_on_pwrar = pause_on_pwrar;
    cfg.default_pp = PostProcessLevel::Delete;
    cfg.servers = vec![ServerConfig {
        name: "sim".into(),
        display_name: "sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg
}

async fn spawn_7z_password_fixture(
    src_dir: &Path,
    stem: &str,
    entries: &[(&str, &[u8])],
    volume_size: usize,
    password: Option<&str>,
    encrypt_header: bool,
    meta_password: Option<&str>,
) -> (Vec<PathBuf>, String, u16, tokio::task::JoinHandle<()>) {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let vols = create_7z_volumes(
        entries,
        src_dir,
        stem,
        volume_size,
        password,
        encrypt_header,
    )
    .unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files_xml = String::new();
    for (idx, p) in vols.iter().enumerate() {
        let raw = std::fs::read(p).unwrap();
        let fname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("{stem}_{idx}@pw7z.test");
        let yenc = encode_yenc(
            &raw,
            fname,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@pw7z.test\" date=\"1700000000\" subject=\"{stem} - &quot;{fname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }
    let head_xml = match meta_password {
        Some(mpw) => format!("  <head>\n    <meta type=\"password\">{mpw}</meta>\n  </head>\n"),
        None => String::new(),
    };
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{head_xml}{files_xml}</nzb>"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let srv_bodies = Arc::clone(&srv_bodies);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);
                let _ = w.write_all(b"200 ready\r\n").await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = br.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    if upper == "QUIT" {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        break;
                    } else if upper.starts_with("GROUP ") {
                        let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                    } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                        let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                        if let Some(raw) = srv_bodies.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 no such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"500 unknown\r\n").await;
                    }
                }
            });
        }
    });

    (vols, nzb_xml, port, srv)
}

fn build_multi_seg_nzb_fixture(
    tag: &str,
    files: &[(&str, &[u8], usize)],
) -> (String, HashMap<String, Vec<u8>>, Vec<Vec<String>>) {
    use nzbrush_core::yenc::encode_yenc;

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut file_mids: Vec<Vec<String>> = Vec::with_capacity(files.len());
    let mut files_xml = String::new();

    for (fidx, &(fname, raw, seg_size)) in files.iter().enumerate() {
        assert!(!raw.is_empty(), "fixture file {fname} must be non-empty");
        let seg_sz = seg_size.max(64);
        let num_segs = raw.len().div_ceil(seg_sz).max(1);
        let file_crc = crc32fast::hash(raw);
        let mut mids = Vec::with_capacity(num_segs);
        let mut segs_xml = String::new();

        for sidx in 0..num_segs {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(raw.len());
            let chunk = &raw[start..end];
            let seg_num = (sidx + 1) as u32;
            let mid = format!("{tag}_f{fidx}_s{seg_num}@obfpar2.test");
            let bracketed = format!("<{mid}>");
            let yenc = encode_yenc(
                chunk,
                fname,
                128,
                Some((
                    seg_num,
                    num_segs as u32,
                    (start + 1) as u64,
                    end as u64,
                    raw.len() as u64,
                    if sidx + 1 == num_segs {
                        Some(file_crc)
                    } else {
                        None
                    },
                )),
            );
            bodies.insert(bracketed.clone(), yenc);
            mids.push(bracketed);
            segs_xml.push_str(&format!(
                "      <segment bytes=\"{}\" number=\"{seg_num}\">{mid}</segment>\n",
                chunk.len()
            ));
        }

        file_mids.push(mids);
        files_xml.push_str(&format!(
            "  <file poster=\"t@obfpar2.test\" date=\"1700000000\" subject=\"{tag} - &quot;{fname}&quot; yEnc (1/{num_segs})\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments>\n{segs_xml}    </segments>\n\
             \x20 </file>\n"
        ));
    }

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );
    (nzb_xml, bodies, file_mids)
}

async fn spawn_obf_par2_mock_nntp(
    bodies: HashMap<String, Vec<u8>>,
) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let requested = Arc::new(Mutex::new(Vec::<String>::new()));
    let srv_req = Arc::clone(&requested);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bmap = Arc::clone(&srv_bodies);
            let req = Arc::clone(&srv_req);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);
                let _ = w.write_all(b"200 ready\r\n").await;
                let _ = w.flush().await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = br.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    if upper == "QUIT" {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        let _ = w.flush().await;
                        break;
                    } else if upper.starts_with("GROUP ") {
                        let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        let _ = w.flush().await;
                    } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                        let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                        req.lock().push(mid.clone());
                        if let Some(raw) = bmap.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 no such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"500 unknown\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });

    (port, requested, handle)
}

fn make_obf_par2_test_config(data_dir: &Path, port: u16, serial: bool) -> Config {
    let mut cfg = Config::with_base_dir(data_dir);
    cfg.default_pp = PostProcessLevel::Delete;
    if serial {
        cfg.articles_per_request = 1;
        cfg.max_inflight_articles = 1;
    }
    cfg.servers = vec![ServerConfig {
        name: "sim".into(),
        display_name: "sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: if serial { 1 } else { 2 },
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg
}

async fn spawn_gated_obf_par2_mock_nntp(
    bodies: HashMap<String, Vec<u8>>,
    gate_mid: String,
    gate_hit: Arc<AtomicBool>,
    gate_open: Arc<AtomicBool>,
) -> (u16, tokio::task::JoinHandle<()>) {
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv_gate_mid = Arc::new(gate_mid);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let bmap = Arc::clone(&srv_bodies);
            let gmid = Arc::clone(&srv_gate_mid);
            let ghit = Arc::clone(&gate_hit);
            let gopen = Arc::clone(&gate_open);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut br = BufReader::new(r);
                let _ = w.write_all(b"200 ready\r\n").await;
                let _ = w.flush().await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = br.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    if upper == "QUIT" {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        let _ = w.flush().await;
                        break;
                    } else if upper.starts_with("GROUP ") {
                        let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        let _ = w.flush().await;
                    } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                        let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                        if mid == *gmid {
                            ghit.store(true, Ordering::Release);
                            while !gopen.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                        if let Some(raw) = bmap.get(&mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                        } else {
                            let _ = w.write_all(b"430 no such article\r\n").await;
                        }
                        let _ = w.flush().await;
                    } else {
                        let _ = w.write_all(b"500 unknown\r\n").await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });

    (port, handle)
}

fn build_ustar_fixture(entries: &[(&str, &[u8])]) -> Vec<u8> {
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

fn assert_colliding_same_bin_outputs(label: &str, final_dir: &Path, c1: &[u8], c2: &[u8]) {
    let mut files = nzbrush_core::sorting::collect_files_recursive(final_dir).unwrap();
    files.sort();
    let rel_names: Vec<String> = files
        .iter()
        .map(|p| {
            p.strip_prefix(final_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        files.len(),
        2,
        "{label}: expected exactly 2 published data files in {}, got {rel_names:?}",
        final_dir.display()
    );
    assert_eq!(
        rel_names,
        vec!["same.1.bin".to_string(), "same.bin".to_string()],
        "{label}: expected disambiguated same.bin + same.1.bin, got {rel_names:?}"
    );
    let b0 = std::fs::read(&files[0]).unwrap();
    let b1 = std::fs::read(&files[1]).unwrap();
    let matches_either_order = (b0.as_slice() == c1 && b1.as_slice() == c2)
        || (b0.as_slice() == c2 && b1.as_slice() == c1);
    assert!(
        matches_either_order,
        "{label}: published files {rel_names:?} must contain both c1 and c2 byte-exact (lens=({}, {}))",
        b0.len(),
        b1.len()
    );
}

fn omit_nzb_segment_mid(nzb_xml: &str, bracketed_mid: &str) -> String {
    let bare_mid = bracketed_mid
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(bracketed_mid);
    let needle = format!(">{bare_mid}</segment>");
    let mut removed = 0usize;
    let out: String = nzb_xml
        .lines()
        .filter(|line| {
            if line.contains(&needle) {
                removed += 1;
                false
            } else {
                true
            }
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(
        removed, 1,
        "expected to omit exactly 1 <segment> for {bare_mid}, removed {removed}"
    );
    out
}
