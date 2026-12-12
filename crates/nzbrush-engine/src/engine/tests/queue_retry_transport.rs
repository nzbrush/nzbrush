use super::*;
use nzbrush_core::config::{
    CategoryConfig, DupAction, RssFeedConfig, RssFilterAction, RssFilterRule,
};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::{PostProcCheckpoint, PostProcCheckpointFile};
use nzbrush_core::yenc::encode_yenc;
use nzbrush_nntp::protocol::dot_stuff_body;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn build_stored_zip(entry_name: &str, data: &[u8]) -> Vec<u8> {
    let name_b = entry_name.as_bytes();
    let crc = crc32fast::hash(data);
    let data_len = data.len() as u32;
    let name_len = name_b.len() as u16;
    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_b);
    out.extend_from_slice(data);
    // Central directory
    let cd_offset = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(name_b);
    let cd_len = (out.len() as u32) - cd_offset;
    // End of central directory
    out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

async fn spawn_mock_nntp_server(
    articles: Arc<HashMap<String, Vec<u8>>>,
) -> (u16, tokio::task::JoinHandle<()>) {
    spawn_mock_nntp_server_with_log(articles, None).await
}

pub(super) async fn spawn_mock_nntp_server_with_log(
    articles: Arc<HashMap<String, Vec<u8>>>,
    fetched_mids: Option<Arc<parking_lot::Mutex<Vec<String>>>>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let articles = Arc::clone(&articles);
            let fetched_mids = fetched_mids.clone();
            tokio::spawn(async move {
                let (rd, mut wr) = stream.into_split();
                if wr.write_all(b"200 Mock NNTP Ready\r\n").await.is_err() {
                    return;
                }
                let mut lines = BufReader::new(rd).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let trimmed = line.trim();
                    let upper = trimmed.to_ascii_uppercase();
                    if upper.starts_with("CAPABILITIES") {
                        let _ = wr
                            .write_all(b"101 Capability list:\r\nVERSION 2\r\n.\r\n")
                            .await;
                    } else if upper.starts_with("MODE READER") {
                        let _ = wr.write_all(b"200 Reader mode\r\n").await;
                    } else if upper.starts_with("GROUP ") {
                        let grp = trimmed[6..].trim();
                        let _ = wr
                            .write_all(format!("211 1 1 1 {grp}\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("STAT ") {
                        let mid = trimmed[5..].trim();
                        if articles.contains_key(mid) {
                            let _ = wr
                                .write_all(format!("223 0 {mid} article exists\r\n").as_bytes())
                                .await;
                        } else {
                            let _ = wr.write_all(b"430 No such article\r\n").await;
                        }
                    } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                        let is_art = upper.starts_with("ARTICLE ");
                        let mid = trimmed[if is_art { 8 } else { 5 }..].trim();
                        if let Some(ref log) = fetched_mids {
                            log.lock().push(mid.to_string());
                        }
                        if let Some(body) = articles.get(mid) {
                            let code = if is_art { 220 } else { 222 };
                            let hdr = if is_art {
                                format!("{code} 0 {mid}\r\nMessage-ID: {mid}\r\n\r\n")
                            } else {
                                format!("{code} 0 {mid}\r\n")
                            };
                            if wr.write_all(hdr.as_bytes()).await.is_err() {
                                break;
                            }
                            let stuffed = dot_stuff_body(body);
                            if wr.write_all(&stuffed).await.is_err() {
                                break;
                            }
                        } else if wr.write_all(b"430 No such article\r\n").await.is_err() {
                            break;
                        }
                    } else if upper.starts_with("QUIT") {
                        let _ = wr.write_all(b"205 Bye\r\n").await;
                        break;
                    } else {
                        let _ = wr.write_all(b"500 Unknown command\r\n").await;
                    }
                }
            });
        }
    });
    (port, handle)
}

pub(super) fn make_sim_server(name: &str, port: u16, priority: u8, connections: usize) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections,
        priority,
        enabled: true,
        timeout_secs: 5,
        ..Default::default()
    }
}

fn yenc_single_part(fname: &str, data: &[u8]) -> Vec<u8> {
    encode_yenc(
        data,
        fname,
        128,
        Some((
            1,
            1,
            1,
            data.len() as u64,
            data.len() as u64,
            Some(crc32fast::hash(data)),
        )),
    )
}

#[tokio::test]
async fn live_increase_max_open_file_handles_does_not_deadlock() {
    let tmp = tempfile::tempdir().unwrap();
    let mut articles = HashMap::new();
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    for idx in 0..10usize {
        let fname = format!("file_{idx:02}.txt");
        let mid = format!("seg_{idx}@handles.test");
        let payload = format!("payload-{idx:02}-content").into_bytes();
        let yenc = yenc_single_part(&fname, &payload);
        xml.push_str(&format!(
            "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            yenc.len()
        ));
        articles.insert(format!("<{mid}>"), yenc);
    }
    xml.push_str("</nzb>");

    let (port, srv_handle) = spawn_mock_nntp_server(Arc::new(articles)).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.max_open_file_handles = 4;
    cfg.servers = vec![make_sim_server("primary", port, 0, 4)];
    let engine = NzbEngine::new(cfg).unwrap();

    // Live-increase `max_open_file_handles` from 4 -> 12 (previously deadlocked waiting for permit #5)
    engine.update_config(|c| {
        c.max_open_file_handles = 12;
    });

    let add = engine
        .add_nzb_bytes("ten_files.nzb", xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = &add.nzo_ids[0];

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("download must not deadlock after live max_open_file_handles increase")
        .unwrap();

    let hist = engine.get_history_item(nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    srv_handle.abort();
}

#[tokio::test]
async fn terminal_transport_error_on_par2_multifile_job_fails_without_fake_pool_retries() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("par2_src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let d1 = src_dir.join("part1.txt");
    let d2 = src_dir.join("part2.txt");
    std::fs::write(&d1, vec![b'A'; 2048]).unwrap();
    std::fs::write(&d2, vec![b'B'; 2048]).unwrap();
    let par2_files = create_par2_set(&[d1, d2], &src_dir, "bundle", 512, &[(0, 2)]).unwrap();

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    for (i, fname) in ["part1.txt", "part2.txt"].iter().enumerate() {
        for seg in 1..=3 {
            xml.push_str(&format!(
                "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc ({seg}/3)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"1024\" number=\"{seg}\">d_{i}_{seg}@transport.test</segment></segments>\n\
                 </file>\n"
            ));
        }
    }
    for (i, pf) in par2_files.iter().enumerate() {
        let pfname = pf.file_name().unwrap().to_str().unwrap();
        xml.push_str(&format!(
            "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{pfname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"2048\" number=\"1\">par_{i}@transport.test</segment></segments>\n\
             </file>\n"
        ));
    }
    xml.push_str("</nzb>");

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.proxy.nntp_over_http_connect = true;
    cfg.proxy.https_proxy = Some("https://127.0.0.1:12345".into());
    cfg.proxy.no_proxy.clear();
    cfg.servers = vec![make_sim_server("local", 119, 0, 1)];

    let engine = NzbEngine::new(cfg).unwrap();
    let add = engine
        .add_nzb_bytes(
            "par2_transport.nzb",
            xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo_id = &add.nzo_ids[0];

    engine.run_until_idle().await.unwrap();

    assert_eq!(
        engine.deferred_job_count(),
        0,
        "terminal transport error must not defer job behind fake 'NNTP pool' retries"
    );
    let job = engine.get_job(nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert!(
        job.fail_message.contains("Unsupported proxy scheme"),
        "expected real transport error, got: {}",
        job.fail_message
    );
    assert!(
        !job.fail_message.contains("NNTP pool"),
        "must not mask behind fake NNTP pool message: {}",
        job.fail_message
    );
}

#[tokio::test]
async fn par2_finalize_io_flush_error_interrupts_without_zero_extending_corrupt_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = vec![0x5Au8; 4096];
    let data_path = src_dir.join("movie.mp4");
    std::fs::write(&data_path, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        &src_dir,
        "movie",
        1024,
        &[(0, 2)],
    )
    .unwrap();

    let mut articles = HashMap::new();
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    let data_yenc = yenc_single_part("movie.mp4", &payload);
    articles.insert("<data_1@iofault.test>".into(), data_yenc.clone());
    xml.push_str(&format!(
        "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;movie.mp4&quot; yEnc (1/1)\">\n\
         <groups><group>alt.binaries.test</group></groups>\n\
         <segments><segment bytes=\"{}\" number=\"1\">data_1@iofault.test</segment></segments>\n\
         </file>\n",
        data_yenc.len()
    ));
    for (idx, p) in par2_paths.iter().enumerate() {
        let raw = std::fs::read(p).unwrap();
        let fname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("par_{idx}@iofault.test");
        let yenc = yenc_single_part(fname, &raw);
        articles.insert(format!("<{mid}>"), yenc.clone());
        xml.push_str(&format!(
            "  <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;{fname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            yenc.len()
        ));
    }
    xml.push_str("</nzb>");

    let (port, srv_handle) = spawn_mock_nntp_server(Arc::new(articles)).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.direct_write = false;
    cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
    let engine = NzbEngine::new(cfg).unwrap();

    // Inject non-DiskFull storage write failure so `flush_all()` fails in `finalize_or_defer_active_file`
    engine
        .faults
        .fail_before_write
        .store(true, Ordering::SeqCst);

    let add = engine
        .add_nzb_bytes("iofault.nzb", xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = &add.nzo_ids[0];
    engine.download_next_job().await.unwrap();

    let paused_job = engine.get_job(nzo_id).unwrap().unwrap();
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job.paused);
    // Unflushed segments must NOT have been committed as Verified in SQLite
    for f in engine.store.get_job_files(nzo_id).unwrap() {
        for seg in engine
            .store
            .get_file_segments(nzo_id, f.file_index)
            .unwrap()
        {
            assert_ne!(
                seg.state,
                SegmentState::Verified,
                "unflushed segment must not be committed Verified on flush I/O failure"
            );
        }
    }

    // Clear fault, resume, and verify intact payload is downloaded and published cleanly
    engine.faults.reset_all();
    engine.resume_job_async(nzo_id).await.unwrap();
    engine.run_until_idle().await.unwrap();

    let hist = engine.get_history_item(nzo_id).unwrap().unwrap();
    assert_eq!(hist.status, "Completed");
    let storage_path = Path::new(&hist.storage);
    let movie_path = if storage_path.is_file() {
        storage_path.to_path_buf()
    } else {
        storage_path.join("movie.mp4")
    };
    let published_bytes = std::fs::read(&movie_path).unwrap();
    assert_eq!(published_bytes, payload);
    srv_handle.abort();
}

#[tokio::test]
async fn par2_fetch_propagates_disk_full_and_counts_distinct_verified_exponents() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = (0..4096usize).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
    let data_path = src_dir.join("data.raw");
    std::fs::write(&data_path, &payload).unwrap();
    // Create PAR2 set with slice_size = 1024 and 3 recovery slices -> index `.par2` + `.vol00+01.par2` + `.vol01+02.par2`
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_path),
        &src_dir,
        "recset",
        1024,
        &[(0, 1), (1, 2)],
    )
    .unwrap();
    let idx_par2 = par2_paths
        .iter()
        .find(|p| {
            !nzbrush_core::par2::is_par2_recovery_filename(p.file_name().unwrap().to_str().unwrap())
        })
        .unwrap();
    let vol_1: &PathBuf = par2_paths
        .iter()
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .contains("vol00+01")
        })
        .unwrap();
    let vol_2: &PathBuf = par2_paths
        .iter()
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .contains("vol01+02")
        })
        .unwrap();

    let mut articles = HashMap::new();
    // Split `data.raw` into 2 segments and omit segment 2 on server so 2 slices need repair!
    let seg1_yenc = encode_yenc(
        &payload[..2048],
        "data.raw",
        128,
        Some((1, 2, 1, 2048, 4096, Some(crc32fast::hash(&payload[..2048])))),
    );
    articles.insert("<data_s1@rec.test>".into(), seg1_yenc.clone());
    // `data_s2@rec.test` is intentionally 430 missing (2048 bytes = 2 slices missing)!

    let idx_bytes = std::fs::read(idx_par2).unwrap();
    let idx_yenc = yenc_single_part("recset.par2", &idx_bytes);
    articles.insert("<idx@rec.test>".into(), idx_yenc.clone());

    let vol1_bytes = std::fs::read(vol_1).unwrap();
    let vol1_yenc = yenc_single_part("recset.vol00+01.par2", &vol1_bytes);
    articles.insert("<vol1@rec.test>".into(), vol1_yenc.clone());
    // Duplicate reposted `.vol00+01` under a second `.vol` name (same exponent 0!) so only 1 distinct
    // exponent exists across `vol1` + `vol1_dup`; `fetch_recovery_volumes` MUST keep going and fetch `vol2`!
    let vol1_dup_yenc = yenc_single_part("recset_dup.vol00+01.par2", &vol1_bytes);
    articles.insert("<vol1_dup@rec.test>".into(), vol1_dup_yenc.clone());

    let vol2_bytes = std::fs::read(vol_2).unwrap();
    let vol2_yenc = yenc_single_part("recset.vol01+02.par2", &vol2_bytes);
    articles.insert("<vol2@rec.test>".into(), vol2_yenc.clone());

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
         <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;data.raw&quot; yEnc (1/2)\">\n\
           <groups><group>alt.binaries.test</group></groups>\n\
           <segments>\n\
             <segment bytes=\"{}\" number=\"1\">data_s1@rec.test</segment>\n\
             <segment bytes=\"2100\" number=\"2\">data_s2@rec.test</segment>\n\
           </segments>\n\
         </file>\n\
         <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;recset.par2&quot; yEnc (1/1)\">\n\
           <groups><group>alt.binaries.test</group></groups>\n\
           <segments><segment bytes=\"{}\" number=\"1\">idx@rec.test</segment></segments>\n\
         </file>\n\
         <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;recset.vol00+01.par2&quot; yEnc (1/1)\">\n\
           <groups><group>alt.binaries.test</group></groups>\n\
           <segments><segment bytes=\"{}\" number=\"1\">vol1@rec.test</segment></segments>\n\
         </file>\n\
         <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;recset_dup.vol00+01.par2&quot; yEnc (1/1)\">\n\
           <groups><group>alt.binaries.test</group></groups>\n\
           <segments><segment bytes=\"{}\" number=\"1\">vol1_dup@rec.test</segment></segments>\n\
         </file>\n\
         <file poster=\"t@test\" date=\"1700000000\" subject=\"&quot;recset.vol01+02.par2&quot; yEnc (1/1)\">\n\
           <groups><group>alt.binaries.test</group></groups>\n\
           <segments><segment bytes=\"{}\" number=\"1\">vol2@rec.test</segment></segments>\n\
         </file>\n\
         </nzb>",
        seg1_yenc.len(),
        idx_yenc.len(),
        vol1_yenc.len(),
        vol1_dup_yenc.len(),
        vol2_yenc.len()
    );

    let (port, srv_handle) = spawn_mock_nntp_server(Arc::new(articles)).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
    let engine = NzbEngine::new(cfg).unwrap();

    let add = engine
        .add_nzb_bytes("recset.nzb", xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = &add.nzo_ids[0];

    // Step 1: Download phase finishes with 1 missing segment and transitions to Verifying
    engine.download_next_job().await.unwrap();
    assert_eq!(
        engine.get_job(nzo_id).unwrap().unwrap().status,
        JobStatus::Verifying
    );

    // Step 2: Inject DiskFull during on-demand PAR2 recovery fetch -> must PAUSE job, NOT fail!
    engine.faults.disk_full_temp.store(true, Ordering::SeqCst);
    engine.postproc_next_job().await.unwrap();
    let paused_pp = engine.get_job(nzo_id).unwrap().unwrap();
    assert_eq!(
        paused_pp.status,
        JobStatus::Paused,
        "DiskFull during PAR2 recovery fetch must pause job, got {:?} ({})",
        paused_pp.status,
        paused_pp.fail_message
    );
    assert!(paused_pp.paused);

    // Step 3: Clear DiskFull, resume, and verify duplicate exponent in `vol1_dup` does NOT fool
    // `fetch_recovery_volumes` into stopping short of 2 distinct slices — `vol2` is fetched and repairs `data.raw`!
    engine.faults.reset_all();
    engine.resume_job_async(nzo_id).await.unwrap();
    engine.run_until_idle().await.unwrap();

    let hist = engine.get_history_item(nzo_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );
    let storage_path = Path::new(&hist.storage);
    let repaired_path = if storage_path.is_file() {
        storage_path.to_path_buf()
    } else {
        storage_path.join("data.raw")
    };
    let repaired = std::fs::read(&repaired_path).unwrap();
    assert_eq!(repaired, payload);
    srv_handle.abort();
}

#[tokio::test]
async fn retry_state_machine_live_edits_placeholder_recovery_and_rss_dup_ignore() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.no_dupes = DupAction::Ignore;
    cfg.categories = vec![
        CategoryConfig::default(),
        CategoryConfig {
            name: "movies".into(),
            priority: Some(Priority::High),
            pp: Some(PostProcessLevel::Repair),
            script: Some("movies_post.sh".into()),
            ..Default::default()
        },
        CategoryConfig {
            name: "holdcat".into(),
            priority: Some(Priority::Paused),
            ..Default::default()
        },
    ];
    let engine = NzbEngine::new(cfg).unwrap();
    engine.pause_global(None).await;

    let sample_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;item.txt&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">seg1@state.test</segment></segments>
  </file>
</nzb>"#;

    let add = engine
        .add_nzb_bytes("item.nzb", sample_xml, AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // 1. Category change to a Priority::Paused category sets paused=true & status=Paused and registers paused_jobs
    assert!(engine.change_job_category(&nzo_id, "holdcat").unwrap());
    let j_hold = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(j_hold.status, JobStatus::Paused);
    assert!(j_hold.paused);
    assert!(engine.paused_jobs.lock().contains(&nzo_id));

    // 2. Unverified postproc checkpoint (`verified_ok == false`) with incomplete segments is cleared
    //    on `retry_job_async` so the job returns to `Queued` (not `Verifying`) AND clears `paused_jobs`/`deferred_jobs`!
    std::fs::create_dir_all(&j_hold.work_dir).unwrap();
    let f_on_disk = j_hold.work_dir.join("item.txt");
    std::fs::write(&f_on_disk, b"partial").unwrap();
    let (flen, fmd5) = nzbrush_core::par2::compute_file_prefix_16k_md5(&f_on_disk).unwrap();
    engine
        .store
        .save_postproc_checkpoint(
            &nzo_id,
            &PostProcCheckpoint {
                stage: "unpack".into(),
                verified_ok: false,
                files: vec![PostProcCheckpointFile {
                    relative_path: "item.txt".into(),
                    file_len: flen,
                    prefix_16k_md5: fmd5,
                }],
            },
        )
        .unwrap();
    engine.deferred_jobs.lock().insert(
        nzo_id.clone(),
        DeferredJobWait {
            server_name: "srv".into(),
            until: Instant::now() + Duration::from_secs(300),
            server_success_epoch: 0,
        },
    );
    engine
        .deferred_job_rounds
        .lock()
        .insert(nzo_id.clone(), (2, 1, 1));

    let outcome = engine.retry_job_async(&nzo_id, None, None).await.unwrap();
    assert_eq!(outcome, RetryOutcome::Started(nzo_id.clone()));
    assert!(!engine.paused_jobs.lock().contains(&nzo_id));
    assert!(!engine.deferred_jobs.lock().contains_key(&nzo_id));
    assert!(!engine.deferred_job_rounds.lock().contains_key(&nzo_id));
    assert!(engine
        .store
        .get_postproc_checkpoint(&nzo_id)
        .unwrap()
        .is_none());
    assert_eq!(
        engine.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Queued
    );

    // 3. When `verified_ok == true` and job is Paused, `change_job_priority(..., Priority::Force)`
    //    resumes directly to `JobStatus::Verifying`!
    engine.pause_job(&nzo_id).unwrap();
    engine
        .store
        .save_postproc_checkpoint(
            &nzo_id,
            &PostProcCheckpoint {
                stage: "unpack".into(),
                verified_ok: true,
                files: vec![PostProcCheckpointFile {
                    relative_path: "item.txt".into(),
                    file_len: flen,
                    prefix_16k_md5: fmd5,
                }],
            },
        )
        .unwrap();
    assert!(engine
        .change_job_priority(&nzo_id, Priority::Force)
        .unwrap());
    let forced_pp = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(forced_pp.status, JobStatus::Verifying);
    assert!(!forced_pp.paused);
    // And `Priority::Paused` is rejected while in post-processing!
    assert!(!engine
        .change_job_priority(&nzo_id, Priority::Paused)
        .unwrap());
    assert_eq!(
        engine.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Verifying
    );

    // 4. `update_config` modifying `cfg.proxy` clears `provider_auth_paused`
    engine.provider_auth_paused.store(true, Ordering::SeqCst);
    engine.update_config(|c| {
        c.proxy.socks5_url = Some("socks5://127.0.0.1:1080".into());
    });
    assert!(!engine.provider_auth_paused.load(Ordering::SeqCst));
    engine.update_config(|c| {
        c.proxy.socks5_url = None;
    });

    // 5. Live user edits on a stale worker `JobRecord` are reloaded before `finalize_failed_job` writes History
    let mut stale_snapshot = engine.get_job(&nzo_id).unwrap().unwrap();
    engine
        .change_job_options(
            &nzo_id,
            Some("EditedTitle".into()),
            Some(PostProcessLevel::Repair),
            Some("custom.sh".into()),
            Some("EditedPw".into()),
        )
        .unwrap();
    engine
        .finalize_failed_job(&mut stale_snapshot, "synthetic failure".into(), 1, 0)
        .await
        .unwrap();
    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist.name, "EditedTitle");
    assert_eq!(hist.script, "custom.sh");
    assert_eq!(hist.password.as_deref(), Some("EditedPw"));

    // 6. Supplemental `.zip` container retry on failed job merges files and extracts `{{ZipPw}}`
    let zip_bytes = build_stored_zip(
        "extra.nzb",
        br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;extra.par2&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">seg_extra@state.test</segment></segments>
  </file>
</nzb>"#,
    );
    // Clear password first to test fallback extraction from container filename `supp{{ZipPw}}.zip`
    engine
        .change_job_options(&nzo_id, None, None, None, Some(String::new()))
        .unwrap();
    let sup_out = engine
        .retry_job_with_filename_async(&nzo_id, Some(("supp{{ZipPw}}.zip", &zip_bytes)), None)
        .await
        .unwrap();
    let new_retry_id = sup_out.started().unwrap().to_string();
    let retried_job = engine.get_job(&new_retry_id).unwrap().unwrap();
    assert_eq!(retried_job.password.as_deref(), Some("ZipPw"));
    assert_eq!(engine.store.get_job_files(&new_retry_id).unwrap().len(), 2);

    // 7. Async `Fetching` placeholder recovery preserves `X-DNZB-Category` inherited `pp` & `priority`
    //    when untouched, AND preserves live user password edit made while `status == Fetching`!
    let nzb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nzb_port = nzb_listener.local_addr().unwrap().port();
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let http_hits = Arc::new(AtomicUsize::new(0));
    let http_hits_srv = Arc::clone(&http_hits);
    let nzb_srv = tokio::spawn(async move {
        let mut gate_rx = Some(gate_rx);
        loop {
            let Ok((mut sock, _)) = nzb_listener.accept().await else {
                break;
            };
            let hit_no = http_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut req_buf = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
            if hit_no == 0 {
                if let Some(rx) = gate_rx.take() {
                    let _ = rx.await;
                }
            }
            let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;fetched.txt&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">fetched_seg_unique@state.test</segment></segments>
  </file>
</nzb>"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nX-DNZB-Category: movies\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });

    let fetch_url = format!("http://127.0.0.1:{nzb_port}/get?id=100");
    let ph_id = engine
        .enqueue_add_url_async(fetch_url.clone(), AddJobOptions::default())
        .unwrap();
    // Edit ONLY password while `status == Fetching` (leaving category/pp/priority untouched!)
    engine
        .change_job_options(&ph_id, None, None, None, Some("LiveFetchPw".into()))
        .unwrap();
    let _ = gate_tx.send(());
    for _ in 0..100 {
        if engine.get_job(&ph_id).unwrap().unwrap().status != JobStatus::Fetching {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let resolved_ph = engine.get_job(&ph_id).unwrap().unwrap();
    assert_eq!(resolved_ph.category, "movies");
    assert_eq!(resolved_ph.priority, Priority::High);
    assert_eq!(resolved_ph.pp_level, PostProcessLevel::Repair);
    assert_eq!(resolved_ph.script, "movies_post.sh");
    assert_eq!(resolved_ph.password.as_deref(), Some("LiveFetchPw"));

    // Also test `recover_pending_fetches` directly from a persisted untouched `Fetching` row
    let ph_restart_id = "NZBrush_nzo_restart_fetch_test".to_string();
    let mut restart_ph = resolved_ph.clone();
    restart_ph.nzo_id = ph_restart_id.clone();
    restart_ph.name = format!("Trying to fetch NZB from {fetch_url}");
    restart_ph.category = "*".into();
    restart_ph.priority = Priority::Normal;
    restart_ph.pp_level = PostProcessLevel::Delete;
    restart_ph.script = String::new();
    restart_ph.password = None;
    restart_ph.status = JobStatus::Fetching;
    engine.update_config(|c| c.no_dupes = DupAction::Off);
    engine
        .store
        .insert_placeholder_job_with_fetch(
            &restart_ph,
            &fetch_url,
            &serde_json::to_string(&AddJobOptions::default()).unwrap(),
        )
        .unwrap();
    engine.recover_pending_fetches();
    for _ in 0..100 {
        if engine.get_job(&ph_restart_id).unwrap().unwrap().status != JobStatus::Fetching {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let recovered_ph = engine.get_job(&ph_restart_id).unwrap().unwrap();
    assert_eq!(recovered_ph.category, "movies");
    assert_eq!(recovered_ph.priority, Priority::High);
    assert_eq!(recovered_ph.pp_level, PostProcessLevel::Repair);
    assert_eq!(recovered_ph.script, "movies_post.sh");

    // 8. RSS `DupAction::Ignore` records the item as `seen` in `rss_items` so the next poll does NOT re-fetch the NZB URL!
    engine.update_config(|c| c.no_dupes = DupAction::Ignore);
    let rss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rss_port = rss_listener.local_addr().unwrap().port();
    let rss_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <rss version=\"2.0\"><channel><item>\n\
           <title>Duplicate.Release.2026</title>\n\
           <guid>dup-guid-1</guid>\n\
           <enclosure url=\"{fetch_url}\" length=\"128\" type=\"application/x-nzb\" />\n\
         </item></channel></rss>"
    );
    let rss_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = rss_listener.accept().await else {
                break;
            };
            let rss_xml = rss_xml.clone();
            let mut buf = [0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                rss_xml.len(),
                rss_xml
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let feed = RssFeedConfig {
        name: "dup_feed".into(),
        uri: format!("http://127.0.0.1:{rss_port}/rss"),
        uris: Vec::new(),
        enabled: true,
        category: None,
        pp: None,
        script: None,
        priority: None,
        filters: vec![RssFilterRule {
            enabled: true,
            action: RssFilterAction::Accept,
            pattern: "*".into(),
            category: None,
            pp: None,
            script: None,
            priority: None,
        }],
        is_cart: false,
        allow_duplicates: false,
    };
    let hits_before_rss = http_hits.load(Ordering::SeqCst);
    let rep1 = engine
        .poll_rss_feeds_list(&engine.config_snapshot(), std::slice::from_ref(&feed), true)
        .await
        .unwrap();
    assert_eq!(rep1.items_rejected, 1);
    let hits_after_poll1 = http_hits.load(Ordering::SeqCst);
    assert_eq!(hits_after_poll1, hits_before_rss + 1);

    let rep2 = engine
        .poll_rss_feeds_list(&engine.config_snapshot(), std::slice::from_ref(&feed), true)
        .await
        .unwrap();
    assert_eq!(rep2.items_rejected, 0);
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        hits_after_poll1,
        "second RSS poll must not re-fetch NZB URL already ignored as duplicate"
    );

    rss_srv.abort();
    nzb_srv.abort();
}

#[tokio::test]
async fn run_pre_check_aborts_cleanly_on_cancel_without_creating_work_dir_or_failing() {
    let tmp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let (rd, mut wr) = stream.into_split();
        let _ = wr.write_all(b"200 Mock NNTP\r\n").await;
        let mut lines = BufReader::new(rd).lines();
        let mut entered_tx = Some(entered_tx);
        let mut release_rx = Some(release_rx);
        while let Ok(Some(line)) = lines.next_line().await {
            let upper = line.trim().to_ascii_uppercase();
            if upper.starts_with("STAT ") {
                if let Some(tx) = entered_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx.take() {
                    let _ = rx.await;
                }
                let _ = wr.write_all(b"430 No such article\r\n").await;
            } else if upper.starts_with("GROUP ") {
                let _ = wr.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
            } else if upper.starts_with("MODE READER") {
                let _ = wr.write_all(b"200 Reader\r\n").await;
            }
        }
    });

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.pre_check = true;
    cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
    let engine = NzbEngine::new(cfg).unwrap();

    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;precheck.txt&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">missing_stat@pre.test</segment></segments>
  </file>
</nzb>"#;
    let add = engine
        .add_nzb_bytes("precheck.nzb", xml, AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let work_dir = engine.get_job(&nzo_id).unwrap().unwrap().work_dir.clone();
    // Remove work_dir created at ingest so we can verify `run_pre_check` does NOT recreate it after delete
    let _ = std::fs::remove_dir_all(&work_dir);

    let eng_dl = Arc::clone(&engine);
    let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });

    entered_rx.await.unwrap();
    engine.delete_job(&nzo_id, true).unwrap();
    let _ = release_tx.send(());

    dl_task.await.unwrap().unwrap();
    assert!(engine.get_job(&nzo_id).unwrap().is_none());
    assert!(
        engine.get_history_item(&nzo_id).unwrap().is_none(),
        "deleted job during pre-check must not be recorded in History as Failed"
    );
    assert!(
        !work_dir.exists(),
        "deleted job during pre-check must not recreate work_dir"
    );
    srv.abort();
}

#[tokio::test]
async fn watch_scan_retries_transient_errors_and_caches_permanent_rejections() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_dir = tmp.path().join("watch");
    std::fs::create_dir_all(&watch_dir).unwrap();

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.watch_dir = Some(watch_dir.clone());
    cfg.no_dupes = DupAction::Ignore;
    let dl_dir = cfg.download_dir.clone();
    let engine = NzbEngine::new(cfg).unwrap();
    engine.pause_global(None).await;

    // Replace `download_dir` with a regular file so `create_dir_all(&work_dir)` fails with
    // transient `NzbError::Io` during watch-folder ingest.
    let _ = std::fs::remove_dir_all(&dl_dir);
    std::fs::write(&dl_dir, b"not-a-directory").unwrap();

    let valid_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;watch_ok.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">watch_seg_1@watch.test</segment></segments>
  </file>
</nzb>"#;
    let valid_path = watch_dir.join("valid.nzb");
    let malformed_path = watch_dir.join("malformed.nzb");
    let corrupt_zip_path = watch_dir.join("corrupt.zip");
    std::fs::write(&valid_path, valid_xml).unwrap();
    std::fs::write(&malformed_path, b"<nzb><unclosed").unwrap();
    std::fs::write(&corrupt_zip_path, b"PK\x03\x04not_a_valid_zip_archive").unwrap();

    // Scan 1: valid.nzb fails transiently (`NzbError::Io`); malformed.nzb (`Parse`) and
    // corrupt.zip (`Archive`) fail permanently and are cached in `watch_scanner`.
    let rep1 = engine.scan_watch_dir(false).await.unwrap();
    assert!(rep1.enqueued_jobs.is_empty());
    assert_eq!(rep1.failed_files.len(), 3);
    assert!(valid_path.exists());

    // Restore `download_dir` and re-scan: `valid.nzb` MUST be retried and ingested, while
    // `malformed.nzb` and `corrupt.zip` remain suppressed by the rejection cache!
    std::fs::remove_file(&dl_dir).unwrap();
    std::fs::create_dir_all(&dl_dir).unwrap();

    let rep2 = engine.scan_watch_dir(false).await.unwrap();
    assert_eq!(rep2.enqueued_jobs.len(), 1);
    assert_eq!(rep2.removed_files, vec![valid_path.clone()]);
    assert!(
        rep2.failed_files.is_empty(),
        "malformed/archive rejections must remain cached across scans, got: {:?}",
        rep2.failed_files
    );

    // Drop a duplicate NZB (`DupAction::Ignore` -> `Ok(out)` with `accepted == false`):
    // Scan 3 rejects & caches it; Scan 4 skips it without re-ingesting.
    let dup_path = watch_dir.join("dup.nzb");
    std::fs::write(&dup_path, valid_xml).unwrap();
    let rep3 = engine.scan_watch_dir(false).await.unwrap();
    assert!(rep3.enqueued_jobs.is_empty());
    assert_eq!(rep3.failed_files.len(), 1);
    assert_eq!(rep3.failed_files[0].0, dup_path);

    let rep4 = engine.scan_watch_dir(false).await.unwrap();
    assert!(rep4.enqueued_jobs.is_empty());
    assert!(
        rep4.failed_files.is_empty(),
        "duplicate rejection must remain cached on subsequent scans"
    );
}

#[tokio::test]
async fn force_category_unpauses_sqlite_state_and_sync_retry_gate_does_not_block_other_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.categories = vec![
        CategoryConfig::default(),
        CategoryConfig {
            name: "rush".into(),
            priority: Some(Priority::Force),
            pp: Some(PostProcessLevel::Repair),
            script: Some("rush_post.sh".into()),
            ..Default::default()
        },
        CategoryConfig {
            name: "hold".into(),
            priority: Some(Priority::Paused),
            ..Default::default()
        },
    ];
    let engine = NzbEngine::new(cfg).unwrap();
    engine.pause_global(None).await;

    let xml_a = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;alpha.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">alpha_1@force.test</segment></segments>
  </file>
</nzb>"#;
    let xml_b = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t@test" date="1700000000" subject="&quot;beta.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="128" number="1">beta_1@force.test</segment></segments>
  </file>
</nzb>"#;

    let id_a = engine
        .add_nzb_bytes("alpha.nzb", xml_a, AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let id_b = engine
        .add_nzb_bytes("beta.nzb", xml_b, AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    // 1. Switch `id_a` to `hold` (Paused), then to `rush` (Force) -> SQLite must transition
    //    `paused = 0` and `status = Queued`!
    assert!(engine.change_job_category(&id_a, "hold").unwrap());
    let paused_a = engine.get_job(&id_a).unwrap().unwrap();
    assert!(paused_a.paused);
    assert_eq!(paused_a.status, JobStatus::Paused);
    assert!(engine.paused_jobs.lock().contains(&id_a));

    assert!(engine.change_job_category(&id_a, "rush").unwrap());
    let forced_a = engine.get_job(&id_a).unwrap().unwrap();
    assert_eq!(forced_a.category, "rush");
    assert_eq!(forced_a.priority, Priority::Force);
    assert_eq!(forced_a.pp_level, PostProcessLevel::Repair);
    assert_eq!(forced_a.script, "rush_post.sh");
    assert!(!forced_a.paused);
    assert_eq!(forced_a.status, JobStatus::Queued);
    assert!(!engine.paused_jobs.lock().contains(&id_a));

    // 2. When `id_a` is Paused with a verified postproc checkpoint on disk, switching to a
    //    `Priority::Force` category transitions SQLite directly to `JobStatus::Verifying`!
    engine.pause_job(&id_a).unwrap();
    std::fs::create_dir_all(&forced_a.work_dir).unwrap();
    let f_on_disk = forced_a.work_dir.join("alpha.bin");
    std::fs::write(&f_on_disk, b"verified-payload").unwrap();
    let (flen, fmd5) = nzbrush_core::par2::compute_file_prefix_16k_md5(&f_on_disk).unwrap();
    engine
        .store
        .save_postproc_checkpoint(
            &id_a,
            &PostProcCheckpoint {
                stage: "unpack".into(),
                verified_ok: true,
                files: vec![PostProcCheckpointFile {
                    relative_path: "alpha.bin".into(),
                    file_len: flen,
                    prefix_16k_md5: fmd5,
                }],
            },
        )
        .unwrap();
    assert!(engine.change_job_category(&id_a, "rush").unwrap());
    let forced_pp_a = engine.get_job(&id_a).unwrap().unwrap();
    assert!(!forced_pp_a.paused);
    assert_eq!(forced_pp_a.status, JobStatus::Verifying);

    // 3. Synchronous `retry_job_with_filename` uses a short registration guard on `retry_gate`:
    //    while `id_a` is suspended mid-retry in `retry_job_with_filename_async`, a sync retry on
    //    `id_a` is refused immediately, while a sync retry on `id_b` succeeds without blocking and
    //    cleans up `id_b` from `retry_gate`.
    engine.store.clear_postproc_checkpoint(&id_a).unwrap();
    let mut reset_a = engine.get_job(&id_a).unwrap().unwrap();
    reset_a.status = JobStatus::Paused;
    reset_a.paused = true;
    engine.store.update_job_progress(&reset_a).unwrap();
    engine.pause_job(&id_b).unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *engine.retry_pre_apply_hook.lock() = Some(Arc::clone(&barrier));
    let eng_async = Arc::clone(&engine);
    let id_a_clone = id_a.clone();
    let async_retry_task = tokio::spawn(async move {
        eng_async
            .retry_job_with_filename_async(&id_a_clone, None, None)
            .await
    });

    // Wait until `id_a` has entered `retry_gate` and reached `retry_pre_apply_hook`
    for _ in 0..100 {
        if engine.retry_gate.lock().contains(&id_a) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(engine.retry_gate.lock().contains(&id_a));

    // Sync retry on the SAME job (`id_a`) is refused immediately
    let same_out = engine.retry_job_with_filename(&id_a, None, None).unwrap();
    assert_eq!(
        same_out,
        RetryOutcome::Refused("A retry of this job is already starting".into())
    );

    // Sync retry on ANOTHER job (`id_b`) completes immediately without waiting for `id_a`
    let other_out = engine
        .retry_job_with_filename(&id_b, None, Some("SyncPw".into()))
        .unwrap();
    assert_eq!(other_out, RetryOutcome::Started(id_b.clone()));
    assert!(!engine.retry_gate.lock().contains(&id_b));
    let resumed_b = engine.get_job(&id_b).unwrap().unwrap();
    assert_eq!(resumed_b.status, JobStatus::Queued);
    assert_eq!(resumed_b.password.as_deref(), Some("SyncPw"));

    // Release `id_a`'s async retry and verify its gate entry is removed on completion
    barrier.wait().await;
    let async_out = async_retry_task.await.unwrap().unwrap();
    assert_eq!(async_out, RetryOutcome::Started(id_a.clone()));
    assert!(!engine.retry_gate.lock().contains(&id_a));
}

fn build_multipart_file_nzb(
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
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t@test\" date=\"{date}\" subject=\"&quot;{filename}&quot; yEnc (1/{total_parts})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{seg_xml}    </segments>\n\
           </file>\n\
         </nzb>"
    )
}

#[tokio::test]
async fn supplemental_retry_replaces_incompatible_source_without_mixing_bytes() {
    // P1-01 Scenario A: original NZB (3 segments of 0x44, seg 2 returns 430) fails;
    // retry with supplemental NZB (same filename `payload.bin`, 3 segments of 0x33,
    // different Message-IDs, no PAR2) -> completes and final bytes on disk are all 0x33
    // (NOT mixed `[0x44, 0x33, 0x44]`).
    let tmp = tempfile::tempdir().unwrap();
    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();

    let orig_a = vec![0x44u8; 128];
    let orig_b = vec![0x44u8; 128];
    let orig_c = vec![0x44u8; 128];
    let orig_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 600,
        &[
            ("orig-1@p101a.test", &orig_a),
            ("orig-2@p101a.test", &orig_b),
            ("orig-3@p101a.test", &orig_c),
        ],
        &[1], // seg 2 returns 430
        &mut articles,
    );

    let sup_a = vec![0x33u8; 128];
    let sup_b = vec![0x33u8; 128];
    let sup_c = vec![0x33u8; 128];
    let sup_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 120,
        &[
            ("sup-1@p101a.test", &sup_a),
            ("sup-2@p101a.test", &sup_b),
            ("sup-3@p101a.test", &sup_c),
        ],
        &[],
        &mut articles,
    );

    let (port, srv_handle) = spawn_mock_nntp_server(Arc::new(articles)).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes("p101a.nzb", orig_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial failing attempt should finish")
        .unwrap();

    let failed = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(failed.status, "Failed");

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );
    let storage_path = PathBuf::from(&hist.storage);
    let final_path = if storage_path.is_file() {
        storage_path
    } else {
        storage_path.join("payload.bin")
    };
    let got = std::fs::read(&final_path).unwrap();
    assert_eq!(got, vec![0x33u8; 384]);
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_replaces_resegmented_file_without_overlap_conflict() {
    // P1-01 Scenario B: original NZB (3x128, seg 2 returns 430) fails; retry with
    // re-segmented supplemental NZB (2x192, different Message-IDs) -> completes cleanly
    // with exact 384 bytes (no `Conflicting overlapping segment` error).
    let tmp = tempfile::tempdir().unwrap();
    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();

    let orig_seg = vec![0x55u8; 128];
    let orig_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 600,
        &[
            ("orig3-1@p101b.test", &orig_seg),
            ("orig3-2@p101b.test", &orig_seg),
            ("orig3-3@p101b.test", &orig_seg),
        ],
        &[1], // seg 2 returns 430
        &mut articles,
    );

    let sup_p1: Vec<u8> = (0u8..192).collect();
    let sup_p2: Vec<u8> = (0u8..192).map(|b| b.wrapping_add(192)).collect();
    let mut expected = sup_p1.clone();
    expected.extend_from_slice(&sup_p2);

    let sup_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 120,
        &[
            ("sup2-1@p101b.test", &sup_p1),
            ("sup2-2@p101b.test", &sup_p2),
        ],
        &[],
        &mut articles,
    );

    let (port, srv_handle) = spawn_mock_nntp_server(Arc::new(articles)).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes("p101b.nzb", orig_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial failing attempt should finish")
        .unwrap();

    let failed = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(failed.status, "Failed");

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried re-segmented attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );
    let storage_path = PathBuf::from(&hist.storage);
    let final_path = if storage_path.is_file() {
        storage_path
    } else {
        storage_path.join("payload.bin")
    };
    let got = std::fs::read(&final_path).unwrap();
    assert_eq!(got, expected);
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_refreshes_post_date_for_retention_filter() {
    // P2-04: primary provider has `retention_days = 180` and hosts the fresh supplemental
    // article; backup provider has `retention_days = 3000` and has neither article (so the
    // pool does NOT trigger the 0-matching-servers bogus-date fallback). Original NZB posted
    // 400 days ago fails; retry with supplemental NZB posted 2 minutes ago (same filename,
    // different Message-IDs) must refresh `post_date` so the 180-day primary is eligible and
    // completes cleanly.
    let tmp = tempfile::tempdir().unwrap();
    let mut short_ret_articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();
    let fresh_date = now - 120;

    let orig_data = vec![0x77u8; 128];
    let orig_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 400 * 86_400,
        &[("old-1@p204.test", &orig_data)],
        &[0], // missing on servers -> initial attempt fails
        &mut short_ret_articles,
    );

    let fresh_data = vec![0x88u8; 256];
    let sup_xml = build_multipart_file_nzb(
        "payload.bin",
        fresh_date,
        &[("fresh-1@p204.test", &fresh_data)],
        &[],
        &mut short_ret_articles,
    );

    let (short_port, short_srv_handle) = spawn_mock_nntp_server(Arc::new(short_ret_articles)).await;
    let (long_port, long_srv_handle) = spawn_mock_nntp_server(Arc::new(HashMap::new())).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    let mut short_srv = make_sim_server("short_ret", short_port, 0, 2);
    short_srv.retention_days = 180;
    let mut long_srv = make_sim_server("long_ret", long_port, 1, 2);
    long_srv.retention_days = 3000;
    cfg.servers = vec![short_srv, long_srv];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes("p204.nzb", orig_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial old-post attempt should finish")
        .unwrap();

    let failed = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(failed.status, "Failed");

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    let updated_files = engine.store.get_job_files(&new_id).unwrap();
    assert_eq!(updated_files[0].post_date, fresh_date);

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried fresh-post attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );
    let storage_path = PathBuf::from(&hist.storage);
    let final_path = if storage_path.is_file() {
        storage_path
    } else {
        storage_path.join("payload.bin")
    };
    let got = std::fs::read(&final_path).unwrap();
    assert_eq!(got, fresh_data);
    short_srv_handle.abort();
    long_srv_handle.abort();
}

#[tokio::test]
async fn retry_in_place_incompatible_supplemental_deletes_stale_file_before_downloadable() {
    let tmp = tempfile::tempdir().unwrap();
    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();

    let orig_seg = vec![0x44u8; 128];
    let orig_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 600,
        &[
            ("orig-1@inplacerace.test", &orig_seg),
            ("orig-2@inplacerace.test", &orig_seg),
            ("orig-3@inplacerace.test", &orig_seg),
        ],
        &[1],
        &mut articles,
    );

    let sup_seg = vec![0x33u8; 128];
    let sup_xml = build_multipart_file_nzb(
        "payload.bin",
        now - 120,
        &[
            ("sup-1@inplacerace.test", &sup_seg),
            ("sup-2@inplacerace.test", &sup_seg),
            ("sup-3@inplacerace.test", &sup_seg),
        ],
        &[],
        &mut articles,
    );

    let (port, srv_handle) = spawn_mock_nntp_server(Arc::new(articles)).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "inplacerace.nzb",
            orig_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    // Pause the job in place and plant a stale on-disk partial file containing old 0x44 bytes.
    engine.pause_job(&nzo_id).unwrap();
    let work_dir = engine.get_job(&nzo_id).unwrap().unwrap().work_dir;
    std::fs::create_dir_all(&work_dir).unwrap();
    let stale_partial = work_dir.join("payload.bin");
    std::fs::write(&stale_partial, vec![0x44u8; 384]).unwrap();

    // An invalid supplemental NZB must error out cleanly without leaking `active_download_ids`.
    assert!(engine
        .retry_job(&nzo_id, Some(b"<nzb><broken"), None)
        .is_err());
    assert!(
        !engine.active_download_ids.lock().contains(&nzo_id),
        "failed in-place retry must release active_download_ids"
    );

    // Pause `retry_in_place` right after SQLite commits `status = 'Queued'` and right BEFORE
    // `cleanup_replaced_retry_files` removes `payload.bin`, verifying the scheduler cannot claim
    // the job in that window.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    NzbEngine::set_retry_pre_cleanup_hook(&nzo_id, move || {
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
    });

    let eng_retry = Arc::clone(&engine);
    let nzo_retry = nzo_id.clone();
    let sup_bytes = sup_xml.into_bytes();
    let retry_task = tokio::task::spawn_blocking(move || {
        eng_retry.retry_job(&nzo_retry, Some(&sup_bytes), None)
    });

    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("retry_in_place must reach pre-cleanup hook")
        .unwrap();

    // Inside the post-commit, pre-cleanup window:
    let mid_job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(mid_job.status, JobStatus::Queued);
    assert!(!mid_job.paused);
    assert!(
        stale_partial.exists(),
        "stale partial file must still exist at pre-cleanup hook"
    );
    assert!(
        engine.active_download_ids.lock().contains(&nzo_id),
        "active_download_ids must guard nzo_id until stale files are deleted"
    );
    assert!(
        !engine.download_next_job().await.unwrap(),
        "download_next_job must NOT claim job before cleanup_replaced_retry_files finishes"
    );

    // Let cleanup complete and verify `active_download_ids` is released cleanly.
    release_tx.send(()).unwrap();
    let outcome = retry_task.await.unwrap().unwrap();
    assert_eq!(outcome, RetryOutcome::Started(nzo_id.clone()));
    assert!(
        !stale_partial.exists(),
        "stale partial file must be deleted before retry returns"
    );
    assert!(
        !engine.active_download_ids.lock().contains(&nzo_id),
        "active_download_ids must be released cleanly once retry completes"
    );

    // Now `download_next_job` must immediately pick up the job and finish with the new 0x33 bytes.
    assert!(
        engine.download_next_job().await.unwrap(),
        "download_next_job must immediately claim job after retry releases active_download_ids"
    );
    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried in-place job should finish")
        .unwrap();

    let hist = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );
    let storage_path = PathBuf::from(&hist.storage);
    let final_path = if storage_path.is_file() {
        storage_path
    } else {
        storage_path.join("payload.bin")
    };
    let got = std::fs::read(&final_path).unwrap();
    assert_eq!(got, vec![0x33u8; 384]);
    srv_handle.abort();
}

pub(super) fn build_multipart_file_xml_fragment(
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

#[tokio::test]
async fn supplemental_retry_multifile_reuses_completed_file_without_redownloading_or_duplicating() {
    // Codex P3-01: original multi-file NZB has `ep1.mkv` (3 segs, succeeds) and `ep2.mkv`
    // (3 segs, seg 2 returns 430 -> job fails). Retrying with a full-pack supplemental NZB
    // where `ep1.mkv` shares its Message-IDs (same Usenet source) and `ep2.mkv` has replacement
    // Message-IDs must reuse already-complete `ep1.mkv`, fetch ONLY the 3 segments of `ep2.mkv`,
    // and publish ONLY 2 files (`ep1.mkv`, `ep2.mkv`, NO `ep1.1.mkv`).
    let tmp = tempfile::tempdir().unwrap();
    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();

    let ep1_chunks = [vec![0x11u8; 128], vec![0x12u8; 128], vec![0x13u8; 128]];
    let ep2_chunks = [vec![0x21u8; 128], vec![0x22u8; 128], vec![0x23u8; 128]];
    let expected_ep1: Vec<u8> = ep1_chunks.iter().flatten().copied().collect();
    let expected_ep2: Vec<u8> = ep2_chunks.iter().flatten().copied().collect();

    let orig_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "ep1.mkv",
            now - 600,
            &[
                ("orig-ep1-1@p301.test", &ep1_chunks[0]),
                ("orig-ep1-2@p301.test", &ep1_chunks[1]),
                ("orig-ep1-3@p301.test", &ep1_chunks[2]),
            ],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "ep2.mkv",
            now - 600,
            &[
                ("orig-ep2-1@p301.test", &ep2_chunks[0]),
                ("orig-ep2-2@p301.test", &ep2_chunks[1]),
                ("orig-ep2-3@p301.test", &ep2_chunks[2]),
            ],
            &[1], // seg 2 returns 430 -> job fails
            &mut articles,
        ),
    );

    let sup_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "ep1.mkv",
            now - 120,
            &[
                ("orig-ep1-1@p301.test", &ep1_chunks[0]),
                ("orig-ep1-2@p301.test", &ep1_chunks[1]),
                ("orig-ep1-3@p301.test", &ep1_chunks[2]),
            ],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "ep2.mkv",
            now - 120,
            &[
                ("sup-ep2-1@p301.test", &ep2_chunks[0]),
                ("sup-ep2-2@p301.test", &ep2_chunks[1]),
                ("sup-ep2-3@p301.test", &ep2_chunks[2]),
            ],
            &[],
            &mut articles,
        ),
    );

    let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (port, srv_handle) =
        spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids))).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.fail_hopeless_jobs = false;
    cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "p301_pack.nzb",
            orig_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial failing attempt should finish")
        .unwrap();

    let failed = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(failed.status, "Failed");

    // Clear recorded fetches before starting the supplemental retry.
    fetched_mids.lock().clear();

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "fail_message={}",
        hist.fail_message
    );

    let mut retry_fetches = fetched_mids.lock().clone();
    retry_fetches.sort();
    assert_eq!(
        retry_fetches,
        vec![
            "<sup-ep2-1@p301.test>".to_string(),
            "<sup-ep2-2@p301.test>".to_string(),
            "<sup-ep2-3@p301.test>".to_string(),
        ],
        "retry must fetch ONLY ep2.mkv's 3 segments (not ep1.mkv)"
    );

    let storage_dir = PathBuf::from(&hist.storage);
    assert!(storage_dir.is_dir(), "expected published directory");
    let mut published_names: Vec<String> = std::fs::read_dir(&storage_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    published_names.sort();
    assert_eq!(
        published_names,
        vec!["ep1.mkv".to_string(), "ep2.mkv".to_string()],
        "published directory must contain ONLY ep1.mkv and ep2.mkv (no ep1.1.mkv)"
    );
    assert_eq!(
        std::fs::read(storage_dir.join("ep1.mkv")).unwrap(),
        expected_ep1
    );
    assert_eq!(
        std::fs::read(storage_dir.join("ep2.mkv")).unwrap(),
        expected_ep2
    );
    srv_handle.abort();
}

#[tokio::test]
async fn propagation_delay_caches_post_dates_refreshes_on_retry_and_prunes_removed_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let now = jiff::Timestamp::now().as_second();
    let make_nzb = |files: &[(&str, i64, &str, usize)]| {
        let body: String = files
            .iter()
            .map(|(fname, date, mid, bytes)| {
                format!(
                    "  <file poster=\"test@nzb\" date=\"{date}\" subject=\"test &quot;{fname}&quot; yEnc (1/1)\">\n\
                     \x20   <groups><group>alt.binaries.test</group></groups>\n\
                     \x20   <segments><segment bytes=\"{bytes}\" number=\"1\">{mid}</segment></segments>\n\
                     \x20 </file>\n"
                )
            })
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{body}</nzb>"
        )
    };

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.propagation_delay_mins = 60;
    cfg.top_only = false;
    let engine = NzbEngine::new(cfg).unwrap();

    let delayed_xml = make_nzb(&[
        ("part1.bin", now - 600, "p37-d1@test", 512),
        ("part2.bin", now - 120, "p37-d2@test", 512),
    ]);
    let ready_xml = make_nzb(&[
        ("ready.bin", now - 7200, "p37-r1@test", 256),
        ("bogus-future.bin", now + 86_400, "p37-r2@test", 256),
    ]);

    let delayed_id = engine
        .add_nzb_bytes(
            "delayed.nzb",
            delayed_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let ready_id = engine
        .add_nzb_bytes("ready.nzb", ready_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    // 1. First tick populates the cache for both skipped and selected jobs, skipping delayed_id.
    let picked = engine
        .select_next_downloadable_job()
        .unwrap()
        .expect("ready job should be selected");
    assert_eq!(picked.nzo_id, ready_id);
    {
        let cache = engine.propagation_post_date_cache.lock();
        assert_eq!(cache.len(), 2);
        assert_eq!(cache[&delayed_id].0, 0);
        assert_eq!(cache[&delayed_id].2, vec![now - 600, now - 120]);
        // Raw positive dates (including future skew) are retained so max_valid tracks live `now`.
        assert_eq!(cache[&ready_id].2, vec![now - 7200, now + 86_400]);
    }

    // 2. Subsequent tick reuses cached dates without re-querying SQLite (mutating the in-memory
    //    entry while keeping matching (retry_count, bytes_total) changes the scheduling decision).
    {
        let mut cache = engine.propagation_post_date_cache.lock();
        cache.get_mut(&delayed_id).unwrap().2 = vec![now - 7200];
    }
    let picked_from_cache = engine
        .select_next_downloadable_job()
        .unwrap()
        .expect("cached old post_date should allow delayed_id to be selected");
    assert_eq!(picked_from_cache.nzo_id, delayed_id);

    // 3. Supplemental retry increments retry_count and adds a newer file -> automatic cache miss
    //    and refresh from SQLite, deferring delayed_id again.
    let sup_xml = make_nzb(&[("part3.bin", now - 30, "p37-d3@test", 512)]);
    assert_eq!(
        engine
            .retry_job(&delayed_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started(),
        Some(delayed_id.as_str())
    );
    let picked_after_retry = engine
        .select_next_downloadable_job()
        .unwrap()
        .expect("refreshed newer file date should defer delayed_id and select ready_id");
    assert_eq!(picked_after_retry.nzo_id, ready_id);
    {
        let cache = engine.propagation_post_date_cache.lock();
        assert_eq!(cache[&delayed_id].0, 1);
        assert_eq!(cache[&delayed_id].2, vec![now - 600, now - 120, now - 30]);
    }

    // 4. Removing a job prunes its stale key on the next scheduling tick.
    assert!(engine.delete_job(&delayed_id, false).unwrap());
    let picked_after_delete = engine
        .select_next_downloadable_job()
        .unwrap()
        .expect("ready_id should still be selected");
    assert_eq!(picked_after_delete.nzo_id, ready_id);
    {
        let cache = engine.propagation_post_date_cache.lock();
        assert!(!cache.contains_key(&delayed_id));
        assert!(cache.contains_key(&ready_id));
    }

    // 5. Disabling propagation delay clears the cache completely.
    engine.config.lock().propagation_delay_mins = 0;
    let _ = engine.select_next_downloadable_job().unwrap();
    assert!(engine.propagation_post_date_cache.lock().is_empty());

    // 6. Emptying the queue while propagation delay is enabled also clears the cache.
    engine.config.lock().propagation_delay_mins = 60;
    let _ = engine.select_next_downloadable_job().unwrap();
    assert!(engine
        .propagation_post_date_cache
        .lock()
        .contains_key(&ready_id));
    assert!(engine.delete_job(&ready_id, false).unwrap());
    assert!(engine.select_next_downloadable_job().unwrap().is_none());
    assert!(engine.propagation_post_date_cache.lock().is_empty());
}
