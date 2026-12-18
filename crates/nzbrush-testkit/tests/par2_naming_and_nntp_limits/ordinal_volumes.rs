use super::*;

#[tokio::test]
async fn test_par2_ordinal_volumes_repair_using_actual_packets_not_filename_counts() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let size = 16_384;
    let payload = deterministic_bytes(12 * size, 2);
    let path = src.join("payload.bin");
    std::fs::write(&path, &payload).unwrap();
    let paths = create_par2_set(
        &[path],
        &src,
        "repair",
        size as u64,
        &[(0, 1), (1, 1), (2, 4)],
    )
    .unwrap();
    let bytes: Vec<_> = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let names = [
        "repair.vol-07.par",
        "repair.VOL-08.PAR2",
        "repair.vol-09.par",
    ];
    let files: Vec<(&str, &[u8])> = vec![
        ("payload.bin", &payload),
        ("repair.par2", &bytes[0]),
        (names[0], &bytes[1]),
        (names[1], &bytes[2]),
        (names[2], &bytes[3]),
    ];
    let (xml, mut articles) = build_nzb_simple("ordinal", &files, size);
    let ids = file_segment_message_ids(&xml, "payload.bin");
    articles.remove(&ids[2]).unwrap();
    articles.remove(&ids[7]).unwrap();
    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("run"))
        .articles(articles)
        .server_name("sim")
        .connections(4)
        .build()
        .await;
    let (_, job) = h
        .run_named_nzb("ordinal.nzb", &xml, "ordinal", PostProcessLevel::Delete)
        .await;
    assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
    assert_eq!(read_published_payload(&job.final_dir.unwrap()), payload);
    let requested: HashSet<_> = h.state.requested_ids.lock().iter().cloned().collect();
    for (i, name) in names.iter().enumerate() {
        let mids = file_segment_message_ids(&xml, name);
        assert!(!mids.is_empty());
        for id in mids {
            assert_eq!(requested.contains(&id), i < 2, "{name}");
        }
    }
    h.shutdown();
}
