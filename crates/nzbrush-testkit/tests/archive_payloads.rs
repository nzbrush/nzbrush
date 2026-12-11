use nzbrush_core::config::{Config, ServerConfig};
use nzbrush_core::nzb::NzbMeta;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{build_nzb_for_files, zip_entries};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::sync::Arc;
use tempfile::tempdir;

async fn download(files: &[(&str, &[u8])]) -> (tempfile::TempDir, nzbrush_core::state::JobRecord) {
    let dir = tempdir().unwrap();
    let (nzb_xml, articles) = build_nzb_for_files(
        "Release",
        files,
        8192,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let st = Arc::new(MockNntpState::default());
    st.insert_articles(articles);
    let srv = MockNntpServer::start_plain(st).await;
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.servers.push(ServerConfig {
        name: "local".into(),
        host: srv.addr.ip().to_string(),
        port: srv.addr.port(),
        connections: 2,
        timeout_secs: 5,
        ..Default::default()
    });
    let engine = NzbEngine::new(cfg).unwrap();
    let add = engine
        .add_nzb_bytes("single.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), engine.run_until_idle())
        .await
        .unwrap()
        .unwrap();
    let job = engine.get_job(&add.nzo_ids[0]).unwrap().unwrap();
    srv.shutdown();
    (dir, job)
}

#[tokio::test]
async fn recursive_unpack_ignores_appledouble_zip_sidecar() {
    let inner = zip_entries(&[("payload.bin", b"contents")]);
    let outer = zip_entries(&[
        ("bundle.zip", &inner),
        ("__MACOSX/._bundle.zip", b"\0\x05\x16\x07\0\x02\0\0"),
    ]);
    let (_root, job) = download(&[("outer.zip", &outer)]).await;
    assert_eq!(
        job.status,
        nzbrush_core::state::JobStatus::Completed,
        "{}",
        job.fail_message
    );
    assert_eq!(
        std::fs::read(job.final_dir.unwrap().join("payload.bin")).unwrap(),
        b"contents"
    );
}

#[tokio::test]
async fn rar_without_first_volume_does_not_publish_continuations() {
    use nzbrush_core::archive::{create_rar4_volumes, create_rar5_volumes};
    use nzbrush_core::state::JobStatus;
    let src = tempdir().unwrap();
    let payload = vec![42; 16384];
    let files = [("movie.mkv", payload.as_slice())];
    let modern = create_rar5_volumes(
        &files,
        src.path(),
        &["movie.part1.rar".into(), "movie.part2.rar".into()],
        false,
        None,
    )
    .unwrap();
    let legacy = create_rar4_volumes(
        &files,
        src.path(),
        &["film.rar".into(), "film.r00".into()],
        None,
    )
    .unwrap();
    for vols in [modern, legacy] {
        let name = vols[1].file_name().unwrap().to_str().unwrap();
        let last = std::fs::read(&vols[1]).unwrap();
        let (_root, job) = download(&[(name, &last)]).await;
        assert_eq!(
            job.status,
            JobStatus::Failed,
            "{name}: {}",
            job.fail_message
        );
        assert!(
            job.fail_message.contains("Missing first volume"),
            "{}",
            job.fail_message
        );
        assert!(job.final_dir.is_none());
    }
}

#[tokio::test]
async fn zip_based_payloads_survive_direct_and_recursive_unpack() {
    let comic = zip_entries(&[("page.gif", b"GIF89a")]);
    let epub = zip_entries(&[("mimetype", b"application/epub+zip")]);
    let jar = zip_entries(&[("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")]);
    let outer = zip_entries(&[("book.epub", &epub), ("app.JAR", &jar)]);
    let opaque = zip_entries(&[("from-obfuscated.bin", b"opaque")]);
    let (_root, job) = download(&[
        ("comic.CBZ", &comic),
        ("outer.zip", &outer),
        ("opaque.dat", &opaque),
    ])
    .await;
    assert_eq!(
        job.status,
        nzbrush_core::state::JobStatus::Completed,
        "{}",
        job.fail_message
    );
    let out = job.final_dir.unwrap();
    for (name, bytes) in [
        ("comic.CBZ", comic),
        ("book.epub", epub),
        ("app.JAR", jar),
        ("from-obfuscated.bin", b"opaque".to_vec()),
    ] {
        assert_eq!(std::fs::read(out.join(name)).unwrap(), bytes);
    }
}

#[tokio::test]
async fn byte_split_zip_reassembles_in_numeric_order_and_detects_gaps() {
    use nzbrush_core::state::JobStatus;
    let data = vec![19; 10000];
    let zip = zip_entries(&[("payload.bin", &data)]);
    let n = zip.len() / 3;
    let first = ("卷.ZIP.001", &zip[..n]);
    let second = ("卷.zip.002", &zip[n..2 * n]);
    let third = ("卷.zip.003", &zip[2 * n..]);
    let (_root, job) = download(&[third, first, second]).await;
    assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
    let out = job.final_dir.unwrap();
    assert_eq!(std::fs::read(out.join("payload.bin")).unwrap(), data);
    assert_eq!(std::fs::read_dir(out).unwrap().count(), 1);
    for (files, missing) in [([first, third], 2), ([second, third], 1)] {
        let (_root, job) = download(&files).await;
        assert_eq!(job.status, JobStatus::Failed, "{}", job.fail_message);
        assert!(
            job.fail_message
                .contains(&format!("missing volume {missing}")),
            "{}",
            job.fail_message
        );
    }
}
