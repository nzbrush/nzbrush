use nzbrush_core::config::Config;
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, BufReader, Lines},
    process::Command,
    time::timeout,
};

// Let the OS allocate both ports and observe when each listener is ready.
async fn next_listener(lines: &mut Lines<impl AsyncBufRead + Unpin>) -> String {
    timeout(Duration::from_secs(15), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some((_, address)) = line.split_once("NZBrush listening on http://") {
                let address = address.trim_end().parse::<std::net::SocketAddr>().unwrap();
                return format!("http://{address}/sabconnect/api");
            }
        }
        panic!("daemon exited before binding");
    })
    .await
    .expect("daemon did not start")
}

#[tokio::test]
async fn service_acknowledges_restart_and_shutdown_before_exiting() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "service-test-key".into();
    cfg.host = "127.0.0.1".into();
    cfg.port = 0;
    let path = tmp.path().join("test.toml");
    cfg.save_toml(&path).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .arg("--config")
        .arg(path)
        .arg("serve")
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(daemon.stdout.take().unwrap()).lines();
    nzbrush_engine::http_client::ensure_rustls_crypto_provider();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for action in ["restart", "shutdown"] {
        let url = next_listener(&mut lines).await;
        let response: serde_json::Value = client
            .get(url)
            .query(&[
                ("mode", action),
                ("apikey", "service-test-key"),
                ("output", "json"),
            ])
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(response["status"], true);
    }
    let status = timeout(Duration::from_secs(10), daemon.wait())
        .await
        .expect("daemon ignored shutdown")
        .unwrap();
    assert!(status.success(), "{status}");
}
