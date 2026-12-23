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

#[tokio::test]
async fn healthcheck_subcommand_tracks_healthy_shutting_down_and_unreachable() {
    use nzbrush_api::spawn_http_server;
    use nzbrush_engine::engine::NzbEngine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Healthy ephemeral NZBrush HTTP server returns exit code 0.
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "health-test-key".into();
    cfg.config_lock = true;
    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, server_handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();

    let ok_out = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .args([
            "healthcheck",
            "--url",
            &format!("http://{addr}/healthz"),
            "--timeout-secs",
            "5",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        ok_out.status.success(),
        "expected healthcheck to exit 0, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // 2. After engine.request_shutdown(), server shuts down and healthcheck exits non-zero.
    engine.request_shutdown();
    let _ = timeout(Duration::from_secs(5), server_handle).await;

    let after_shutdown_out = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .args([
            "healthcheck",
            "--url",
            &format!("http://{addr}/healthz"),
            "--timeout-secs",
            "2",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !after_shutdown_out.status.success(),
        "expected healthcheck to fail after shutdown"
    );
    assert!(
        !after_shutdown_out.stderr.is_empty(),
        "expected concise stderr error after shutdown"
    );

    // 3. Explicit HTTP 503 shutting_down response exits non-zero with concise stderr.
    let listener_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_503 = listener_503.local_addr().unwrap();
    let responder_503 = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener_503.accept().await {
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf).await;
            let body = r#"{"status":"shutting_down","service":"nzbrush"}"#;
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let out_503 = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .args([
            "healthcheck",
            "--url",
            &format!("http://{addr_503}/healthz"),
            "--timeout-secs",
            "5",
        ])
        .output()
        .await
        .unwrap();
    let _ = responder_503.await;
    assert!(
        !out_503.status.success(),
        "expected healthcheck to fail on HTTP 503"
    );
    let stderr_503 = String::from_utf8_lossy(&out_503.stderr);
    assert!(
        stderr_503.contains("503") && stderr_503.contains("shutting_down"),
        "expected 503 shutting_down diagnostic in stderr, got: {stderr_503}"
    );

    // 4. Unreachable port exits non-zero with concise stderr.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let unreachable_out = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .args([
            "healthcheck",
            "--url",
            &format!("http://{closed_addr}/healthz"),
            "--timeout-secs",
            "2",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !unreachable_out.status.success(),
        "expected healthcheck to fail on unreachable port"
    );
    assert!(
        !unreachable_out.stderr.is_empty(),
        "expected concise stderr error on unreachable port"
    );
}

#[tokio::test]
async fn healthcheck_subcommand_honors_runtime_env_and_config_port() {
    use nzbrush_api::spawn_http_server;
    use nzbrush_engine::engine::NzbEngine;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "health-env-test-key".into();
    cfg.url_base = "/nzb".into();
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    let (addr, server_handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    assert_ne!(addr.port(), 8080, "test expects an ephemeral non-8080 port");

    // 1. Succeeds via NZBRUSH_HEALTHCHECK_URL without --url.
    let by_env_url = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .args(["healthcheck", "--timeout-secs", "5"])
        .env_remove("NZBRUSH_PORT")
        .env_remove("NZBRUSH_URL_BASE")
        .env_remove("NZBRUSH_DATA_DIR")
        .env(
            "NZBRUSH_HEALTHCHECK_URL",
            format!("http://{addr}/nzb/healthz"),
        )
        .output()
        .await
        .unwrap();
    assert!(
        by_env_url.status.success(),
        "expected healthcheck via NZBRUSH_HEALTHCHECK_URL to exit 0, stderr={}",
        String::from_utf8_lossy(&by_env_url.stderr)
    );

    // 2. Succeeds via NZBRUSH_PORT (and NZBRUSH_URL_BASE) without --url.
    let by_env_port = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .args(["healthcheck", "--timeout-secs", "5"])
        .env_remove("NZBRUSH_HEALTHCHECK_URL")
        .env_remove("NZBRUSH_DATA_DIR")
        .env("NZBRUSH_PORT", addr.port().to_string())
        .env("NZBRUSH_URL_BASE", "/nzb/")
        .output()
        .await
        .unwrap();
    assert!(
        by_env_port.status.success(),
        "expected healthcheck via NZBRUSH_PORT to exit 0, stderr={}",
        String::from_utf8_lossy(&by_env_port.stderr)
    );

    // 3. Succeeds via NZBRUSH_DATA_DIR + nzbrush.toml custom port & url_base without env port/url.
    cfg.port = addr.port();
    cfg.save_toml(&tmp.path().join("nzbrush.toml")).unwrap();
    let by_config = Command::new(env!("CARGO_BIN_EXE_nzbrush"))
        .args(["healthcheck", "--timeout-secs", "5"])
        .env_remove("NZBRUSH_HEALTHCHECK_URL")
        .env_remove("NZBRUSH_PORT")
        .env_remove("NZBRUSH_URL_BASE")
        .env("NZBRUSH_DATA_DIR", tmp.path())
        .output()
        .await
        .unwrap();
    assert!(
        by_config.status.success(),
        "expected healthcheck via nzbrush.toml port to exit 0, stderr={}",
        String::from_utf8_lossy(&by_config.stderr)
    );

    engine.request_shutdown();
    let _ = timeout(Duration::from_secs(5), server_handle).await;
}

#[test]
fn docker_entrypoint_and_dockerfile_preserve_mount_ownership_and_runtime_settings() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let entrypoint_path = repo_root.join("docker").join("entrypoint.sh");
    let entrypoint = std::fs::read_to_string(&entrypoint_path).unwrap();

    #[cfg(unix)]
    {
        let status = std::process::Command::new("sh")
            .arg("-n")
            .arg(&entrypoint_path)
            .status()
            .unwrap();
        assert!(status.success(), "sh -n docker/entrypoint.sh failed");
    }

    assert!(
        entrypoint.contains(r#"chown_if_root_owned "$DATA_DIR" "$TARGET_UID" "$TARGET_GID""#),
        "entrypoint.sh must guard $DATA_DIR ownership with chown_if_root_owned"
    );
    assert!(
        !entrypoint.contains(r#"chown "$TARGET_UID:$TARGET_GID" "$DATA_DIR""#),
        "entrypoint.sh must not unconditionally chown $DATA_DIR"
    );
    assert!(
        entrypoint.contains(r#"test -r "$1" && test -w "$1""#),
        "entrypoint.sh must verify target UID/GID read/write access on $DATA_DIR"
    );

    let dockerfile = std::fs::read_to_string(repo_root.join("Dockerfile")).unwrap();
    assert!(
        dockerfile.contains(r#"CMD ["/usr/local/bin/nzbrush", "healthcheck"]"#),
        "Dockerfile HEALTHCHECK must invoke nzbrush healthcheck without hardcoded :8080"
    );
    assert!(
        !dockerfile.contains("--port\", \"8080\""),
        "Dockerfile CMD must not hardcode --port 8080"
    );
}

#[tokio::test]
async fn migrate_locked_instance_preserves_config() {
    let tmp = tempfile::tempdir().unwrap();
    let ini = tmp.path().join("sabnzbd.ini");
    let output = tmp.path().join("nzbrush.toml");
    std::fs::write(&ini, "[misc]\nport = 8123\n").unwrap();
    let cfg = Config::with_base_dir(tmp.path());
    cfg.save_toml(&output).unwrap();
    let original = std::fs::read(&output).unwrap();
    let lock = nzbrush_host::InstanceLock::acquire(&cfg.admin_dir).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nzbrush"));
    cmd.arg("--data-dir")
        .arg(tmp.path())
        .args(["migrate", "--ini"])
        .arg(&ini)
        .arg("--output")
        .arg(&output);
    for extra in [None, Some("--history"), Some("--queue")] {
        let mut attempt = Command::new(env!("CARGO_BIN_EXE_nzbrush"));
        attempt.args(cmd.as_std().get_args());
        if let Some(flag) = extra {
            attempt.arg(flag).arg(tmp.path().join("missing.json"));
        }
        let result = attempt.output().await.unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success());
        assert!(error.contains("already using"), "{error}");
        assert_eq!(std::fs::read(&output).unwrap(), original);
    }
    drop(lock);
    assert!(cmd.output().await.unwrap().status.success());
    assert_eq!(Config::load_toml(&output).unwrap().port, 8123);
}
