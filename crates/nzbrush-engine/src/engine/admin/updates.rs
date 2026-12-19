//! Optional release notification. The endpoint is fixed and only a parsed
//! stable version number can cross from the response into a user message.
use super::*;
use crate::http_client::{build_http_client_no_redirect, read_bounded_response_bytes};
use semver::Version;

const LATEST: &str = "https://api.github.com/repos/nzbrush/nzbrush/releases/latest";
const LAST_CHECK: &str = "release_check_last_attempt";
const DAY: i64 = 86_400;

#[derive(serde::Deserialize)]
struct Release {
    draft: bool,
    prerelease: bool,
    tag_name: String,
}

fn newer_release(bytes: &[u8], current: &str) -> Option<Version> {
    let info: Release = serde_json::from_slice(bytes).ok()?;
    if info.draft || info.prerelease {
        return None;
    }
    let tag = info.tag_name.strip_prefix('v').unwrap_or(&info.tag_name);
    let mut version = Version::parse(tag).ok()?;
    version.build = semver::BuildMetadata::EMPTY;
    (version.pre.is_empty()
        && version
            .cmp_precedence(&Version::parse(current).ok()?)
            .is_gt())
    .then_some(version)
}

async fn check_latest(proxy: &ProxyConfig, endpoint: &str) -> Option<Version> {
    let client = build_http_client_no_redirect(proxy, endpoint, 6).ok()?;
    let mut response = client
        .get(endpoint)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let body = read_bounded_response_bytes(&mut response, 256 * 1024, endpoint, endpoint)
        .await
        .ok()?;
    newer_release(&body, env!("CARGO_PKG_VERSION"))
}

impl NzbEngine {
    pub(in crate::engine) async fn run_update_checks(self: Arc<Self>) {
        loop {
            if self.is_shutdown_requested() {
                break;
            }
            if self.config.lock().check_new_rel {
                tokio::select! {
                    _ = self.wait_for_shutdown() => break,
                    _ = self.check_release_if_due(LATEST, Timestamp::now().as_second()) => {}
                }
            }
            if self.sleep_until_shutdown(Duration::from_secs(60)).await {
                break;
            }
        }
    }

    async fn check_release_if_due(self: &Arc<Self>, endpoint: &str, now: i64) {
        let store = self.store.clone();
        // Reserve before sending, including failed attempts and daemon restarts.
        let due = tokio::task::spawn_blocking(move || -> Result<bool> {
            if store
                .get_state_meta_i64(LAST_CHECK)?
                .is_some_and(|last| last <= now && now.saturating_sub(last) < DAY)
            {
                return Ok(false);
            }
            store.set_state_meta_i64(LAST_CHECK, now)?;
            Ok(true)
        })
        .await;
        if !matches!(due, Ok(Ok(true))) {
            return;
        }
        let proxy = {
            let cfg = self.config.lock();
            if !cfg.check_new_rel {
                return;
            }
            cfg.proxy.clone()
        };
        let Some(latest) = check_latest(&proxy, endpoint).await else {
            return;
        };
        let engine = self.clone();
        let _ = tokio::task::spawn_blocking(move || -> Result<()> {
            let key = format!("release_notified_{latest}");
            if engine.config.lock().check_new_rel
                && engine.store.get_state_meta_i64(&key)?.is_none()
            {
                engine.record_warning("INFO", &format!("NZBrush {latest} is available"))?;
                engine.store.set_state_meta_i64(&key, now)?;
            }
            Ok(())
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn release_check_compares_stable_semver_only() {
        let parse = |tag: &str| {
            let data = serde_json::json!({"draft":false, "prerelease":false, "tag_name":tag});
            newer_release(data.to_string().as_bytes(), "0.9.1")
        };
        assert_eq!(parse("v0.10.0+builder").unwrap().to_string(), "0.10.0");
        for tag in ["0.9.1", "0.9.0", "0.10.0-rc.1", "x", "1.0.0\nsee link"] {
            assert!(parse(tag).is_none());
        }
    }

    #[tokio::test]
    async fn release_check_does_not_follow_redirects_or_accept_oversize_bodies() {
        let proxy = ProxyConfig {
            no_proxy: vec!["*".into()],
            ..Default::default()
        };
        for response in [
            "HTTP/1.1 302 Found\r\nLocation: /redirected\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n",
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/latest", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let _ = sock.read(&mut request).await.unwrap();
                sock.write_all(response.as_bytes()).await.unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(150), listener.accept())
                        .await
                        .is_err()
                );
            });
            assert!(check_latest(&proxy, &url).await.is_none());
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn release_check_limits_frequency_and_records_each_version_once() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        assert!(!cfg.check_new_rel);
        cfg.check_new_rel = true;
        cfg.proxy.no_proxy = vec!["*".into()];
        cfg.api_key = "private-test-key".into();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/latest", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let request = String::from_utf8_lossy(&buf[..n]);
                assert!(request.starts_with("GET /latest HTTP/1.1"));
                assert!(!request.contains("private-test-key"));
                let body = r#"{"tag_name":"v9999.10.2","draft":false,"prerelease":false,"body":"do not show"}"#;
                sock.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            }
        });
        let eng = NzbEngine::new(cfg.clone()).unwrap();
        eng.check_release_if_due(&endpoint, DAY).await;
        drop(eng);
        let eng = NzbEngine::new(cfg).unwrap();
        eng.check_release_if_due(&endpoint, DAY + 1).await;
        assert_eq!(eng.store.get_state_meta_i64(LAST_CHECK).unwrap(), Some(DAY));
        eng.check_release_if_due(&endpoint, DAY * 2).await;
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        let warnings = eng.list_warnings().unwrap();
        assert_eq!(
            warnings
                .iter()
                .filter(|w| w.text == "NZBrush 9999.10.2 is available")
                .count(),
            1
        );
    }
}
