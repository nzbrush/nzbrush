//! Direct connectivity checks run only on explicit local administrator request.
//! No redirects, system proxies, credentials, response text or error URLs.
use super::*;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub(crate) fn valid_host(host: &str) -> bool {
    host.contains('.')
        && !host.ends_with('.')
        && !host.ends_with(".local")
        && host.trim() == host
        && nzbrush_core::config::validate_host_whitelist_entry(host).is_ok()
        && matches!(url::Host::parse(host), Ok(url::Host::Domain(_)))
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_documentation()
                && !ip.is_link_local()
                && !matches!(
                    ip.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(ip) => {
            matches!(ip.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

const BANDWIDTH_LIMIT: usize = 16 * 1024 * 1024;
const BANDWIDTH_TIMEOUT: Duration = Duration::from_secs(8);
static ACTIVE_TEST: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub(crate) fn valid_path(path: &str) -> bool {
    path.is_empty()
        || (path.len() <= 512
            && path.starts_with('/')
            && !path.contains("//")
            && path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/-._~".contains(&c))
            && !path.split('/').any(|s| matches!(s, "." | "..")))
}

fn bandwidth_sample(http: u16, elapsed: Duration, bytes: usize, valid: bool) -> Value {
    let bytes_per_sec = if valid && bytes >= 64 * 1024 && !elapsed.is_zero() {
        Some((bytes as f64 / elapsed.as_secs_f64()) as u64)
    } else {
        None
    };
    json!({"http":http,"elapsed_ms":elapsed.as_millis(),"bytes":bytes,"bytes_per_sec":bytes_per_sec})
}

async fn bandwidth(mut res: reqwest::Response, start: Instant) -> Value {
    let http = res.status().as_u16();
    let mut bytes = 0;
    let mut valid = matches!(http, 200 | 206)
        && res
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_none_or(|v| v.as_bytes().eq_ignore_ascii_case(b"identity"));
    if valid {
        while bytes < BANDWIDTH_LIMIT {
            match res.chunk().await {
                Ok(Some(data)) => bytes += data.len().min(BANDWIDTH_LIMIT - bytes),
                Ok(None) => break,
                Err(err) => {
                    valid = err.is_timeout();
                    break;
                }
            }
        }
    }
    bandwidth_sample(http, start.elapsed(), bytes, valid)
}

async fn probe(host: &str, addr: SocketAddr, path: Option<&str>) -> Option<Value> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .no_gzip()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(nzbrush_engine::http_client::FIXED_USER_AGENT)
        .resolve(host, addr)
        .timeout(if path.is_some() {
            BANDWIDTH_TIMEOUT
        } else {
            Duration::from_secs(5)
        })
        .build()
        .ok()?;
    let start = Instant::now();
    if let Some(path) = path {
        let path = if path.is_empty() { "/" } else { path };
        let res = client
            .get(format!("https://{host}{path}"))
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::RANGE, format!("bytes=0-{}", BANDWIDTH_LIMIT - 1))
            .send()
            .await
            .ok()?;
        return Some(bandwidth(res, start).await);
    }
    let mut res = client.get(format!("https://{host}/")).send().await.ok()?;
    let mut result = json!({"http":res.status().as_u16(),"elapsed_ms":start.elapsed().as_millis()});
    if res.status().is_success() {
        let mut bytes = Vec::new();
        while let Ok(chunk) = res.chunk().await {
            let Some(part) = chunk else {
                if let Some(ip) = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
                    .filter(|ip| ip.is_ipv4() == addr.is_ipv4() && public(*ip))
                {
                    result["ip"] = json!(ip);
                }
                break;
            };
            if part.len() > 64 - bytes.len() {
                break;
            }
            bytes.extend_from_slice(&part);
        }
    }
    Some(result)
}

pub(super) async fn run(cfg: &Config, flag: Option<&str>) -> (StatusCode, Value) {
    let path = match flag {
        None | Some("0") => None,
        Some("1") if cfg.ipv6_staging && valid_path(&cfg.selftest_path) => {
            Some(cfg.selftest_path.as_str())
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                json!({"status":false,"error":"Enable bandwidth diagnostics and configure a valid public test path first"}),
            )
        }
    };
    let host = cfg.selftest_host.to_ascii_lowercase();
    if !valid_host(&host) {
        return (
            StatusCode::BAD_REQUEST,
            json!({"status":false,"error":"Save a public test hostname first"}),
        );
    }
    let Ok(_permit) = ACTIVE_TEST.try_acquire() else {
        return (
            StatusCode::CONFLICT,
            json!({"status":false,"error":"Network diagnostics already running"}),
        );
    };
    let Ok(Ok(addresses)) = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    else {
        return (
            StatusCode::BAD_GATEWAY,
            json!({"status":false,"error":"DNS lookup failed"}),
        );
    };
    let targets: Vec<_> = addresses.filter(|addr| public(addr.ip())).collect();
    let host = &host;
    let targets = &targets;
    let check = |v4| async move {
        let addr = targets.iter().find(|a| a.is_ipv4() == v4)?;
        probe(host, *addr, path).await
    };
    // Do not make the two address families compete for the same bandwidth.
    let (v4, v6) = if path.is_some() {
        (check(true).await, check(false).await)
    } else {
        tokio::join!(check(true), check(false))
    };
    if v4.is_none() && v6.is_none() {
        return (
            StatusCode::BAD_GATEWAY,
            json!({"status":false,"error":"No reachable public HTTPS address"}),
        );
    }
    (StatusCode::OK, json!({"status":true,"ipv4":v4,"ipv6":v6}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostics_require_a_local_admin_and_unlocked_settings() {
        use crate::auth::{authorize_api_call, resolve_client_access, KeyScope};
        let mut cfg = Config {
            api_key: "test-only".into(),
            ..Config::default()
        };
        let access = |addr: &str| {
            resolve_client_access(&cfg, Some(addr.parse().unwrap()), &HeaderMap::new())
        };
        let local = access("127.0.0.1:9999");
        let remote = access("203.0.113.5:9999");
        let mode = "network_selftest";
        assert!(authorize_api_call(&cfg, mode, KeyScope::ApiKey, &local).is_ok());
        assert!(authorize_api_call(&cfg, mode, KeyScope::ApiKey, &remote).is_err());
        assert!(authorize_api_call(&cfg, mode, KeyScope::NzbKey, &local).is_err());
        cfg.config_lock = true;
        assert!(authorize_api_call(&cfg, mode, KeyScope::ApiKey, &local).is_err());
    }

    #[tokio::test]
    async fn explicit_bandwidth_gate_and_path_validation_precede_dns() {
        let mut cfg = Config {
            selftest_host: "example.org".into(),
            ..Config::default()
        };
        assert_eq!(run(&cfg, Some("1")).await.0, StatusCode::BAD_REQUEST);
        cfg.ipv6_staging = true;
        for path in [
            "https://example.org/file",
            "//example.org",
            "/api?secret=value",
            "/a/../b",
            "/a#test",
            "/%2f",
        ] {
            cfg.selftest_path = path.into();
            assert_eq!(run(&cfg, Some("1")).await.0, StatusCode::BAD_REQUEST);
        }
        cfg.selftest_path = "/speed/16M.bin".into();
        let _permit = ACTIVE_TEST.try_acquire().unwrap();
        assert_eq!(run(&cfg, Some("1")).await.0, StatusCode::CONFLICT);
        assert_eq!(run(&cfg, None).await.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn bandwidth_sample_limits_and_small_or_invalid_results() {
        let as_response = |status, len| {
            reqwest::Response::from(
                axum::http::Response::builder()
                    .status(status)
                    .body(vec![1u8; len])
                    .unwrap(),
            )
        };
        for (http, len) in [(301, 70000), (403, 70000), (200, 63)] {
            let sample = bandwidth(
                as_response(http, len),
                nzbrush_test_support::Stopwatch::start().started_at(),
            )
            .await;

            assert!(sample["bytes_per_sec"].is_null());
        }
        let sample = bandwidth(
            as_response(206, BANDWIDTH_LIMIT + 10),
            nzbrush_test_support::Stopwatch::start().started_at(),
        )
        .await;

        assert_eq!(sample["bytes"], BANDWIDTH_LIMIT);
        assert_eq!(
            bandwidth_sample(206, Duration::from_secs(2), 131072, true)["bytes_per_sec"],
            65536
        );
    }

    #[test]
    fn only_pinned_public_targets() {
        assert!(valid_host("ip.example.org"));
        for bad in [
            "",
            "http://host.test",
            "0x7f.1",
            "127.0.0.1",
            "::1",
            "user@host.net",
            "test.org:443",
            "host.local",
            "foo.test/path",
        ] {
            assert!(!valid_host(bad));
        }
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "100.64.1.1",
            "192.168.0.1",
            "169.254.2.4",
            "10.0.0.1",
            "172.16.1.1",
            "224.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
        ] {
            assert!(!public(bad.parse().unwrap()));
        }
        for ok in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public(ok.parse().unwrap()));
        }
    }
}
