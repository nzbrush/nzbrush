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

async fn probe(host: &str, addr: SocketAddr) -> Option<Value> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .no_gzip()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(nzbrush_engine::http_client::FIXED_USER_AGENT)
        .resolve(host, addr)
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
    let start = Instant::now();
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

pub(super) async fn run(host: &str) -> (StatusCode, Value) {
    let host = host.to_ascii_lowercase();
    if !valid_host(&host) {
        return (
            StatusCode::BAD_REQUEST,
            json!({"status":false,"error":"Save a public test hostname first"}),
        );
    }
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
        probe(host, *addr).await
    };
    let (v4, v6) = tokio::join!(check(true), check(false));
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
