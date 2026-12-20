use crate::protocol::{NntpError, NntpResult};
use base64::Engine;
use nzbrush_core::config::{IpVersion, ProxyConfig};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpSocket, TcpStream};
use url::Url;

/// Check whether `host` matches any entry in `no_proxy`.
pub fn is_no_proxy(host: &str, no_proxy: &[String]) -> bool {
    let h = host.to_ascii_lowercase();
    for entry in no_proxy {
        let p = entry.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if p == "*" || h == p {
            return true;
        }
        if let Some(suffix) = p.strip_prefix('.') {
            if h == suffix || h.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if h.ends_with(&format!(".{p}")) {
            return true;
        }
    }
    false
}

/// Returns `true` if `proxy_url` begins with an `http://` or `https://` scheme prefix (case-insensitive).
pub(crate) fn has_http_scheme_prefix(proxy_url: &str) -> bool {
    nzbrush_core::config::has_http_scheme_prefix(proxy_url)
}

/// Returns `true` if `proxy_url` uses a recognized SOCKS scheme (`socks4`, `socks4a`, `socks5`, `socks5h`).
pub fn is_socks_proxy_url(proxy_url: &str) -> bool {
    Url::parse(proxy_url.trim())
        .map(|u| {
            matches!(
                u.scheme().to_ascii_lowercase().as_str(),
                "socks4" | "socks4a" | "socks5" | "socks5h"
            )
        })
        .unwrap_or(false)
}

fn parse_and_validate_socks5_url(proxy_url: &str) -> NntpResult<Url> {
    nzbrush_core::config::validate_socks5_proxy_url(proxy_url).map_err(NntpError::Proxy)
}

/// Establish a TCP connection to `target_host:target_port`, routing strictly through
/// SOCKS5 or HTTP CONNECT when configured. NEVER silently falls back to direct
/// connection if a configured proxy fails.
///
/// `socks5_url` routes NNTP over SOCKS5. Reject SOCKS4/4a before opening a socket
/// instead of falling back to a direct connection. When `socks5_url` is unset, `http_proxy` /
/// `https_proxy` route NNTP over HTTP CONNECT by default (`proxy.nntp_over_http_connect = true`)
/// unless explicitly disabled (`false`).
pub async fn connect_tcp_with_proxy(
    target_host: &str,
    target_port: u16,
    ip_version: IpVersion,
    proxy: &ProxyConfig,
    timeout: Duration,
) -> NntpResult<TcpStream> {
    let bypassed = is_no_proxy(target_host, &proxy.no_proxy);
    let source = match proxy.outgoing_nntp_ip.trim() {
        "" => None,
        raw => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| NntpError::ConnectFailed("Invalid outgoing NNTP IP address".into()))?,
        ),
    };
    let default_family = if proxy.nntp_ipv4_only {
        IpVersion::V4Only
    } else {
        IpVersion::Auto
    };

    if !bypassed {
        if let Some(ref socks_url) = proxy.socks5_url {
            let trimmed = socks_url.trim();
            if !trimmed.is_empty() && !has_http_scheme_prefix(trimmed) {
                return tokio::time::timeout(
                    timeout,
                    connect_via_socks5(trimmed, target_host, target_port, default_family, source),
                )
                .await
                .map_err(|_| NntpError::Timeout)?;
            }
        }

        if let Some(proxy_url) = proxy.nntp_http_connect_proxy() {
            return tokio::time::timeout(
                timeout,
                connect_via_http_connect(
                    proxy_url,
                    target_host,
                    target_port,
                    default_family,
                    source,
                ),
            )
            .await
            .map_err(|_| NntpError::Timeout)?;
        }
    }

    // Direct TCP connect with optional IPv4/IPv6 filtering
    tokio::time::timeout(
        timeout,
        connect_direct(
            target_host,
            target_port,
            if ip_version == IpVersion::Auto {
                default_family
            } else {
                ip_version
            },
            source,
        ),
    )
    .await
    .map_err(|_| NntpError::Timeout)?
}

async fn connect_direct(
    host: &str,
    port: u16,
    ip_version: IpVersion,
    source: Option<IpAddr>,
) -> NntpResult<TcpStream> {
    let addrs: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|e| {
            NntpError::ConnectFailed(format!("DNS resolve failed for {host}:{port}: {e}"))
        })?
        .filter(|addr| source.is_none_or(|ip| ip.is_ipv4() == addr.is_ipv4()))
        .filter(|addr| match ip_version {
            IpVersion::Auto => true,
            IpVersion::V4Only => addr.is_ipv4(),
            IpVersion::V6Only => addr.is_ipv6(),
        })
        .collect();

    if addrs.is_empty() {
        return Err(NntpError::ConnectFailed(format!(
            "No matching IP addresses for {host}:{port} ({ip_version:?})"
        )));
    }

    #[cfg(not(target_os = "linux"))]
    const SOCKET_RECV_BUF_BYTES: u32 = 1024 * 1024;
    let mut last_err = None;
    for addr in addrs {
        let sock_res = if addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        };
        let connect_res = match sock_res {
            Ok(sock) => {
                // On Linux, `SO_RCVBUF` sets `SOCK_RCVBUF_LOCK`, disabling kernel TCP receive
                // window auto-tuning (`tcp_moderate_rcvbuf`) and clamping the window to
                // `net.core.rmem_max`. Leave Linux sockets unlocked for auto-tuning.
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = sock.set_recv_buffer_size(SOCKET_RECV_BUF_BYTES);
                }
                let _ = sock.set_nodelay(true);
                if let Some(ip) = source {
                    sock.bind(SocketAddr::new(ip, 0)).map_err(|e| {
                        NntpError::ConnectFailed(format!("Cannot bind outgoing NNTP IP: {e}"))
                    })?;
                }
                sock.connect(addr).await
            }
            Err(e) if source.is_some() => Err(e),
            Err(_) => TcpStream::connect(addr).await,
        };
        match connect_res {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(NntpError::ConnectFailed(format!(
        "Failed connecting to {host}:{port}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown".into())
    )))
}

async fn connect_proxy_endpoint(
    parsed: &Url,
    proxy_port: u16,
    kind: &str,
    family: IpVersion,
    source: Option<IpAddr>,
) -> NntpResult<TcpStream> {
    let display_host = parsed
        .host_str()
        .ok_or_else(|| NntpError::Proxy(format!("{kind} URL missing host")))?;
    let host = display_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(display_host);
    let stream = connect_direct(host, proxy_port, family, source)
        .await
        .map_err(|e| {
            NntpError::ConnectFailed(format!(
                "Cannot connect to {kind} proxy {display_host}:{proxy_port}: {e}"
            ))
        })?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// RFC 1928 + RFC 1929 SOCKS5 client with remote DNS resolution (ATYP=0x03 for hostnames).
async fn connect_via_socks5(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    family: IpVersion,
    source: Option<IpAddr>,
) -> NntpResult<TcpStream> {
    let parsed = parse_and_validate_socks5_url(proxy_url)?;
    let proxy_port = parsed.port().unwrap_or(1080);

    let mut stream = connect_proxy_endpoint(&parsed, proxy_port, "SOCKS5", family, source).await?;

    let has_auth = !parsed.username().is_empty() || parsed.password().is_some();
    if has_auth {
        // Offer no-auth (0x00) and username/password (0x02)
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 greeting write failed: {e}")))?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 greeting write failed: {e}")))?;
    }

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 method response failed: {e}")))?;
    if method_resp[0] != 0x05 {
        return Err(NntpError::Proxy("Invalid SOCKS5 version from proxy".into()));
    }
    match method_resp[1] {
        0x00 => {} // No authentication required
        0x02 => {
            // RFC 1929 username/password subnegotiation
            let user = percent_decode(parsed.username());
            let pass = percent_decode(parsed.password().unwrap_or(""));
            if user.len() > 255 || pass.len() > 255 {
                return Err(NntpError::Proxy(
                    "SOCKS5 username/password exceeds 255 bytes".into(),
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user.as_bytes());
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass.as_bytes());
            stream
                .write_all(&auth_req)
                .await
                .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 auth write failed: {e}")))?;
            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 auth read failed: {e}")))?;
            if auth_resp[1] != 0x00 {
                return Err(NntpError::AuthFailed(format!(
                    "SOCKS5 authentication rejected (status {})",
                    auth_resp[1]
                )));
            }
        }
        0xFF => {
            return Err(NntpError::AuthFailed(
                "SOCKS5 proxy authentication required or rejected offered methods".into(),
            ));
        }
        other => {
            return Err(NntpError::Proxy(format!(
                "Unsupported SOCKS5 auth method: 0x{other:02x}"
            )));
        }
    }

    // Build CONNECT request: always send domain names as ATYP=0x03 so proxy resolves DNS remotely!
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if target_host.len() > 255 {
            return Err(NntpError::Proxy("Target hostname exceeds 255 bytes".into()));
        }
        req.push(0x03); // Domain name (remote DNS resolution)
        req.push(target_host.len() as u8);
        req.extend_from_slice(target_host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 CONNECT write failed: {e}")))?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.map_err(|e| {
        NntpError::ConnectFailed(format!("SOCKS5 CONNECT response read failed: {e}"))
    })?;
    if hdr[0] != 0x05 {
        return Err(NntpError::Proxy("Invalid SOCKS5 reply version".into()));
    }
    // Network/host unreachable, refused, or TTL expired. Authentication,
    // policy and unsupported-command failures remain terminal proxy errors.
    if matches!(hdr[1], 0x03..=0x06) {
        return Err(NntpError::ConnectFailed(format!(
            "SOCKS5 CONNECT failed with reply code 0x{:02x}",
            hdr[1]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(NntpError::Proxy(format!(
            "SOCKS5 CONNECT failed with reply code 0x{:02x}",
            hdr[1]
        )));
    }

    // Consume BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 reply read error: {e}")))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 reply read error: {e}")))?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 reply read error: {e}")))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| NntpError::ConnectFailed(format!("SOCKS5 reply read error: {e}")))?;
        }
        other => {
            return Err(NntpError::Proxy(format!(
                "Invalid SOCKS5 reply ATYP 0x{other:02x}"
            )));
        }
    }

    Ok(stream)
}

fn parse_http_connect_proxy_endpoint(proxy_url: &str) -> NntpResult<(Url, String, u16)> {
    nzbrush_core::config::validate_nntp_http_connect_proxy_url(proxy_url)
        .map_err(|e| NntpError::Proxy(format!("Invalid HTTP proxy URL: {e}")))
}

/// HTTP CONNECT forward proxy tunnel.
async fn connect_via_http_connect(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    family: IpVersion,
    source: Option<IpAddr>,
) -> NntpResult<TcpStream> {
    let (parsed, _proxy_host, proxy_port) = parse_http_connect_proxy_endpoint(proxy_url)?;
    let mut stream = connect_proxy_endpoint(&parsed, proxy_port, "HTTP", family, source).await?;

    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let user = percent_decode(parsed.username());
        let pass = percent_decode(parsed.password().unwrap_or(""));
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| NntpError::ConnectFailed(format!("HTTP CONNECT write failed: {e}")))?;

    // Read response headers until `\r\n\r\n` or `\n\n` (capped at 16 KiB).
    let mut resp = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let mut saw_eoh = false;
    while resp.len() < 16384 {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| NntpError::ConnectFailed(format!("HTTP CONNECT read failed: {e}")))?;
        if n == 0 {
            return Err(NntpError::ConnectFailed(
                "HTTP proxy closed connection during CONNECT".into(),
            ));
        }
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") || resp.ends_with(b"\n\n") {
            saw_eoh = true;
            break;
        }
    }
    if !saw_eoh {
        return Err(NntpError::Proxy(
            "HTTP CONNECT response headers exceeded 16 KiB".into(),
        ));
    }

    let resp_str = String::from_utf8_lossy(&resp);
    let status_line = resp_str.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if code == 407 {
        return Err(NntpError::AuthFailed(
            "HTTP CONNECT proxy authentication required (407)".into(),
        ));
    }
    if matches!(code, 408 | 502 | 503 | 504) {
        return Err(NntpError::ConnectFailed(format!(
            "HTTP CONNECT temporarily unavailable: {status_line}"
        )));
    }
    if code != 200 {
        return Err(NntpError::Proxy(format!(
            "HTTP CONNECT rejected: {status_line}"
        )));
    }

    Ok(stream)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn outgoing_nntp_ip_is_enforced_for_every_local_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg = nzbrush_core::config::Config {
            outgoing_nntp_ip: "127.0.0.1".into(),
            ..Default::default()
        };
        let timeout = Duration::from_secs(2);
        let direct = connect_tcp_with_proxy(
            "127.0.0.1",
            addr.port(),
            IpVersion::Auto,
            &cfg.nntp_network(),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(direct.local_addr().unwrap().ip(), addr.ip());
        drop(listener.accept().await.unwrap());
        for source in ["::1", "invalid", "192.0.2.99"] {
            cfg.outgoing_nntp_ip = source.into();
            for route in ["direct", "socks5", "http"] {
                cfg.proxy.socks5_url = (route == "socks5").then(|| format!("socks5://{addr}"));
                cfg.proxy.http_proxy = (route == "http").then(|| format!("http://{addr}"));
                let outcome = connect_tcp_with_proxy(
                    "127.0.0.1",
                    addr.port(),
                    IpVersion::Auto,
                    &cfg.nntp_network(),
                    timeout,
                )
                .await;
                assert!(matches!(outcome, Err(NntpError::ConnectFailed(_))));
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn ipv6_servers_filters_auto_without_clobbering_explicit_v6() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let cfg = nzbrush_core::config::Config {
            ipv6_servers: false,
            ..Default::default()
        };
        let timeout = Duration::from_secs(2);
        let network = cfg.nntp_network();
        assert!(
            connect_tcp_with_proxy("::1", port, IpVersion::Auto, &network, timeout)
                .await
                .is_err()
        );
        assert!(
            connect_tcp_with_proxy("::1", port, IpVersion::V6Only, &network, timeout)
                .await
                .is_ok()
        );
    }

    #[test]
    fn socks_scheme_guard_accepts_only_socks_schemes() {
        assert!(is_socks_proxy_url("socks5://127.0.0.1:1080"));
        assert!(is_socks_proxy_url("socks5h://user:pass@127.0.0.1:1080"));
        assert!(is_socks_proxy_url("socks4://127.0.0.1:1080"));
        assert!(is_socks_proxy_url("socks4a://127.0.0.1:1080"));
        assert!(is_socks_proxy_url("SOCKS5://127.0.0.1:1080"));
        assert!(!is_socks_proxy_url("http://127.0.0.1:8080"));
        assert!(!is_socks_proxy_url("https://127.0.0.1:8443"));
        assert!(!is_socks_proxy_url("not-a-url"));
    }

    #[tokio::test]
    async fn named_nntp_proxy_overrides_global_bypass_and_fails_closed() {
        let (addr, task) = spawn_one_shot_proxy(|mut socket| async move {
            let mut req = [0; 512];
            let n = socket.read(&mut req).await.unwrap();
            assert!(req[..n].starts_with(b"CONNECT news.invalid:119 HTTP/1.1"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n200 Ready\r\n")
                .await
                .unwrap();
            let mut buf = [0; 200];
            while socket.read(&mut buf).await.unwrap_or(0) > 0 {
                if socket.write_all(b"200 Ready\r\n").await.is_err() {
                    break;
                }
            }
        })
        .await;
        let mut proxy = ProxyConfig {
            no_proxy: vec!["*".into()],
            ..Default::default()
        };
        let server = nzbrush_core::config::ServerConfig {
            host: "news.invalid".into(),
            port: 119,
            proxy_name: "test".into(),
            timeout_secs: 2,
            ..Default::default()
        };
        assert!(matches!(
            crate::client::NntpConnection::connect(&server, &proxy).await,
            Err(NntpError::Proxy(_))
        ));
        proxy
            .named_proxies
            .insert("test".into(), format!("http://{addr}"));
        crate::client::NntpConnection::connect(&server, &proxy)
            .await
            .unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn provider_can_bypass_unavailable_global_proxy() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut server = nzbrush_core::config::ServerConfig {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            ssl: false,
            timeout_secs: 2,
            ..Default::default()
        };
        let proxy = ProxyConfig {
            socks5_url: Some("invalid://bad".into()),
            ..Default::default()
        };
        assert!(server.use_proxy);
        assert!(crate::client::NntpConnection::connect(&server, &proxy)
            .await
            .is_err());
        server.use_proxy = false;
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"200 ready\r\n").await.unwrap();
            let mut b = [0; 200];
            while tokio::io::AsyncReadExt::read(&mut s, &mut b)
                .await
                .unwrap_or(0)
                > 0
            {
                if s.write_all(b"200 ready\r\n").await.is_err() {
                    break;
                }
            }
        });
        crate::client::NntpConnection::connect(&server, &proxy)
            .await
            .unwrap();
        task.abort();
    }
    #[tokio::test]
    async fn unsupported_proxy_protocols_fail_before_opening_a_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for scheme in ["https", "socks4", "socks4a"] {
            let url = format!("{scheme}://user:secret@{addr}");
            let mut config = ProxyConfig::default();
            if scheme == "https" {
                config.https_proxy = Some(url);
                config.nntp_over_http_connect = nzbrush_core::config::NntpHttpConnectMode::Enabled;
            } else {
                config.socks5_url = Some(url);
            }
            let err = connect_tcp_with_proxy(
                "127.0.0.1",
                addr.port(),
                IpVersion::V4Only,
                &config,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, NntpError::Proxy(msg) if msg.contains("Unsupported") && msg.contains(scheme) && !msg.contains("secret"))
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn nntp_skips_http_proxy_when_http_connect_explicitly_disabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move { listener.accept().await.is_ok() });

        let proxy = ProxyConfig {
            socks5_url: Some("http://127.0.0.1:1".into()),
            http_proxy: Some("http://127.0.0.1:1".into()),
            https_proxy: Some("https://127.0.0.1:1".into()),
            no_proxy: Vec::new(),
            nntp_over_http_connect: nzbrush_core::config::NntpHttpConnectMode::Disabled,
            ..Default::default()
        };

        let stream = connect_tcp_with_proxy(
            "127.0.0.1",
            target_port,
            IpVersion::V4Only,
            &proxy,
            Duration::from_secs(2),
        )
        .await
        .expect("NNTP must connect directly when only HTTP proxy schemes are configured");
        drop(stream);
        assert!(accept_task.await.unwrap());
    }

    #[tokio::test]
    async fn malformed_socks5_urls_never_fall_through_to_direct_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();

        for bad_url in [
            "socks5://user:p@ss@127.0.0.1:1080",
            "socks://user:secret@127.0.0.1:1080",
            "socks5://:1080",
            "socks5://",
            "127.0.0.1:1080",
            "socks5://127.0.0.1:99999",
            "socks5://127.0.0.1:0",
            "socks5://127.0.0.1:",
        ] {
            let proxy = ProxyConfig {
                socks5_url: Some(bad_url.to_string()),
                ..Default::default()
            };
            let err = connect_tcp_with_proxy(
                "127.0.0.1",
                target_port,
                IpVersion::V4Only,
                &proxy,
                Duration::from_secs(1),
            )
            .await
            .expect_err(&format!("malformed socks5_url {bad_url:?} must error"));
            assert!(
                matches!(&err, NntpError::Proxy(msg) if !msg.contains("secret") && !msg.contains("p@ss")),
                "expected redacted NntpError::Proxy for {bad_url:?}, got {err:?}"
            );
        }

        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "target server must never receive a direct leaked connection"
        );
    }

    async fn spawn_one_shot_proxy<F, Fut>(
        handler: F,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            handler(sock).await;
        });
        (addr, srv)
    }

    #[tokio::test]
    async fn socks5_auth_rejection_and_0xff_classify_as_auth_failed() {
        // 1. Proxy requires auth and rejects offered no-auth method with 0xFF
        {
            let (proxy_addr, srv) = spawn_one_shot_proxy(|mut sock| async move {
                let mut greet = [0u8; 3];
                sock.read_exact(&mut greet).await.unwrap();
                sock.write_all(&[0x05, 0xFF]).await.unwrap();
            })
            .await;
            let cfg = ProxyConfig {
                socks5_url: Some(format!("socks5://{proxy_addr}")),
                ..Default::default()
            };
            let err = connect_tcp_with_proxy(
                "news.example.invalid",
                563,
                IpVersion::Auto,
                &cfg,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, NntpError::AuthFailed(msg) if msg.contains("SOCKS5")),
                "expected AuthFailed for 0xFF, got {err:?}"
            );
            srv.await.unwrap();
        }

        // 2. Proxy accepts RFC 1929 (0x02) and rejects credentials with status 0x01
        {
            let (proxy_addr, srv) = spawn_one_shot_proxy(|mut sock| async move {
                let mut greet = [0u8; 4];
                sock.read_exact(&mut greet).await.unwrap();
                sock.write_all(&[0x05, 0x02]).await.unwrap();
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await.unwrap();
                sock.write_all(&[0x01, 0x01]).await.unwrap();
            })
            .await;
            let cfg = ProxyConfig {
                socks5_url: Some(format!("socks5://alice:wrongpass@{proxy_addr}")),
                ..Default::default()
            };
            let err = connect_tcp_with_proxy(
                "news.example.invalid",
                563,
                IpVersion::Auto,
                &cfg,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, NntpError::AuthFailed(msg) if msg.contains("SOCKS5") && !msg.contains("wrongpass")),
                "expected redacted AuthFailed for bad SOCKS5 password, got {err:?}"
            );
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_connect_accepts_lf_headers_and_rejects_16kib_overflow() {
        // 1. Bare `\n\n` end-of-headers works without consuming tunnel payload
        {
            let (proxy_addr, srv) = spawn_one_shot_proxy(|mut sock| async move {
                let mut req = [0u8; 256];
                let _ = sock.read(&mut req).await.unwrap();
                sock.write_all(
                    b"HTTP/1.1 200 Connection Established\nProxy-Agent: mock\n\n200 Ready\r\n",
                )
                .await
                .unwrap();
            })
            .await;
            let cfg = ProxyConfig {
                http_proxy: Some(format!("http://{proxy_addr}")),
                nntp_over_http_connect: nzbrush_core::config::NntpHttpConnectMode::Enabled,
                ..Default::default()
            };
            let mut stream = connect_tcp_with_proxy(
                "news.example.invalid",
                119,
                IpVersion::Auto,
                &cfg,
                Duration::from_secs(2),
            )
            .await
            .expect("bare LF HTTP CONNECT headers must succeed");
            let mut banner = [0u8; 11];
            stream.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"200 Ready\r\n");
            srv.await.unwrap();
        }

        // 2. >16 KiB headers without terminator fail with NntpError::Proxy
        {
            let (proxy_addr, srv) = spawn_one_shot_proxy(|mut sock| async move {
                let mut req = [0u8; 256];
                let _ = sock.read(&mut req).await.unwrap();
                let mut huge = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
                huge.resize(17000, b'A');
                let _ = sock.write_all(&huge).await;
            })
            .await;
            let cfg = ProxyConfig {
                http_proxy: Some(format!("http://{proxy_addr}")),
                nntp_over_http_connect: nzbrush_core::config::NntpHttpConnectMode::Enabled,
                ..Default::default()
            };
            let err = connect_tcp_with_proxy(
                "news.example.invalid",
                119,
                IpVersion::Auto,
                &cfg,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, NntpError::Proxy(msg) if msg.contains("16 KiB")),
                "expected 16 KiB overflow Proxy error, got {err:?}"
            );
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn nntp_routes_through_http_proxy_by_default_without_explicit_flag() {
        let (proxy_addr, srv) = spawn_one_shot_proxy(|mut sock| async move {
            let mut req = [0u8; 256];
            let n = sock.read(&mut req).await.unwrap();
            let req_str = String::from_utf8_lossy(&req[..n]);
            assert!(
                req_str.starts_with("CONNECT news.example.invalid:563 HTTP/1.1\r\n"),
                "unexpected CONNECT request: {req_str:?}"
            );
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n200 Ready\r\n")
                .await
                .unwrap();
        })
        .await;

        let cfg = ProxyConfig {
            http_proxy: Some(format!("http://{proxy_addr}")),
            ..Default::default()
        };
        assert_eq!(
            cfg.nntp_over_http_connect,
            nzbrush_core::config::NntpHttpConnectMode::Auto
        );
        assert_eq!(
            crate::client::proxy_mode_for("news.example.invalid", &cfg),
            "http_connect"
        );
        let mut stream = connect_tcp_with_proxy(
            "news.example.invalid",
            563,
            IpVersion::Auto,
            &cfg,
            Duration::from_secs(2),
        )
        .await
        .expect("NNTP must default to routing over configured http_proxy");
        let mut banner = [0u8; 11];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"200 Ready\r\n");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn auto_mode_stays_direct_for_https_only_proxy_and_resolves_explicit_port_80() {
        let (_, host_80, port_80) =
            parse_http_connect_proxy_endpoint("http://127.0.0.1:80").unwrap();
        assert_eq!((host_80.as_str(), port_80), ("127.0.0.1", 80));
        let (_, host_default, port_default) =
            parse_http_connect_proxy_endpoint("http://127.0.0.1").unwrap();
        assert_eq!((host_default.as_str(), port_default), ("127.0.0.1", 80));
        let (_, host_8080, port_8080) =
            parse_http_connect_proxy_endpoint("http://127.0.0.1:8080").unwrap();
        assert_eq!((host_8080.as_str(), port_8080), ("127.0.0.1", 8080));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move { listener.accept().await.is_ok() });

        let cfg = ProxyConfig {
            https_proxy: Some("https://127.0.0.1:8443".into()),
            ..Default::default()
        };
        assert_eq!(crate::client::proxy_mode_for("127.0.0.1", &cfg), "direct");
        let stream = connect_tcp_with_proxy(
            "127.0.0.1",
            target_port,
            IpVersion::V4Only,
            &cfg,
            Duration::from_secs(2),
        )
        .await
        .expect("Auto mode must keep NNTP direct when only an https:// proxy is configured");
        drop(stream);
        assert!(accept_task.await.unwrap());
    }

    #[tokio::test]
    async fn ipv6_literal_http_connect_and_socks5_proxies_connect_without_bracket_lookup_error() {
        let Ok(http_listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let http_port = http_listener.local_addr().unwrap().port();
        let http_task = tokio::spawn(async move {
            let (mut sock, _) = http_listener.accept().await.unwrap();
            let mut req = vec![0u8; 512];
            let n = sock.read(&mut req).await.unwrap();
            let req_str = String::from_utf8_lossy(&req[..n]).to_string();
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            req_str
        });

        let http_cfg = ProxyConfig {
            http_proxy: Some(format!("http://[::1]:{http_port}")),
            ..Default::default()
        };
        let http_stream = connect_tcp_with_proxy(
            "news.example.com",
            563,
            IpVersion::Auto,
            &http_cfg,
            Duration::from_secs(2),
        )
        .await
        .expect("IPv6 literal HTTP CONNECT proxy must connect directly via SocketAddr");
        drop(http_stream);
        let connect_req = http_task.await.unwrap();
        assert!(connect_req.starts_with("CONNECT news.example.com:563 HTTP/1.1\r\n"));

        let Ok(socks_listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let socks_port = socks_listener.local_addr().unwrap().port();
        let socks_task = tokio::spawn(async move {
            let (mut sock, _) = socks_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0..4], [0x05, 0x01, 0x00, 0x03]);
            let domain_len = hdr[4] as usize;
            let mut rest = vec![0u8; domain_len + 2];
            sock.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest[..domain_len], b"news.example.com");
            assert_eq!(
                u16::from_be_bytes([rest[domain_len], rest[domain_len + 1]]),
                563
            );

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
        });

        let socks_cfg = ProxyConfig {
            socks5_url: Some(format!("socks5://[::1]:{socks_port}")),
            ..Default::default()
        };
        let socks_stream = connect_tcp_with_proxy(
            "news.example.com",
            563,
            IpVersion::Auto,
            &socks_cfg,
            Duration::from_secs(2),
        )
        .await
        .expect("IPv6 literal SOCKS5 proxy must connect directly via SocketAddr");
        drop(socks_stream);
        socks_task.await.unwrap();
    }
}
