use base64::Engine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Recorded tunnel/request through MockSocks5Proxy or MockHttpProxy.
#[derive(Debug, Clone)]
pub struct ProxyEvent {
    pub protocol: String, // "socks5" or "http_connect" or "http_forward"
    pub target_host: String,
    pub target_port: u16,
    pub auth_ok: bool,
    pub resolved_via_override: bool,
}

#[derive(Default)]
pub struct MockProxyState {
    /// Optional required `(username, password)`.
    pub auth: Mutex<Option<(String, String)>>,
    /// Remote DNS table: hostname -> SocketAddr (simulates proxy-side DNS resolution, !).
    pub dns_overrides: Mutex<HashMap<String, SocketAddr>>,
    /// Logged proxy events.
    pub events: Mutex<Vec<ProxyEvent>>,
}

/// Local RFC 1928/1929 SOCKS5 proxy server with remote DNS overrides.
pub struct MockSocks5Proxy {
    pub addr: SocketAddr,
    pub state: Arc<MockProxyState>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockSocks5Proxy {
    pub async fn start(state: Arc<MockProxyState>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = st.clone();
                tokio::spawn(async move {
                    let _ = handle_socks5(stream, s).await;
                });
            }
        });
        Self {
            addr,
            state,
            handle,
        }
    }

    pub fn shutdown(&self) {
        self.handle.abort();
    }
}

impl Drop for MockSocks5Proxy {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_socks5(mut client: TcpStream, state: Arc<MockProxyState>) -> std::io::Result<()> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).await?;

    let expected_auth = state.auth.lock().clone();
    if let Some((eu, ep)) = expected_auth {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            state.events.lock().push(ProxyEvent {
                protocol: "socks5".into(),
                target_host: String::new(),
                target_port: 0,
                auth_ok: false,
                resolved_via_override: false,
            });
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;
        let mut ver = [0u8; 2];
        client.read_exact(&mut ver).await?;
        let mut u = vec![0u8; ver[1] as usize];
        client.read_exact(&mut u).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut p = vec![0u8; plen[0] as usize];
        client.read_exact(&mut p).await?;
        let u_s = String::from_utf8_lossy(&u);
        let p_s = String::from_utf8_lossy(&p);
        if u_s != eu || p_s != ep {
            client.write_all(&[0x01, 0x01]).await?;
            state.events.lock().push(ProxyEvent {
                protocol: "socks5".into(),
                target_host: String::new(),
                target_port: 0,
                auth_ok: false,
                resolved_via_override: false,
            });
            return Ok(());
        }
        client.write_all(&[0x01, 0x00]).await?;
    } else {
        client.write_all(&[0x05, 0x00]).await?;
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            IpAddr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            IpAddr::from(ip).to_string()
        }
        _ => return Ok(()),
    };
    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    let override_addr = state.dns_overrides.lock().get(&host).copied();
    let resolved_via_override = override_addr.is_some();
    state.events.lock().push(ProxyEvent {
        protocol: "socks5".into(),
        target_host: host.clone(),
        target_port: port,
        auth_ok: true,
        resolved_via_override,
    });

    let upstream = match override_addr {
        Some(sa) => TcpStream::connect(sa).await,
        None => TcpStream::connect((host.as_str(), port)).await,
    };

    let mut upstream = match upstream {
        Ok(u) => u,
        Err(_) => {
            client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// Local HTTP Forward & CONNECT proxy server.
pub struct MockHttpProxy {
    pub addr: SocketAddr,
    pub state: Arc<MockProxyState>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockHttpProxy {
    pub async fn start(state: Arc<MockProxyState>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = st.clone();
                tokio::spawn(async move {
                    let _ = handle_http_proxy(stream, s).await;
                });
            }
        });
        Self {
            addr,
            state,
            handle,
        }
    }

    pub fn shutdown(&self) {
        self.handle.abort();
    }
}

impl Drop for MockHttpProxy {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_http_proxy(
    mut client: TcpStream,
    state: Arc<MockProxyState>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut b = [0u8; 1];
    while buf.len() < 16384 {
        let n = client.read(&mut b).await?;
        if n == 0 {
            return Ok(());
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let req_str = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = req_str.lines();
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    // Check Proxy-Authorization if required
    let expected_auth = state.auth.lock().clone();
    if let Some((eu, ep)) = expected_auth {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{eu}:{ep}"))
        );
        let provided = req_str.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("proxy-authorization") {
                Some(v.trim().to_string())
            } else {
                None
            }
        });
        if provided.as_deref() != Some(expected.as_str()) {
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            state.events.lock().push(ProxyEvent {
                protocol: "http_connect".into(),
                target_host: target.to_string(),
                target_port: 0,
                auth_ok: false,
                resolved_via_override: false,
            });
            return Ok(());
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = target
            .rsplit_once(':')
            .map(|(h, p)| (h.to_string(), p.parse::<u16>().unwrap_or(443)))
            .unwrap_or((target.to_string(), 443));
        let override_addr = state.dns_overrides.lock().get(&host).copied();
        state.events.lock().push(ProxyEvent {
            protocol: "http_connect".into(),
            target_host: host.clone(),
            target_port: port,
            auth_ok: true,
            resolved_via_override: override_addr.is_some(),
        });

        let upstream = match override_addr {
            Some(sa) => TcpStream::connect(sa).await,
            None => TcpStream::connect((host.as_str(), port)).await,
        };
        let mut upstream = match upstream {
            Ok(u) => u,
            Err(_) => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    } else if let Ok(url) = url::Url::parse(target) {
        // Plain HTTP forward proxy request (`GET http://host:port/path HTTP/1.1`)
        let host = url.host_str().unwrap_or("").to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let override_addr = state.dns_overrides.lock().get(&host).copied();
        state.events.lock().push(ProxyEvent {
            protocol: "http_forward".into(),
            target_host: host.clone(),
            target_port: port,
            auth_ok: true,
            resolved_via_override: override_addr.is_some(),
        });
        let upstream = match override_addr {
            Some(sa) => TcpStream::connect(sa).await,
            None => TcpStream::connect((host.as_str(), port)).await,
        };
        let mut upstream = match upstream {
            Ok(u) => u,
            Err(_) => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Ok(());
            }
        };
        let path_q = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let rewritten_first = format!("{method} {path_q} HTTP/1.1\r\n");
        let rest_headers: String = req_str
            .split_once("\r\n")
            .map(|(_, r)| r.to_string())
            .unwrap_or_default();
        upstream.write_all(rewritten_first.as_bytes()).await?;
        upstream.write_all(rest_headers.as_bytes()).await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }

    Ok(())
}
