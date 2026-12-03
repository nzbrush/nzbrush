use axum::http::HeaderMap;
use nzbrush_core::config::{Config, InetExposure};
use std::net::{IpAddr, SocketAddr};

/// Authenticated key scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyScope {
    None,
    Invalid,
    NzbKey,
    ApiKey,
}

/// Client locality & reverse-proxy trust assessment (`xff_trusted_hosts`).
#[derive(Debug, Clone)]
pub struct ClientAccess {
    pub peer_ip: IpAddr,
    pub effective_ip: IpAddr,
    pub via_trusted_proxy: bool,
    pub is_local: bool,
}

/// Determine effective client IP while enforcing `xff_trusted_hosts`.
/// Untrusted peers CANNOT spoof `X-Forwarded-For` to appear local!
pub fn resolve_client_access(
    cfg: &Config,
    peer_addr: Option<SocketAddr>,
    headers: &HeaderMap,
) -> ClientAccess {
    let peer_ip = peer_addr
        .map(|s| s.ip())
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));

    let trusted_proxy = is_trusted_proxy(peer_ip, &cfg.xff_trusted_hosts);
    let mut effective_ip = peer_ip;
    let mut via_trusted_proxy = false;

    if trusted_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            // Leftmost IP in X-Forwarded-For is the original client
            if let Some(first) = xff.split(',').next() {
                if let Ok(parsed) = first.trim().parse::<IpAddr>() {
                    effective_ip = parsed;
                    via_trusted_proxy = true;
                }
            }
        }
    }

    let is_local = is_local_ip(effective_ip);
    ClientAccess {
        peer_ip,
        effective_ip,
        via_trusted_proxy,
        is_local,
    }
}

pub fn evaluate_key(cfg: &Config, provided: Option<&str>) -> KeyScope {
    let Some(k) = provided.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return KeyScope::None;
    };
    if !cfg.api_key.is_empty() && k == cfg.api_key {
        return KeyScope::ApiKey;
    }
    if !cfg.nzb_key.is_empty() && k == cfg.nzb_key {
        return KeyScope::NzbKey;
    }
    KeyScope::Invalid
}

/// Authorize an API `mode` against key scope, `config_lock`, and `inet_exposure`.
pub fn authorize_api_call(
    cfg: &Config,
    mode: &str,
    scope: KeyScope,
    client: &ClientAccess,
) -> Result<(), &'static str> {
    // Public endpoints
    if matches!(mode, "version" | "auth") {
        return Ok(());
    }

    // External access level gate
    if !client.is_local {
        match cfg.inet_exposure {
            InetExposure::LocalOnly => return Err("Access denied from external address"),
            InetExposure::AddNzb => {
                if !matches!(mode, "addfile" | "addurl" | "addlocalfile") {
                    return Err("External access restricted to adding NZBs");
                }
            }
            InetExposure::ApiOnly | InetExposure::FullApi | InetExposure::FullWebNoConfig => {
                if matches!(
                    mode,
                    "set_config"
                        | "del_config"
                        | "config"
                        | "set_server"
                        | "del_server"
                        | "set_category"
                        | "del_category"
                        | "restart"
                        | "restore"
                ) {
                    return Err("External configuration modification denied");
                }
            }
            InetExposure::FullWeb => {}
        }
    }

    // Key scope check
    match scope {
        KeyScope::None => return Err("API Key Required"),
        KeyScope::Invalid => return Err("API Key Incorrect"),
        KeyScope::NzbKey => {
            if !matches!(mode, "addfile" | "addurl" | "addlocalfile") {
                return Err("API Key Incorrect");
            }
        }
        KeyScope::ApiKey => {}
    }

    // Config lock check
    if cfg.config_lock
        && matches!(
            mode,
            "set_config"
                | "del_config"
                | "config"
                | "set_server"
                | "del_server"
                | "set_category"
                | "del_category"
                | "restart"
                | "restore"
        )
    {
        return Err("Configuration is locked");
    }

    Ok(())
}

pub fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_trusted_proxy(peer: IpAddr, trusted: &[String]) -> bool {
    let peer_s = peer.to_string();
    for entry in trusted {
        let e = entry.trim();
        if e.is_empty() {
            continue;
        }
        if e == "*" || e == peer_s {
            return true;
        }
        if let Ok(ip) = e.parse::<IpAddr>() {
            if ip == peer {
                return true;
            }
        }
        // Basic CIDR prefix support for IPv4 (e.g. 10.0.0.0/8, 127.0.0.0/8)
        if let Some((net_s, bits_s)) = e.split_once('/') {
            if let (Ok(IpAddr::V4(net)), Ok(bits), IpAddr::V4(p4)) =
                (net_s.parse::<IpAddr>(), bits_s.parse::<u32>(), peer)
            {
                if bits <= 32 {
                    let mask = if bits == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - bits)
                    };
                    if (u32::from(net) & mask) == (u32::from(p4) & mask) {
                        return true;
                    }
                }
            }
        }
    }
    false
}
