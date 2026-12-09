use axum::http::{HeaderMap, StatusCode};
use nzbrush_core::config::{Config, InetExposure};
use std::collections::HashMap;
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
    pub peer_is_trusted_proxy: bool,
    pub is_local: bool,
}

/// Determine effective client IP while enforcing `xff_trusted_hosts`.
/// Untrusted peers CANNOT spoof `X-Forwarded-For` to appear local, and external clients
/// behind trusted reverse proxies cannot prepend fake local IPs to bypass `LocalOnly`.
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
        if let Some(client_ip) = extract_xff_client_ip(headers, &cfg.xff_trusted_hosts) {
            effective_ip = client_ip;
            via_trusted_proxy = true;
        }
    }

    let is_local = is_local_ip(effective_ip);
    ClientAccess {
        peer_ip,
        effective_ip,
        via_trusted_proxy,
        peer_is_trusted_proxy: trusted_proxy,
        is_local,
    }
}

/// Extract the authentic client IP from `X-Forwarded-For` header(s) via standard
/// rightmost-untrusted proxy-chain traversal.
///
/// - Walks all `X-Forwarded-For` header values from right to left (RFC 9110 combines multiple
///   headers in order, so the rightmost entry of the last header is closest to us).
/// - Skips trailing entries that are themselves explicitly configured trusted proxies.
/// - Returns the first (rightmost) untrusted valid IP as the authentic client IP.
/// - If all valid entries are trusted proxies (e.g., internal proxy-to-proxy local forwarding),
///   returns the leftmost valid IP.
/// - On any non-UTF-8 header or unparseable/malformed token before finding an untrusted IP,
///   stops immediately (fail-closed: never trusts anything to the left of a malformed hop;
///   returns the last valid trusted hop seen, or `None` to fall back to `peer_ip`).
fn extract_xff_client_ip(headers: &HeaderMap, trusted_hosts: &[String]) -> Option<IpAddr> {
    let values: Vec<_> = headers.get_all("x-forwarded-for").iter().collect();
    if values.is_empty() {
        return None;
    }

    let mut last_valid_trusted: Option<IpAddr> = None;

    for val in values.into_iter().rev() {
        let Ok(xff) = val.to_str() else {
            return last_valid_trusted;
        };
        for raw_entry in xff.rsplit(',') {
            let Ok(ip) = raw_entry.trim().parse::<IpAddr>() else {
                return last_valid_trusted;
            };
            if is_trusted_proxy_hop(ip, trusted_hosts) {
                last_valid_trusted = Some(ip);
            } else {
                return Some(ip);
            }
        }
    }

    last_valid_trusted
}

/// Compare two byte slices in constant time with respect to their contents.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Return whether API key authentication is configured.
pub fn is_auth_enabled(cfg: &Config) -> bool {
    !cfg.api_key.is_empty() || !cfg.nzb_key.is_empty()
}

/// Extract the `nzbrush_session` cookie token from HTTP `Cookie` headers.
pub fn extract_session_id(headers: &HeaderMap) -> Option<&str> {
    for val in headers.get_all(axum::http::header::COOKIE) {
        if let Ok(raw) = val.to_str() {
            for part in raw.split(';') {
                let trimmed = part.trim();
                if let Some(tok) = trimmed.strip_prefix("nzbrush_session=") {
                    let clean = tok.trim();
                    if !clean.is_empty() {
                        return Some(clean);
                    }
                }
            }
        }
    }
    None
}

/// Returns true if the mode modifies daemon configuration, touches sensitive filesystem/backup
/// paths, or triggers outbound diagnostic probes using stored configuration.
/// Note: `revoke_session` is intentionally excluded from `config_lock` so an administrator can
/// still revoke compromised sessions while configuration is locked.
pub fn is_config_write_mode(mode: &str) -> bool {
    matches!(
        mode,
        "set_config"
            | "del_config"
            | "config"
            | "set_server"
            | "del_server"
            | "test_server"
            | "set_category"
            | "del_category"
            | "set_sorting"
            | "del_sorting"
            | "reorder_sorting"
            | "set_notification"
            | "del_notification"
            | "test_notification"
            | "set_schedule"
            | "del_schedule"
            | "set_rss"
            | "del_rss"
            | "set_indexer"
            | "del_indexer"
            | "test_indexer"
            | "set_proxy"
            | "proxy_test"
            | "set_special"
            | "reset_special"
            | "set_loglevel"
            | "set_ui_prefs"
            | "reset_server_stats"
            | "orphan_action"
            | "browse_dir"
            | "benchmark"
            | "restart"
            | "shutdown"
            | "backup"
            | "backup_config"
            | "restore"
            | "restore_config"
    )
}

/// Returns true if the API request is strictly read-only and safe to serve over HTTP GET
/// under cookie-based web session authentication.
pub fn is_session_readonly_mode(mode: &str, params: &HashMap<String, String>) -> bool {
    match mode {
        "version"
        | "auth"
        | "sessions"
        | "get_files"
        | "scriptlog"
        | "status"
        | "fullstatus"
        | "server_stats"
        | "get_cats"
        | "get_scripts"
        | "get_config"
        | "get_rss"
        | "get_schedules"
        | "search_indexers"
        | "orphans"
        | "get_logs"
        | "get_ui_prefs"
        | "special_meta"
        | "proxy_explain"
        | "preview_sorting"
        | "rss_items"
        | "notification_records"
        | "browse_dir" => true,
        "queue" | "history" => params
            .get("name")
            .map(|s| s.trim().is_empty())
            .unwrap_or(true),
        "warnings" => !params
            .get("name")
            .map(|s| s.trim().eq_ignore_ascii_case("clear"))
            .unwrap_or(false),
        _ => false,
    }
}

/// Verify CSRF protections for cookie-authenticated state-changing POST requests:
/// 1. `Sec-Fetch-Site` (when present) must be `same-origin` or `none` (rejects both `cross-site`
///    and same-host different-port `same-site` requests).
/// 2. `Origin` (when present) must match the request `Host` authority (or, when coming from a
///    configured trusted reverse proxy, `X-Forwarded-Host` / `Forwarded: host=`).
/// 3. `X-CSRF-Token` header must match the active session's per-session CSRF token.
pub fn verify_session_csrf(
    headers: &HeaderMap,
    expected_csrf_token: &str,
    peer_is_trusted_proxy: bool,
) -> Result<(), &'static str> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let sfs_l = sfs.trim().to_ascii_lowercase();
        if !matches!(sfs_l.as_str(), "same-origin" | "none") {
            return Err("Cross-origin or cross-port session request rejected");
        }
    }

    if let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let origin_trimmed = origin.trim();
        if origin_trimmed.eq_ignore_ascii_case("null") {
            return Err("Opaque Origin rejected for session request");
        }
        let parsed = url::Url::parse(origin_trimmed)
            .map_err(|_| "Malformed Origin header for session request")?;
        let origin_host = parsed
            .host_str()
            .ok_or("Missing Origin host for session request")?;
        let origin_authority = match parsed.port() {
            Some(port) => format!("{origin_host}:{port}"),
            None => origin_host.to_string(),
        };
        let norm_origin = strip_default_port(&origin_authority, parsed.scheme());

        let mut allowed_hosts: Vec<String> = Vec::new();
        if let Some(host_hdr) = headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            allowed_hosts.push(strip_default_port(host_hdr, parsed.scheme()));
        }
        if peer_is_trusted_proxy {
            if let Some(xfh) = headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
            {
                if let Some(first) = xfh
                    .split(',')
                    .next()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    allowed_hosts.push(strip_default_port(first, parsed.scheme()));
                }
            }
            if let Some(fwd) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
                if let Some(first_elem) = fwd.split(',').next() {
                    for part in first_elem.split(';') {
                        let p = part.trim();
                        if let Some((k, v)) = p.split_once('=') {
                            if k.trim().eq_ignore_ascii_case("host") {
                                let clean = v.trim().trim_matches('"');
                                if !clean.is_empty() {
                                    allowed_hosts.push(strip_default_port(clean, parsed.scheme()));
                                }
                            }
                        }
                    }
                }
            }
        }

        if !allowed_hosts.is_empty()
            && !allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&norm_origin))
        {
            return Err("Origin does not match Host for session request");
        }
    }

    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .unwrap_or("");
    if provided.is_empty() || !constant_time_eq(provided.as_bytes(), expected_csrf_token.as_bytes())
    {
        return Err("Missing or invalid X-CSRF-Token header");
    }

    Ok(())
}

fn strip_default_port(authority: &str, scheme: &str) -> String {
    if scheme.eq_ignore_ascii_case("http") {
        if let Some(h) = authority.strip_suffix(":80") {
            return h.to_string();
        }
    } else if scheme.eq_ignore_ascii_case("https") {
        if let Some(h) = authority.strip_suffix(":443") {
            return h.to_string();
        }
    }
    authority.to_string()
}

/// Extract the API key from parameters (`apikey`) or the `X-Api-Key` header.
pub fn extract_provided_key<'a>(
    params: &'a HashMap<String, String>,
    headers: &'a HeaderMap,
) -> Option<&'a str> {
    params
        .get("apikey")
        .map(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
        })
}

/// Map an authorization failure to the appropriate HTTP status code.
pub fn auth_failure_status(scope: KeyScope) -> StatusCode {
    if matches!(scope, KeyScope::None | KeyScope::Invalid) {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::FORBIDDEN
    }
}

pub fn evaluate_key(cfg: &Config, provided: Option<&str>) -> KeyScope {
    let Some(k) = provided.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return KeyScope::None;
    };
    let kb = k.as_bytes();
    let is_api = !cfg.api_key.is_empty() && constant_time_eq(kb, cfg.api_key.as_bytes());
    let is_nzb = !cfg.nzb_key.is_empty() && constant_time_eq(kb, cfg.nzb_key.as_bytes());
    if is_api {
        return KeyScope::ApiKey;
    }
    if is_nzb {
        return KeyScope::NzbKey;
    }
    KeyScope::Invalid
}

/// Validate credentials already present in query parameters or `X-Api-Key` before reading
/// a POST request body.
///
/// Returns `Ok(true)` after authorization and `Ok(false)` for a public endpoint or when the
/// key or config subcommand is still pending. Invalid or unauthorized requests return an error.
pub fn validate_early_request_auth(
    cfg: &Config,
    params: &HashMap<String, String>,
    headers: &HeaderMap,
    client: &ClientAccess,
) -> Result<bool, (StatusCode, &'static str)> {
    let mode = params
        .get("mode")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(mode.as_str(), "version" | "auth" | "login" | "logout") {
        return Ok(false);
    }
    let Some(provided) = extract_provided_key(params, headers) else {
        return Ok(false);
    };
    if !is_auth_enabled(cfg) {
        return Ok(false);
    }
    let scope = evaluate_key(cfg, Some(provided));
    if scope == KeyScope::Invalid {
        return Err((StatusCode::UNAUTHORIZED, "API Key Incorrect"));
    }
    if !mode.is_empty() {
        let name = params.get("name").map(String::as_str);
        let auth = authorize_api_action(cfg, &mode, name, scope, client);
        if auth.is_err() && mode == "config" && name.is_none() {
            // A form may still supply set_pause. Read its text fields, but do not
            // mark it authorized before dispatch sees the actual subcommand.
            authorize_api_action(cfg, &mode, Some("set_pause"), scope, client)
                .map_err(|msg| (auth_failure_status(scope), msg))?;
            return Ok(false);
        }
        return auth
            .map(|()| true)
            .map_err(|msg| (auth_failure_status(scope), msg));
    }
    if !client.is_local && cfg.inet_exposure == InetExposure::LocalOnly {
        return Err((StatusCode::FORBIDDEN, "Access denied from external address"));
    }
    Ok(true)
}

/// Authorize a multipart file upload before consuming any bytes of the file payload.
///
/// Uses query parameters, `X-Api-Key`, and any earlier form text fields merged into `params`.
/// File uploads always require valid credentials even when `mode` is omitted or set to a public
/// endpoint.
pub fn authorize_file_upload(
    cfg: &Config,
    params: &HashMap<String, String>,
    headers: &HeaderMap,
    client: &ClientAccess,
) -> Result<KeyScope, (StatusCode, &'static str)> {
    let mode = params
        .get("mode")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let effective_mode = if mode.is_empty() || matches!(mode.as_str(), "version" | "auth") {
        "addfile"
    } else {
        mode.as_str()
    };
    let provided = extract_provided_key(params, headers);
    let scope = evaluate_key(cfg, provided);
    authorize_api_call(cfg, effective_mode, scope, client)
        .map(|()| scope)
        .map_err(|msg| (auth_failure_status(scope), msg))
}

/// Authorize an API `mode` against key scope, `config_lock`, and `inet_exposure`.
pub fn authorize_api_call(
    cfg: &Config,
    mode: &str,
    scope: KeyScope,
    client: &ClientAccess,
) -> Result<(), &'static str> {
    authorize_api_action(cfg, mode, None, scope, client)
}

pub(crate) fn is_config_pause(mode: &str, name: Option<&str>) -> bool {
    mode == "config" && name.is_some_and(|s| s.eq_ignore_ascii_case("set_pause"))
}

pub(crate) fn authorize_api_action(
    cfg: &Config,
    mode: &str,
    name: Option<&str>,
    scope: KeyScope,
    client: &ClientAccess,
) -> Result<(), &'static str> {
    // Public endpoints
    if matches!(mode, "version" | "auth" | "login" | "logout") {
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
                // RC3 allows the queue timer at these exposure levels but still
                // subjects it to config_lock below.
                if (is_config_write_mode(mode) && !is_config_pause(mode, name))
                    || mode == "revoke_session"
                {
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
    if cfg.config_lock && is_config_write_mode(mode) {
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
    matches_trusted_proxy(peer, trusted, true)
}

/// Match intermediate XFF hops only against explicit IPs/CIDRs (never wildcard `"*"`),
/// so configuring `xff_trusted_hosts = ["*"]` trusts the immediate proxy without peeling
/// attacker-spoofed entries further left in `X-Forwarded-For`.
fn is_trusted_proxy_hop(ip: IpAddr, trusted: &[String]) -> bool {
    matches_trusted_proxy(ip, trusted, false)
}

fn matches_trusted_proxy(ip: IpAddr, trusted: &[String], allow_wildcard: bool) -> bool {
    let ip_s = ip.to_string();
    for entry in trusted {
        let e = entry.trim();
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            if allow_wildcard {
                return true;
            }
            continue;
        }
        if e == ip_s {
            return true;
        }
        if let Ok(parsed) = e.parse::<IpAddr>() {
            if parsed == ip {
                return true;
            }
        }
        // Basic CIDR prefix support for IPv4 (e.g. 10.0.0.0/8, 127.0.0.0/8)
        if let Some((net_s, bits_s)) = e.split_once('/') {
            if let (Ok(IpAddr::V4(net)), Ok(bits), IpAddr::V4(p4)) =
                (net_s.parse::<IpAddr>(), bits_s.parse::<u32>(), ip)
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-api-key", b"secret-api-key"));
        assert!(!constant_time_eq(b"secret-api-key", b"secret-api-kez"));
        assert!(!constant_time_eq(b"secret-api-key", b"aecret-api-key"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(!constant_time_eq(b"", b"nonempty"));
    }

    #[test]
    fn test_early_and_file_upload_auth_helpers() {
        let mut cfg = Config::with_base_dir(std::env::temp_dir());
        cfg.api_key = "full-key".to_string();
        cfg.nzb_key = "nzb-only-key".to_string();
        let local = ClientAccess {
            peer_ip: IpAddr::from([127, 0, 0, 1]),
            effective_ip: IpAddr::from([127, 0, 0, 1]),
            via_trusted_proxy: false,
            peer_is_trusted_proxy: false,
            is_local: true,
        };

        // No key in query/headers -> early check defers, file upload check rejects with 401.
        let empty_params = HashMap::new();
        let empty_headers = HeaderMap::new();
        assert_eq!(
            validate_early_request_auth(&cfg, &empty_params, &empty_headers, &local),
            Ok(false)
        );
        assert_eq!(
            authorize_file_upload(&cfg, &empty_params, &empty_headers, &local),
            Err((StatusCode::UNAUTHORIZED, "API Key Required"))
        );

        // Invalid key in query -> early check rejects immediately with 401.
        let mut bad_params = HashMap::new();
        bad_params.insert("apikey".to_string(), "wrong".to_string());
        assert_eq!(
            validate_early_request_auth(&cfg, &bad_params, &empty_headers, &local),
            Err((StatusCode::UNAUTHORIZED, "API Key Incorrect"))
        );

        // Invalid key in X-Api-Key header -> early check rejects immediately with 401.
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert("x-api-key", HeaderValue::from_static("wrong"));
        assert_eq!(
            validate_early_request_auth(&cfg, &empty_params, &bad_headers, &local),
            Err((StatusCode::UNAUTHORIZED, "API Key Incorrect"))
        );

        // Valid key in X-Api-Key header -> both early and file upload checks pass.
        let mut good_headers = HeaderMap::new();
        good_headers.insert("x-api-key", HeaderValue::from_static("nzb-only-key"));
        assert_eq!(
            validate_early_request_auth(&cfg, &empty_params, &good_headers, &local),
            Ok(true)
        );
        assert_eq!(
            authorize_file_upload(&cfg, &empty_params, &good_headers, &local),
            Ok(KeyScope::NzbKey)
        );

        let external = ClientAccess {
            is_local: false,
            ..local
        };
        cfg.inet_exposure = InetExposure::FullWebNoConfig;
        let mut timer_form = HashMap::from([
            ("mode".to_owned(), "config".to_owned()),
            ("apikey".to_owned(), "full-key".to_owned()),
        ]);
        assert_eq!(
            validate_early_request_auth(&cfg, &timer_form, &empty_headers, &external),
            Ok(false)
        );
        timer_form.insert("name".to_owned(), "set_pause".to_owned());
        assert_eq!(
            validate_early_request_auth(&cfg, &timer_form, &empty_headers, &external),
            Ok(true)
        );

        // nzb_key cannot upload to non-add modes like retry -> 403 Forbidden.
        let mut retry_params = HashMap::new();
        retry_params.insert("mode".to_string(), "retry".to_string());
        assert_eq!(
            authorize_file_upload(&cfg, &retry_params, &good_headers, &local),
            Err((StatusCode::FORBIDDEN, "API Key Incorrect"))
        );
    }

    #[test]
    fn test_resolve_client_access_xff_rightmost_untrusted() {
        let mut cfg = Config::with_base_dir(std::env::temp_dir());
        cfg.api_key = "full-key".to_string();
        cfg.inet_exposure = InetExposure::LocalOnly;
        cfg.xff_trusted_hosts = vec!["127.0.0.1".to_string()];

        let local_peer = Some(SocketAddr::from(([127, 0, 0, 1], 45678)));

        // 1. Single trusted proxy forwarding external IP
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        let access = resolve_client_access(&cfg, local_peer, &headers);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);

        // 2. Spoofed leftmost local IP via trusted proxy must NOT bypass LocalOnly
        let mut spoofed = HeaderMap::new();
        spoofed.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, 198.51.100.7"),
        );
        let access = resolve_client_access(&cfg, local_peer, &spoofed);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
        assert_eq!(
            authorize_api_call(&cfg, "queue", KeyScope::ApiKey, &access),
            Err("Access denied from external address")
        );

        // 2b. Spoofed leftmost local IP across multiple X-Forwarded-For header lines
        let mut multi_hdr = HeaderMap::new();
        multi_hdr.append("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        multi_hdr.append("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        let access = resolve_client_access(&cfg, local_peer, &multi_hdr);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);

        // 3. Multi-hop trusted proxy chain skips trailing trusted proxy, stops at rightmost untrusted IP
        let mut multi_cfg = cfg.clone();
        multi_cfg.xff_trusted_hosts = vec!["127.0.0.1".to_string(), "10.0.0.1".to_string()];
        let mut chain = HeaderMap::new();
        chain.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, 198.51.100.7, 10.0.0.1"),
        );
        let access = resolve_client_access(&multi_cfg, local_peer, &chain);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
        assert_eq!(
            authorize_api_call(&multi_cfg, "queue", KeyScope::ApiKey, &access),
            Err("Access denied from external address")
        );

        // 4. Legitimate local client behind trusted proxy (all XFF entries trusted -> leftmost valid IP)
        let mut local_xff = HeaderMap::new();
        local_xff.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        let access = resolve_client_access(&cfg, local_peer, &local_xff);
        assert_eq!(access.effective_ip, IpAddr::from([127, 0, 0, 1]));
        assert!(access.via_trusted_proxy);
        assert!(access.is_local);
        assert!(authorize_api_call(&cfg, "queue", KeyScope::ApiKey, &access).is_ok());

        let mut all_trusted_chain = HeaderMap::new();
        all_trusted_chain.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 127.0.0.1"),
        );
        let access = resolve_client_access(&multi_cfg, local_peer, &all_trusted_chain);
        assert_eq!(access.effective_ip, IpAddr::from([10, 0, 0, 1]));
        assert!(access.via_trusted_proxy);
        assert!(access.is_local);

        // 5. Untrusted peer sending X-Forwarded-For: 127.0.0.1 -> header ignored
        let untrusted_peer = Some(SocketAddr::from(([198, 51, 100, 9], 54321)));
        let access = resolve_client_access(&cfg, untrusted_peer, &local_xff);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 9]));
        assert!(!access.via_trusted_proxy);
        assert!(!access.peer_is_trusted_proxy);
        assert!(!access.is_local);

        // 6. Malformed rightmost entry stops safely and falls back to peer_ip
        let mut malformed_right = HeaderMap::new();
        malformed_right.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, not-an-ip"),
        );
        let access = resolve_client_access(&cfg, local_peer, &malformed_right);
        assert_eq!(access.effective_ip, IpAddr::from([127, 0, 0, 1]));
        assert!(!access.via_trusted_proxy);

        // 6b. Malformed token left of an external trusted proxy must NOT trust 127.0.0.1 further left
        let mut cdn_cfg = cfg.clone();
        cdn_cfg.xff_trusted_hosts = vec!["127.0.0.1".to_string(), "203.0.113.10".to_string()];
        let mut malformed_mid = HeaderMap::new();
        malformed_mid.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, bogus, 203.0.113.10"),
        );
        let access = resolve_client_access(&cdn_cfg, local_peer, &malformed_mid);
        assert_eq!(access.effective_ip, IpAddr::from([203, 0, 113, 10]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);

        // 7. Wildcard xff_trusted_hosts = ["*"] still picks rightmost entry and refuses leftmost spoof
        let mut wildcard_cfg = cfg.clone();
        wildcard_cfg.xff_trusted_hosts = vec!["*".to_string()];
        let access = resolve_client_access(&wildcard_cfg, local_peer, &spoofed);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
    }
}
