use crate::sessions;
use axum::http::{HeaderMap, StatusCode};
use nzbrush_core::config::{Config, InetExposure};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

fn same_host(a: &str, b: &str) -> bool {
    fn normalize(s: &str) -> &str {
        let s = s.trim();
        s.strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .or_else(|| s.strip_suffix('.'))
            .unwrap_or(s)
    }
    let (a, b) = (normalize(a), normalize(b));
    a.eq_ignore_ascii_case(b)
        || matches!((a.parse::<IpAddr>(),b.parse::<IpAddr>()), (Ok(x),Ok(y)) if x==y)
}

pub(crate) fn authority_host(raw: &str) -> Option<&str> {
    let (host, suffix) = if raw.starts_with('[') {
        raw.split_at(raw.find(']')? + 1)
    } else {
        raw.split_at(raw.find(':').unwrap_or(raw.len()))
    };
    if !suffix.is_empty() {
        let port = suffix.strip_prefix(':')?;
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().ok()? == 0 {
            return None;
        }
    }
    if host.trim() != host {
        return None;
    }
    nzbrush_core::config::validate_host_whitelist_entry(host).ok()?;
    Some(host)
}

/// A reverse proxy must preserve the intended Host; forwarded-host headers are not authorities.
fn allowed_host(uri: &axum::http::Uri, headers: &HeaderMap, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let mut hosts = headers.get_all(axum::http::header::HOST).iter();
    let header = match hosts.next() {
        Some(v) => match v.to_str().ok().and_then(authority_host) {
            Some(host) if hosts.next().is_none() => Some(host),
            _ => return false,
        },
        None => None,
    };
    let effective = match uri.authority() {
        Some(authority) => match authority_host(authority.as_str()) {
            Some(host) if header.is_none_or(|value| same_host(value, host)) => host,
            _ => return false,
        },
        None => match header {
            Some(host) => host,
            None => return false,
        },
    };
    allowed.iter().any(|s| same_host(effective, s))
}

pub(crate) async fn enforce_host(
    axum::extract::State(engine): axum::extract::State<
        std::sync::Arc<nzbrush_engine::engine::NzbEngine>,
    >,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !allowed_host(req.uri(), req.headers(), &engine.host_whitelist()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(req).await;
    // HTML already applies its own coherent CSP + XFO policy.
    if !response.headers().contains_key("content-security-policy")
        && engine.same_origin_frames_only()
    {
        response.headers_mut().insert(
            "x-frame-options",
            axum::http::HeaderValue::from_static("SAMEORIGIN"),
        );
    }
    response
}

/// Authenticated key scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyScope {
    None,
    Invalid,
    NzbKey,
    Scoped(nzbrush_core::config::ClientRole),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XffResolution {
    None,
    Resolved(IpAddr),
    Malformed,
}

/// Determine effective client IP while enforcing `xff_trusted_hosts`.
///
/// Untrusted peers CANNOT spoof `X-Forwarded-For` to appear local, and external clients
/// behind trusted reverse proxies cannot prepend fake local IPs or non-UTF-8/malformed
/// tokens to bypass `LocalOnly`.
///
/// Wildcard `"*"` in `xff_trusted_hosts` trusts only the immediate peer proxy hop
/// (so its rightmost appended client IP is honored) and never peels intermediate
/// spoofed entries further left in `X-Forwarded-For`.
pub fn resolve_client_access(
    cfg: &Config,
    peer_addr: Option<SocketAddr>,
    headers: &HeaderMap,
) -> ClientAccess {
    let peer_ip = peer_addr
        .map(|s| s.ip())
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));

    let trusted_proxy = is_trusted_proxy(peer_ip, &cfg.xff_trusted_hosts);
    // Ignoring forwarded IPs must never promote proxied requests to local admins.
    let resolution =
        if trusted_proxy && !cfg.verify_xff_header && headers.contains_key("x-forwarded-for") {
            XffResolution::Malformed
        } else if trusted_proxy {
            resolve_xff_client_ip(headers, &cfg.xff_trusted_hosts)
        } else {
            XffResolution::None
        };

    let (effective_ip, via_trusted_proxy, is_local) = match resolution {
        XffResolution::None => (peer_ip, false, is_local_client(peer_ip, &cfg.local_ranges)),
        XffResolution::Resolved(ip) => (ip, true, is_local_client(ip, &cfg.local_ranges)),
        // Strict fail-closed: an unparseable, empty, or corrupt XFF from a trusted
        // proxy MUST NEVER inherit the local proxy's `is_local = true`.
        XffResolution::Malformed => (peer_ip, true, false),
    };

    ClientAccess {
        peer_ip,
        effective_ip,
        via_trusted_proxy,
        peer_is_trusted_proxy: trusted_proxy,
        is_local,
    }
}

/// Parse a single raw byte token from `X-Forwarded-For` after trimming HTTP OWS (`' '`, `'\t'`).
///
/// Accepts bare IPv4/IPv6 (`198.51.100.7`, `2001:db8::1`), bracketed IPv6 (`[2001:db8::1]`),
/// and `ip:port` / `[v6]:port` forms (`198.51.100.7:5555`, `[2001:db8::1]:443`).
fn parse_xff_ip_token(raw: &[u8]) -> Option<IpAddr> {
    let mut trimmed = raw;
    while let Some(&b) = trimmed.first() {
        if b == b' ' || b == b'\t' {
            trimmed = &trimmed[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = trimmed.last() {
        if b == b' ' || b == b'\t' {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    if trimmed.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(trimmed).ok()?;
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if s.starts_with('[') && s.ends_with(']') {
        if let Ok(v6) = s[1..s.len() - 1].parse::<std::net::Ipv6Addr>() {
            return Some(IpAddr::V6(v6));
        }
    }
    s.parse::<SocketAddr>().ok().map(|sa| sa.ip())
}

/// Extract the authentic client IP from `X-Forwarded-For` header(s) via byte-level
/// rightmost-untrusted proxy-chain traversal.
///
/// - Walks all `X-Forwarded-For` header values in reverse (RFC 9110 combines multiple
///   headers in order, so the rightmost entry of the last header is closest to us) and
///   splits raw bytes on `b','` BEFORE UTF-8 validation so spoofed non-UTF-8 bytes on the
///   left never prevent parsing a valid rightmost proxy-appended client IP.
/// - Skips trailing entries that are explicitly configured trusted proxy hops (never wildcard
///   `"*"`).
/// - Returns `XffResolution::Resolved(ip)` on the first (rightmost) untrusted valid IP.
/// - If every token across all present headers is a valid trusted proxy hop (e.g., internal
///   proxy-to-proxy local forwarding), returns `XffResolution::Resolved(last_valid_trusted)`.
/// - On any empty, malformed, `unknown`, or non-UTF-8 token encountered before an untrusted IP,
///   stops immediately and returns `XffResolution::Malformed` (fail-closed: never trusts
///   anything to the left and never falls back to `peer_ip` as local).
fn resolve_xff_client_ip(headers: &HeaderMap, trusted_hosts: &[String]) -> XffResolution {
    let values: Vec<_> = headers.get_all("x-forwarded-for").iter().collect();
    if values.is_empty() {
        return XffResolution::None;
    }

    let mut last_valid_trusted: Option<IpAddr> = None;

    for val in values.into_iter().rev() {
        for raw_entry in val.as_bytes().rsplit(|&b| b == b',') {
            let Some(ip) = parse_xff_ip_token(raw_entry) else {
                return XffResolution::Malformed;
            };
            if is_trusted_proxy_hop(ip, trusted_hosts) {
                last_valid_trusted = Some(ip);
            } else {
                return XffResolution::Resolved(ip);
            }
        }
    }

    match last_valid_trusted {
        Some(ip) => XffResolution::Resolved(ip),
        None => XffResolution::Malformed,
    }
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

/// Guidance returned with HTTP 401 when no usable authentication credentials are configured.
pub const NO_CREDENTIALS_CONFIGURED_MSG: &str = "No credentials configured. Run 'nzbrush init' locally or configure api_key / web_username+web_password in nzbrush.toml.";

/// Return whether at least one usable authentication credential is configured
/// (API key, NZB key, or web username + password).
pub fn has_usable_credentials(cfg: &Config) -> bool {
    !cfg.api_key.trim().is_empty()
        || !cfg.nzb_key.trim().is_empty()
        || (!cfg.web_username.trim().is_empty() && !cfg.web_password.is_empty())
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

/// Resolve an active web session from `Cookie: nzbrush_session=...`, returning
/// `(session_id, username, csrf_token)` and refreshing `last_seen`.
pub fn resolve_session_id_and_scope(
    state: &crate::ApiState,
    cfg: &Config,
    headers: &HeaderMap,
) -> Option<(String, String, String)> {
    if cfg.web_username.trim().is_empty() || cfg.web_password.is_empty() {
        return None;
    }
    let sid = extract_session_id(headers)?;
    let now = jiff::Timestamp::now().as_second();
    let key = sessions::verifier(cfg, sid);
    let mut guard = state.sessions.lock();
    if let Some(sess) = guard.get(&key) {
        if now >= sess.expires_at {
            guard.remove(&key);
            return None;
        }
    }
    let sess = guard.get_mut(&key)?;
    sess.last_seen = now;
    let username = sess.username.clone();
    drop(guard);
    Some((sid.to_string(), username, sessions::csrf(sid)))
}

/// Resolve an active web session from `Cookie: nzbrush_session=...`, returning `(username, csrf_token)`.
pub fn resolve_session_scope(
    state: &crate::ApiState,
    cfg: &Config,
    headers: &HeaderMap,
) -> Option<(String, String)> {
    resolve_session_id_and_scope(state, cfg, headers).map(|(_, user, csrf)| (user, csrf))
}

/// Return true if `session_id` still refers to a non-expired active session and web login is enabled.
pub fn is_session_active(state: &crate::ApiState, cfg: &Config, session_id: &str) -> bool {
    if cfg.web_username.trim().is_empty() || cfg.web_password.is_empty() {
        return false;
    }
    let now = jiff::Timestamp::now().as_second();
    let key = sessions::verifier(cfg, session_id);
    let mut guard = state.sessions.lock();
    if let Some(sess) = guard.get(&key) {
        if now >= sess.expires_at {
            guard.remove(&key);
            return false;
        }
        return true;
    }
    false
}

/// Extract an API key strictly from HTTP headers (`X-Api-Key` or `Authorization: Bearer <token>`).
///
/// Unlike [`extract_provided_key`], this never reads URL query parameters so secrets are not
/// encouraged in query strings for long-lived browser streams such as `/ui/events`.
pub fn extract_header_api_key(headers: &HeaderMap) -> Option<&str> {
    if let Some(k) = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(k);
    }
    if let Some(auth_val) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth_val.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok);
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
            | "create_client"
            | "update_client"
            | "revoke_client"
            | "del_config"
            | "config"
            | "set_server"
            | "del_server"
            | "test_server"
            | "network_selftest"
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
            | "rss_preview"
            | "del_rss"
            | "set_indexer"
            | "del_indexer"
            | "test_indexer"
            | "set_proxy"
            | "set_https"
            | "preflight_https"
            | "reload_https"
            | "proxy_test"
            | "set_special"
            | "reset_special"
            | "set_loglevel"
            | "set_ui_prefs"
            | "reset_server_stats"
            | "orphan_action"
            | "browse"
            | "browse_dir"
            | "benchmark"
            | "nntp_benchmark"
            | "restart"
            | "shutdown"
            | "backup"
            | "backup_config"
            | "run_auto_backup"
            | "restore"
            | "restore_config"
            | "restore_uploaded_backup"
            | "sqlite_maintenance"
            | "migrate_preview"
            | "migrate_apply"
    )
}

/// Returns true if the API request is strictly read-only and safe to serve over HTTP GET
/// under cookie-based web session authentication.
pub fn is_session_readonly_mode(mode: &str, params: &HashMap<String, String>) -> bool {
    match mode {
        "version"
        | "auth"
        | "get_files"
        | "history_inspect"
        | "scriptlog"
        | "status"
        | "fullstatus"
        | "server_stats"
        | "telemetry_history"
        | "get_cats"
        | "get_scripts"
        | "get_config"
        | "get_rss"
        | "get_schedules"
        | "search_indexers"
        | "nzbsearch"
        | "indexer_caps"
        | "orphans"
        | "get_logs"
        | "get_ui_prefs"
        | "special_meta"
        | "settings_schema"
        | "proxy_explain"
        | "preview_sorting"
        | "eval_sort"
        | "rss_items"
        | "notification_records"
        | "auto_backup_status"
        | "https_status"
        | "browse"
        | "browse_dir" => true,
        "queue" | "history" | "sessions" => params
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
    if kb.len() >= 32 && !cfg.scoped_api_keys.is_empty() {
        let hash = hex::encode(ring::digest::digest(&ring::digest::SHA256, kb));
        if let Some(role) = cfg.scoped_api_keys.get(&hash) {
            return KeyScope::Scoped(*role);
        }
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
    if !has_usable_credentials(cfg) {
        return Err((StatusCode::UNAUTHORIZED, NO_CREDENTIALS_CONFIGURED_MSG));
    }
    let Some(provided) = extract_provided_key(params, headers) else {
        return Ok(false);
    };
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
    if !has_usable_credentials(cfg) {
        return Err((StatusCode::UNAUTHORIZED, NO_CREDENTIALS_CONFIGURED_MSG));
    }
    let mode = params
        .get("mode")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let effective_mode = if mode.is_empty() || matches!(mode.as_str(), "version" | "auth") {
        "addfile"
    } else if mode == "preview_backup_restore" {
        "restore_uploaded_backup"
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

    // Fail closed when no usable credentials are configured, even on loopback or via reverse proxy.
    if !has_usable_credentials(cfg) {
        return Err(NO_CREDENTIALS_CONFIGURED_MSG);
    }

    if mode == "network_selftest" && !client.is_local {
        return Err("Local access required");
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
                    || (mode == "sessions" && name.is_some_and(|s| !s.trim().is_empty()))
                    || matches!(
                        mode,
                        "revoke_session" | "preview_backup_restore" | "https_status"
                    )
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
        KeyScope::Scoped(role) => {
            let p = role.permissions();
            let allowed = match (mode, name) {
                ("pause" | "resume", _) => p.pause,
                ("change_cat", _) => p.category,
                ("queue", None) => p.queue,
                ("history", None) => p.history,
                ("addfile", _) => p.addfile,
                ("addurl", _) => p.addurl,
                ("queue", Some(n)) => match n.to_ascii_lowercase().as_str() {
                    "pause" | "resume" => p.pause,
                    "priority" => p.priority,
                    "change_cat" => p.category,
                    "move" => p.reorder,
                    _ => false,
                },
                _ => false,
            };
            if !allowed {
                return Err("Client key does not allow this action");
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

pub fn is_local_client(ip: IpAddr, ranges: &[String]) -> bool {
    if ranges.is_empty() {
        return is_local_ip(ip);
    }
    let canonical = ip.to_canonical();
    canonical.is_loopback()
        || ranges.iter().any(|entry| {
            let entry = entry.trim();
            if nzbrush_core::config::validate_local_range_entry(entry).is_err() {
                return false;
            }
            entry
                .parse::<IpAddr>()
                .is_ok_and(|net| net.to_canonical() == canonical)
                || cidr_matches(ip, entry)
                || (canonical != ip && cidr_matches(canonical, entry))
        })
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
/// so configuring `xff_trusted_hosts = ["*"]` trusts only the immediate peer proxy hop
/// without peeling attacker-spoofed entries further left in `X-Forwarded-For`.
fn is_trusted_proxy_hop(ip: IpAddr, trusted: &[String]) -> bool {
    matches_trusted_proxy(ip, trusted, false)
}

/// Validate a single `xff_trusted_hosts` entry (`"*"`, bare IPv4/IPv6, or IPv4/IPv6 CIDR).
pub fn validate_xff_trusted_host_entry(raw: &str) -> std::result::Result<(), String> {
    let s = raw.trim();
    if s == "*" {
        return Ok(());
    }
    if let Some((net_s, bits_s)) = s.split_once('/') {
        let (Ok(net), Ok(prefix)) = (net_s.parse::<IpAddr>(), bits_s.parse::<u8>()) else {
            return Err(format!("Invalid CIDR entry '{s}' in xff_trusted_hosts"));
        };
        let valid = match net {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        };
        if valid {
            return Ok(());
        }
        return Err(format!("Invalid CIDR entry '{s}' in xff_trusted_hosts"));
    }
    s.parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| format!("Invalid IP or CIDR entry '{s}' in xff_trusted_hosts"))
}

fn cidr_matches(ip: IpAddr, entry: &str) -> bool {
    let Some((net_s, bits_s)) = entry.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(prefix)) = (net_s.parse::<IpAddr>(), bits_s.parse::<u32>()) else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(net4), IpAddr::V4(ip4)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(net4) & mask) == (u32::from(ip4) & mask)
        }
        (IpAddr::V6(net6), IpAddr::V6(ip6)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(net6) & mask) == (u128::from(ip6) & mask)
        }
        _ => false,
    }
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
        // CIDR prefix support for IPv4 (0..=32) and IPv6 (0..=128)
        if cidr_matches(ip, e) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn scoped_clients_only_run_explicit_actions() {
        use nzbrush_core::config::ClientRole::*;
        let mut cfg = Config::default();
        let client = resolve_client_access(&cfg, None, &HeaderMap::new());
        for role in [Read, Submit, Operator] {
            let key = uuid::Uuid::new_v4().simple().to_string();
            let hash = hex::encode(ring::digest::digest(&ring::digest::SHA256, key.as_bytes()));
            cfg.scoped_api_keys.insert(hash.clone(), role);
            let scope = evaluate_key(&cfg, Some(&key));
            assert_eq!(scope, KeyScope::Scoped(role));
            let can = |mode, name| authorize_api_action(&cfg, mode, name, scope, &client).is_ok();
            assert_eq!(can("queue", None), role != Submit);
            assert_eq!(can("addfile", None), role != Read);
            assert_eq!(can("queue", Some("pause")), role == Operator);
            for mode in ["pause", "resume", "change_cat"] {
                assert_eq!(can(mode, None), role == Operator);
            }
            assert!(!can("pause_all", None));
            assert!(!can("queue", Some("delete")));
            assert!(!can("history", Some("delete")));
            assert!(!can("get_config", None));
            cfg.scoped_api_keys.remove(&hash);
            assert_eq!(evaluate_key(&cfg, Some(&key)), KeyScope::Invalid);
        }
    }

    use super::*;
    use axum::http::HeaderValue;

    #[tokio::test]
    async fn host_filter_covers_ui_api_and_metrics_but_keeps_health_probes_available() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(temp.path());
        cfg.url_base = "/rush".into();
        cfg.host_whitelist = vec!["ui.example".into()];
        let engine = nzbrush_engine::engine::NzbEngine::new(cfg).unwrap();
        let (addr, server) = crate::spawn_http_server(engine.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let get = |path: &str| client.get(format!("http://{addr}{path}"));
        for path in [
            "/rush/",
            "/rush/api?mode=version",
            "/rush/ui/events",
            "/metrics",
        ] {
            assert_eq!(
                get(path).send().await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        for path in ["/healthz", "/rush/healthz"] {
            assert_eq!(get(path).send().await.unwrap().status(), StatusCode::OK);
        }
        assert_eq!(
            get("/rush/api?mode=version")
                .header("host", "ui.example")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let old_epoch = engine.auth_epoch();
        engine.update_config(|cfg| cfg.host_whitelist.clear());
        assert!(engine.auth_epoch() > old_epoch);
        assert_eq!(
            get("/rush/api?mode=version").send().await.unwrap().status(),
            StatusCode::OK
        );
        engine.request_shutdown();
        server.await.unwrap();
    }

    #[test]
    fn host_filter_accepts_exact_dns_ip_and_http2_authority() {
        let allowed = vec!["ui.example".into(), "::1".into()];
        let mut headers = HeaderMap::new();
        let uri = "/api".parse().unwrap();
        let absolute = "https://ui.example/api".parse().unwrap();
        assert!(allowed_host(&absolute, &headers, &allowed));
        assert!(!allowed_host(&uri, &headers, &allowed));
        for value in ["UI.example.:8080", "[::1]:8080", "[0:0:0:0:0:0:0:1]"] {
            headers.insert("host", HeaderValue::from_static(value));
            assert!(allowed_host(&uri, &headers, &allowed));
        }
        assert!(!allowed_host(&absolute, &headers, &allowed));
        headers.insert("x-forwarded-host", HeaderValue::from_static("ui.example"));
        headers.insert("host", HeaderValue::from_static("other.example"));
        assert!(!allowed_host(&uri, &headers, &allowed));
        headers.append("host", HeaderValue::from_static("ui.example"));
        assert!(!allowed_host(&uri, &headers, &allowed));
        for invalid in [
            "*",
            "*.example",
            "https://ui.example",
            "ui.example:80",
            "user@host",
            "",
        ] {
            assert!(nzbrush_core::config::validate_host_whitelist_entry(invalid).is_err());
        }
    }

    #[test]
    fn explicit_local_ranges_replace_private_defaults_but_keep_authentication() {
        let mut cfg = Config::with_base_dir(std::env::temp_dir());
        let peer = Some("192.168.1.20:12345".parse().unwrap());
        let mut headers = HeaderMap::new();
        assert!(resolve_client_access(&cfg, peer, &headers).is_local);
        cfg.local_ranges = vec!["10.20.0.0/16".into(), "2001:db8::4".into()];
        assert!(!resolve_client_access(&cfg, peer, &headers).is_local);
        assert!(is_local_client("::1".parse().unwrap(), &cfg.local_ranges));
        assert!(is_local_client(
            "::ffff:10.20.1.2".parse().unwrap(),
            &cfg.local_ranges
        ));
        assert!(is_local_client(
            "2001:db8::4".parse().unwrap(),
            &cfg.local_ranges
        ));
        headers.insert("x-forwarded-for", HeaderValue::from_static("10.20.9.4"));
        assert!(!resolve_client_access(&cfg, peer, &headers).is_local);
        cfg.xff_trusted_hosts = vec!["192.168.1.20".into()];
        let local = resolve_client_access(&cfg, peer, &headers);
        assert!(local.is_local);
        assert!(authorize_api_call(&cfg, "queue", KeyScope::None, &local).is_err());
        cfg.verify_xff_header = false;
        cfg.local_ranges.clear();
        let ignored = resolve_client_access(&cfg, peer, &headers);
        assert_eq!(Some(ignored.effective_ip), peer.map(|addr| addr.ip()));
        assert!(!ignored.is_local);
        for invalid in ["*", "::/0", "0.0.0.0/0", "10.0.0.1/33", "10.0.0.1/", ""] {
            assert!(nzbrush_core::config::validate_local_range_entry(invalid).is_err());
        }
    }

    #[test]
    fn sab_management_aliases_keep_session_and_directory_boundaries() {
        let mut cfg = Config::with_base_dir(std::env::temp_dir());
        cfg.api_key = "full-key".into();
        cfg.inet_exposure = InetExposure::FullWebNoConfig;
        let ip = IpAddr::from([192, 0, 2, 1]);
        let remote = ClientAccess {
            peer_ip: ip,
            effective_ip: ip,
            via_trusted_proxy: false,
            peer_is_trusted_proxy: false,
            is_local: false,
        };
        let local = ClientAccess {
            is_local: true,
            ..remote.clone()
        };
        cfg.config_lock = true;
        for mode in ["browse", "browse_dir"] {
            assert!(authorize_api_call(&cfg, mode, KeyScope::ApiKey, &local).is_err());
        }
        assert!(is_session_readonly_mode("sessions", &HashMap::new()));
        assert!(authorize_api_call(&cfg, "sessions", KeyScope::ApiKey, &remote).is_ok());
        for name in ["delete", "delete_all", "DELETE_ALL"] {
            let params = HashMap::from([("name".into(), name.into())]);
            assert!(!is_session_readonly_mode("sessions", &params));
            let allowed = |client| {
                authorize_api_action(&cfg, "sessions", Some(name), KeyScope::ApiKey, client).is_ok()
            };
            assert!(!allowed(&remote));
            assert!(allowed(&local));
        }
        cfg.config_lock = false;
        assert!(authorize_api_call(&cfg, "browse", KeyScope::ApiKey, &remote).is_err());
        assert!(authorize_api_call(&cfg, "eval_sort", KeyScope::NzbKey, &local).is_err());
    }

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

        // restore_uploaded_backup & sqlite_maintenance are admin config-write modes:
        // blocked for nzb_key, external FullWebNoConfig, and config_lock.
        let mut api_headers = HeaderMap::new();
        api_headers.insert("x-api-key", HeaderValue::from_static("full-key"));
        for mode in ["restore_uploaded_backup", "sqlite_maintenance"] {
            assert!(is_config_write_mode(mode));
            assert!(!is_session_readonly_mode(mode, &empty_params));
            let mode_params = HashMap::from([("mode".to_owned(), mode.to_owned())]);
            assert_eq!(
                authorize_file_upload(&cfg, &mode_params, &good_headers, &local),
                Err((StatusCode::FORBIDDEN, "API Key Incorrect"))
            );
            assert_eq!(
                validate_early_request_auth(&cfg, &mode_params, &api_headers, &external),
                Err((
                    StatusCode::FORBIDDEN,
                    "External configuration modification denied"
                ))
            );
            assert_eq!(
                authorize_file_upload(&cfg, &mode_params, &api_headers, &external),
                Err((
                    StatusCode::FORBIDDEN,
                    "External configuration modification denied"
                ))
            );
            cfg.config_lock = true;
            assert_eq!(
                validate_early_request_auth(&cfg, &mode_params, &api_headers, &local),
                Err((StatusCode::FORBIDDEN, "Configuration is locked"))
            );
            assert_eq!(
                authorize_file_upload(&cfg, &mode_params, &api_headers, &local),
                Err((StatusCode::FORBIDDEN, "Configuration is locked"))
            );
            cfg.config_lock = false;
            assert_eq!(
                authorize_file_upload(&cfg, &mode_params, &api_headers, &local),
                Ok(KeyScope::ApiKey)
            );
        }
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

        // 6. Malformed rightmost entry fails closed (NEVER inherits peer_ip's is_local = true)
        let mut malformed_right = HeaderMap::new();
        malformed_right.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, not-an-ip"),
        );
        let access = resolve_client_access(&cfg, local_peer, &malformed_right);
        assert_eq!(access.effective_ip, IpAddr::from([127, 0, 0, 1]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
        assert_eq!(
            authorize_api_call(&cfg, "queue", KeyScope::ApiKey, &access),
            Err("Access denied from external address")
        );

        // 6b. Malformed token left of a trusted proxy fails closed (never trusts 127.0.0.1
        //     further left, and never treats a local trusted hop as is_local = true)
        let mut cdn_cfg = cfg.clone();
        cdn_cfg.xff_trusted_hosts = vec!["127.0.0.1".to_string(), "203.0.113.10".to_string()];
        let mut malformed_mid = HeaderMap::new();
        malformed_mid.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, bogus, 203.0.113.10"),
        );
        let access = resolve_client_access(&cdn_cfg, local_peer, &malformed_mid);
        assert_eq!(access.effective_ip, IpAddr::from([127, 0, 0, 1]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
        assert_eq!(
            authorize_api_call(&cdn_cfg, "queue", KeyScope::ApiKey, &access),
            Err("Access denied from external address")
        );

        let mut malformed_left_of_local_proxy = HeaderMap::new();
        malformed_left_of_local_proxy.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, unknown, 10.0.0.1"),
        );
        let access = resolve_client_access(&multi_cfg, local_peer, &malformed_left_of_local_proxy);
        assert_eq!(access.effective_ip, IpAddr::from([127, 0, 0, 1]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
        assert_eq!(
            authorize_api_call(&multi_cfg, "queue", KeyScope::ApiKey, &access),
            Err("Access denied from external address")
        );

        // 7. Wildcard xff_trusted_hosts = ["*"] still picks rightmost entry and refuses leftmost spoof
        let mut wildcard_cfg = cfg.clone();
        wildcard_cfg.xff_trusted_hosts = vec!["*".to_string()];
        let access = resolve_client_access(&wildcard_cfg, local_peer, &spoofed);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
    }

    #[test]
    fn test_resolve_client_access_xff_byte_level_ports_fail_closed_and_ipv6_cidr() {
        let mut cfg = Config::with_base_dir(std::env::temp_dir());
        cfg.api_key = "full-key".to_string();
        cfg.inet_exposure = InetExposure::LocalOnly;
        cfg.xff_trusted_hosts = vec!["127.0.0.1".to_string()];

        let local_peer = Some(SocketAddr::from(([127, 0, 0, 1], 45678)));

        // 1. Raw non-UTF-8 prefix `\xff, 198.51.100.7` still parses valid rightmost external IP
        let mut non_utf8_ff = HeaderMap::new();
        non_utf8_ff.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff, 198.51.100.7").unwrap(),
        );
        let access = resolve_client_access(&cfg, local_peer, &non_utf8_ff);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
        assert_eq!(
            authorize_api_call(&cfg, "queue", KeyScope::ApiKey, &access),
            Err("Access denied from external address")
        );

        // 2. Latin-1 `0xe9` and UTF-8 `"é"` prefixes before valid rightmost external IP
        for raw in [
            b"\xe9, 198.51.100.7".as_slice(),
            "é, 198.51.100.7".as_bytes(),
        ] {
            let mut hdr = HeaderMap::new();
            hdr.insert("x-forwarded-for", HeaderValue::from_bytes(raw).unwrap());
            let access = resolve_client_access(&cfg, local_peer, &hdr);
            assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
            assert!(access.via_trusted_proxy);
            assert!(!access.is_local);
        }

        // 3. `ip:port`, `[v6]:port`, and `[v6]` tokens are parsed cleanly
        let port_cases: [(&str, IpAddr); 3] = [
            ("198.51.100.7:5555", IpAddr::from([198, 51, 100, 7])),
            ("[2001:db8::1]:443", "2001:db8::1".parse().unwrap()),
            ("[2001:db8::1]", "2001:db8::1".parse().unwrap()),
        ];
        for (raw, expected_ip) in port_cases {
            let mut hdr = HeaderMap::new();
            hdr.insert("x-forwarded-for", HeaderValue::from_static(raw));
            let access = resolve_client_access(&cfg, local_peer, &hdr);
            assert_eq!(access.effective_ip, expected_ip, "case: {raw}");
            assert!(access.via_trusted_proxy, "case: {raw}");
            assert!(!access.is_local, "case: {raw}");
            assert_eq!(
                authorize_api_call(&cfg, "queue", KeyScope::ApiKey, &access),
                Err("Access denied from external address")
            );
        }

        // 4. Fail-closed on `unknown`, empty, trailing empty, and malformed rightmost bytes
        for raw in [
            b"unknown".as_slice(),
            b"".as_slice(),
            b"198.51.100.7, ".as_slice(),
            b"\xff".as_slice(),
        ] {
            let mut hdr = HeaderMap::new();
            hdr.insert("x-forwarded-for", HeaderValue::from_bytes(raw).unwrap());
            let access = resolve_client_access(&cfg, local_peer, &hdr);
            assert_eq!(access.effective_ip, IpAddr::from([127, 0, 0, 1]));
            assert!(access.via_trusted_proxy);
            assert!(!access.is_local, "must fail closed for {raw:?}");
            assert_eq!(
                authorize_api_call(&cfg, "queue", KeyScope::ApiKey, &access),
                Err("Access denied from external address")
            );
        }

        // 5. IPv6 CIDR matching (0..=128) and multi-hop IPv6 proxy chain
        assert!(cidr_matches("fd12:3456::1".parse().unwrap(), "fd00::/8"));
        assert!(!cidr_matches("fc00::1".parse().unwrap(), "fd00::/8"));
        assert!(cidr_matches("fe80::1234".parse().unwrap(), "fe80::/10"));
        assert!(!cidr_matches("fec0::1".parse().unwrap(), "fe80::/10"));
        assert!(cidr_matches(
            "2001:db8:abcd::1".parse().unwrap(),
            "2001:db8::/32"
        ));
        assert!(!cidr_matches(
            "2001:db9::1".parse().unwrap(),
            "2001:db8::/32"
        ));
        assert!(cidr_matches("::1".parse().unwrap(), "::1/128"));
        assert!(!cidr_matches("::2".parse().unwrap(), "::1/128"));
        assert!(cidr_matches("2001:db8::1".parse().unwrap(), "::/0"));
        assert!(!cidr_matches("::1".parse().unwrap(), "::1/129"));
        assert!(!cidr_matches("127.0.0.1".parse().unwrap(), "fd00::/8"));

        let mut v6_cfg = cfg.clone();
        v6_cfg.xff_trusted_hosts = vec!["127.0.0.1".to_string(), "fd00::/8".to_string()];
        let mut v6_chain = HeaderMap::new();
        v6_chain.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, 198.51.100.7, fd12:3456::1"),
        );
        let access = resolve_client_access(&v6_cfg, local_peer, &v6_chain);
        assert_eq!(access.effective_ip, IpAddr::from([198, 51, 100, 7]));
        assert!(access.via_trusted_proxy);
        assert!(!access.is_local);
        assert_eq!(
            authorize_api_call(&v6_cfg, "queue", KeyScope::ApiKey, &access),
            Err("Access denied from external address")
        );
    }

    #[test]
    fn test_validate_xff_trusted_host_entry() {
        for valid in ["*", "127.0.0.1", "::1", "10.0.0.0/8", "fd00::/8", "::/0"] {
            assert!(
                validate_xff_trusted_host_entry(valid).is_ok(),
                "expected valid xff_trusted_hosts entry: {valid}"
            );
        }
        for invalid in [
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.1/abc",
            "not-an-ip",
            "127.0.0.1/",
            "",
        ] {
            assert!(
                validate_xff_trusted_host_entry(invalid).is_err(),
                "expected invalid xff_trusted_hosts entry: {invalid}"
            );
        }
    }
}
