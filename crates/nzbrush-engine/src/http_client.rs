use crate::http_redirect::{
    decode_percent_hex_pair, execute_guarded_get_with_redirects,
    execute_guarded_get_with_redirects_scheduled, percent_decode_bytes, sanitize_reqwest_error,
    url_has_credentials_or_signature, validate_credentialed_http_scheme, GuardedHttpResponse,
    PreSendCheck, RedirectRequestConfig, ScheduledHttpError,
};
use crate::origin_rate_limit::{
    detect_newznab_xml_error_bytes, duration_ceil_secs, parse_retry_after, NewznabErrorKind,
    OriginHttpScheduler,
};
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, ProxyConfig};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_nntp::proxy::is_no_proxy;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use url::Url;

/// Fixed client identity sent on every outbound HTTP request.
/// Cannot be overridden by configuration, request parameters, or custom headers.
pub const FIXED_USER_AGENT: &str = concat!("NZBrush/", env!("CARGO_PKG_VERSION"));

/// Metadata extracted from HTTP headers when fetching an NZB URL.
#[derive(Debug, Clone)]
pub struct FetchedNzb {
    pub bytes: Vec<u8>,
    pub filename: Option<String>,
    pub dnzb_name: Option<String>,
    pub dnzb_category: Option<String>,
    pub category_id: Option<String>,
    pub category_headers: Vec<String>,
    pub dnzb_failure_url: Option<String>,
    pub dnzb_password: Option<String>,
    pub attempts: usize,
}

fn push_unique_category_candidate(out: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !out.iter().any(|s| s.eq_ignore_ascii_case(trimmed)) {
        out.push(trimmed.to_string());
    }
}

impl FetchedNzb {
    /// Ordered non-empty category header candidates (`X-DNZB-Category`, `Category_ID`)
    /// in HTTP response header arrival order.
    pub fn category_header_candidates(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.category_headers.len().max(2));
        for cand in &self.category_headers {
            push_unique_category_candidate(&mut out, cand);
        }
        if out.is_empty() {
            for cand in [self.dnzb_category.as_deref(), self.category_id.as_deref()]
                .into_iter()
                .flatten()
            {
                push_unique_category_candidate(&mut out, cand);
            }
        }
        out
    }
}

/// Effective HTTP proxy routing decision for diagnostics and UI transparency.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProxyRouteExplanation {
    pub target_url: String,
    pub target_host: String,
    pub mode: String,
    pub proxy_url: Option<String>,
    pub bypassed: bool,
    pub reason: String,
}

fn is_https_url(url: &str) -> bool {
    url.trim()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn is_http_or_https_url(url: &str) -> bool {
    let t = url.trim();
    t.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || t.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

#[derive(Debug, Clone)]
struct HttpProxyEnvSnapshot {
    env_http: Option<String>,
    env_https: Option<String>,
    env_no_proxy: Vec<String>,
}

impl HttpProxyEnvSnapshot {
    fn from_env(has_explicit_proxy: bool) -> Self {
        if has_explicit_proxy {
            return Self {
                env_http: None,
                env_https: None,
                env_no_proxy: Vec::new(),
            };
        }
        Self {
            env_http: env_var_nonempty(&["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]),
            env_https: env_var_nonempty(&["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]),
            env_no_proxy: parse_env_no_proxy(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectedHttpProxyRoute {
    mode: &'static str,
    proxy_url: Option<String>,
    bypassed: bool,
    reason: &'static str,
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn has_explicit_http_proxy_config(proxy: &ProxyConfig) -> bool {
    non_empty_trimmed(proxy.socks5_url.as_deref()).is_some()
        || non_empty_trimmed(proxy.http_proxy.as_deref()).is_some()
        || non_empty_trimmed(proxy.https_proxy.as_deref()).is_some()
}

fn has_wildcard_all_no_proxy(entries: &[String]) -> bool {
    entries
        .iter()
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim() == "*")
}

/// Shared per-URL HTTP proxy routing selector used by both [`explain_http_proxy_route`] and
/// [`build_http_client`]'s `reqwest::Proxy::custom` callback so diagnostics and actual network
/// hops (including 30x redirects) never diverge.
fn select_effective_http_proxy_route(
    target_url: Option<&reqwest::Url>,
    fallback_is_https: bool,
    proxy: &ProxyConfig,
    env: &HttpProxyEnvSnapshot,
) -> SelectedHttpProxyRoute {
    let (target_host, target_port, is_https) = match target_url {
        Some(u) => (
            u.host_str().unwrap_or(""),
            u.port_or_known_default(),
            u.scheme().eq_ignore_ascii_case("https"),
        ),
        None => ("", None, fallback_is_https),
    };

    if !target_host.is_empty() && is_http_no_proxy(target_host, target_port, &proxy.no_proxy) {
        return SelectedHttpProxyRoute {
            mode: "direct",
            proxy_url: None,
            bypassed: true,
            reason: "Matched configured no_proxy bypass rule",
        };
    }
    if !target_host.is_empty() && is_http_no_proxy(target_host, target_port, &env.env_no_proxy) {
        return SelectedHttpProxyRoute {
            mode: "direct",
            proxy_url: None,
            bypassed: true,
            reason: "Matched environment NO_PROXY bypass rule",
        };
    }

    if has_explicit_http_proxy_config(proxy) {
        if let Some(socks) = non_empty_trimmed(proxy.socks5_url.as_deref()) {
            return SelectedHttpProxyRoute {
                mode: "socks5",
                proxy_url: Some(normalize_socks5_url(socks)),
                bypassed: false,
                reason: "Explicit SOCKS5 proxy takes precedence over HTTP/HTTPS proxy",
            };
        }
        let selected = if is_https {
            non_empty_trimmed(proxy.https_proxy.as_deref())
                .or_else(|| non_empty_trimmed(proxy.http_proxy.as_deref()))
        } else {
            non_empty_trimmed(proxy.http_proxy.as_deref())
        };
        if let Some(pu) = selected {
            return SelectedHttpProxyRoute {
                mode: if is_https {
                    "https_proxy"
                } else {
                    "http_proxy"
                },
                proxy_url: Some(normalize_socks5_url(pu)),
                bypassed: false,
                reason: "Explicit configured HTTP/HTTPS proxy",
            };
        }
    } else if let Some(env_proxy) = if is_https {
        env.env_https.as_deref()
    } else {
        env.env_http.as_deref()
    } {
        return SelectedHttpProxyRoute {
            mode: "env_proxy",
            proxy_url: Some(normalize_socks5_url(env_proxy)),
            bypassed: false,
            reason: "Fallback to environment proxy variable",
        };
    }

    SelectedHttpProxyRoute {
        mode: "direct",
        proxy_url: None,
        bypassed: false,
        reason: "No proxy configured for this target",
    }
}

/// Select the effective `reqwest::Url` proxy (or `None` for direct/bypassed) for `target_url`.
pub fn select_effective_http_proxy_for_url(
    target_url: &reqwest::Url,
    proxy: &ProxyConfig,
) -> Option<reqwest::Url> {
    let env = HttpProxyEnvSnapshot::from_env(has_explicit_http_proxy_config(proxy));
    select_effective_http_proxy_route(Some(target_url), false, proxy, &env)
        .proxy_url
        .as_deref()
        .and_then(parse_proxy_url_for_reqwest_ok)
}

fn validate_proxy_url_for_reqwest(raw_or_normalized: &str, label: &str) -> Result<reqwest::Url> {
    let normalized = normalize_socks5_url(raw_or_normalized);
    let safe_proxy = redact_url_secrets(&normalized);
    let _ = reqwest::Proxy::all(&normalized).map_err(|e| {
        let clean = sanitize_reqwest_error(e, &normalized, &safe_proxy);
        NzbError::Config(format!("Invalid {label} URL {safe_proxy}: {clean}"))
    })?;
    parse_proxy_url_for_reqwest_ok(&normalized)
        .ok_or_else(|| NzbError::Config(format!("Invalid {label} URL {safe_proxy}")))
}

fn parse_proxy_url_for_reqwest_ok(normalized: &str) -> Option<reqwest::Url> {
    let mut url = match reqwest::Url::parse(normalized)
        .ok()
        .filter(|u| u.has_host())
    {
        Some(u) => u,
        None => reqwest::Url::parse(&format!("http://{normalized}")).ok()?,
    };
    if url.port().is_none() && matches!(url.scheme(), "socks4" | "socks4a" | "socks5" | "socks5h") {
        let _ = url.set_port(Some(1080));
    }
    Some(url)
}

/// Explain the exact effective HTTP route selected by [`build_http_client`] for `target_url`,
/// with proxy credentials redacted.
pub fn explain_http_proxy_route(proxy: &ProxyConfig, target_url: &str) -> ProxyRouteExplanation {
    let target_url = target_url.trim();
    let parsed_target = reqwest::Url::parse(target_url).ok();
    let target_host = parsed_target
        .as_ref()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let env = HttpProxyEnvSnapshot::from_env(has_explicit_http_proxy_config(proxy));
    let decision = select_effective_http_proxy_route(
        parsed_target.as_ref(),
        is_https_url(target_url),
        proxy,
        &env,
    );
    ProxyRouteExplanation {
        target_url: redact_url_secrets(target_url),
        target_host,
        mode: decision.mode.into(),
        proxy_url: decision.proxy_url.as_deref().map(redact_url_secrets),
        bypassed: decision.bypassed,
        reason: decision.reason.into(),
    }
}

pub use nzbrush_nntp::client::ensure_rustls_crypto_provider;

/// Build a `reqwest::Client` honoring explicit `ProxyConfig` (SOCKS5/HTTP/HTTPS/NO_PROXY)
/// with NO silent direct fallback when an explicit proxy is configured.
/// When no explicit proxy is set in `ProxyConfig`, falls back to standard environment variables
/// (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` and `NO_PROXY`, case-insensitive).
/// Always pins `User-Agent` to [`FIXED_USER_AGENT`] and disables automatic `Referer` headers.
pub fn build_http_client(
    proxy: &ProxyConfig,
    target_url: &str,
    timeout_secs: u64,
) -> Result<reqwest::Client> {
    build_http_client_with_redirect_policy(
        proxy,
        target_url,
        timeout_secs,
        reqwest::redirect::Policy::default(),
    )
}

/// Execute an HTTP GET request with manual hop-by-hop redirect validation, pinned
/// [`FIXED_USER_AGENT`], disabled `Referer`, per-hop proxy routing, loop/hop-limit
/// enforcement, and zero cross-origin credential leakage.
pub async fn send_http_get_with_redirects(
    proxy: &ProxyConfig,
    initial_url: &str,
    config: &RedirectRequestConfig,
) -> Result<GuardedHttpResponse> {
    execute_guarded_get_with_redirects(initial_url, config, FIXED_USER_AGENT, |hop_url, timeout| {
        build_http_client_no_redirect(proxy, hop_url, timeout)
    })
    .await
}

/// Execute a scheduled guarded HTTP GET request enforcing per-origin rate limits,
/// concurrency, cooldowns, and RAII permit ownership across redirects.
pub async fn send_http_get_scheduled(
    proxy: &ProxyConfig,
    initial_url: &str,
    config: &RedirectRequestConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    fail_fast_on_cooldown: bool,
) -> Result<GuardedHttpResponse> {
    send_http_get_scheduled_detailed(
        proxy,
        initial_url,
        config,
        scheduler,
        cancel,
        fail_fast_on_cooldown,
    )
    .await
    .map_err(NzbError::from)
}

pub(crate) async fn send_http_get_scheduled_detailed(
    proxy: &ProxyConfig,
    initial_url: &str,
    config: &RedirectRequestConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    fail_fast_on_cooldown: bool,
) -> std::result::Result<GuardedHttpResponse, ScheduledHttpError> {
    execute_guarded_get_with_redirects_scheduled(
        initial_url,
        config,
        FIXED_USER_AGENT,
        scheduler,
        cancel,
        fail_fast_on_cooldown,
        |hop_url, timeout| build_http_client_no_redirect(proxy, hop_url, timeout),
    )
    .await
}

/// Extract and parse the HTTP `Retry-After` header (delta-seconds or HTTP-date) using the
/// scheduler's clock when available.
pub fn parse_retry_after_header(
    headers: &reqwest::header::HeaderMap,
    scheduler: Option<&OriginHttpScheduler>,
) -> Option<Duration> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    let unix_now = scheduler
        .map(|s| s.unix_now_secs())
        .unwrap_or_else(|| jiff::Timestamp::now().as_second());
    parse_retry_after(raw, unix_now)
}

/// Stream a `reqwest::Response` body into a bounded byte vector, rejecting both oversized
/// `Content-Length` headers and streaming chunks exceeding `max_bytes`.
pub async fn read_bounded_response_bytes(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    raw_url: &str,
    safe_url: &str,
) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length().filter(|&cl| cl > max_bytes as u64) {
        tracing::warn!(
            component = "http",
            url = %safe_url,
            content_length = cl,
            max_bytes,
            "HTTP response rejected: Content-Length exceeds limit"
        );
        return Err(NzbError::Parse(format!(
            "URL response from {safe_url} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    let initial_cap = resp
        .content_length()
        .map(|cl| (cl as usize).min(max_bytes).min(1024 * 1024))
        .unwrap_or(0);
    let mut bytes = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let clean = sanitize_reqwest_error(e, raw_url, safe_url);
        NzbError::Storage(redact_urls_in_text(&clean))
    })? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            tracing::warn!(
                component = "http",
                url = %safe_url,
                bytes_read = bytes.len(),
                chunk_len = chunk.len(),
                max_bytes,
                "HTTP response aborted: streaming body exceeds limit"
            );
            return Err(NzbError::Parse(format!(
                "URL response from {safe_url} exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Stream a `reqwest::Response` body into a bounded UTF-8 string (never logging raw body).
pub async fn read_bounded_response_text(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    raw_url: &str,
    safe_url: &str,
) -> Result<String> {
    let bytes = read_bounded_response_bytes(resp, max_bytes, raw_url, safe_url).await?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Build a `reqwest::Client` with automatic redirects disabled (`Policy::none()`),
/// pinned [`FIXED_USER_AGENT`], disabled `Referer`, and full proxy routing support.
pub fn build_http_client_no_redirect(
    proxy: &ProxyConfig,
    target_url: &str,
    timeout_secs: u64,
) -> Result<reqwest::Client> {
    build_http_client_with_redirect_policy(
        proxy,
        target_url,
        timeout_secs,
        reqwest::redirect::Policy::none(),
    )
}

fn build_http_client_with_redirect_policy(
    proxy: &ProxyConfig,
    target_url: &str,
    timeout_secs: u64,
    redirect_policy: reqwest::redirect::Policy,
) -> Result<reqwest::Client> {
    ensure_rustls_crypto_provider();
    let _ = target_url.trim();
    let mut builder = reqwest::Client::builder()
        .user_agent(FIXED_USER_AGENT)
        .referer(false)
        .redirect(redirect_policy)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .gzip(true)
        // Disable built-in OS/env discovery; `Proxy::custom` below evaluates every hop uniformly.
        .no_proxy();

    let has_explicit_proxy = has_explicit_http_proxy_config(proxy);
    let env_snap = HttpProxyEnvSnapshot::from_env(has_explicit_proxy);
    let all_bypassed = has_wildcard_all_no_proxy(&proxy.no_proxy)
        || (!has_explicit_proxy && has_wildcard_all_no_proxy(&env_snap.env_no_proxy));

    if !all_bypassed {
        let mut has_any_proxy = false;
        if has_explicit_proxy {
            if let Some(socks) = non_empty_trimmed(proxy.socks5_url.as_deref()) {
                validate_proxy_url_for_reqwest(socks, "SOCKS5 proxy")?;
                has_any_proxy = true;
            } else {
                let http_pu = non_empty_trimmed(proxy.http_proxy.as_deref());
                let https_pu = non_empty_trimmed(proxy.https_proxy.as_deref()).or(http_pu);
                for pu in [http_pu, https_pu].into_iter().flatten() {
                    validate_proxy_url_for_reqwest(pu, "HTTP proxy")?;
                    has_any_proxy = true;
                }
            }
        } else {
            for pu in [env_snap.env_http.as_deref(), env_snap.env_https.as_deref()]
                .into_iter()
                .flatten()
            {
                validate_proxy_url_for_reqwest(pu, "environment proxy")?;
                has_any_proxy = true;
            }
        }

        if has_any_proxy {
            let proxy_cfg = proxy.clone();
            builder = builder.proxy(reqwest::Proxy::custom(move |hop_url: &reqwest::Url| {
                select_effective_http_proxy_route(Some(hop_url), false, &proxy_cfg, &env_snap)
                    .proxy_url
                    .as_deref()
                    .and_then(parse_proxy_url_for_reqwest_ok)
            }));
        }
    }

    builder
        .build()
        .map_err(|e| NzbError::Config(format!("Failed creating HTTP client: {}", e.without_url())))
}

fn normalize_socks5_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case("socks5://"))
    {
        format!("socks5h://{}", &trimmed[9..])
    } else {
        trimmed.to_string()
    }
}

fn env_var_nonempty(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(val) = std::env::var(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
fn resolve_env_proxy(target_url: &str) -> Option<String> {
    if is_https_url(target_url) {
        env_var_nonempty(&["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"])
    } else {
        env_var_nonempty(&["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"])
    }
}

fn parse_env_no_proxy() -> Vec<String> {
    let Some(raw) = env_var_nonempty(&["NO_PROXY", "no_proxy"]) else {
        return Vec::new();
    };
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn ascii_wildcard_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti, mut star_pi, mut star_ti) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn ip_matches_cidr(target: std::net::IpAddr, net: std::net::IpAddr, prefix: u8) -> bool {
    match (target, net) {
        (std::net::IpAddr::V4(t), std::net::IpAddr::V4(n)) if prefix <= 32 => {
            prefix == 0
                || (u32::from(t) & (u32::MAX << (32 - prefix)))
                    == (u32::from(n) & (u32::MAX << (32 - prefix)))
        }
        (std::net::IpAddr::V6(t), std::net::IpAddr::V6(n)) if prefix <= 128 => {
            prefix == 0
                || (u128::from(t) & (u128::MAX << (128 - prefix)))
                    == (u128::from(n) & (u128::MAX << (128 - prefix)))
        }
        _ => false,
    }
}

fn str_matches_cidr(target_ip: Option<std::net::IpAddr>, cidr: &str) -> bool {
    let Some((net_s, pref_s)) = cidr.split_once('/') else {
        return false;
    };
    let (Some(tip), Ok(nip), Ok(pref)) = (
        target_ip,
        net_s.parse::<std::net::IpAddr>(),
        pref_s.parse::<u8>(),
    ) else {
        return false;
    };
    ip_matches_cidr(tip, nip, pref)
}

/// Match `target_host` (and optional `target_port`) against `NO_PROXY` rules.
/// Domain suffixes `.example.com` and `example.com` match both bare `example.com` and subdomains
/// (standard `curl`/Go `NO_PROXY` suffix rule), whereas wildcard `*.example.com` matches subdomains only.
fn is_http_no_proxy(target_host: &str, target_port: Option<u16>, entries: &[String]) -> bool {
    let host_lower = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if entries.is_empty() || host_lower.is_empty() {
        return false;
    }
    let target_ip: Option<std::net::IpAddr> = host_lower.parse().ok();

    for tok in entries.iter().flat_map(|r| r.split(',')) {
        let entry = tok.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (entry_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
            let Some((h, after)) = rest.split_once(']') else {
                continue;
            };
            if after.is_empty() {
                (h, None)
            } else if let Some(Ok(p)) = after.strip_prefix(':').map(str::parse::<u16>) {
                (h, Some(p))
            } else if after.starts_with('/') && str_matches_cidr(target_ip, &format!("{h}{after}"))
            {
                return true;
            } else {
                continue;
            }
        } else if entry.matches(':').count() == 1 {
            let Some((h, Ok(p))) = entry.split_once(':').map(|(h, p)| (h, p.parse::<u16>())) else {
                continue;
            };
            (h, Some(p))
        } else {
            (entry.as_str(), None)
        };

        if entry_host.is_empty() || entry_port.is_some_and(|rp| target_port != Some(rp)) {
            continue;
        }
        if entry_host == "*" {
            return true;
        }
        if entry_host.contains('*') {
            if ascii_wildcard_match(entry_host, &host_lower) {
                return true;
            }
            continue;
        }
        if entry_host.contains('/') {
            if str_matches_cidr(target_ip, entry_host) {
                return true;
            }
            continue;
        }
        if let Ok(eip) = entry_host.parse::<std::net::IpAddr>() {
            if target_ip == Some(eip) {
                return true;
            }
            continue;
        }
        if target_ip.is_none() && is_no_proxy(&host_lower, &[entry_host.to_string()]) {
            return true;
        }
    }
    false
}

#[cfg(test)]
fn is_env_no_proxy(target_host: &str, target_port: Option<u16>, entries: &[String]) -> bool {
    is_http_no_proxy(target_host, target_port, entries)
}

/// Maximum allowed response body size when fetching an NZB URL (256 MiB, matching `MAX_NZB_BYTES`).
pub const MAX_FETCH_NZB_BYTES: usize = 256 * 1024 * 1024;

/// Fetch an NZB from a URL with incremental backoff retries, gzip decoding,
/// bounded streaming response reading, and `X-DNZB-*` header extraction.
pub async fn fetch_nzb_url(
    url: &str,
    proxy: &ProxyConfig,
    max_attempts: usize,
    base_backoff_ms: u64,
) -> Result<FetchedNzb> {
    fetch_nzb_url_scheduled(url, proxy, max_attempts, base_backoff_ms, None, None).await
}

/// Fetch an NZB from a URL through the shared per-origin HTTP scheduler, respecting
/// concurrency/spacing limits, 429 `Retry-After` cooldowns, 401/403 auth blocks, and
/// HTTP 200 Newznab XML `<error>` responses.
pub async fn fetch_nzb_url_scheduled(
    url: &str,
    proxy: &ProxyConfig,
    max_attempts: usize,
    base_backoff_ms: u64,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
) -> Result<FetchedNzb> {
    fetch_nzb_url_scheduled_with_check(
        url,
        proxy,
        max_attempts,
        base_backoff_ms,
        scheduler,
        cancel,
        None,
    )
    .await
}

/// Scheduled NZB URL fetch with a per-hop/pre-retry [`PreSendCheck`].
#[allow(clippy::too_many_arguments)]
pub async fn fetch_nzb_url_scheduled_with_check(
    url: &str,
    proxy: &ProxyConfig,
    max_attempts: usize,
    base_backoff_ms: u64,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    pre_send_check: Option<PreSendCheck>,
) -> Result<FetchedNzb> {
    fetch_nzb_url_with_limit_scheduled(
        url,
        proxy,
        max_attempts,
        base_backoff_ms,
        MAX_FETCH_NZB_BYTES,
        scheduler,
        cancel,
        pre_send_check,
    )
    .await
}

#[cfg(test)]
async fn fetch_nzb_url_with_limit(
    url: &str,
    proxy: &ProxyConfig,
    max_attempts: usize,
    base_backoff_ms: u64,
    max_bytes: usize,
) -> Result<FetchedNzb> {
    fetch_nzb_url_with_limit_scheduled(
        url,
        proxy,
        max_attempts,
        base_backoff_ms,
        max_bytes,
        None,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fetch_nzb_url_with_limit_scheduled(
    url: &str,
    proxy: &ProxyConfig,
    max_attempts: usize,
    base_backoff_ms: u64,
    max_bytes: usize,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    pre_send_check: Option<PreSendCheck>,
) -> Result<FetchedNzb> {
    let url = url.trim();
    let safe_url = redact_url_secrets(url);
    if !is_http_or_https_url(url) {
        return Err(NzbError::Config(format!(
            "Unsupported URL scheme for {safe_url}; expected http:// or https://"
        )));
    }
    let parsed_url = Url::parse(url).map_err(|e| {
        NzbError::Config(format!(
            "Invalid HTTP URL {safe_url}: {}",
            redact_urls_in_text(&e.to_string())
        ))
    })?;
    validate_credentialed_http_scheme(&parsed_url, url_has_credentials_or_signature(&parsed_url))?;
    let route = explain_http_proxy_route(proxy, url);
    // Validate proxy configuration upfront so invalid proxy URLs fail fast without retrying.
    let _ = build_http_client_no_redirect(proxy, url, 30).inspect_err(|e| {
        tracing::warn!(component = "http", url = %safe_url, proxy_mode = %route.mode, error = %e, "Failed creating HTTP client for NZB URL fetch");
    })?;
    let mut redirect_cfg = RedirectRequestConfig::cross_origin_guarded(30, true);
    redirect_cfg.pre_send_check = pre_send_check.clone();
    let max_attempts = max_attempts.max(1);
    let mut last_err = String::new();

    for attempt in 1..=max_attempts {
        let mut skip_extra_backoff = false;
        match send_http_get_scheduled_detailed(proxy, url, &redirect_cfg, scheduler, cancel, false)
            .await
        {
            Ok(mut guarded) => 'response: {
                let status = guarded.response.status();
                let code = status.as_u16();
                let headers = guarded.response.headers().clone();
                let dnzb_rcode = header_str(&headers, "x-dnzb-rcode");
                let dnzb_rtext =
                    header_str(&headers, "x-dnzb-rtext").map(|s| redact_urls_in_text(&s));
                let rcode_s = dnzb_rcode.as_deref().unwrap_or("-");
                let rtext_s = dnzb_rtext.as_deref().unwrap_or("-");

                if status.is_success() {
                    let dnzb_name = header_str(&headers, "x-dnzb-name");
                    let dnzb_category = header_str(&headers, "x-dnzb-category");
                    let category_id = header_str(&headers, "category_id");
                    let category_headers = extract_category_headers(&headers);
                    let dnzb_failure_url = header_str(&headers, "x-dnzb-failure");
                    let dnzb_password = header_str(&headers, "x-dnzb-password");
                    let filename = extract_content_disposition_filename(&headers)
                        .or_else(|| derive_url_filename(url, &guarded.final_url));
                    if is_dnzb_error_header(dnzb_rcode.as_deref(), dnzb_rtext.as_deref()) {
                        tracing::warn!(component = "http", url = %safe_url, status = code, attempt, dnzb_rcode = rcode_s, dnzb_rtext = rtext_s, "URL fetch response included indexer X-DNZB error header");
                    }
                    // Keep `guarded.permit` alive until response body finishes reading and settles.
                    let bytes = match read_bounded_response_bytes(
                        &mut guarded.response,
                        max_bytes,
                        url,
                        &safe_url,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(e @ NzbError::Parse(_)) => return Err(e),
                        Err(NzbError::Storage(clean)) => {
                            tracing::warn!(component = "http", url = %safe_url, status = code, attempt, error = %clean, "Failed reading NZB response body");
                            last_err = format!("Failed reading NZB body from {safe_url}: {clean}");
                            break 'response;
                        }
                        Err(other) => return Err(other),
                    };
                    let permit = guarded.permit.take();
                    drop(guarded);

                    if let Some(api_err) = detect_newznab_xml_error_bytes(&bytes) {
                        let msg = api_err.safe_message();
                        match api_err.kind {
                            NewznabErrorKind::Auth => {
                                if let Some(p) = permit {
                                    p.finish_auth_failed(
                                        redirect_cfg.auth_scope.as_ref(),
                                        msg.clone(),
                                    );
                                }
                                tracing::warn!(component = "http", url = %safe_url, status = code, attempt, error_code = %api_err.raw_code, "NZB fetch returned Newznab XML authentication error; stopping retries");
                                return Err(NzbError::Storage(format!(
                                    "URL fetch rejected ({msg}) from {safe_url}"
                                )));
                            }
                            NewznabErrorKind::RateLimit => {
                                let retry_after = parse_retry_after_header(&headers, scheduler);
                                let wait = match permit {
                                    Some(p) => p.finish_rate_limited(retry_after),
                                    None => retry_after.unwrap_or_else(|| Duration::from_secs(2)),
                                };
                                let secs = duration_ceil_secs(wait).max(1);
                                tracing::warn!(component = "http", url = %safe_url, status = code, attempt, retry_after_secs = secs, error_code = %api_err.raw_code, "NZB fetch returned Newznab XML rate-limit/quota error");
                                last_err = format!("Rate limited; retry after {secs}s ({msg})");
                                if attempt >= max_attempts
                                    || scheduler
                                        .is_some_and(|s| wait > s.default_queue_wait_timeout())
                                {
                                    return Err(NzbError::Storage(last_err));
                                }
                                skip_extra_backoff = scheduler.is_some();
                                break 'response;
                            }
                            NewznabErrorKind::Other => {
                                drop(permit);
                                tracing::warn!(component = "http", url = %safe_url, status = code, attempt, error_code = %api_err.raw_code, "NZB fetch returned Newznab XML error");
                                return Err(NzbError::Storage(format!(
                                    "URL fetch rejected ({msg}) from {safe_url}"
                                )));
                            }
                        }
                    }

                    if let Some(p) = permit {
                        p.finish_success();
                    }
                    tracing::debug!(
                        component = "http", url = %safe_url, status = code, attempt,
                        proxy_mode = %route.mode, proxy_bypassed = route.bypassed,
                        filename = filename.as_deref().unwrap_or("-"),
                        dnzb_name = dnzb_name.as_deref().unwrap_or("-"),
                        category_headers = ?category_headers,
                        dnzb_category = dnzb_category.as_deref().unwrap_or("-"),
                        category_id = category_id.as_deref().unwrap_or("-"),
                        has_header_password = dnzb_password.is_some(),
                        has_failure_url = dnzb_failure_url.is_some(),
                        content_len = bytes.len(), "Fetched NZB URL"
                    );
                    return Ok(FetchedNzb {
                        bytes,
                        filename,
                        dnzb_name,
                        dnzb_category,
                        category_id,
                        category_headers,
                        dnzb_failure_url,
                        dnzb_password,
                        attempts: attempt,
                    });
                } else if code == 429 {
                    let retry_after = parse_retry_after_header(&headers, scheduler);
                    let permit = guarded.permit.take();
                    drop(guarded);
                    let wait = match permit {
                        Some(p) => p.finish_rate_limited(retry_after),
                        None => retry_after.unwrap_or_else(|| Duration::from_secs(2)),
                    };
                    let secs = duration_ceil_secs(wait).max(1);
                    tracing::warn!(component = "http", url = %safe_url, status = code, attempt, max_attempts, retry_after_secs = secs, proxy_mode = %route.mode, dnzb_rcode = rcode_s, dnzb_rtext = rtext_s, "HTTP 429 rate limit fetching NZB URL");
                    last_err =
                        format!("Rate limited; retry after {secs}s (HTTP 429) from {safe_url}");
                    if attempt >= max_attempts
                        || scheduler.is_some_and(|s| wait > s.default_queue_wait_timeout())
                    {
                        return Err(NzbError::Storage(last_err));
                    }
                    skip_extra_backoff = scheduler.is_some();
                } else if code == 401 || code == 403 {
                    let permit = guarded.permit.take();
                    drop(guarded);
                    if let Some(p) = permit {
                        p.finish_auth_failed(
                            redirect_cfg.auth_scope.as_ref(),
                            format!("HTTP {status}"),
                        );
                    }
                    tracing::warn!(component = "http", url = %safe_url, status = code, attempt, proxy_mode = %route.mode, dnzb_rcode = rcode_s, dnzb_rtext = rtext_s, "Authentication error fetching NZB URL; stopping retries");
                    return Err(NzbError::Storage(format!(
                        "URL fetch rejected with HTTP {status} from {safe_url}"
                    )));
                } else if status.is_server_error() {
                    drop(guarded);
                    tracing::warn!(component = "http", url = %safe_url, status = code, attempt, max_attempts, proxy_mode = %route.mode, dnzb_rcode = rcode_s, dnzb_rtext = rtext_s, "Retryable HTTP status fetching NZB URL");
                    last_err = format!("HTTP {status} from {safe_url}");
                } else {
                    drop(guarded);
                    tracing::warn!(component = "http", url = %safe_url, status = code, attempt, proxy_mode = %route.mode, dnzb_rcode = rcode_s, dnzb_rtext = rtext_s, "Non-retryable HTTP status fetching NZB URL");
                    return Err(NzbError::Storage(format!(
                        "URL fetch rejected with HTTP {status} from {safe_url}"
                    )));
                }
            }
            Err(ScheduledHttpError::Scheduler(err)) => {
                tracing::warn!(component = "http", url = %safe_url, attempt, error = %err, "Origin scheduler stopped NZB URL fetch");
                return Err(NzbError::from(err));
            }
            Err(ScheduledHttpError::PreSendAborted(reason)) => {
                tracing::warn!(component = "http", url = %safe_url, attempt, reason = %reason, "Pre-send validation aborted NZB URL fetch");
                return Err(NzbError::Config(reason));
            }
            Err(ScheduledHttpError::Http(
                e @ (NzbError::Config(_) | NzbError::SecurityBoundary(_) | NzbError::Cancelled),
            )) => {
                tracing::warn!(component = "http", url = %safe_url, attempt, proxy_mode = %route.mode, error = %e, "Non-retryable policy/config error fetching NZB URL");
                return Err(e);
            }
            Err(ScheduledHttpError::Http(NzbError::Storage(clean))) => {
                tracing::warn!(component = "http", url = %safe_url, attempt, max_attempts, proxy_mode = %route.mode, error = %clean, "HTTP request error fetching NZB URL");
                last_err = format!("HTTP request failed for {safe_url}: {clean}");
            }
            Err(ScheduledHttpError::Http(e)) => {
                let clean = redact_urls_in_text(&e.to_string());
                tracing::warn!(component = "http", url = %safe_url, attempt, max_attempts, proxy_mode = %route.mode, error = %clean, "HTTP request error fetching NZB URL");
                last_err = format!("HTTP request failed for {safe_url}: {clean}");
            }
        }

        if attempt < max_attempts {
            if let Some(check) = pre_send_check.as_ref() {
                if let Err(reason) = check() {
                    tracing::warn!(component = "http", url = %safe_url, attempt, reason = %reason, "Pre-send validation aborted NZB URL retry");
                    return Err(NzbError::Config(reason));
                }
            }
            if !skip_extra_backoff {
                let backoff = Duration::from_millis(base_backoff_ms.saturating_mul(attempt as u64));
                tracing::warn!(component = "http", url = %safe_url, attempt, next_attempt = attempt + 1, max_attempts, backoff_ms = backoff.as_millis() as u64, reason = %last_err, "Retrying NZB URL fetch after backoff");
                if let Some(sched) = scheduler {
                    if !sched.sleep_cancellable(backoff, cancel).await {
                        return Err(NzbError::Cancelled);
                    }
                } else {
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }

    tracing::warn!(component = "http", url = %safe_url, max_attempts, reason = %last_err, "URL fetch failed after exhausting retries");
    Err(NzbError::Storage(format!(
        "URL fetch failed after {max_attempts} attempts: {last_err}"
    )))
}

fn is_dnzb_error_header(dnzb_rcode: Option<&str>, dnzb_rtext: Option<&str>) -> bool {
    match dnzb_rcode.map(str::trim).filter(|c| !c.is_empty()) {
        Some(code) => code != "200",
        None => dnzb_rtext.is_some_and(|text| !text.trim().is_empty()),
    }
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_category_headers(headers: &reqwest::header::HeaderMap) -> Vec<String> {
    // Walk distinct header names in first-seen response order and take only the first value per
    // header name (matching SABnzbd RC3). Iterating `HeaderMap::iter` groups duplicate header
    // values under the same bucket, which can promote a later value of an earlier header ahead of
    // a distinct header received earlier on the wire.
    let mut out = Vec::new();
    for name in headers.keys() {
        if name.as_str().eq_ignore_ascii_case("x-dnzb-category")
            || name.as_str().eq_ignore_ascii_case("category_id")
        {
            if let Some(Ok(raw)) = headers.get(name).map(|v| v.to_str()) {
                push_unique_category_candidate(&mut out, raw);
            }
        }
    }
    out
}

fn extract_content_disposition_filename(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let cd = header_str(headers, "content-disposition")?;
    parse_content_disposition_filename(&cd)
}

fn parse_content_disposition_filename(cd: &str) -> Option<String> {
    let mut filename_star: Option<String> = None;
    let mut filename_plain: Option<String> = None;

    for part in split_semicolon_quote_aware(cd) {
        let trimmed = part.trim();
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.eq_ignore_ascii_case("filename*") {
            let unquoted = unquote_cd_value(val);
            if let Some(decoded) = decode_rfc5987_value(&unquoted) {
                let clean = decoded.trim();
                if !clean.is_empty() {
                    filename_star = Some(clean.to_string());
                }
            }
        } else if key.eq_ignore_ascii_case("filename") && filename_plain.is_none() {
            let clean = unquote_cd_value(val);
            let clean = clean.trim();
            if !clean.is_empty() {
                filename_plain = Some(clean.to_string());
            }
        }
    }

    filename_star.or(filename_plain)
}

fn split_semicolon_quote_aware(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ';' {
            parts.push(&s[start..idx]);
            start = idx + 1;
        }
    }
    parts.push(&s[start..]);
    parts
}

fn unquote_cd_value(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        if escaped {
            out.push('\\');
        }
        out
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn decode_rfc5987_value(val: &str) -> Option<String> {
    let (charset, rest) = match val.split_once('\'') {
        Some((cs, after_first)) => match after_first.split_once('\'') {
            Some((_lang, encoded)) => (cs.trim(), encoded),
            None => ("utf-8", val),
        },
        None => ("utf-8", val),
    };
    let raw_bytes = percent_decode_bytes(rest);
    if charset.eq_ignore_ascii_case("iso-8859-1") || charset.eq_ignore_ascii_case("latin1") {
        Some(raw_bytes.into_iter().map(|b| b as char).collect())
    } else {
        Some(
            String::from_utf8(raw_bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        )
    }
}

pub(crate) fn percent_decode_utf8_strict(input: &str) -> std::result::Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            out.push(decode_percent_hex_pair(bytes, i).ok_or(())?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn url_last_path_filename(u: &Url) -> Option<String> {
    let seg = u.path_segments()?.rfind(|s| !s.is_empty())?;
    let decoded = percent_decode_bytes(seg);
    let s = String::from_utf8(decoded).unwrap_or_else(|_| seg.to_string());
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub(crate) fn has_nzb_or_container_ext(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [".nzb", ".gz", ".gzip", ".bz2", ".zip", ".7z", ".rar"]
        .iter()
        .any(|ext| l.ends_with(ext))
}

fn derive_url_filename(initial_url: &str, final_url: &Url) -> Option<String> {
    let final_seg = url_last_path_filename(final_url);
    let init_seg = Url::parse(initial_url)
        .ok()
        .as_ref()
        .and_then(url_last_path_filename);
    if final_seg.as_deref().is_some_and(has_nzb_or_container_ext) {
        return final_seg;
    }
    if init_seg.as_deref().is_some_and(has_nzb_or_container_ext) {
        return init_seg;
    }
    final_seg.or(init_seg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const PROXY_ENV_KEYS: [&str; 8] = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ];

    struct EnvRestoreGuard(Vec<(&'static str, Option<String>)>);

    impl EnvRestoreGuard {
        fn clear_proxy_env() -> Self {
            let saved = PROXY_ENV_KEYS
                .iter()
                .map(|&k| (k, std::env::var(k).ok()))
                .collect();
            for &k in &PROXY_ENV_KEYS {
                std::env::remove_var(k);
            }
            Self(saved)
        }
    }

    impl Drop for EnvRestoreGuard {
        fn drop(&mut self) {
            for (k, v) in self.0.drain(..) {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    struct TestResponder {
        port: u16,
        hits: Arc<AtomicUsize>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl TestResponder {
        fn hit_count(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }

        fn reset_hits(&self) {
            self.hits.store(0, Ordering::SeqCst);
        }
    }

    impl Drop for TestResponder {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn spawn_socket_responder<F, Fut>(handler: F) -> TestResponder
    where
        F: Fn(TcpStream, usize) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        spawn_socket_responder_on(listener, handler)
    }

    fn spawn_socket_responder_on<F, Fut>(listener: TcpListener, handler: F) -> TestResponder
    where
        F: Fn(TcpStream, usize) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let hit_idx = hits_srv.fetch_add(1, Ordering::SeqCst);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    h(sock, hit_idx).await;
                });
            }
        });
        TestResponder { port, hits, handle }
    }

    async fn spawn_responder(
        handler: impl Fn(&str, usize) -> Vec<u8> + Send + Sync + 'static,
    ) -> TestResponder {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        spawn_responder_on(listener, handler)
    }

    fn spawn_responder_on(
        listener: TcpListener,
        handler: impl Fn(&str, usize) -> Vec<u8> + Send + Sync + 'static,
    ) -> TestResponder {
        let handler = Arc::new(handler);
        spawn_socket_responder_on(listener, move |mut sock, hit_idx| {
            let h = Arc::clone(&handler);
            async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let resp = h(&String::from_utf8_lossy(&buf[..n]), hit_idx);
                let _ = sock.write_all(&resp).await;
                let _ = sock.flush().await;
            }
        })
    }

    fn localhost_no_proxy() -> ProxyConfig {
        ProxyConfig {
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        }
    }

    #[test]
    fn env_proxy_resolution_and_no_proxy_matching() {
        let _g = ENV_LOCK.lock().unwrap();
        let _restore = EnvRestoreGuard::clear_proxy_env();

        std::env::set_var("HTTP_PROXY", "http://127.0.0.1:8888");
        std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:9999");
        std::env::set_var("NO_PROXY", "localhost, .internal.local, 127.0.0.1:8080");

        assert_eq!(
            resolve_env_proxy("http://example.com/a.nzb").as_deref(),
            Some("http://127.0.0.1:8888")
        );
        assert_eq!(
            resolve_env_proxy("https://example.com/a.nzb").as_deref(),
            Some("http://127.0.0.1:9999")
        );

        let no_proxy = parse_env_no_proxy();
        assert!(is_env_no_proxy("localhost", Some(80), &no_proxy));
        assert!(is_env_no_proxy("api.internal.local", Some(443), &no_proxy));
        assert!(is_env_no_proxy("127.0.0.1", Some(8080), &no_proxy));
        assert!(!is_env_no_proxy("127.0.0.1", Some(9090), &no_proxy));
        assert!(!is_env_no_proxy("example.com", Some(80), &no_proxy));

        // Client builds cleanly with ambient env proxy when ProxyConfig is empty
        let empty_cfg = ProxyConfig::default();
        assert!(build_http_client(&empty_cfg, "http://example.com/test.nzb", 5).is_ok());
    }

    #[tokio::test]
    async fn fetch_nzb_url_redacts_secrets_in_errors() {
        let proxy = ProxyConfig {
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        };

        let err1 = fetch_nzb_url(
            "http://127.0.0.1:9/getnzb?id=1&apikey=TopSecretKey987",
            &proxy,
            1,
            1,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            !err1.contains("TopSecretKey987"),
            "apikey must not leak in fetch_nzb_url error: {err1}"
        );
        assert!(
            err1.contains("apikey=**********"),
            "apikey should be masked in error: {err1}"
        );

        let err2 = fetch_nzb_url(
            "http://alice:SuperSecretPass@127.0.0.1:9/getnzb?token=TokSecret456",
            &proxy,
            1,
            1,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            !err2.contains("SuperSecretPass"),
            "userinfo password must not leak in fetch_nzb_url error: {err2}"
        );
        assert!(
            !err2.contains("TokSecret456"),
            "token query param must not leak in fetch_nzb_url error: {err2}"
        );
    }

    #[tokio::test]
    async fn fetch_nzb_url_retries_truncated_body_from_scratch() {
        let srv = spawn_responder(|req, hit| {
            assert!(req.starts_with("GET "), "expected GET request, got: {req}");
            let body = if hit == 0 { "<nz" } else { "<nzb/>" };
            format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\n{body}")
                .into_bytes()
        })
        .await;
        let url = format!("http://127.0.0.1:{}/release.nzb", srv.port);
        let fetched = fetch_nzb_url(&url, &localhost_no_proxy(), 2, 1)
            .await
            .unwrap();
        assert_eq!(fetched.attempts, 2);
        assert_eq!(fetched.bytes, b"<nzb/>");
        assert_eq!(srv.hit_count(), 2);
    }

    #[tokio::test]
    async fn fetch_nzb_url_rejects_oversized_content_length_without_retry() {
        let srv = spawn_socket_responder(|mut sock, _| async move {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let declared = (MAX_FETCH_NZB_BYTES as u64) + 1024;
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nContent-Type: application/x-nzb\r\n\r\n"
            );
            let _ = sock.write_all(hdr.as_bytes()).await;
            let _ = sock.flush().await;
            // Hold open briefly without sending a giant body; client must reject on headers alone.
            tokio::time::sleep(Duration::from_secs(2)).await;
        })
        .await;

        let url = format!(
            "http://127.0.0.1:{}/huge.nzb?apikey=OversizeSecret1",
            srv.port
        );
        let t0 = std::time::Instant::now();
        let err = fetch_nzb_url(&url, &localhost_no_proxy(), 3, 200)
            .await
            .unwrap_err();
        let elapsed = t0.elapsed();

        assert!(
            matches!(err, NzbError::Parse(_)),
            "oversized Content-Length must fail with NzbError::Parse, got: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("exceeds maximum allowed size"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains("OversizeSecret1"),
            "secret leaked in error: {msg}"
        );
        assert!(
            msg.contains("apikey=**********"),
            "secret should be redacted: {msg}"
        );
        assert_eq!(srv.hit_count(), 1, "oversized response must not be retried");
        assert!(
            elapsed < Duration::from_secs(1),
            "oversized Content-Length must abort immediately without waiting for body; elapsed={elapsed:?}"
        );
    }

    #[tokio::test]
    async fn fetch_nzb_url_aborts_streaming_body_exceeding_limit() {
        let chunks_sent = Arc::new(AtomicUsize::new(0));
        let chunks_srv = Arc::clone(&chunks_sent);
        let srv = spawn_socket_responder(move |mut sock, _| {
            let chunks_srv = Arc::clone(&chunks_srv);
            async move {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                let payload = vec![b'A'; 512];
                let mut frame = format!("{:x}\r\n", payload.len()).into_bytes();
                frame.extend_from_slice(&payload);
                frame.extend_from_slice(b"\r\n");
                for _ in 0..10_000 {
                    if sock.write_all(&frame).await.is_err() {
                        break;
                    }
                    chunks_srv.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        })
        .await;

        let url = format!(
            "http://127.0.0.1:{}/stream.nzb?apikey=StreamSecret99",
            srv.port
        );
        let err = fetch_nzb_url_with_limit(&url, &localhost_no_proxy(), 3, 50, 1024)
            .await
            .unwrap_err();

        assert!(
            matches!(err, NzbError::Parse(_)),
            "oversized streamed body must fail with NzbError::Parse, got: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("exceeds maximum allowed size"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains("StreamSecret99"),
            "secret leaked in error: {msg}"
        );
        assert!(
            msg.contains("apikey=**********"),
            "secret should be redacted: {msg}"
        );
        assert_eq!(
            srv.hit_count(),
            1,
            "oversized streamed response must not be retried"
        );
        assert!(
            chunks_sent.load(Ordering::SeqCst) < 200,
            "client must abort streaming early rather than buffering unbounded bytes"
        );
    }

    #[test]
    fn category_header_candidates_preserve_arrival_order_and_fallback() {
        use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

        // Regression: duplicate headers must keep only the first value per header name in
        // first-seen wire order so later `Category_ID` values cannot jump ahead of an earlier
        // `X-DNZB-Category` header (matching SABnzbd RC3).
        let mut dup_headers = HeaderMap::new();
        dup_headers.append(
            HeaderName::from_static("category_id"),
            HeaderValue::from_static("unrecognized"),
        );
        dup_headers.append(
            HeaderName::from_static("x-dnzb-category"),
            HeaderValue::from_static("tv"),
        );
        dup_headers.append(
            HeaderName::from_static("category_id"),
            HeaderValue::from_static("movies"),
        );
        assert_eq!(
            extract_category_headers(&dup_headers),
            vec!["unrecognized", "tv"]
        );

        // Blank first value for a header name is skipped without pulling in a later duplicate.
        let mut blank_first = HeaderMap::new();
        blank_first.append(
            HeaderName::from_static("category_id"),
            HeaderValue::from_static("   "),
        );
        blank_first.append(
            HeaderName::from_static("x-dnzb-category"),
            HeaderValue::from_static("  tv "),
        );
        blank_first.append(
            HeaderName::from_static("category_id"),
            HeaderValue::from_static("movies"),
        );
        assert_eq!(extract_category_headers(&blank_first), vec!["tv"]);

        // Case-insensitive deduplication across distinct header names keeps first-seen order.
        let mut dedup_headers = HeaderMap::new();
        dedup_headers.append(
            HeaderName::from_static("category_id"),
            HeaderValue::from_static("  movies "),
        );
        dedup_headers.append(
            HeaderName::from_static("x-dnzb-category"),
            HeaderValue::from_static("MOVIES"),
        );
        assert_eq!(extract_category_headers(&dedup_headers), vec!["movies"]);

        let fetched_with_order = FetchedNzb {
            bytes: Vec::new(),
            filename: None,
            dnzb_name: None,
            dnzb_category: Some("tv".into()),
            category_id: Some("movies".into()),
            category_headers: vec!["movies".into(), "tv".into()],
            dnzb_failure_url: None,
            dnzb_password: None,
            attempts: 1,
        };
        assert_eq!(
            fetched_with_order.category_header_candidates(),
            vec!["movies", "tv"]
        );

        let fetched_fallback = FetchedNzb {
            bytes: Vec::new(),
            filename: None,
            dnzb_name: None,
            dnzb_category: Some("tv".into()),
            category_id: Some("movies".into()),
            category_headers: Vec::new(),
            dnzb_failure_url: None,
            dnzb_password: None,
            attempts: 1,
        };
        assert_eq!(
            fetched_fallback.category_header_candidates(),
            vec!["tv", "movies"]
        );
    }

    #[test]
    fn dnzb_error_header_detection_handles_success_and_error_cases() {
        // 1. X-DNZB-RCode == 200 (even with whitespace or X-DNZB-RText) is success, not an error.
        assert!(!is_dnzb_error_header(
            Some("200"),
            Some("OK, NZB content follows")
        ));
        assert!(!is_dnzb_error_header(Some("200"), None));
        assert!(!is_dnzb_error_header(Some(" 200 "), Some("OK")));

        // 2. X-DNZB-RCode present (non-empty) and != 200 is an error.
        assert!(is_dnzb_error_header(Some("400"), None));
        assert!(is_dnzb_error_header(Some("429"), Some("Rate limit")));
        assert!(is_dnzb_error_header(Some("500"), Some("Internal error")));

        // 3. Blank X-DNZB-RCode behaves identically to None (matching `header_str` normalization):
        //    an error only when X-DNZB-RText is non-empty.
        assert!(!is_dnzb_error_header(Some(""), None));
        assert!(!is_dnzb_error_header(Some("   "), None));
        assert!(!is_dnzb_error_header(Some(""), Some("   ")));
        assert!(is_dnzb_error_header(Some(""), Some("msg")));
        assert!(is_dnzb_error_header(Some("   "), Some("msg")));

        // 4. X-DNZB-RCode absent with non-empty X-DNZB-RText is an error; blank text is not.
        assert!(is_dnzb_error_header(None, Some("error")));
        assert!(!is_dnzb_error_header(None, Some("")));
        assert!(!is_dnzb_error_header(None, Some("   ")));

        // 5. Both absent is not an error.
        assert!(!is_dnzb_error_header(None, None));
    }

    /// Encode a payload (<= 65535 bytes) as a standard RFC 1952 gzip stream using an uncompressed
    /// RFC 1951 DEFLATE stored block, avoiding an extra dev-dependency in `nzbrush-engine`.
    fn gzip_stored_frame(payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).expect("test payload fits in one DEFLATE block");
        let mut out = Vec::with_capacity(10 + 5 + payload.len() + 8);
        out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
        out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(payload);
        out.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out
    }

    #[tokio::test]
    async fn fetch_nzb_url_content_encoding_gzip_with_nzb_gz_filename_succeeds() {
        let nzb_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.test" date="1700000000" subject='"release.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="4096" number="1">seg1@example.test</segment></segments>
  </file>
</nzb>"#;
        let single_gz = gzip_stored_frame(nzb_xml);
        let double_gz = gzip_stored_frame(&single_gz);

        let srv = spawn_responder(move |req, _| {
            let path = req
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let (headers, body): (String, &[u8]) = match path {
                "/single" => (
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: application/x-nzb\r\nContent-Disposition: attachment; filename=\"release.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        single_gz.len()
                    ),
                    &single_gz,
                ),
                "/double" => (
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"double.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        double_gz.len()
                    ),
                    &double_gz,
                ),
                "/raw-gz" => (
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"archive.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        single_gz.len()
                    ),
                    &single_gz,
                ),
                _ => (
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                    b"",
                ),
            };
            let mut out = headers.into_bytes();
            out.extend_from_slice(body);
            out
        })
        .await;
        let port = srv.port;
        let proxy = localhost_no_proxy();

        // 1. Single-compressed HTTP response (`Content-Encoding: gzip`) with `.nzb.gz` filename:
        //    reqwest transparently decodes to plain XML and container extraction avoids double-gunzip.
        let single_url = format!("http://127.0.0.1:{port}/single");
        let fetched_single = fetch_nzb_url(&single_url, &proxy, 1, 10).await.unwrap();
        assert_eq!(fetched_single.filename.as_deref(), Some("release.nzb.gz"));
        assert!(
            fetched_single.bytes.starts_with(b"<?xml"),
            "reqwest should transparently decode HTTP Content-Encoding: gzip"
        );
        let single_entries = nzbrush_core::nzb::extract_nzbs_from_container(
            fetched_single.filename.as_deref().unwrap(),
            &fetched_single.bytes,
        )
        .unwrap();
        assert_eq!(single_entries.len(), 1);
        assert_eq!(single_entries[0].name, "release.nzb");
        let parsed_single = nzbrush_core::nzb::parse_nzb(&single_entries[0].bytes, false).unwrap();
        assert_eq!(parsed_single.document.files.len(), 1);
        assert_eq!(parsed_single.document.files[0].filename, "release.bin");

        // 2. Genuinely double-gzipped HTTP response (`Content-Encoding: gzip` wrapping `.nzb.gz`):
        //    reqwest strips outer HTTP gzip; container extraction sees 0x1F 0x8B and decompresses inner gzip.
        let double_url = format!("http://127.0.0.1:{port}/double");
        let fetched_double = fetch_nzb_url(&double_url, &proxy, 1, 10).await.unwrap();
        assert_eq!(fetched_double.filename.as_deref(), Some("double.nzb.gz"));
        assert!(fetched_double.bytes.starts_with(&[0x1F, 0x8B]));
        let double_entries = nzbrush_core::nzb::extract_nzbs_from_container(
            fetched_double.filename.as_deref().unwrap(),
            &fetched_double.bytes,
        )
        .unwrap();
        assert_eq!(double_entries.len(), 1);
        assert_eq!(double_entries[0].name, "double.nzb");
        let parsed_double = nzbrush_core::nzb::parse_nzb(&double_entries[0].bytes, false).unwrap();
        assert_eq!(parsed_double.document.files[0].filename, "release.bin");

        // 3. No `Content-Encoding` + genuine `.nzb.gz` archive body:
        let raw_gz_url = format!("http://127.0.0.1:{port}/raw-gz");
        let fetched_raw_gz = fetch_nzb_url(&raw_gz_url, &proxy, 1, 10).await.unwrap();
        assert_eq!(fetched_raw_gz.filename.as_deref(), Some("archive.nzb.gz"));
        assert!(fetched_raw_gz.bytes.starts_with(&[0x1F, 0x8B]));
        let raw_gz_entries = nzbrush_core::nzb::extract_nzbs_from_container(
            fetched_raw_gz.filename.as_deref().unwrap(),
            &fetched_raw_gz.bytes,
        )
        .unwrap();
        assert_eq!(raw_gz_entries.len(), 1);
        assert_eq!(raw_gz_entries[0].name, "archive.nzb");
        let parsed_raw_gz = nzbrush_core::nzb::parse_nzb(&raw_gz_entries[0].bytes, false).unwrap();
        assert_eq!(parsed_raw_gz.document.files[0].filename, "release.bin");
    }

    #[test]
    fn content_disposition_quote_aware_and_rfc5987_and_case_insensitive_scheme() {
        use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

        // Embedded semicolon + escaped quote inside quoted filename
        let mut h1 = HeaderMap::new();
        h1.insert(
            HeaderName::from_static("content-disposition"),
            HeaderValue::from_static("attachment; FILENAME=\"Movie; Part 1 {{Pw;1}}.nzb\""),
        );
        assert_eq!(
            extract_content_disposition_filename(&h1).as_deref(),
            Some("Movie; Part 1 {{Pw;1}}.nzb")
        );

        // RFC 5987 `filename*` takes precedence over legacy `filename` fallback
        let mut h2 = HeaderMap::new();
        h2.insert(
            HeaderName::from_static("content-disposition"),
            HeaderValue::from_static(
                "attachment; filename=\"fallback.nzb\"; filename*=UTF-8''%E6%B5%8B%E8%AF%95%20Release%7B%7BSecret%7D%7D.nzb",
            ),
        );
        assert_eq!(
            extract_content_disposition_filename(&h2).as_deref(),
            Some("测试 Release{{Secret}}.nzb")
        );

        // Case-insensitive & trimmed HTTP/HTTPS scheme routing
        let proxy = ProxyConfig {
            https_proxy: Some("SOCKS5://127.0.0.1:1080".into()),
            ..Default::default()
        };
        let route = explain_http_proxy_route(&proxy, "  HTTPS://indexer.example/get.nzb  ");
        assert_eq!(route.mode, "https_proxy");
        assert_eq!(route.proxy_url.as_deref(), Some("socks5h://127.0.0.1:1080"));
        assert!(is_http_or_https_url("  HTTP://example.com/a.nzb "));
        assert!(is_http_or_https_url("HtTpS://example.com/a.nzb"));
        assert!(!is_http_or_https_url("ftp://example.com/a.nzb"));
    }

    #[tokio::test]
    async fn fetch_nzb_url_local_no_proxy_302_redirect_uses_proxy_and_redirect_filename() {
        // 1. Simulated HTTP forward proxy serving `http://external-indexer.invalid/...`
        let proxy_srv = spawn_responder(|req, _| {
            assert!(
                req.starts_with("GET http://external-indexer.invalid/"),
                "expected forward-proxy request for external host, got: {req}"
            );
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
        })
        .await;

        // 2. Local Prowlarr-like redirector on `127.0.0.1` (bypassed via `no_proxy`)
        let local_srv = spawn_responder(|req, _| {
            assert!(
                req.starts_with("GET /1/dl?"),
                "local 127.0.0.1 target must bypass proxy and send origin-form GET, got: {req}"
            );
            b"HTTP/1.1 302 Found\r\nLocation: http://external-indexer.invalid/files/Redirected.Movie%7B%7BPw77%7D%7D.nzb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        })
        .await;

        let proxy = ProxyConfig {
            http_proxy: Some(format!("http://127.0.0.1:{}", proxy_srv.port)),
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let url = format!(
            "  HTTP://127.0.0.1:{}/1/dl?apikey=LocalKey  ",
            local_srv.port
        );
        let fetched = fetch_nzb_url(&url, &proxy, 1, 10).await.unwrap();
        assert_eq!(local_srv.hit_count(), 1);
        assert_eq!(proxy_srv.hit_count(), 1);
        assert_eq!(
            fetched.filename.as_deref(),
            Some("Redirected.Movie{{Pw77}}.nzb")
        );
        assert_eq!(fetched.bytes, b"<nzb/>");
    }

    #[test]
    fn no_proxy_host_port_ipv6_wildcard_and_redirect_end_to_end() {
        let _g = ENV_LOCK.lock().unwrap();
        let _restore = EnvRestoreGuard::clear_proxy_env();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let proxy_srv = spawn_responder(|req, _| {
                assert!(req.starts_with("GET http://external.example/"), "got: {req}");
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<nzb>via-proxy</nzb>".to_vec()
            })
            .await;
            let proxy_port = proxy_srv.port;

            let v4_srv = spawn_responder(|req, _| {
                if req.starts_with("GET /redirect ") {
                    b"HTTP/1.1 302 Found\r\nLocation: http://external.example/redirected.nzb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                } else {
                    assert!(req.starts_with("GET /direct.nzb "), "expected origin GET, got: {req}");
                    b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<nzb>direct-v4</nzb>".to_vec()
                }
            })
            .await;
            let v4_port = v4_srv.port;

            let v6_listener = TcpListener::bind("[::1]:0").await.ok();
            let v6_srv = v6_listener.map(|l| {
                spawn_responder_on(l, |req, _| {
                    assert!(req.starts_with("GET /direct6.nzb "), "expected origin IPv6 GET, got: {req}");
                    b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<nzb>direct-v6</nzb>".to_vec()
                })
            });
            let v6_port = v6_srv.as_ref().map_or(9696, |s| s.port);

            let other_port = (19000..=60000)
                .find(|&p| p != v4_port && p != v6_port && p != proxy_port)
                .unwrap();
            let proxy_addr = format!("http://127.0.0.1:{proxy_port}");
            std::env::set_var("HTTP_PROXY", &proxy_addr);
            std::env::set_var(
                "NO_PROXY",
                format!("127.0.0.1:{v4_port}, localhost:{v4_port}, [::1]:{v6_port}, *.lan"),
            );

            let empty_cfg = ProxyConfig::default();
            for url in [
                format!("http://127.0.0.1:{v4_port}/direct.nzb"),
                format!("http://localhost:{v4_port}/direct.nzb"),
                format!("http://[::1]:{v6_port}/direct6.nzb"),
                "http://prowlarr.lan:9696/api".into(),
                "http://sub.indexer.lan/get".into(),
            ] {
                let exp = explain_http_proxy_route(&empty_cfg, &url);
                assert!(exp.bypassed && exp.mode == "direct" && exp.proxy_url.is_none(), "{exp:?}");
                assert!(select_effective_http_proxy_for_url(&Url::parse(&url).unwrap(), &empty_cfg).is_none());
            }
            for url in [
                format!("http://127.0.0.1:{other_port}/other.nzb"),
                format!("http://localhost:{other_port}/other.nzb"),
                format!("http://[::1]:{other_port}/other6.nzb"),
                "http://mylan:9696/api".into(),
                "http://external.example/get.nzb".into(),
            ] {
                let exp = explain_http_proxy_route(&empty_cfg, &url);
                assert!(!exp.bypassed && exp.mode == "env_proxy", "{exp:?}");
                assert!(select_effective_http_proxy_for_url(&Url::parse(&url).unwrap(), &empty_cfg).is_some());
            }

            let v4_url = format!("http://127.0.0.1:{v4_port}/direct.nzb");
            let res_v4 = fetch_nzb_url(&v4_url, &empty_cfg, 1, 5).await.unwrap();
            assert_eq!(res_v4.bytes, b"<nzb>direct-v4</nzb>");
            assert_eq!((v4_srv.hit_count(), proxy_srv.hit_count()), (1, 0));

            if let Some(ref v6) = v6_srv {
                let v6_url = format!("http://[::1]:{v6_port}/direct6.nzb");
                let res_v6 = fetch_nzb_url(&v6_url, &empty_cfg, 1, 5).await.unwrap();
                assert_eq!(res_v6.bytes, b"<nzb>direct-v6</nzb>");
                assert_eq!((v6.hit_count(), proxy_srv.hit_count()), (1, 0));
            }

            // 302 redirect from NO_PROXY host:port -> external URL routes second hop via HTTP_PROXY
            let redir_url = format!("http://127.0.0.1:{v4_port}/redirect");
            let res_redir = fetch_nzb_url(&redir_url, &empty_cfg, 1, 5).await.unwrap();
            assert_eq!(res_redir.bytes, b"<nzb>via-proxy</nzb>");
            assert_eq!((v4_srv.hit_count(), proxy_srv.hit_count()), (2, 1));

            // Explicit ProxyConfig.no_proxy parity (host:port, [::1], [::1]:port, *.lan)
            std::env::remove_var("HTTP_PROXY");
            std::env::remove_var("NO_PROXY");
            v4_srv.reset_hits();
            if let Some(ref v6) = v6_srv {
                v6.reset_hits();
            }
            proxy_srv.reset_hits();

            let explicit_cfg = ProxyConfig {
                http_proxy: Some(proxy_addr),
                no_proxy: vec![
                    format!("127.0.0.1:{v4_port}"),
                    format!("localhost:{v4_port}"),
                    format!("[::1]:{v6_port}"),
                    "*.lan".into(),
                ],
                ..Default::default()
            };
            assert!(explain_http_proxy_route(&explicit_cfg, &format!("http://[::1]:{v6_port}/direct6.nzb")).bypassed);
            assert!(explain_http_proxy_route(&explicit_cfg, "http://nas.lan/nzb").bypassed);
            assert_eq!(explain_http_proxy_route(&explicit_cfg, "http://external.example/nzb").mode, "http_proxy");

            let res_cfg_v4 = fetch_nzb_url(&v4_url, &explicit_cfg, 1, 5).await.unwrap();
            assert_eq!(res_cfg_v4.bytes, b"<nzb>direct-v4</nzb>");
            assert_eq!((v4_srv.hit_count(), proxy_srv.hit_count()), (1, 0));

            if let Some(ref v6) = v6_srv {
                let v6_url = format!("http://[::1]:{v6_port}/direct6.nzb");
                let res_cfg_v6 = fetch_nzb_url(&v6_url, &explicit_cfg, 1, 5).await.unwrap();
                assert_eq!(res_cfg_v6.bytes, b"<nzb>direct-v6</nzb>");
                assert_eq!((v6.hit_count(), proxy_srv.hit_count()), (1, 0));
            }

            let bare_v6_cfg = ProxyConfig {
                http_proxy: Some(format!("http://127.0.0.1:{proxy_port}")),
                no_proxy: vec!["[::1]".into()],
                ..Default::default()
            };
            assert!(explain_http_proxy_route(&bare_v6_cfg, "http://[::1]:8080/a.nzb").bypassed);
        });
    }
}
