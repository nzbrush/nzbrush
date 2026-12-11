use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, ProxyConfig};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_nntp::proxy::is_no_proxy;
use std::time::Duration;
use url::Url;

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

impl FetchedNzb {
    /// Ordered non-empty category header candidates (`X-DNZB-Category`, `Category_ID`)
    /// in HTTP response header arrival order.
    pub fn category_header_candidates(&self) -> Vec<String> {
        if !self.category_headers.is_empty() {
            let mut out = Vec::with_capacity(self.category_headers.len());
            for cand in &self.category_headers {
                let trimmed = cand.trim();
                if !trimmed.is_empty()
                    && !out.iter().any(|s: &String| s.eq_ignore_ascii_case(trimmed))
                {
                    out.push(trimmed.to_string());
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
        let mut out = Vec::new();
        for cand in [self.dnzb_category.as_deref(), self.category_id.as_deref()]
            .into_iter()
            .flatten()
        {
            let trimmed = cand.trim();
            if !trimmed.is_empty() && !out.iter().any(|s: &String| s.eq_ignore_ascii_case(trimmed))
            {
                out.push(trimmed.to_string());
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

/// Explain the exact effective HTTP route selected by [`build_http_client`] for `target_url`,
/// with proxy credentials redacted.
pub fn explain_http_proxy_route(proxy: &ProxyConfig, target_url: &str) -> ProxyRouteExplanation {
    let parsed_target = Url::parse(target_url).ok();
    let target_host = parsed_target
        .as_ref()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let target_port = parsed_target
        .as_ref()
        .and_then(|u| u.port_or_known_default());

    let has_explicit_socks = proxy
        .socks5_url
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_explicit_http = proxy
        .http_proxy
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_explicit_https = proxy
        .https_proxy
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_explicit_proxy = has_explicit_socks || has_explicit_http || has_explicit_https;

    let env_no_proxy = if has_explicit_proxy {
        Vec::new()
    } else {
        parse_env_no_proxy()
    };

    let explicit_bypass = !target_host.is_empty() && is_no_proxy(&target_host, &proxy.no_proxy);
    let env_bypass =
        !target_host.is_empty() && is_env_no_proxy(&target_host, target_port, &env_no_proxy);

    if explicit_bypass {
        return ProxyRouteExplanation {
            target_url: redact_url_secrets(target_url),
            target_host,
            mode: "direct".into(),
            proxy_url: None,
            bypassed: true,
            reason: "Matched configured no_proxy bypass rule".into(),
        };
    }
    if env_bypass {
        return ProxyRouteExplanation {
            target_url: redact_url_secrets(target_url),
            target_host,
            mode: "direct".into(),
            proxy_url: None,
            bypassed: true,
            reason: "Matched environment NO_PROXY bypass rule".into(),
        };
    }

    if has_explicit_proxy {
        if let Some(ref socks) = proxy.socks5_url {
            if !socks.trim().is_empty() {
                let normalized = normalize_socks5_url(socks);
                return ProxyRouteExplanation {
                    target_url: redact_url_secrets(target_url),
                    target_host,
                    mode: "socks5".into(),
                    proxy_url: Some(redact_url_secrets(&normalized)),
                    bypassed: false,
                    reason: "Explicit SOCKS5 proxy takes precedence over HTTP/HTTPS proxy".into(),
                };
            }
        }
        let is_https = target_url.starts_with("https://");
        let selected = if is_https {
            proxy
                .https_proxy
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| proxy.http_proxy.as_deref().filter(|s| !s.trim().is_empty()))
        } else {
            proxy.http_proxy.as_deref().filter(|s| !s.trim().is_empty())
        };
        if let Some(pu) = selected {
            let normalized = normalize_socks5_url(pu);
            return ProxyRouteExplanation {
                target_url: redact_url_secrets(target_url),
                target_host,
                mode: if is_https {
                    "https_proxy"
                } else {
                    "http_proxy"
                }
                .into(),
                proxy_url: Some(redact_url_secrets(&normalized)),
                bypassed: false,
                reason: "Explicit configured HTTP/HTTPS proxy".into(),
            };
        }
    } else if let Some(env_proxy) = resolve_env_proxy(target_url) {
        let normalized = normalize_socks5_url(&env_proxy);
        return ProxyRouteExplanation {
            target_url: redact_url_secrets(target_url),
            target_host,
            mode: "env_proxy".into(),
            proxy_url: Some(redact_url_secrets(&normalized)),
            bypassed: false,
            reason: "Fallback to environment proxy variable".into(),
        };
    }

    ProxyRouteExplanation {
        target_url: redact_url_secrets(target_url),
        target_host,
        mode: "direct".into(),
        proxy_url: None,
        bypassed: false,
        reason: "No proxy configured for this target".into(),
    }
}

/// Build a `reqwest::Client` honoring explicit `ProxyConfig` (SOCKS5/HTTP/HTTPS/NO_PROXY)
/// with NO silent direct fallback when an explicit proxy is configured.
/// When no explicit proxy is set in `ProxyConfig`, falls back to standard environment variables
/// (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` and `NO_PROXY`, case-insensitive).
pub fn build_http_client(
    proxy: &ProxyConfig,
    target_url: &str,
    timeout_secs: u64,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .gzip(true)
        // Always disable implicit OS GUI proxy auto-discovery so proxy routing is 100% deterministic
        // from `ProxyConfig` and standard proxy environment variables.
        .no_proxy();

    let parsed_target = Url::parse(target_url).ok();
    let target_host = parsed_target
        .as_ref()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let target_port = parsed_target
        .as_ref()
        .and_then(|u| u.port_or_known_default());

    let has_explicit_socks = proxy
        .socks5_url
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_explicit_http = proxy
        .http_proxy
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_explicit_https = proxy
        .https_proxy
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_explicit_proxy = has_explicit_socks || has_explicit_http || has_explicit_https;

    let env_no_proxy = if has_explicit_proxy {
        Vec::new()
    } else {
        parse_env_no_proxy()
    };

    let bypassed = !target_host.is_empty()
        && (is_no_proxy(&target_host, &proxy.no_proxy)
            || is_env_no_proxy(&target_host, target_port, &env_no_proxy));

    if !bypassed {
        if has_explicit_proxy {
            if let Some(ref socks) = proxy.socks5_url {
                if !socks.trim().is_empty() {
                    // Force remote DNS resolution by using socks5h:// when socks5:// is given
                    let normalized = normalize_socks5_url(socks);
                    let safe_proxy = redact_url_secrets(&normalized);
                    let p = reqwest::Proxy::all(&normalized).map_err(|e| {
                        let clean = sanitize_reqwest_error(e, &normalized, &safe_proxy);
                        NzbError::Config(format!("Invalid SOCKS5 proxy URL {safe_proxy}: {clean}"))
                    })?;
                    builder = builder.proxy(p);
                }
            } else {
                let is_https = target_url.starts_with("https://");
                let selected = if is_https {
                    proxy
                        .https_proxy
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| proxy.http_proxy.as_deref().filter(|s| !s.trim().is_empty()))
                } else {
                    proxy.http_proxy.as_deref().filter(|s| !s.trim().is_empty())
                };
                if let Some(pu) = selected {
                    let normalized = normalize_socks5_url(pu);
                    let safe_proxy = redact_url_secrets(&normalized);
                    let p = reqwest::Proxy::all(&normalized).map_err(|e| {
                        let clean = sanitize_reqwest_error(e, &normalized, &safe_proxy);
                        NzbError::Config(format!("Invalid HTTP proxy URL {safe_proxy}: {clean}"))
                    })?;
                    builder = builder.proxy(p);
                }
            }
        } else if let Some(env_proxy) = resolve_env_proxy(target_url) {
            let normalized = normalize_socks5_url(&env_proxy);
            let safe_proxy = redact_url_secrets(&normalized);
            let p = reqwest::Proxy::all(&normalized).map_err(|e| {
                let clean = sanitize_reqwest_error(e, &normalized, &safe_proxy);
                NzbError::Config(format!(
                    "Invalid environment proxy URL {safe_proxy}: {clean}"
                ))
            })?;
            builder = builder.proxy(p);
        }
    }

    builder
        .build()
        .map_err(|e| NzbError::Config(format!("Failed creating HTTP client: {}", e.without_url())))
}

fn normalize_socks5_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("socks5://") {
        trimmed.replacen("socks5://", "socks5h://", 1)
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

fn resolve_env_proxy(target_url: &str) -> Option<String> {
    let is_https = target_url.starts_with("https://");
    if is_https {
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

fn is_env_no_proxy(target_host: &str, target_port: Option<u16>, entries: &[String]) -> bool {
    if entries.is_empty() {
        return false;
    }
    let host_lower = target_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    for raw in entries {
        let entry = raw.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        // Handle `host:port` entries while preserving bracketed IPv6 like `[::1]:8080`
        let (entry_host, entry_port) = if let Some(rest) = entry.strip_prefix('[') {
            if let Some((h, after)) = rest.split_once(']') {
                let p = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
                (h, p)
            } else {
                (entry.as_str(), None)
            }
        } else if entry.matches(':').count() == 1 {
            if let Some((h, p_str)) = entry.split_once(':') {
                if let Ok(p) = p_str.parse::<u16>() {
                    (h, Some(p))
                } else {
                    (entry.as_str(), None)
                }
            } else {
                (entry.as_str(), None)
            }
        } else {
            (entry.as_str(), None)
        };

        if let Some(req_port) = entry_port {
            if target_port != Some(req_port) {
                continue;
            }
        }

        if is_no_proxy(&host_lower, &[entry_host.to_string()]) {
            return true;
        }
    }
    false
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
    fetch_nzb_url_with_limit(
        url,
        proxy,
        max_attempts,
        base_backoff_ms,
        MAX_FETCH_NZB_BYTES,
    )
    .await
}

async fn fetch_nzb_url_with_limit(
    url: &str,
    proxy: &ProxyConfig,
    max_attempts: usize,
    base_backoff_ms: u64,
    max_bytes: usize,
) -> Result<FetchedNzb> {
    let safe_url = redact_url_secrets(url);
    let route = explain_http_proxy_route(proxy, url);
    let client = build_http_client(proxy, url, 30).inspect_err(|e| {
        tracing::warn!(
            component = "http",
            url = %safe_url,
            proxy_mode = %route.mode,
            error = %e,
            "Failed creating HTTP client for NZB URL fetch"
        );
    })?;
    let max_attempts = max_attempts.max(1);
    let mut last_err = String::new();

    for attempt in 1..=max_attempts {
        match client.get(url).send().await {
            Ok(mut resp) => 'response: {
                let status = resp.status();
                let headers = resp.headers().clone();
                let dnzb_rcode = header_str(&headers, "x-dnzb-rcode");
                let dnzb_rtext =
                    header_str(&headers, "x-dnzb-rtext").map(|s| redact_urls_in_text(&s));

                if status.is_success() {
                    if let Some(cl) = resp.content_length().filter(|&cl| cl > max_bytes as u64) {
                        tracing::warn!(
                            component = "http",
                            url = %safe_url,
                            status = status.as_u16(),
                            attempt,
                            content_length = cl,
                            max_bytes,
                            "URL fetch rejected: Content-Length exceeds limit"
                        );
                        return Err(NzbError::Parse(format!(
                            "URL response from {safe_url} exceeds maximum allowed size ({max_bytes} bytes)"
                        )));
                    }
                    let dnzb_name = header_str(&headers, "x-dnzb-name");
                    let dnzb_category = header_str(&headers, "x-dnzb-category");
                    let category_id = header_str(&headers, "category_id");
                    let category_headers = extract_category_headers(&headers);
                    let dnzb_failure_url = header_str(&headers, "x-dnzb-failure");
                    let dnzb_password = header_str(&headers, "x-dnzb-password");
                    let filename = extract_content_disposition_filename(&headers).or_else(|| {
                        Url::parse(url)
                            .ok()
                            .and_then(|u| u.path_segments()?.next_back().map(String::from))
                            .filter(|s| !s.is_empty())
                    });
                    if is_dnzb_error_header(dnzb_rcode.as_deref(), dnzb_rtext.as_deref()) {
                        tracing::warn!(
                            component = "http",
                            url = %safe_url,
                            status = status.as_u16(),
                            attempt,
                            dnzb_rcode = dnzb_rcode.as_deref().unwrap_or("-"),
                            dnzb_rtext = dnzb_rtext.as_deref().unwrap_or("-"),
                            "URL fetch response included indexer X-DNZB error header"
                        );
                    }
                    let initial_cap = resp
                        .content_length()
                        .map(|cl| (cl as usize).min(max_bytes).min(1024 * 1024))
                        .unwrap_or(0);
                    let mut bytes = Vec::with_capacity(initial_cap);
                    loop {
                        let chunk = match resp.chunk().await {
                            Ok(Some(chunk)) => chunk,
                            Ok(None) => break,
                            Err(e) => {
                                let clean = sanitize_reqwest_error(e, url, &safe_url);
                                tracing::warn!(
                                    component = "http",
                                    url = %safe_url,
                                    status = status.as_u16(),
                                    attempt,
                                    bytes_read = bytes.len(),
                                    error = %clean,
                                    "Failed reading NZB response body"
                                );
                                // Discard this partial response before the next GET.
                                last_err =
                                    format!("Failed reading NZB body from {safe_url}: {clean}");
                                break 'response;
                            }
                        };
                        if bytes.len().saturating_add(chunk.len()) > max_bytes {
                            tracing::warn!(
                                component = "http",
                                url = %safe_url,
                                status = status.as_u16(),
                                attempt,
                                bytes_read = bytes.len(),
                                chunk_len = chunk.len(),
                                max_bytes,
                                "URL fetch aborted: streaming response body exceeds limit"
                            );
                            return Err(NzbError::Parse(format!(
                                "URL response from {safe_url} exceeds maximum allowed size ({max_bytes} bytes)"
                            )));
                        }
                        bytes.extend_from_slice(&chunk);
                    }
                    tracing::debug!(
                        component = "http",
                        url = %safe_url,
                        status = status.as_u16(),
                        attempt,
                        proxy_mode = %route.mode,
                        proxy_bypassed = route.bypassed,
                        filename = filename.as_deref().unwrap_or("-"),
                        dnzb_name = dnzb_name.as_deref().unwrap_or("-"),
                        category_headers = ?category_headers,
                        dnzb_category = dnzb_category.as_deref().unwrap_or("-"),
                        category_id = category_id.as_deref().unwrap_or("-"),
                        has_header_password = dnzb_password.is_some(),
                        has_failure_url = dnzb_failure_url.is_some(),
                        content_len = bytes.len(),
                        "Fetched NZB URL"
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
                } else if status.is_server_error() || status.as_u16() == 429 {
                    tracing::warn!(
                        component = "http",
                        url = %safe_url,
                        status = status.as_u16(),
                        attempt,
                        max_attempts,
                        proxy_mode = %route.mode,
                        dnzb_rcode = dnzb_rcode.as_deref().unwrap_or("-"),
                        dnzb_rtext = dnzb_rtext.as_deref().unwrap_or("-"),
                        "Retryable HTTP status fetching NZB URL"
                    );
                    last_err = format!("HTTP {status} from {safe_url}");
                } else {
                    tracing::warn!(
                        component = "http",
                        url = %safe_url,
                        status = status.as_u16(),
                        attempt,
                        proxy_mode = %route.mode,
                        dnzb_rcode = dnzb_rcode.as_deref().unwrap_or("-"),
                        dnzb_rtext = dnzb_rtext.as_deref().unwrap_or("-"),
                        "Non-retryable HTTP status fetching NZB URL"
                    );
                    return Err(NzbError::Storage(format!(
                        "URL fetch rejected with HTTP {status} from {safe_url}"
                    )));
                }
            }
            Err(e) => {
                let clean = sanitize_reqwest_error(e, url, &safe_url);
                tracing::warn!(
                    component = "http",
                    url = %safe_url,
                    attempt,
                    max_attempts,
                    proxy_mode = %route.mode,
                    error = %clean,
                    "HTTP request error fetching NZB URL"
                );
                last_err = format!("HTTP request failed for {safe_url}: {clean}");
            }
        }

        if attempt < max_attempts {
            let backoff_ms = base_backoff_ms * (attempt as u64);
            tracing::warn!(
                component = "http",
                url = %safe_url,
                attempt,
                next_attempt = attempt + 1,
                max_attempts,
                backoff_ms,
                reason = %last_err,
                "Retrying NZB URL fetch after backoff"
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }

    tracing::warn!(
        component = "http",
        url = %safe_url,
        max_attempts,
        reason = %last_err,
        "URL fetch failed after exhausting retries"
    );
    Err(NzbError::Storage(format!(
        "URL fetch failed after {max_attempts} attempts: {last_err}"
    )))
}

fn sanitize_reqwest_error(e: reqwest::Error, raw_url: &str, safe_url: &str) -> String {
    let mut msg = e.without_url().to_string();
    if !raw_url.is_empty() {
        msg = msg.replace(raw_url, safe_url);
        if let Ok(parsed) = Url::parse(raw_url) {
            let norm = parsed.as_str();
            if norm != raw_url {
                msg = msg.replace(norm, safe_url);
            }
        }
    }
    msg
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
            if let Some(val) = headers.get(name) {
                if let Ok(raw) = val.to_str() {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty()
                        && !out.iter().any(|s: &String| s.eq_ignore_ascii_case(trimmed))
                    {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
    }
    out
}

fn extract_content_disposition_filename(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let cd = header_str(headers, "content-disposition")?;
    for part in cd.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix("filename=") {
            let clean = rest.trim_matches('"').trim_matches('\'').trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn env_proxy_resolution_and_no_proxy_matching() {
        let _g = ENV_LOCK.lock().unwrap();
        let keys = [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ];
        let saved: Vec<(&str, Option<String>)> =
            keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        for &k in &keys {
            std::env::remove_var(k);
        }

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

        for (k, v) in saved {
            if let Some(val) = v {
                std::env::set_var(k, val);
            } else {
                std::env::remove_var(k);
            }
        }
    }

    #[tokio::test]
    async fn fetch_nzb_url_redacts_secrets_in_errors() {
        let proxy = ProxyConfig::default();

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
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/release.nzb", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            for body in ["<nz", "<nzb/>"] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0; 2048];
                sock.read_exact(&mut buf[..4]).await.unwrap();
                assert_eq!(&buf[..4], b"GET ");
                let _ = sock.read(&mut buf).await.unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\n{body}"
                );
                sock.write_all(response.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });
        let proxy = ProxyConfig {
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let fetched = fetch_nzb_url(&url, &proxy, 2, 1).await.unwrap();
        assert_eq!(fetched.attempts, 2);
        assert_eq!(fetched.bytes, b"<nzb/>");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_nzb_url_rejects_oversized_content_length_without_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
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
                });
            }
        });

        let proxy = ProxyConfig {
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let url = format!("http://127.0.0.1:{port}/huge.nzb?apikey=OversizeSecret1");
        let t0 = std::time::Instant::now();
        let err = fetch_nzb_url(&url, &proxy, 3, 200).await.unwrap_err();
        let elapsed = t0.elapsed();
        srv.abort();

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
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "oversized response must not be retried"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "oversized Content-Length must abort immediately without waiting for body; elapsed={elapsed:?}"
        );
    }

    #[tokio::test]
    async fn fetch_nzb_url_aborts_streaming_body_exceeding_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let chunks_sent = Arc::new(AtomicUsize::new(0));
        let chunks_srv = Arc::clone(&chunks_sent);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let chunks_srv = Arc::clone(&chunks_srv);
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let _ = sock.read(&mut req_buf).await;
                    let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    // Stream 512-byte chunks indefinitely until client aborts.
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
                });
            }
        });

        let proxy = ProxyConfig {
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let url = format!("http://127.0.0.1:{port}/stream.nzb?apikey=StreamSecret99");
        let err = fetch_nzb_url_with_limit(&url, &proxy, 3, 50, 1024)
            .await
            .unwrap_err();
        srv.abort();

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
            hits.load(Ordering::SeqCst),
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
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let nzb_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.test" date="1700000000" subject='"release.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="4096" number="1">seg1@example.test</segment></segments>
  </file>
</nzb>"#;
        let single_gz = gzip_stored_frame(nzb_xml);
        let double_gz = gzip_stored_frame(&single_gz);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let single_body = single_gz.clone();
        let double_body = double_gz.clone();
        let raw_gz_body = single_gz.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let single_body = single_body.clone();
                let double_body = double_body.clone();
                let raw_gz_body = raw_gz_body.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 2048];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");

                    let (headers, body) = match path {
                        "/single" => (
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: application/x-nzb\r\nContent-Disposition: attachment; filename=\"release.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                single_body.len()
                            ),
                            single_body,
                        ),
                        "/double" => (
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"double.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                double_body.len()
                            ),
                            double_body,
                        ),
                        "/raw-gz" => (
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"archive.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                raw_gz_body.len()
                            ),
                            raw_gz_body,
                        ),
                        _ => (
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_string(),
                            Vec::new(),
                        ),
                    };

                    let _ = sock.write_all(headers.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let proxy = ProxyConfig {
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        };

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

        srv.abort();
    }
}
