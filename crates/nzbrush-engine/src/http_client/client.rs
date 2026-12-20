use super::proxy::{
    has_explicit_http_proxy_config, has_wildcard_all_no_proxy, non_empty_trimmed,
    parse_proxy_url_for_reqwest_ok, select_effective_http_proxy_route,
    validate_proxy_url_for_reqwest, HttpProxyEnvSnapshot,
};
use crate::http_redirect::{
    execute_guarded_get_with_redirects, execute_guarded_get_with_redirects_scheduled,
    sanitize_reqwest_error, GuardedHttpResponse, RedirectRequestConfig, ScheduledHttpError,
};
use crate::origin_rate_limit::{parse_retry_after, OriginHttpScheduler};
use nzbrush_core::config::{redact_urls_in_text, ProxyConfig};
use nzbrush_core::error::{NzbError, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// Fixed client identity sent on every outbound HTTP request.
/// Cannot be overridden by configuration, request parameters, or custom headers.
pub const FIXED_USER_AGENT: &str = concat!("NZBrush/", env!("CARGO_PKG_VERSION"));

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
        true,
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
        true,
    )
}

/// Certificate exceptions apply only to the selected feed origin.
pub(crate) fn feed_client(
    proxy: &ProxyConfig,
    target: &str,
    timeout: u64,
    origin: &url::Url,
    verify: bool,
) -> Result<reqwest::Client> {
    let verify =
        verify || url::Url::parse(target).map_or(true, |url| url.origin() != origin.origin());
    build_http_client_with_redirect_policy(
        proxy,
        target,
        timeout,
        reqwest::redirect::Policy::none(),
        verify,
    )
}

fn build_http_client_with_redirect_policy(
    proxy: &ProxyConfig,
    target_url: &str,
    timeout_secs: u64,
    redirect_policy: reqwest::redirect::Policy,
    verify: bool,
) -> Result<reqwest::Client> {
    ensure_rustls_crypto_provider();
    let _ = target_url.trim();
    let mut builder = reqwest::Client::builder()
        .user_agent(FIXED_USER_AGENT)
        .referer(false)
        .redirect(redirect_policy)
        .danger_accept_invalid_certs(!verify)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .gzip(true)
        // Disable built-in OS/env discovery; `Proxy::custom` below evaluates every hop uniformly.
        .no_proxy();

    for der in
        nzbrush_core::config::https_ca_roots(&proxy.https_ca_pem).map_err(NzbError::Config)?
    {
        let root = reqwest::Certificate::from_der(&der)
            .map_err(|_| NzbError::Config("Invalid HTTPS CA certificate".into()))?;
        builder = builder.add_root_certificate(root);
    }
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
