use super::client::{
    build_http_client_no_redirect, parse_retry_after_header, read_bounded_response_bytes,
    send_http_get_scheduled_detailed,
};
use super::proxy::{explain_http_proxy_route, is_http_or_https_url};
use crate::http_redirect::{
    decode_percent_hex_pair, percent_decode_bytes, url_has_credentials_or_signature,
    validate_credentialed_http_scheme, PreSendCheck, RedirectRequestConfig, ScheduledHttpError,
};
use crate::origin_rate_limit::{
    detect_newznab_xml_error_bytes, duration_ceil_secs, NewznabErrorKind, OriginHttpScheduler,
};
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, ProxyConfig};
use nzbrush_core::error::{NzbError, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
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
pub(super) async fn fetch_nzb_url_with_limit(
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

pub(super) fn is_dnzb_error_header(dnzb_rcode: Option<&str>, dnzb_rtext: Option<&str>) -> bool {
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

pub(super) fn extract_category_headers(headers: &reqwest::header::HeaderMap) -> Vec<String> {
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

pub(super) fn extract_content_disposition_filename(
    headers: &reqwest::header::HeaderMap,
) -> Option<String> {
    let cd = header_str(headers, "content-disposition")?;
    parse_content_disposition_filename(&cd)
}

pub(super) fn parse_content_disposition_filename(cd: &str) -> Option<String> {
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

pub(super) fn derive_url_filename(initial_url: &str, final_url: &Url) -> Option<String> {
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
