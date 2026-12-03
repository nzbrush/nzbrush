use nzbrush_core::config::ProxyConfig;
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
    pub dnzb_failure_url: Option<String>,
    pub dnzb_password: Option<String>,
    pub attempts: usize,
}

/// Build a `reqwest::Client` honoring `ProxyConfig` (SOCKS5/HTTP/HTTPS/NO_PROXY) with
/// NO silent direct fallback when proxy is configured.
pub fn build_http_client(proxy: &ProxyConfig, target_url: &str, timeout_secs: u64) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .gzip(true)
        .no_proxy(); // Disable ambient env auto-proxy so our explicit config is authoritative

    let target_host = Url::parse(target_url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let bypassed = !target_host.is_empty() && is_no_proxy(&target_host, &proxy.no_proxy);

    if !bypassed {
        if let Some(ref socks) = proxy.socks5_url {
            if !socks.trim().is_empty() {
                // Force remote DNS resolution by using socks5h:// when socks5:// is given
                let normalized = if socks.starts_with("socks5://") {
                    socks.replacen("socks5://", "socks5h://", 1)
                } else {
                    socks.clone()
                };
                let p = reqwest::Proxy::all(&normalized)
                    .map_err(|e| NzbError::Config(format!("Invalid SOCKS5 proxy URL: {e}")))?;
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
                let p = reqwest::Proxy::all(pu)
                    .map_err(|e| NzbError::Config(format!("Invalid HTTP proxy URL: {e}")))?;
                builder = builder.proxy(p);
            }
        }
    }

    builder
        .build()
        .map_err(|e| NzbError::Config(format!("Failed creating HTTP client: {e}")))
}

/// Fetch an NZB from a URL with incremental backoff retries, gzip decoding,
/// and `X-DNZB-*` header extraction.
pub async fn fetch_nzb_url(
    url: &str,
    proxy: &ProxyConfig,
    max_attempts: usize,
    base_backoff_ms: u64,
) -> Result<FetchedNzb> {
    let client = build_http_client(proxy, url, 30)?;
    let max_attempts = max_attempts.max(1);
    let mut last_err = String::new();

    for attempt in 1..=max_attempts {
        match client.get(url).send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    let headers = resp.headers().clone();
                    let dnzb_name = header_str(&headers, "x-dnzb-name");
                    let dnzb_category = header_str(&headers, "x-dnzb-category");
                    let dnzb_failure_url = header_str(&headers, "x-dnzb-failure");
                    let dnzb_password = header_str(&headers, "x-dnzb-password");
                    let filename = extract_content_disposition_filename(&headers).or_else(|| {
                        Url::parse(url)
                            .ok()
                            .and_then(|u| u.path_segments()?.next_back().map(String::from))
                            .filter(|s| !s.is_empty())
                    });
                    let bytes = resp
                        .bytes()
                        .await
                        .map_err(|e| NzbError::Storage(format!("Failed reading NZB body: {e}")))?
                        .to_vec();
                    return Ok(FetchedNzb {
                        bytes,
                        filename,
                        dnzb_name,
                        dnzb_category,
                        dnzb_failure_url,
                        dnzb_password,
                        attempts: attempt,
                    });
                } else if status.is_server_error() || status.as_u16() == 429 {
                    last_err = format!("HTTP {status} from {url}");
                } else {
                    return Err(NzbError::Storage(format!(
                        "URL fetch rejected with HTTP {status} from {url}"
                    )));
                }
            }
            Err(e) => {
                last_err = format!("HTTP request failed for {url}: {e}");
            }
        }

        if attempt < max_attempts {
            let delay = Duration::from_millis(base_backoff_ms * (attempt as u64));
            tokio::time::sleep(delay).await;
        }
    }

    Err(NzbError::Storage(format!(
        "URL fetch failed after {max_attempts} attempts: {last_err}"
    )))
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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
