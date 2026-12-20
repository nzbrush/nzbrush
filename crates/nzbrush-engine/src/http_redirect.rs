use crate::origin_rate_limit::{
    AuthScopeKey, OriginHttpScheduler, OriginKey, OriginPermitGuard, OriginSchedulerError,
};
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text};
use nzbrush_core::error::{NzbError, Result};
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, COOKIE, LOCATION, PROXY_AUTHORIZATION,
    REFERER, USER_AGENT,
};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::Notify;
use url::{Host, Url};

/// Maximum number of HTTP redirects followed for a single request.
pub const MAX_REDIRECT_HOPS: usize = 10;

/// Redirect enforcement mode for guarded outbound HTTP GET requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectMode {
    /// Stay strictly on the initial origin (scheme + normalized host + effective port).
    /// Rejects cross-origin redirects and any HTTPS->HTTP downgrade.
    SameOriginStrict,
    /// Allow legitimate cross-origin redirects while validating every hop for scheme,
    /// port, HTTPS->HTTP downgrade, hop limit, cycles, per-hop proxy routing, header
    /// isolation, and zero credential leakage.
    CrossOriginGuarded,
}

/// Callback invoked immediately before each outbound HTTP hop (after acquiring any
/// origin rate-limit permit and before opening the network request). Returning
/// `Err(reason)` releases the permit cleanly without recording auth/429 penalties
/// and aborts the request with a non-retryable [`ScheduledHttpError::PreSendAborted`].
pub type PreSendCheck = Arc<dyn Fn() -> std::result::Result<(), String> + Send + Sync>;

/// Configuration for guarded HTTP GET requests with manual hop-by-hop redirects.
#[derive(Clone)]
pub struct RedirectRequestConfig {
    pub mode: RedirectMode,
    pub timeout_secs: u64,
    pub max_hops: usize,
    pub enforce_https_for_credentials: bool,
    pub extra_secrets: Vec<String>,
    pub extra_headers: Option<HeaderMap>,
    pub auth_scope: Option<AuthScopeKey>,
    pub pre_send_check: Option<PreSendCheck>,
}

impl std::fmt::Debug for RedirectRequestConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectRequestConfig")
            .field("mode", &self.mode)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_hops", &self.max_hops)
            .field(
                "enforce_https_for_credentials",
                &self.enforce_https_for_credentials,
            )
            .field("extra_secrets_len", &self.extra_secrets.len())
            .field("has_extra_headers", &self.extra_headers.is_some())
            .field("auth_scope", &self.auth_scope)
            .field("has_pre_send_check", &self.pre_send_check.is_some())
            .finish()
    }
}

impl RedirectRequestConfig {
    pub fn same_origin_strict(timeout_secs: u64) -> Self {
        Self {
            mode: RedirectMode::SameOriginStrict,
            timeout_secs,
            max_hops: MAX_REDIRECT_HOPS,
            enforce_https_for_credentials: true,
            extra_secrets: Vec::new(),
            extra_headers: None,
            auth_scope: None,
            pre_send_check: None,
        }
    }

    pub fn cross_origin_guarded(timeout_secs: u64, enforce_https_for_credentials: bool) -> Self {
        Self {
            mode: RedirectMode::CrossOriginGuarded,
            timeout_secs,
            max_hops: MAX_REDIRECT_HOPS,
            enforce_https_for_credentials,
            extra_secrets: Vec::new(),
            extra_headers: None,
            auth_scope: None,
            pre_send_check: None,
        }
    }
}

/// Error returned by scheduled guarded HTTP GET execution, distinguishing
/// rate-limiter / circuit-breaker rejections and pre-send validation aborts
/// from transport/policy errors.
#[derive(Debug)]
pub enum ScheduledHttpError {
    Scheduler(OriginSchedulerError),
    PreSendAborted(String),
    Http(NzbError),
}

impl From<ScheduledHttpError> for NzbError {
    fn from(err: ScheduledHttpError) -> Self {
        match err {
            ScheduledHttpError::Scheduler(e) => NzbError::from(e),
            ScheduledHttpError::PreSendAborted(reason) => NzbError::Config(reason),
            ScheduledHttpError::Http(e) => e,
        }
    }
}

/// Result of a guarded HTTP GET request after following any permitted redirects.
///
/// Holds the final hop's [`OriginPermitGuard`] so the origin concurrency slot remains
/// acquired until the caller finishes reading the response body and drops this value.
pub struct GuardedHttpResponse {
    pub response: reqwest::Response,
    pub final_url: Url,
    pub redirect_count: usize,
    pub path_changed: bool,
    pub permit: Option<OriginPermitGuard>,
}

type NormalizedOrigin = OriginKey;

/// Returns true when a URL query parameter key typically carries a credential or secret.
pub fn is_sensitive_query_key(key: &str) -> bool {
    let kl = key.to_ascii_lowercase();
    kl.contains("token")
        || kl.contains("key")
        || kl.contains("secret")
        || kl.contains("pass")
        || kl.contains("auth")
        || kl == "api"
}

/// Returns true when a URL query parameter key represents a signed-URL or Newznab auth parameter.
pub fn is_signed_url_query_key(key: &str) -> bool {
    let kl = key.to_ascii_lowercase();
    matches!(
        kl.as_str(),
        "sig"
            | "signature"
            | "hmac"
            | "hash"
            | "r"
            | "i"
            | "h"
            | "credential"
            | "credentials"
            | "x-amz-signature"
            | "x-amz-credential"
            | "x-amz-security-token"
            | "x-goog-signature"
            | "x-goog-credential"
    ) || kl.ends_with("-signature")
        || kl.ends_with("_signature")
}

/// Returns true if the URL carries embedded userinfo or non-empty sensitive query parameters.
pub fn url_has_credentials(url: &Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return true;
    }
    url.query_pairs()
        .any(|(k, v)| is_sensitive_query_key(&k) && !v.is_empty())
}

/// Returns true if the URL carries embedded userinfo, sensitive credential query parameters,
/// or signed-URL parameters (e.g. `apikey`, `token`, `sig`, `hmac`, `hash`, `r`, `i`, `h`,
/// `x-amz-signature`, `x-amz-credential`, `x-amz-security-token`).
pub fn url_has_credentials_or_signature(url: &Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return true;
    }
    url.query_pairs()
        .any(|(k, v)| !v.is_empty() && (is_sensitive_query_key(&k) || is_signed_url_query_key(&k)))
}

fn is_local_or_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

fn is_local_or_lan_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback()
        || is_ula
        || is_link_local
        || ip.to_ipv4_mapped().is_some_and(is_local_or_lan_ipv4)
}

/// Returns true when the URL host is loopback, RFC1918/ULA/link-local LAN IP,
/// `.local`/`.lan`/`.home.arpa`, or a single-label intranet hostname.
pub fn is_local_or_lan_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => is_local_or_lan_ipv4(ip),
        Some(Host::Ipv6(ip)) => is_local_or_lan_ipv6(ip),
        Some(Host::Domain(domain)) => {
            let norm = domain.trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                return false;
            }
            norm == "localhost"
                || norm.ends_with(".localhost")
                || norm.ends_with(".local")
                || norm.ends_with(".lan")
                || norm.ends_with(".home.arpa")
                || !norm.contains('.')
        }
        None => false,
    }
}

/// Enforce HTTPS for remote credentialed APIs while allowing loopback and local/LAN aggregators.
pub fn validate_credentialed_http_scheme(url: &Url, has_credentials: bool) -> Result<()> {
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(NzbError::SecurityBoundary(format!(
            "Unsupported URL scheme '{scheme}'; expected http or https"
        )));
    }
    if !has_credentials || scheme == "https" {
        return Ok(());
    }
    if is_local_or_lan_host(url) {
        return Ok(());
    }
    let host = url.host_str().unwrap_or("<unknown>");
    Err(NzbError::SecurityBoundary(format!(
        "Refusing to send API credentials over insecure HTTP to remote host '{host}'; use HTTPS"
    )))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_percent_hex_pair(bytes: &[u8], idx: usize) -> Option<u8> {
    if idx + 2 < bytes.len() {
        if let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2])) {
            return Some((hi << 4) | lo);
        }
    }
    None
}

pub(crate) fn percent_decode_bytes(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(decoded) = decode_percent_hex_pair(bytes, i) {
                out.push(decoded);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub(crate) fn sanitize_reqwest_error(e: reqwest::Error, raw_url: &str, safe_url: &str) -> String {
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

fn push_unique_secret(out: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_string());
    }
}

/// Extract sensitive credential values embedded in a URL (userinfo and sensitive query params).
pub fn extract_url_secrets(url: &Url) -> Vec<String> {
    let mut secrets = Vec::new();
    if let Some(pw) = url.password() {
        push_unique_secret(&mut secrets, pw);
        let decoded = String::from_utf8_lossy(&percent_decode_bytes(pw)).into_owned();
        push_unique_secret(&mut secrets, &decoded);
    } else if !url.username().is_empty() {
        let user = url.username();
        push_unique_secret(&mut secrets, user);
        let decoded = String::from_utf8_lossy(&percent_decode_bytes(user)).into_owned();
        push_unique_secret(&mut secrets, &decoded);
    }

    for (k, v) in url.query_pairs() {
        if is_sensitive_query_key(&k) {
            push_unique_secret(&mut secrets, &v);
        }
    }
    if let Some(raw_query) = url.query() {
        for pair in raw_query.split('&') {
            if let Some((rk, rv)) = pair.split_once('=') {
                let dk = String::from_utf8_lossy(&percent_decode_bytes(rk)).into_owned();
                if is_sensitive_query_key(rk) || is_sensitive_query_key(&dk) {
                    push_unique_secret(&mut secrets, rv);
                    let dv = String::from_utf8_lossy(&percent_decode_bytes(rv)).into_owned();
                    push_unique_secret(&mut secrets, &dv);
                }
            }
        }
    }
    secrets
}

fn extract_header_secrets(headers: Option<&HeaderMap>) -> (bool, Vec<String>) {
    let Some(headers) = headers else {
        return (false, Vec::new());
    };
    let mut has_creds = false;
    let mut secrets = Vec::new();
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        let is_auth = *name == AUTHORIZATION
            || *name == PROXY_AUTHORIZATION
            || *name == COOKIE
            || lower == "x-api-key"
            || lower.contains("token")
            || lower.contains("secret");
        if !is_auth {
            continue;
        }
        has_creds = true;
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if *name == AUTHORIZATION || *name == PROXY_AUTHORIZATION {
                if let Some((_, tok)) = trimmed.split_once(' ') {
                    push_unique_secret(&mut secrets, tok);
                } else {
                    push_unique_secret(&mut secrets, trimmed);
                }
            } else if *name != COOKIE {
                push_unique_secret(&mut secrets, trimmed);
            }
        }
    }
    (has_creds, secrets)
}

fn percent_decode_lossy(input: &str) -> String {
    String::from_utf8_lossy(&percent_decode_bytes(input)).into_owned()
}

fn form_decode_lossy(input: &str) -> String {
    percent_decode_lossy(&input.replace('+', " "))
}

fn candidate_leaks_secret(candidate: &str, secret: &str) -> bool {
    if candidate.is_empty() || secret.is_empty() {
        return false;
    }
    if candidate.contains(secret) {
        return true;
    }
    let dec1 = percent_decode_lossy(candidate);
    if dec1.contains(secret) {
        return true;
    }
    let dec2 = percent_decode_lossy(&dec1);
    if dec2.contains(secret) {
        return true;
    }
    let form1 = form_decode_lossy(candidate);
    if form1.contains(secret) {
        return true;
    }
    let form2 = form_decode_lossy(&form1);
    form2.contains(secret)
}

fn url_or_location_leaks_secrets(raw_location: &str, next_url: &Url, secrets: &[String]) -> bool {
    if secrets.is_empty() {
        return false;
    }

    // Build path + query + fragment view (excludes host:port so ephemeral localhost ports cannot
    // false-positive against short numeric keys), plus check host separately for longer secrets.
    let mut non_authority = String::from(next_url.path());
    if let Some(q) = next_url.query() {
        non_authority.push('?');
        non_authority.push_str(q);
    }
    if let Some(f) = next_url.fragment() {
        non_authority.push('#');
        non_authority.push_str(f);
    }
    let raw_non_authority = match raw_location.find("://") {
        Some(pos) => {
            let after = &raw_location[pos + 3..];
            after
                .find(['/', '?', '#'])
                .map(|i| &after[i..])
                .unwrap_or("")
        }
        None => raw_location,
    };
    let host_str = next_url.host_str().unwrap_or("");

    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        for (_, v) in next_url.query_pairs() {
            if v == *secret || candidate_leaks_secret(&v, secret) {
                return true;
            }
        }
        if candidate_leaks_secret(&non_authority, secret)
            || candidate_leaks_secret(raw_non_authority, secret)
        {
            return true;
        }
        if secret.len() >= 4 && candidate_leaks_secret(host_str, secret) {
            return true;
        }
    }
    false
}

fn normalize_url_for_cycle(url: &Url) -> String {
    let mut cloned = url.clone();
    cloned.set_fragment(None);
    if let Some(Host::Domain(domain)) = cloned.host() {
        let stripped = domain.trim_end_matches('.');
        if stripped.len() != domain.len() && !stripped.is_empty() {
            let stripped_owned = stripped.to_string();
            let _ = cloned.set_host(Some(&stripped_owned));
        }
    }
    cloned.into()
}

fn validate_basic_http_url(url: &Url, context: &str) -> Result<NormalizedOrigin> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(NzbError::SecurityBoundary(format!(
            "Refusing {context} with unsupported scheme '{}'",
            url.scheme()
        )));
    }
    if url.port() == Some(0) {
        return Err(NzbError::SecurityBoundary(format!(
            "Refusing {context} targeting port 0"
        )));
    }
    NormalizedOrigin::from_url(url).ok_or_else(|| {
        NzbError::SecurityBoundary(format!("Refusing {context} with invalid host or origin"))
    })
}

struct RedirectGuardContext<'a> {
    initial_origin: &'a NormalizedOrigin,
    initial_was_https: bool,
    has_credentials: bool,
    mode: RedirectMode,
    enforce_https_for_credentials: bool,
    secrets_by_origin: &'a [(NormalizedOrigin, Vec<String>)],
}

fn validate_redirect_hop(
    current_url: &Url,
    raw_location: &str,
    ctx: &RedirectGuardContext<'_>,
) -> Result<(Url, NormalizedOrigin)> {
    let loc_trimmed = raw_location.trim();
    if loc_trimmed.is_empty() {
        return Err(NzbError::SecurityBoundary(
            "Redirect response contained empty Location header".into(),
        ));
    }

    let mut next_url = current_url.join(loc_trimmed).map_err(|_| {
        NzbError::SecurityBoundary("Redirect response contained invalid Location URL".into())
    })?;
    let next_origin = validate_basic_http_url(&next_url, "redirect target")?;

    let is_downgrade =
        (current_url.scheme() == "https" || ctx.initial_was_https) && next_url.scheme() == "http";
    if is_downgrade && (ctx.mode == RedirectMode::SameOriginStrict || ctx.has_credentials) {
        return Err(NzbError::SecurityBoundary(
            "Refusing HTTPS-to-HTTP redirect downgrade".into(),
        ));
    }

    let is_same_as_initial = next_origin == *ctx.initial_origin;
    match ctx.mode {
        RedirectMode::SameOriginStrict => {
            if !is_same_as_initial {
                return Err(NzbError::SecurityBoundary(
                    "Refusing cross-origin redirect for credentialed request".into(),
                ));
            }
        }
        RedirectMode::CrossOriginGuarded => {
            if !is_same_as_initial
                && (!next_url.username().is_empty() || next_url.password().is_some())
            {
                return Err(NzbError::SecurityBoundary(
                    "Refusing cross-origin redirect with embedded userinfo credentials".into(),
                ));
            }
            for (origin, secrets) in ctx.secrets_by_origin {
                if *origin != next_origin
                    && url_or_location_leaks_secrets(loc_trimmed, &next_url, secrets)
                {
                    return Err(NzbError::SecurityBoundary(
                        "Refusing cross-origin redirect that leaks request credentials".into(),
                    ));
                }
            }
        }
    }

    if ctx.enforce_https_for_credentials && url_has_credentials_or_signature(&next_url) {
        validate_credentialed_http_scheme(&next_url, true)?;
    }

    next_url.set_fragment(None);
    Ok((next_url, next_origin))
}

fn is_cross_origin_sensitive_header(name: &HeaderName) -> bool {
    *name == AUTHORIZATION
        || *name == PROXY_AUTHORIZATION
        || *name == COOKIE
        || name.as_str().eq_ignore_ascii_case("x-api-key")
}

/// Construct sanitized headers for a single hop.
/// Always forces `User-Agent` to `fixed_user_agent`, always strips `Referer`,
/// and strips credential headers whenever `allow_credential_headers` is false.
fn build_hop_headers(
    extra_headers: Option<&HeaderMap>,
    allow_credential_headers: bool,
    fixed_user_agent: &'static str,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(caller_headers) = extra_headers {
        for (name, val) in caller_headers {
            if *name == USER_AGENT || *name == REFERER {
                continue;
            }
            if !allow_credential_headers && is_cross_origin_sensitive_header(name) {
                continue;
            }
            headers.append(name.clone(), val.clone());
        }
    }
    headers.insert(USER_AGENT, HeaderValue::from_static(fixed_user_agent));
    headers
}

fn is_redirect_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Execute an HTTP GET request with manual hop-by-hop redirect validation, pinned
/// `User-Agent`, disabled `Referer`, per-hop client selection, loop/hop-limit enforcement,
/// and zero cross-origin credential leakage.
pub async fn execute_guarded_get_with_redirects<F>(
    initial_url: &str,
    config: &RedirectRequestConfig,
    fixed_user_agent: &'static str,
    build_hop_client: F,
) -> Result<GuardedHttpResponse>
where
    F: Fn(&str, u64) -> Result<reqwest::Client>,
{
    execute_guarded_get_with_redirects_scheduled(
        initial_url,
        config,
        fixed_user_agent,
        None,
        None,
        false,
        build_hop_client,
    )
    .await
    .map_err(NzbError::from)
}

/// Execute an HTTP GET request with per-hop origin rate limiting, manual redirect validation,
/// pinned `User-Agent`, disabled `Referer`, per-hop client selection, and RAII permit ownership.
///
/// Acquires a permit for each hop's normalized origin before sending and explicitly releases the
/// previous hop's permit before moving to the next redirect hop (preventing same-origin
/// deadlocks and cross-origin permit leaks). Returns the final hop's permit inside
/// [`GuardedHttpResponse`] so the caller keeps it alive across response body reads.
pub async fn execute_guarded_get_with_redirects_scheduled<F>(
    initial_url: &str,
    config: &RedirectRequestConfig,
    fixed_user_agent: &'static str,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    fail_fast_on_cooldown: bool,
    build_hop_client: F,
) -> std::result::Result<GuardedHttpResponse, ScheduledHttpError>
where
    F: Fn(&str, u64) -> Result<reqwest::Client>,
{
    let raw_initial = initial_url.trim();
    let safe_initial = redact_url_secrets(raw_initial);
    let mut current_url = Url::parse(raw_initial).map_err(|e| {
        ScheduledHttpError::Http(NzbError::Config(format!(
            "Invalid HTTP URL {safe_initial}: {}",
            redact_urls_in_text(&e.to_string())
        )))
    })?;
    let initial_origin =
        validate_basic_http_url(&current_url, "HTTP request").map_err(ScheduledHttpError::Http)?;
    let initial_was_https = current_url.scheme() == "https";

    let (headers_have_creds, header_secrets) =
        extract_header_secrets(config.extra_headers.as_ref());
    let mut initial_secrets = extract_url_secrets(&current_url);
    for secret in &config.extra_secrets {
        push_unique_secret(&mut initial_secrets, secret);
    }
    for secret in &header_secrets {
        push_unique_secret(&mut initial_secrets, secret);
    }

    let has_credentials = url_has_credentials_or_signature(&current_url)
        || !config.extra_secrets.is_empty()
        || headers_have_creds;

    if config.enforce_https_for_credentials {
        validate_credentialed_http_scheme(&current_url, has_credentials)
            .map_err(ScheduledHttpError::Http)?;
    }

    current_url.set_fragment(None);
    let mut secrets_by_origin: Vec<(NormalizedOrigin, Vec<String>)> = Vec::new();
    if !initial_secrets.is_empty() {
        secrets_by_origin.push((initial_origin.clone(), initial_secrets));
    }

    let mut visited = HashSet::new();
    visited.insert(normalize_url_for_cycle(&current_url));
    let mut redirect_count = 0usize;
    let mut path_changed = false;
    let mut current_origin = initial_origin.clone();

    loop {
        let hop_auth_scope = if current_origin == initial_origin {
            config.auth_scope.as_ref()
        } else {
            None
        };
        let permit = if let Some(sched) = scheduler {
            let queue_timeout = sched.default_queue_wait_timeout();
            Some(
                sched
                    .acquire(
                        &current_origin,
                        hop_auth_scope,
                        queue_timeout,
                        cancel,
                        fail_fast_on_cooldown,
                    )
                    .await
                    .map_err(ScheduledHttpError::Scheduler)?,
            )
        } else {
            None
        };

        if let Some(check) = config.pre_send_check.as_ref() {
            if let Err(reason) = check() {
                drop(permit);
                return Err(ScheduledHttpError::PreSendAborted(reason));
            }
        }

        let client = build_hop_client(current_url.as_str(), config.timeout_secs)
            .map_err(ScheduledHttpError::Http)?;
        let allow_cred_headers = current_origin == initial_origin;
        let hop_headers = build_hop_headers(
            config.extra_headers.as_ref(),
            allow_cred_headers,
            fixed_user_agent,
        );

        let send_fut = client.get(current_url.as_str()).headers(hop_headers).send();
        let resp = match cancel {
            Some(c) => {
                let notified = c.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                tokio::select! {
                    biased;
                    _ = notified => {
                        return Err(ScheduledHttpError::Scheduler(OriginSchedulerError::Cancelled));
                    }
                    res = send_fut => res,
                }
            }
            None => send_fut.await,
        }
        .map_err(|e| {
            let safe_cur = redact_url_secrets(current_url.as_str());
            let clean = sanitize_reqwest_error(e, current_url.as_str(), &safe_cur);
            let clean = clean.replace(raw_initial, &safe_initial);
            ScheduledHttpError::Http(NzbError::Storage(redact_urls_in_text(&clean)))
        })?;

        if !is_redirect_status(resp.status()) {
            return Ok(GuardedHttpResponse {
                response: resp,
                final_url: current_url,
                redirect_count,
                path_changed,
                permit,
            });
        }

        let Some(raw_loc_val) = resp.headers().get(LOCATION) else {
            return Ok(GuardedHttpResponse {
                response: resp,
                final_url: current_url,
                redirect_count,
                path_changed,
                permit,
            });
        };
        let raw_location = raw_loc_val.to_str().map_err(|_| {
            ScheduledHttpError::Http(NzbError::SecurityBoundary(
                "Redirect response contained non-UTF8 Location header".into(),
            ))
        })?;

        let hop_ctx = RedirectGuardContext {
            initial_origin: &initial_origin,
            initial_was_https,
            has_credentials,
            mode: config.mode,
            enforce_https_for_credentials: config.enforce_https_for_credentials,
            secrets_by_origin: &secrets_by_origin,
        };
        let (next_url, next_origin) = validate_redirect_hop(&current_url, raw_location, &hop_ctx)
            .map_err(ScheduledHttpError::Http)?;

        let norm_next = normalize_url_for_cycle(&next_url);
        if !visited.insert(norm_next) {
            return Err(ScheduledHttpError::Http(NzbError::SecurityBoundary(
                "Redirect loop detected".into(),
            )));
        }

        redirect_count += 1;
        if redirect_count > config.max_hops {
            return Err(ScheduledHttpError::Http(NzbError::SecurityBoundary(
                format!("Redirect limit exceeded (max {} hops)", config.max_hops),
            )));
        }

        let hop_secrets = extract_url_secrets(&next_url);
        if !hop_secrets.is_empty() {
            secrets_by_origin.push((next_origin.clone(), hop_secrets));
        }

        // Release this hop's response and permit BEFORE acquiring the next hop's permit.
        drop(resp);
        drop(permit);

        path_changed |= current_url.path() != next_url.path();
        current_url = next_url;
        current_origin = next_origin;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::{fetch_nzb_url, send_http_get_with_redirects, FIXED_USER_AGENT};
    use crate::indexer::{search_indexers, test_indexer};
    use crate::rss::{fetch_rss_feed, fetch_rss_feed_detailed};
    use nzbrush_core::config::{Config, IndexerConfig, ProxyConfig, RssFeedConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct CapturedRequest {
        request_line: String,
        headers: Vec<(String, String)>,
    }

    impl CapturedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    struct MockServer {
        port: u16,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        hits: Arc<AtomicUsize>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl MockServer {
        fn hit_count(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }

        fn captured(&self) -> Vec<CapturedRequest> {
            let guard = self.requests.lock().unwrap();
            guard
                .iter()
                .map(|r| CapturedRequest {
                    request_line: r.request_line.clone(),
                    headers: r.headers.clone(),
                })
                .collect()
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    fn parse_captured_request(raw: &str) -> CapturedRequest {
        let mut lines = raw.split("\r\n");
        let request_line = lines.next().unwrap_or("").to_string();
        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        CapturedRequest {
            request_line,
            headers,
        }
    }

    async fn spawn_mock_http(
        handler: impl Fn(&CapturedRequest, usize) -> Vec<u8> + Send + Sync + 'static,
    ) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicUsize::new(0));
        let reqs_srv = Arc::clone(&requests);
        let hits_srv = Arc::clone(&hits);
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let hit_idx = hits_srv.fetch_add(1, Ordering::SeqCst);
                let reqs_c = Arc::clone(&reqs_srv);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let parsed = parse_captured_request(&raw);
                    let resp = h(&parsed, hit_idx);
                    reqs_c.lock().unwrap().push(parsed);
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                });
            }
        });

        MockServer {
            port,
            requests,
            hits,
            handle,
        }
    }

    fn local_no_proxy() -> ProxyConfig {
        ProxyConfig {
            no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
            ..Default::default()
        }
    }

    fn minimal_rss_xml(title: &str, url: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>{title}</title><guid>g-1</guid><enclosure url="{url}" length="1024" type="application/x-nzb"/></item></channel></rss>"#
        )
    }

    #[test]
    fn validate_credentialed_http_scheme_enforces_https_for_remote_and_allows_local_lan() {
        // Remote public hosts over plain HTTP with credentials MUST be rejected.
        for remote in [
            "http://api.remote.example/api?apikey=FakeKey1",
            "http://8.8.8.8/api?apikey=FakeKey1",
            "http://172.15.0.1/api?apikey=FakeKey1",
            "http://172.32.0.1/api?apikey=FakeKey1",
            "http://[2001:db8::1]/api?apikey=FakeKey1",
        ] {
            let u = Url::parse(remote).unwrap();
            let err = validate_credentialed_http_scheme(&u, true)
                .expect_err(&format!("expected rejection for {remote}"));
            assert!(
                err.to_string()
                    .contains("Refusing to send API credentials over insecure HTTP to remote host"),
                "unexpected error for {remote}: {err}"
            );
            // Without credentials, plain HTTP is allowed.
            assert!(validate_credentialed_http_scheme(&u, false).is_ok());
        }

        // Remote public hosts over HTTPS with credentials MUST be allowed.
        for https_remote in [
            "https://api.remote.example/api?apikey=FakeKey1",
            "https://8.8.8.8/api?apikey=FakeKey1",
        ] {
            let u = Url::parse(https_remote).unwrap();
            assert!(validate_credentialed_http_scheme(&u, true).is_ok());
        }

        // Loopback, RFC1918, IPv6 ULA/link-local, .local/.lan/.home.arpa, and single-label intranet
        // hosts over HTTP with credentials MUST be allowed.
        for local in [
            "http://localhost:9696/api",
            "http://sub.localhost/api",
            "http://127.0.0.1:9696/api",
            "http://127.10.20.30/api",
            "http://[::1]:9696/api",
            "http://10.0.0.5:9696/api",
            "http://172.16.0.1:9696/api",
            "http://172.31.255.254/api",
            "http://192.168.1.50:5076/api",
            "http://169.254.1.10/api",
            "http://[fc00::1]:9696/api",
            "http://[fd12:3456::1]:9696/api",
            "http://[fe80::1]:9696/api",
            "http://aggregator.local:9696/api",
            "http://proxy-hub.lan:5076/api",
            "http://nas.home.arpa/api",
            "http://indexer:9696/api",
        ] {
            let u = Url::parse(local).unwrap();
            assert!(
                validate_credentialed_http_scheme(&u, true).is_ok(),
                "expected local/LAN host to be allowed: {local}"
            );
        }
    }

    #[test]
    fn validate_redirect_hop_rejects_downgrade_bad_schemes_userinfo_and_leaks() {
        let https_init = Url::parse("https://api.example.test/api?apikey=Secret+Key/99").unwrap();
        let init_origin = NormalizedOrigin::from_url(&https_init).unwrap();
        let secrets = vec![(init_origin.clone(), extract_url_secrets(&https_init))];

        let make_ctx = |mode, enforce_https| RedirectGuardContext {
            initial_origin: &init_origin,
            initial_was_https: true,
            has_credentials: true,
            mode,
            enforce_https_for_credentials: enforce_https,
            secrets_by_origin: &secrets,
        };

        // 1. HTTPS -> HTTP downgrade rejected in both modes when credentialed.
        for mode in [
            RedirectMode::SameOriginStrict,
            RedirectMode::CrossOriginGuarded,
        ] {
            let err = validate_redirect_hop(
                &https_init,
                "http://api.example.test/api",
                &make_ctx(mode, true),
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("HTTPS-to-HTTP"),
                "mode={mode:?}, err={err}"
            );
        }

        // 2. SameOriginStrict allows normalized same-origin (explicit :443, case-insensitive host).
        let strict_ctx = make_ctx(RedirectMode::SameOriginStrict, true);
        let (next, _) = validate_redirect_hop(
            &https_init,
            "https://API.EXAMPLE.TEST:443/v2/api",
            &strict_ctx,
        )
        .unwrap();
        assert_eq!(next.path(), "/v2/api");

        // 3. SameOriginStrict rejects different host or port.
        assert!(
            validate_redirect_hop(&https_init, "https://other.example.test/api", &strict_ctx)
                .is_err()
        );
        assert!(validate_redirect_hop(
            &https_init,
            "https://api.example.test:8443/api",
            &strict_ctx
        )
        .is_err());

        // 4. Non-HTTP(S) schemes and port 0 rejected.
        let guarded_ctx = make_ctx(RedirectMode::CrossOriginGuarded, false);
        for bad_loc in [
            "ftp://other.example.test/file.nzb",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://other.example.test:0/file.nzb",
        ] {
            assert!(
                validate_redirect_hop(&https_init, bad_loc, &guarded_ctx).is_err(),
                "expected rejection for {bad_loc}"
            );
        }

        // 5. Cross-origin userinfo rejected.
        assert!(validate_redirect_hop(
            &https_init,
            "https://user:pass@other.example.test/file.nzb",
            &guarded_ctx
        )
        .is_err());

        // 6. Cross-origin secret leakage (raw, percent-encoded, double-encoded) rejected.
        for leaky in [
            "https://other.example.test/steal?k=Secret+Key/99",
            "https://other.example.test/steal?k=Secret%20Key%2F99",
            "https://other.example.test/steal?k=Secret%2520Key%252F99",
            "https://other.example.test/steal/%53ecret%20Key/99",
        ] {
            let err = validate_redirect_hop(&https_init, leaky, &guarded_ctx)
                .expect_err(&format!("expected secret leak rejection for {leaky}"));
            assert!(
                err.to_string().contains("leaks request credentials"),
                "{err}"
            );
        }

        // 7. Clean cross-origin HTTPS redirect allowed under CrossOriginGuarded.
        assert!(validate_redirect_hop(
            &https_init,
            "https://cdn.other.test/files/release.nzb",
            &guarded_ctx
        )
        .is_ok());
    }

    #[tokio::test]
    async fn fixed_user_agent_sent_on_indexer_search_test_rss_nzb_and_retries() {
        let retry_hits = Arc::new(AtomicUsize::new(0));
        let retry_hits_srv = Arc::clone(&retry_hits);
        let srv = spawn_mock_http(move |req, _| {
            if req.request_line.starts_with("GET /api?") {
                let body = minimal_rss_xml("Test.Release", "http://127.0.0.1/dl/1.nzb");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else if req.request_line.starts_with("GET /rss") {
                let body = minimal_rss_xml("Rss.Release", "http://127.0.0.1/dl/2.nzb");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else if req.request_line.starts_with("GET /retry.nzb") {
                if retry_hits_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
                }
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
            }
        })
        .await;

        let mut cfg = Config {
            proxy: local_no_proxy(),
            search_enabled: true,
            ..Default::default()
        };
        let idx = IndexerConfig {
            name: "local_idx".into(),
            url: format!("http://127.0.0.1:{}/api", srv.port),
            api_key: "FakeIdxKey123".into(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        };
        cfg.indexers.push(idx.clone());

        // 1. Indexer search
        let search_res = search_indexers(&cfg, "hello", None, 0, 5).await;
        assert!(search_res.errors.is_empty(), "{:?}", search_res.errors);
        assert_eq!(search_res.items.len(), 1);

        // 2. Indexer test
        let (count, _) = test_indexer(&cfg, &idx).await.unwrap();
        assert_eq!(count, 1);

        // 3. RSS fetch & detailed preview
        let feed = RssFeedConfig {
            name: "local_rss".into(),
            uri: format!("http://127.0.0.1:{}/rss?apikey=FakeRssKey", srv.port),
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: Vec::new(),
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: false,
            cert_verification: true,
            feed_script: None,
            allow_duplicates: false,
        };
        let rss_items = fetch_rss_feed(&cfg, &feed).await.unwrap();
        assert_eq!(rss_items.len(), 1);
        let (preview_items, preview_errs) = fetch_rss_feed_detailed(&cfg, &feed).await;
        assert!(preview_errs.is_empty());
        assert_eq!(preview_items.len(), 1);

        // 4. NZB fetch + retry on 503
        let nzb_url = format!("http://127.0.0.1:{}/retry.nzb", srv.port);
        let fetched = fetch_nzb_url(&nzb_url, &cfg.proxy, 3, 1).await.unwrap();
        assert_eq!(fetched.bytes, b"<nzb/>");
        assert_eq!(fetched.attempts, 2);
        assert_eq!(retry_hits.load(Ordering::SeqCst), 2);

        // Every single request (search, test, rss, preview, nzb + retries) MUST carry exact FIXED_USER_AGENT
        // and NEVER carry a Referer header.
        let captured = srv.captured();
        assert_eq!(captured.len(), 6, "captured={}", captured.len());
        for req in &captured {
            assert_eq!(
                req.header("user-agent"),
                Some(FIXED_USER_AGENT),
                "unexpected User-Agent on {}",
                req.request_line
            );
            assert!(
                req.header("referer").is_none(),
                "Referer must never be sent on {}",
                req.request_line
            );
        }
    }

    #[tokio::test]
    async fn custom_user_agent_and_referer_headers_are_overridden_and_stripped() {
        let srv = spawn_mock_http(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
        })
        .await;

        let mut custom = HeaderMap::new();
        custom.insert(USER_AGENT, HeaderValue::from_static("EvilBrowser/9.9"));
        custom.insert(
            REFERER,
            HeaderValue::from_static("https://secret.example/?apikey=LeakedRef"),
        );
        let mut cfg = RedirectRequestConfig::cross_origin_guarded(10, false);
        cfg.extra_headers = Some(custom);

        let url = format!("http://127.0.0.1:{}/check", srv.port);
        let res = send_http_get_with_redirects(&local_no_proxy(), &url, &cfg)
            .await
            .unwrap();
        assert_eq!(res.response.status().as_u16(), 200);

        let captured = srv.captured();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].header("user-agent"), Some(FIXED_USER_AGENT));
        assert!(captured[0].header("referer").is_none());
    }

    #[tokio::test]
    async fn redirect_status_codes_301_302_307_308_preserve_ua_and_omit_referer() {
        for status_line in [
            "301 Moved Permanently",
            "302 Found",
            "303 See Other",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let status_owned = status_line.to_string();
            let srv = spawn_mock_http(move |req, _| {
                if req.request_line.starts_with("GET /start") {
                    format!(
                        "HTTP/1.1 {status_owned}\r\nLocation: /final.nzb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>"
                        .to_vec()
                }
            })
            .await;

            let url = format!("http://127.0.0.1:{}/start?apikey=SameOriginKey", srv.port);
            let fetched = fetch_nzb_url(&url, &local_no_proxy(), 1, 1).await.unwrap();
            assert_eq!(fetched.bytes, b"<nzb/>");
            assert_eq!(fetched.filename.as_deref(), Some("final.nzb"));

            let captured = srv.captured();
            assert_eq!(captured.len(), 2, "status={status_line}");
            for req in &captured {
                assert_eq!(req.header("user-agent"), Some(FIXED_USER_AGENT));
                assert!(req.header("referer").is_none());
            }
            // Old query string must NOT be carried over onto the redirect target.
            assert_eq!(captured[1].request_line, "GET /final.nzb HTTP/1.1");
        }
    }

    #[tokio::test]
    async fn credentialed_indexer_allows_same_origin_and_rejects_cross_origin_redirect() {
        let srv_b = spawn_mock_http(|_, _| {
            let body = minimal_rss_xml("Evil.Item", "http://127.0.0.1/evil.nzb");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        })
        .await;
        let port_b = srv_b.port;

        let srv_a = spawn_mock_http(move |req, _| {
            if req.request_line.starts_with("GET /same-origin?") {
                b"HTTP/1.1 302 Found\r\nLocation: /v2/search\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            } else if req.request_line.starts_with("GET /v2/search") {
                let body = minimal_rss_xml("SameOrigin.Item", "http://127.0.0.1/ok.nzb");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/api\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes()
            }
        })
        .await;

        let cfg = Config {
            proxy: local_no_proxy(),
            search_enabled: true,
            ..Default::default()
        };

        // Same-origin redirect succeeds for credentialed indexer.
        let same_idx = IndexerConfig {
            name: "same_idx".into(),
            url: format!("http://127.0.0.1:{}/same-origin", srv_a.port),
            api_key: "FakeKeySame1".into(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        };
        let (count, _) = test_indexer(&cfg, &same_idx).await.unwrap();
        assert_eq!(count, 1);

        // Cross-origin redirect (different port) MUST be rejected with zero hits to srv_b.
        let cross_idx = IndexerConfig {
            name: "cross_idx".into(),
            url: format!("http://127.0.0.1:{}/cross-origin", srv_a.port),
            api_key: "FakeKeyCross1".into(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        };
        let err = test_indexer(&cfg, &cross_idx).await.unwrap_err();
        assert!(err.contains("cross-origin redirect"), "err={err}");
        assert_eq!(
            srv_b.hit_count(),
            0,
            "cross-origin target must never be contacted for credentialed indexer"
        );
    }

    #[tokio::test]
    async fn generic_addurl_allows_clean_cross_origin_without_forwarding_auth_cookie_referer_or_query(
    ) {
        let srv_b = spawn_mock_http(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
        })
        .await;
        let port_b = srv_b.port;

        let srv_a = spawn_mock_http(move |_, _| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/clean/release.nzb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        })
        .await;

        let mut extra = HeaderMap::new();
        extra.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer SecretTok99"),
        );
        extra.insert(COOKIE, HeaderValue::from_static("sid=SuperSecretCookie"));
        extra.insert(REFERER, HeaderValue::from_static("http://should-not-send/"));

        let mut cfg = RedirectRequestConfig::cross_origin_guarded(10, false);
        cfg.extra_headers = Some(extra);

        let url = format!("http://127.0.0.1:{}/dl?apikey=OriginApiKey77", srv_a.port);
        let guarded = send_http_get_with_redirects(&local_no_proxy(), &url, &cfg)
            .await
            .unwrap();
        assert_eq!(guarded.redirect_count, 1);
        assert_eq!(guarded.final_url.path(), "/clean/release.nzb");
        assert_eq!(guarded.response.bytes().await.unwrap().as_ref(), b"<nzb/>");

        let req_a = &srv_a.captured()[0];
        assert_eq!(req_a.header("user-agent"), Some(FIXED_USER_AGENT));
        assert_eq!(req_a.header("authorization"), Some("Bearer SecretTok99"));
        assert_eq!(req_a.header("cookie"), Some("sid=SuperSecretCookie"));
        assert!(req_a.header("referer").is_none());

        let req_b = &srv_b.captured()[0];
        assert_eq!(req_b.request_line, "GET /clean/release.nzb HTTP/1.1");
        assert_eq!(req_b.header("user-agent"), Some(FIXED_USER_AGENT));
        assert!(req_b.header("authorization").is_none());
        assert!(req_b.header("cookie").is_none());
        assert!(req_b.header("referer").is_none());
    }

    #[tokio::test]
    async fn generic_addurl_rejects_cross_origin_location_leaking_raw_or_encoded_apikey() {
        let srv_b = spawn_mock_http(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
        })
        .await;
        let port_b = srv_b.port;

        let srv_a = spawn_mock_http(move |req, _| {
            if req.request_line.contains("/raw-leak") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/nzb?k=FakeKey+Special/42\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes()
            } else {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/nzb?k=FakeKey%2BSpecial%2F42\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes()
            }
        })
        .await;

        let raw_url = format!(
            "http://127.0.0.1:{}/raw-leak?apikey=FakeKey%2BSpecial%2F42",
            srv_a.port
        );
        let err_raw = fetch_nzb_url(&raw_url, &local_no_proxy(), 3, 1)
            .await
            .unwrap_err();
        assert!(
            matches!(err_raw, NzbError::SecurityBoundary(_)),
            "expected SecurityBoundary, got: {err_raw:?}"
        );
        assert!(err_raw.to_string().contains("leaks request credentials"));
        assert!(!err_raw.to_string().contains("FakeKey"));

        let enc_url = format!(
            "http://127.0.0.1:{}/enc-leak?apikey=FakeKey%2BSpecial%2F42",
            srv_a.port
        );
        let err_enc = fetch_nzb_url(&enc_url, &local_no_proxy(), 3, 1)
            .await
            .unwrap_err();
        assert!(matches!(err_enc, NzbError::SecurityBoundary(_)));
        assert!(err_enc.to_string().contains("leaks request credentials"));
        assert!(!err_enc.to_string().contains("FakeKey"));

        // Neither attempt should have retried or contacted srv_b.
        assert_eq!(srv_a.hit_count(), 2);
        assert_eq!(srv_b.hit_count(), 0);
    }

    #[tokio::test]
    async fn redirect_loop_and_hop_limit_are_rejected() {
        let srv = spawn_mock_http(|req, _| {
            if req.request_line.starts_with("GET /loop-a") {
                b"HTTP/1.1 302 Found\r\nLocation: /loop-b\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            } else if req.request_line.starts_with("GET /loop-b") {
                b"HTTP/1.1 302 Found\r\nLocation: /loop-a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            } else if let Some(rest) = req.request_line.strip_prefix("GET /hop/") {
                let n: usize = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: /hop/{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    n + 1
                )
                .into_bytes()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
            }
        })
        .await;

        let loop_url = format!("http://127.0.0.1:{}/loop-a", srv.port);
        let loop_err = fetch_nzb_url(&loop_url, &local_no_proxy(), 2, 1)
            .await
            .unwrap_err();
        assert!(matches!(loop_err, NzbError::SecurityBoundary(_)));
        assert!(loop_err.to_string().contains("Redirect loop"), "{loop_err}");

        let hop_url = format!("http://127.0.0.1:{}/hop/0", srv.port);
        let hop_err = fetch_nzb_url(&hop_url, &local_no_proxy(), 2, 1)
            .await
            .unwrap_err();
        assert!(matches!(hop_err, NzbError::SecurityBoundary(_)));
        assert!(
            hop_err.to_string().contains("Redirect limit exceeded"),
            "{hop_err}"
        );
    }

    #[tokio::test]
    async fn remote_http_with_credentials_rejected_in_indexer_and_rss() {
        let cfg = Config {
            proxy: local_no_proxy(),
            ..Default::default()
        };
        let remote_idx = IndexerConfig {
            name: "remote_http_idx".into(),
            url: "http://remote.public.example/api".into(),
            api_key: "FakeRemoteSecret99".into(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        };
        let idx_err = test_indexer(&cfg, &remote_idx).await.unwrap_err();
        assert!(
            idx_err.contains("Refusing to send API credentials over insecure HTTP to remote host"),
            "idx_err={idx_err}"
        );
        assert!(!idx_err.contains("FakeRemoteSecret99"));

        let remote_rss = RssFeedConfig {
            name: "remote_http_rss".into(),
            uri: "http://remote.public.example/rss?apikey=FakeRssSecret88".into(),
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: Vec::new(),
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: false,
            cert_verification: true,
            feed_script: None,
            allow_duplicates: false,
        };
        let rss_err = fetch_rss_feed(&cfg, &remote_rss)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            rss_err.contains("Refusing to send API credentials over insecure HTTP to remote host"),
            "rss_err={rss_err}"
        );
        assert!(!rss_err.contains("FakeRssSecret88"));
    }

    #[tokio::test]
    async fn remote_http_with_credentials_or_signatures_rejected_in_nzb_fetch() {
        let proxy = local_no_proxy();
        for rejected in [
            "http://remote.public.example/getnzb?apikey=Fake1",
            "http://remote.public.example/dl?sig=FakeSig",
            "http://remote.public.example/dl?signature=FakeSig2",
            "http://remote.public.example/dl?hmac=FakeHmac",
            "http://remote.public.example/dl?hash=FakeHash",
            "http://remote.public.example/dl?r=FakeRssHash&i=42",
            "http://remote.public.example/dl?h=FakeShortHash",
            "http://remote.public.example/dl?X-Amz-Signature=FakeAwsSig&X-Amz-Credential=AKIAFAKE",
            "http://alice:FakePass@remote.public.example/dl/file.nzb",
        ] {
            let u = Url::parse(rejected).unwrap();
            assert!(
                url_has_credentials_or_signature(&u),
                "expected credentials/signature detection for {rejected}"
            );
            let err = fetch_nzb_url(rejected, &proxy, 2, 1).await.unwrap_err();
            assert!(
                matches!(err, NzbError::SecurityBoundary(_)),
                "expected SecurityBoundary for {rejected}, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("Refusing to send API credentials over insecure HTTP to remote host"),
                "unexpected error for {rejected}: {msg}"
            );
            for secret in ["Fake1", "FakeSig", "FakeHmac", "FakeHash", "FakePass"] {
                assert!(!msg.contains(secret), "secret leaked in error: {msg}");
            }
        }

        // Remote uncredentialed plain HTTP NZB download remains allowed (verified via local proxy).
        let proxy_srv = spawn_mock_http(|req, _| {
            assert!(
                req.request_line
                    .starts_with("GET http://remote.public.example/public/release.nzb?id=12345 "),
                "unexpected request line: {}",
                req.request_line
            );
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
        })
        .await;
        let forward_proxy = ProxyConfig {
            http_proxy: Some(format!("http://127.0.0.1:{}", proxy_srv.port)),
            no_proxy: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let uncred_url = "http://remote.public.example/public/release.nzb?id=12345";
        assert!(!url_has_credentials_or_signature(
            &Url::parse(uncred_url).unwrap()
        ));
        let fetched = fetch_nzb_url(uncred_url, &forward_proxy, 1, 1)
            .await
            .unwrap();
        assert_eq!(fetched.bytes, b"<nzb/>");
        assert_eq!(proxy_srv.hit_count(), 1);

        // Local/LAN credentialed & signed HTTP NZB download remains allowed.
        let local_srv = spawn_mock_http(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
        })
        .await;
        let local_signed = format!(
            "http://127.0.0.1:{}/getnzb?apikey=LocalKey1&sig=LocalSig1",
            local_srv.port
        );
        let fetched_local = fetch_nzb_url(&local_signed, &proxy, 1, 1).await.unwrap();
        assert_eq!(fetched_local.bytes, b"<nzb/>");
        assert_eq!(local_srv.hit_count(), 1);

        // Remote HTTPS with credentials/signatures passes scheme validation.
        for allowed_https in [
            "https://remote.public.example/getnzb?apikey=Fake1",
            "https://remote.public.example/dl?sig=FakeSig",
        ] {
            let u = Url::parse(allowed_https).unwrap();
            assert!(url_has_credentials_or_signature(&u));
            assert!(validate_credentialed_http_scheme(&u, true).is_ok());
        }
    }

    #[tokio::test]
    async fn pre_send_check_aborts_redirect_hop_with_zero_target_requests_and_no_permit_leak() {
        use crate::http_client::{build_http_client_no_redirect, FIXED_USER_AGENT};
        use crate::origin_rate_limit::OriginSchedulerConfig;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        let target_srv = spawn_mock_http(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
        })
        .await;
        let allow_send = Arc::new(AtomicBool::new(true));
        let allow_flip = Arc::clone(&allow_send);
        let target_url = format!("http://127.0.0.1:{}/final.nzb", target_srv.port);
        let target_url_for_hop1 = target_url.clone();
        let hop1_srv = spawn_mock_http(move |_, _| {
            allow_flip.store(false, Ordering::SeqCst);
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {target_url_for_hop1}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        })
        .await;

        let scheduler = OriginHttpScheduler::new(OriginSchedulerConfig {
            max_concurrency_per_origin: 1,
            min_start_interval: Duration::ZERO,
            ..Default::default()
        });
        let hop1_url = format!("http://127.0.0.1:{}/start.nzb", hop1_srv.port);
        let origin_a = OriginKey::from_url_str(&hop1_url).unwrap();
        let origin_b = OriginKey::from_url_str(&target_url).unwrap();

        let check_calls = Arc::new(AtomicUsize::new(0));
        let check_calls_c = Arc::clone(&check_calls);
        let allow_c = Arc::clone(&allow_send);
        let mut cfg = RedirectRequestConfig::cross_origin_guarded(10, true);
        cfg.pre_send_check = Some(Arc::new(move || {
            check_calls_c.fetch_add(1, Ordering::SeqCst);
            if allow_c.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("Indexer configuration changed; please re-run search and re-submit".into())
            }
        }));

        let proxy = local_no_proxy();
        let res = execute_guarded_get_with_redirects_scheduled(
            &hop1_url,
            &cfg,
            FIXED_USER_AGENT,
            Some(&scheduler),
            None,
            false,
            |u, t| build_http_client_no_redirect(&proxy, u, t),
        )
        .await;

        match res {
            Err(ScheduledHttpError::PreSendAborted(msg)) => {
                assert!(
                    msg.contains("Indexer configuration changed"),
                    "unexpected abort message: {msg}"
                );
            }
            Ok(_) => panic!("expected PreSendAborted before hop 2, got Ok"),
            Err(other) => panic!("expected PreSendAborted before hop 2, got {other:?}"),
        }
        assert_eq!(hop1_srv.hit_count(), 1, "hop 1 should execute once");
        assert_eq!(
            target_srv.hit_count(),
            0,
            "redirect target must receive strictly 0 requests after pre_send_check failure"
        );
        assert_eq!(
            check_calls.load(Ordering::SeqCst),
            2,
            "pre_send_check must run once per hop (hop 1 + hop 2)"
        );
        assert_eq!(scheduler.active_permits_for(&origin_a), 0);
        assert_eq!(scheduler.active_permits_for(&origin_b), 0);
        assert_eq!(scheduler.waiter_count_for(&origin_b), 0);
        assert!(scheduler.remaining_cooldown(&origin_b).is_none());
    }

    #[tokio::test]
    async fn fetch_nzb_url_does_not_retry_pre_send_check_abort() {
        use crate::http_client::fetch_nzb_url_scheduled_with_check;
        use crate::origin_rate_limit::OriginSchedulerConfig;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        let srv = spawn_mock_http(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
        })
        .await;
        let url = format!("http://127.0.0.1:{}/item.nzb", srv.port);
        let origin = OriginKey::from_url_str(&url).unwrap();
        let scheduler = OriginHttpScheduler::new(OriginSchedulerConfig {
            max_concurrency_per_origin: 1,
            min_start_interval: Duration::ZERO,
            ..Default::default()
        });
        let proxy = local_no_proxy();

        // Subcase A: failing pre_send_check on attempt 1 aborts immediately with 0 retries.
        let calls_a = Arc::new(AtomicUsize::new(0));
        let calls_a_c = Arc::clone(&calls_a);
        let err_a = fetch_nzb_url_scheduled_with_check(
            &url,
            &proxy,
            3,
            5_000,
            Some(&scheduler),
            None,
            Some(Arc::new(move || {
                calls_a_c.fetch_add(1, Ordering::SeqCst);
                Err("Indexer configuration changed; please re-run search and re-submit".into())
            })),
        )
        .await
        .unwrap_err();
        assert!(matches!(err_a, NzbError::Config(_)), "got {err_a:?}");
        assert!(err_a.to_string().contains("Indexer configuration changed"));
        assert_eq!(srv.hit_count(), 0);
        assert_eq!(calls_a.load(Ordering::SeqCst), 1);
        assert_eq!(scheduler.active_permits_for(&origin), 0);
        assert!(scheduler.remaining_cooldown(&origin).is_none());

        // Subcase B: attempt 1 gets retryable HTTP 500, pre_send_check flips during attempt 1 ->
        // retry loop aborts immediately BEFORE the 5s retry backoff sleep with 0 extra attempts.
        let allow_b = Arc::new(AtomicBool::new(true));
        let allow_b_flip = Arc::clone(&allow_b);
        let srv_500 = spawn_mock_http(move |_, _| {
            allow_b_flip.store(false, Ordering::SeqCst);
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec()
        })
        .await;
        let url_500 = format!("http://127.0.0.1:{}/retry.nzb", srv_500.port);
        let origin_500 = OriginKey::from_url_str(&url_500).unwrap();
        let allow_b_check = Arc::clone(&allow_b);
        let started = nzbrush_test_support::Stopwatch::start();

        let err_b = fetch_nzb_url_scheduled_with_check(
            &url_500,
            &proxy,
            3,
            5_000,
            Some(&scheduler),
            None,
            Some(Arc::new(move || {
                if allow_b_check.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err("Indexer configuration changed; please re-run search and re-submit".into())
                }
            })),
        )
        .await
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "retry loop must abort before sleeping on backoff (took {:?})",
            started.elapsed()
        );
        assert!(matches!(err_b, NzbError::Config(_)), "got {err_b:?}");
        assert!(err_b.to_string().contains("Indexer configuration changed"));
        assert_eq!(srv_500.hit_count(), 1, "attempt 2 must never be sent");
        assert_eq!(scheduler.active_permits_for(&origin_500), 0);
    }
}
