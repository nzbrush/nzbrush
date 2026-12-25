//! The log trace and the optional, allowlisted response preview are separate.
//! Never retain the raw response, cookies, arbitrary URLs or peer addresses.
use crate::http_client::{select_effective_http_proxy_for_url, FIXED_USER_AGENT};
use crate::http_redirect::GuardedHttpResponse;
use nzbrush_core::config::ProxyConfig;
use serde::Serialize;
use url::Url;

const PREFIX: usize = 16 * 1024;

#[derive(Debug, Serialize)]
pub struct Connection {
    user_agent: &'static str,
    path: &'static str,
    final_path: Option<&'static str>,
    has_api_key: bool,
    route: &'static str,
    final_route: Option<&'static str>,
    peer_family: Option<&'static str>,
    redirects: Option<usize>,
    path_changed: bool,
    server_hint: Option<&'static str>,
    page_hint: Option<&'static str>,
    #[serde(skip)]
    preview: ResponsePreview,
}

#[derive(Default)]
struct ResponsePreview {
    headers: Vec<String>,
    excerpts: Vec<String>,
}

impl std::fmt::Debug for ResponsePreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[omitted]")
    }
}

impl ResponsePreview {
    fn observe(&mut self, headers: &reqwest::header::HeaderMap) {
        let value = |key: &str| headers.get(key).and_then(|v| v.to_str().ok()).unwrap_or("");
        let mime = value("content-type").split(';').next().unwrap_or("").trim();
        if let Some(kind) = [
            "text/html",
            "text/plain",
            "text/xml",
            "application/xml",
            "application/json",
            "application/rss+xml",
            "application/xhtml+xml",
            "application/problem+json",
        ]
        .into_iter()
        .find(|v| mime.eq_ignore_ascii_case(v))
        {
            self.headers.push(format!("Content-Type: {kind}"));
        }
        if value("cf-mitigated").eq_ignore_ascii_case("challenge") {
            self.headers.push("CF-Mitigated: challenge".into());
        }
        let ray = value("cf-ray");
        if ray.split_once('-').is_some_and(|(hex, pop)| {
            hex.len() == 16
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && pop.len() == 3
                && pop.bytes().all(|b| b.is_ascii_uppercase())
        }) {
            self.headers.push(format!("CF-Ray: {ray}"));
        }
        if let Ok(seconds) = value("retry-after").parse::<u32>() {
            self.headers.push(format!("Retry-After: {seconds}"));
        }
    }

    fn inspect(&mut self, body: &[u8]) {
        // Return only recognized phrases, never surrounding HTML or arbitrary
        // text (a denial page may echo credentials, tokens or the client's IP).
        static PHRASES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(concat!(
                r"(?i-u)\b(?:access denied|403 forbidden|401 unauthorized|",
                r"(?:sorry, )?you have been blocked|attention required[!]? \| cloudflare|",
                r"why have i been blocked|please enable cookies|just a moment|",
                r"enable javascript and cookies to continue|verify you are human|",
                r"you are being rate limited|too many requests|error 10(?:15|20)|",
                r"(?:missing|incorrect|invalid|expired) api key|api key (?:required|invalid)|",
                r"invalid user agent|user agent (?:not allowed|blocked)|",
                r"incorrect user credentials|account suspended|account disabled|",
                r"insufficient privileges|authentication required|login required|",
                r"ip address (?:blocked|banned)|not authorized|bad gateway|service unavailable)",
                r"\b"
            ))
            .expect("static denial phrases")
        });
        let prefix = String::from_utf8_lossy(&body[..body.len().min(PREFIX)]);
        for found in PHRASES.find_iter(&prefix).take(24) {
            let text = found.as_str();
            if !self.excerpts.iter().any(|s| s.eq_ignore_ascii_case(text)) {
                self.excerpts.push(text.to_owned());
                if self.excerpts.len() == 6 {
                    break;
                }
            }
        }
    }
}

fn route(url: &Url, proxy: &ProxyConfig) -> &'static str {
    let selected = select_effective_http_proxy_for_url(url, proxy);
    match selected.as_ref().map(Url::scheme) {
        None => "direct",
        Some("socks5" | "socks5h") => "SOCKS5",
        Some("http") => "HTTP",
        Some("https") => "HTTPS",
        _ => "proxy",
    }
}

impl Connection {
    pub fn response_preview(&self, secrets: &[String]) -> (Vec<String>, Vec<String>) {
        let safe = |lines: &[String]| {
            lines
                .iter()
                .filter(|s| nzbrush_core::config::scrub_secrets_in_text(s, secrets) == **s)
                .cloned()
                .collect()
        };
        (safe(&self.preview.headers), safe(&self.preview.excerpts))
    }

    fn safe_path(url: &Url) -> &'static str {
        match url.path() {
            "/" => "/",
            "/api" => "/api",
            "/api/" => "/api/",
            _ => "custom",
        }
    }

    pub(super) fn new(url: &Url, proxy: &ProxyConfig) -> Self {
        Self {
            user_agent: FIXED_USER_AGENT,
            path: Self::safe_path(url),
            final_path: None,
            has_api_key: url
                .query_pairs()
                .any(|(k, _)| k.eq_ignore_ascii_case("apikey")),
            route: route(url, proxy),
            final_route: None,
            peer_family: None,
            redirects: None,
            path_changed: false,
            server_hint: None,
            page_hint: None,
            preview: ResponsePreview::default(),
        }
    }

    pub(super) fn observe(&mut self, result: &GuardedHttpResponse, proxy: &ProxyConfig) {
        self.final_route = Some(route(&result.final_url, proxy));
        self.redirects = Some(result.redirect_count);
        self.path_changed = result.path_changed;
        self.final_path = result
            .path_changed
            .then(|| Self::safe_path(&result.final_url));
        self.peer_family =
            result
                .response
                .remote_addr()
                .map(|addr| if addr.is_ipv4() { "IPv4" } else { "IPv6" });
        let headers = result.response.headers();
        let server = headers
            .get("server")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .split(['/', ' '])
            .next()
            .unwrap_or_default();
        let challenge = headers
            .get("cf-mitigated")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"challenge"));
        self.server_hint = if challenge || headers.contains_key("cf-ray") {
            Some("Cloudflare")
        } else {
            [
                "Cloudflare",
                "nginx",
                "Apache",
                "Caddy",
                "openresty",
                "envoy",
                "Microsoft-IIS",
            ]
            .into_iter()
            .find(|v| v.eq_ignore_ascii_case(server))
        };
        self.preview.observe(headers);
        if let Some(label) = self
            .server_hint
            .filter(|label| label.eq_ignore_ascii_case(server))
        {
            self.preview.headers.push(format!("Server: {label}"));
        }
        if challenge {
            self.page_hint = Some("challenge");
        } else if headers.get("content-type").is_some_and(|v| {
            v.as_bytes()
                .get(..9)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"text/html"))
        }) {
            self.page_hint = Some("html");
        }
    }

    // A slow error page cannot hold the scheduler permit or delay the test indefinitely.
    pub(super) async fn inspect_denial(&mut self, response: &mut reqwest::Response) {
        let mut prefix = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_millis(750), async {
            while prefix.len() < PREFIX {
                let Ok(Some(chunk)) = response.chunk().await else {
                    break;
                };
                prefix.extend_from_slice(&chunk[..chunk.len().min(PREFIX - prefix.len())]);
            }
        })
        .await;
        self.classify(&prefix);
        self.preview.inspect(&prefix);
    }

    pub(super) fn inspect_body(&mut self, body: &[u8]) {
        self.classify(body);
        if self.page_hint.is_some()
            || body[..body.len().min(PREFIX)]
                .windows(6)
                .any(|w| w.eq_ignore_ascii_case(b"<error"))
        {
            self.preview.inspect(body);
        }
    }

    fn classify(&mut self, body: &[u8]) {
        if self.page_hint == Some("challenge") {
            return;
        }
        let prefix = String::from_utf8_lossy(&body[..body.len().min(PREFIX)]).to_ascii_lowercase();
        let text = prefix.trim_start_matches('\u{feff}').trim_start();
        if text.starts_with("<?xml")
            || text.starts_with("<caps")
            || text.starts_with("<rss")
            || text.starts_with("<error")
        {
            self.page_hint = None;
            return;
        }
        if self.page_hint.is_none()
            && !text.contains("<html")
            && !text.contains("<!doctype html")
            && !text.starts_with("<form")
        {
            return;
        }
        self.page_hint = Some(
            if text.contains("/cdn-cgi/challenge-platform/") || text.contains("_cf_chl_opt") {
                "challenge"
            } else if text.contains("type=\"password\"")
                || text.contains("type='password'")
                || text.contains("type=password")
            {
                "login"
            } else if text.contains("g-recaptcha")
                || text.contains("h-captcha")
                || text.contains("cf-turnstile")
            {
                "captcha"
            } else if text.contains("access denied")
                || text.contains("you have been blocked")
                || text.contains("403 forbidden")
            {
                "denied"
            } else {
                "html"
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_bounds_text_and_omits_malformed_or_secret_headers() {
        let url = Url::parse("https://example.invalid/api").unwrap();
        let mut info = Connection::new(&url, &ProxyConfig::default());
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("cf-ray", "not-a-ray-SIN".parse().unwrap());
        headers.insert(
            "location",
            "https://private.invalid/?token=secret".parse().unwrap(),
        );
        info.preview.observe(&headers);
        assert!(info.preview.headers.is_empty());
        headers.insert("cf-ray", "abcdef0123456789-SIN".parse().unwrap());
        info.preview.observe(&headers);
        info.inspect_body(
            format!(
                "<html>403 Forbidden Access Denied access denied {}Invalid API key",
                " ".repeat(PREFIX)
            )
            .as_bytes(),
        );
        let (headers, excerpts) = info.response_preview(&["abcdef0123456789".into()]);
        assert!(headers.is_empty());
        assert_eq!(excerpts, ["403 Forbidden", "Access Denied"]);
        assert!(!format!("{info:?}").contains("abcdef0123456789"));
    }

    #[test]
    fn route_and_path_are_safe_labels_even_with_embedded_credentials() {
        let url =
            Url::parse("https://example.invalid/private-token/api?apikey=test-secret").unwrap();
        let mut proxy = ProxyConfig {
            socks5_url: Some("socks5://user:proxy-secret@127.0.0.1:1080".into()),
            no_proxy: vec![],
            ..Default::default()
        };
        let info = Connection::new(&url, &proxy);
        assert_eq!(info.route, "SOCKS5");
        assert_eq!(info.path, "custom");
        assert!(info.has_api_key);
        let json = serde_json::to_string(&info).unwrap();
        for private in [
            "example.invalid",
            "private-token",
            "test-secret",
            "proxy-secret",
            "127.0.0.1",
        ] {
            assert!(!json.contains(private));
        }
        proxy.no_proxy.push("*".into());
        assert_eq!(Connection::new(&url, &proxy).route, "direct");
    }

    #[test]
    fn html_detection_ignores_embedded_markup_in_feeds_and_late_markers() {
        let url = Url::parse("https://example.invalid/api").unwrap();
        let mut info = Connection::new(&url, &ProxyConfig::default());
        info.classify(
            b"<rss><description><![CDATA[<html>access denied</html>]]></description></rss>",
        );
        assert_eq!(info.page_hint, None);
        info.classify(format!("<html>{}access denied", " ".repeat(PREFIX)).as_bytes());
        assert_eq!(info.page_hint, Some("html"));
    }
}
