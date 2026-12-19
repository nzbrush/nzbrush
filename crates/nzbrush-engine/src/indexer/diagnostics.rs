//! Only allowlisted labels cross the API boundary. Never retain upstream headers,
//! arbitrary paths, query strings, peer addresses or snippets of response text.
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
    has_api_key: bool,
    route: &'static str,
    final_route: Option<&'static str>,
    peer_family: Option<&'static str>,
    redirects: Option<usize>,
    path_changed: bool,
    server_hint: Option<&'static str>,
    page_hint: Option<&'static str>,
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
    pub(super) fn new(url: &Url, proxy: &ProxyConfig) -> Self {
        Self {
            user_agent: FIXED_USER_AGENT,
            path: match url.path() {
                "/" => "/",
                "/api" => "/api",
                "/api/" => "/api/",
                _ => "custom",
            },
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
        }
    }

    pub(super) fn observe(&mut self, result: &GuardedHttpResponse, proxy: &ProxyConfig) {
        self.final_route = Some(route(&result.final_url, proxy));
        self.redirects = Some(result.redirect_count);
        self.path_changed = result.path_changed;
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
        if self.page_hint == Some("challenge") {
            return;
        }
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
    }

    pub(super) fn classify(&mut self, body: &[u8]) {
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
