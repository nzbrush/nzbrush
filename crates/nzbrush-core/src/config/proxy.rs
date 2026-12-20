use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Controls how NNTP connections use configured HTTP/HTTPS forward proxies via HTTP CONNECT
/// when no SOCKS5 proxy is configured.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum NntpHttpConnectMode {
    /// Route NNTP over an eligible `http://` proxy; keep NNTP direct if only valid `https://` is set.
    #[default]
    Auto,
    /// Require NNTP HTTP CONNECT whenever an HTTP/HTTPS proxy URL is configured.
    Enabled,
    /// Disable NNTP over HTTP CONNECT (NNTP connects direct unless SOCKS5 is set).
    Disabled,
}

impl NntpHttpConnectMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "default" => Some(Self::Auto),
            "enabled" | "1" | "true" | "yes" | "on" => Some(Self::Enabled),
            "disabled" | "0" | "false" | "no" | "off" => Some(Self::Disabled),
            _ => None,
        }
    }
}

impl Serialize for NntpHttpConnectMode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// Result of resolving HTTP CONNECT routing for NNTP (when SOCKS5 and `no_proxy` do not apply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NntpHttpConnectResolution<'a> {
    UseProxy(&'a str),
    Direct,
    UnsupportedAutoDirect(&'a str),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawNntpHttpConnectValue {
    Bool(bool),
    Str(String),
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ProxyConfigWire {
    named_proxies: BTreeMap<String, String>,
    socks5_url: Option<String>,
    http_proxy: Option<String>,
    https_proxy: Option<String>,
    https_ca_pem: String,
    no_proxy: Vec<String>,
    nntp_over_http_connect: Option<RawNntpHttpConnectValue>,
}

/// Proxy settings.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProxyConfig {
    /// Explicit NNTP endpoints, independent of HTTP routing and no_proxy.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub named_proxies: BTreeMap<String, String>,
    /// Runtime-only dial policy resolved from the global settings.
    #[serde(skip)]
    pub nntp_ipv4_only: bool,
    #[serde(skip)]
    pub article_read_kib: usize,
    #[serde(skip)]
    pub outgoing_nntp_ip: String,
    /// SOCKS5 URL e.g. `socks5://user:pass@127.0.0.1:1080` or `socks5h://...`.
    pub socks5_url: Option<String>,
    /// HTTP/HTTPS forward proxy URL (NZBrush extension).
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    /// Public trust anchors for outbound HTTPS, independent of proxy routing.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub https_ca_pem: String,
    /// Comma-separated host patterns bypassing proxy.
    pub no_proxy: Vec<String>,
    /// Controls NNTP over HTTP CONNECT when an HTTP/HTTPS proxy is configured (`Auto` by default).
    pub nntp_over_http_connect: NntpHttpConnectMode,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("has_https_ca", &!self.https_ca_pem.is_empty())
            .field("has_socks5", &self.socks5_url.is_some())
            .field("has_http_proxy", &self.http_proxy.is_some())
            .field("has_https_proxy", &self.https_proxy.is_some())
            .field("nntp_over_http_connect", &self.nntp_over_http_connect)
            .finish_non_exhaustive()
    }
}

fn normalized_url(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned()))
}

impl<'de> Deserialize<'de> for ProxyConfig {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = ProxyConfigWire::deserialize(deserializer)?;
        // Expired anchors must not prevent a daemon restart.
        super::https_ca_roots(&raw.https_ca_pem).map_err(serde::de::Error::custom)?;
        let (socks5_url, http_proxy, https_proxy) = (
            normalized_url(raw.socks5_url),
            normalized_url(raw.http_proxy),
            normalized_url(raw.https_proxy),
        );
        let has_http = http_proxy.is_some() || https_proxy.is_some();
        let mode = match raw.nntp_over_http_connect {
            None => NntpHttpConnectMode::Auto,
            Some(RawNntpHttpConnectValue::Str(s)) => NntpHttpConnectMode::parse_str(&s).ok_or_else(|| {
                serde::de::Error::custom(format!("invalid nntp_over_http_connect value '{s}'; expected auto, enabled, or disabled"))
            })?,
            // Legacy boolean: `true` -> Enabled; `false` with HTTP(S) proxy -> Disabled; `false` without -> Auto.
            Some(RawNntpHttpConnectValue::Bool(true)) => NntpHttpConnectMode::Enabled,
            Some(RawNntpHttpConnectValue::Bool(false)) => {
                if has_http { NntpHttpConnectMode::Disabled } else { NntpHttpConnectMode::Auto }
            }
        };
        Ok(Self {
            named_proxies: raw.named_proxies,
            socks5_url,
            http_proxy,
            https_proxy,
            https_ca_pem: raw.https_ca_pem,
            no_proxy: raw.no_proxy,
            nntp_over_http_connect: mode,
            ..Self::default()
        })
    }
}

/// Returns `true` if `proxy_url` begins with an `http://` or `https://` scheme prefix (case-insensitive).
pub fn has_http_scheme_prefix(proxy_url: &str) -> bool {
    let b = proxy_url.trim().as_bytes();
    (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
}

/// Validate a configured `socks5_url` using `url::Url` across Web API, NNTP dialer, and diagnostics.
pub fn validate_socks5_proxy_url(raw: &str) -> std::result::Result<url::Url, String> {
    let trimmed = raw.trim();
    let Some((raw_scheme, after_scheme)) = trimmed.split_once("://") else {
        return Err("Invalid SOCKS5 proxy URL: missing scheme".into());
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "socks5" | "socks5h") {
        return Err(format!(
            "Unsupported SOCKS proxy scheme '{scheme}' for NNTP (expected socks5:// or socks5h://)"
        ));
    }
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("Invalid SOCKS5 proxy URL: missing host".into());
    }
    if authority.bytes().filter(|&b| b == b'@').count() > 1 {
        return Err(
            "Invalid SOCKS5 proxy URL: unencoded '@' in credentials (percent-encode as %40)".into(),
        );
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() || host_port.starts_with(':') {
        return Err("Invalid SOCKS5 proxy URL: missing host".into());
    }
    if host_port.ends_with(':') {
        return Err("Invalid SOCKS5 proxy URL: invalid port".into());
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| "Invalid SOCKS5 proxy URL".to_string())?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("Invalid SOCKS5 proxy URL: missing host".into());
    }
    if parsed.port() == Some(0) {
        return Err("Invalid SOCKS5 proxy URL: invalid port".into());
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err("Invalid SOCKS5 proxy URL: unexpected path component".into());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Invalid SOCKS5 proxy URL: unexpected query or fragment".into());
    }
    Ok(parsed)
}

/// Validate a configured `http_proxy` or `https_proxy` URL using `url::Url`.
pub fn validate_http_proxy_url(raw: &str) -> std::result::Result<url::Url, String> {
    let trimmed = raw.trim();
    if !trimmed.contains("://") {
        return Err("missing scheme".into());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| e.to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "Unsupported proxy scheme '{}' (expected http:// or https://)",
            parsed.scheme()
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("missing host".into());
    }
    if parsed.port() == Some(0) {
        return Err("port cannot be 0".into());
    }
    Ok(parsed)
}

/// Validate an NNTP HTTP CONNECT proxy URL (must be plaintext `http://`) and resolve `(Url, host, port)`.
pub fn validate_nntp_http_connect_proxy_url(
    raw: &str,
) -> std::result::Result<(url::Url, String, u16), String> {
    let parsed = validate_http_proxy_url(raw)?;
    if parsed.scheme() != "http" {
        return Err(format!(
            "Unsupported proxy scheme '{}' for NNTP HTTP CONNECT (only http:// proxy endpoints are supported)",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "missing host".to_string())?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    if port == 0 {
        return Err("port cannot be 0".into());
    }
    Ok((parsed, host, port))
}

impl ProxyConfig {
    fn named_endpoint(raw: &str) -> Option<url::Url> {
        if raw.len() > 4096 || raw.contains(super::SECRET_MASK) || raw.chars().any(char::is_control)
        {
            return None;
        }
        let url = validate_socks5_proxy_url(raw)
            .or_else(|_| validate_nntp_http_connect_proxy_url(raw).map(|(url, _, _)| url))
            .ok()?;
        (matches!(url.path(), "" | "/") && url.query().is_none() && url.fragment().is_none())
            .then_some(url)
    }

    pub fn valid_named_endpoint(raw: &str) -> bool {
        Self::named_endpoint(raw).is_some()
    }

    fn socket_policy(&self) -> Self {
        Self {
            nntp_ipv4_only: self.nntp_ipv4_only,
            article_read_kib: self.article_read_kib,
            outgoing_nntp_ip: self.outgoing_nntp_ip.clone(),
            ..Self::default()
        }
    }

    fn named_route(&self, name: &str) -> Option<Self> {
        let raw = self.named_proxies.get(name)?;
        let parsed = Self::named_endpoint(raw)?;
        let mut route = self.socket_policy();
        if parsed.scheme() == "http" {
            route.http_proxy = Some(raw.clone());
            route.nntp_over_http_connect = NntpHttpConnectMode::Enabled;
        } else {
            route.socks5_url = Some(raw.clone());
        }
        Some(route)
    }

    /// Return an explicit override, or None to inherit the global route.
    pub fn nntp_override(
        &self,
        server: &super::ServerConfig,
    ) -> Result<Option<Self>, &'static str> {
        if !server.use_proxy {
            let mut route = self.socket_policy();
            route.no_proxy.push("*".into());
            Ok(Some(route))
        } else if server.proxy_name.is_empty() {
            Ok(None)
        } else {
            self.named_route(&server.proxy_name)
                .map(Some)
                .ok_or("Missing or invalid named NNTP proxy")
        }
    }

    /// Bypass both configured and environment proxies without changing TLS trust.
    pub fn direct_http(&self) -> Self {
        Self {
            https_ca_pem: self.https_ca_pem.clone(),
            no_proxy: vec!["*".into()],
            ..Self::default()
        }
    }

    /// Resolve NNTP HTTP CONNECT routing when no SOCKS5 proxy or `no_proxy` bypass applies.
    /// Validates every configured `https_proxy`/`http_proxy` before allowing `Auto` direct fallback.
    pub fn resolve_nntp_http_connect(&self) -> NntpHttpConnectResolution<'_> {
        if self.nntp_over_http_connect == NntpHttpConnectMode::Disabled {
            return NntpHttpConnectResolution::Direct;
        }
        fn non_empty(opt: &Option<String>) -> Option<&str> {
            opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
        }
        let parsed_https = match non_empty(&self.https_proxy) {
            Some(u) => match validate_http_proxy_url(u) {
                Ok(p) => Some((u, p)),
                Err(_) => return NntpHttpConnectResolution::UseProxy(u),
            },
            None => None,
        };
        let parsed_http = match non_empty(&self.http_proxy) {
            Some(u) => match validate_http_proxy_url(u) {
                Ok(p) => Some((u, p)),
                Err(_) => return NntpHttpConnectResolution::UseProxy(u),
            },
            None => None,
        };
        if let Some((u, _)) = parsed_https
            .as_ref()
            .filter(|(_, p)| p.scheme() == "http")
            .or_else(|| parsed_http.as_ref().filter(|(_, p)| p.scheme() == "http"))
        {
            return NntpHttpConnectResolution::UseProxy(u);
        }
        match parsed_https.or(parsed_http) {
            Some((u, _)) if self.nntp_over_http_connect == NntpHttpConnectMode::Enabled => {
                NntpHttpConnectResolution::UseProxy(u)
            }
            Some((u, _)) => NntpHttpConnectResolution::UnsupportedAutoDirect(u),
            None => NntpHttpConnectResolution::Direct,
        }
    }

    /// Return the effective HTTP CONNECT proxy URL for NNTP, if one should be dialed.
    pub fn nntp_http_connect_proxy(&self) -> Option<&str> {
        match self.resolve_nntp_http_connect() {
            NntpHttpConnectResolution::UseProxy(u) => Some(u),
            NntpHttpConnectResolution::Direct
            | NntpHttpConnectResolution::UnsupportedAutoDirect(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default, Serialize, Deserialize)]
    #[serde(default)]
    struct ProxyToml {
        proxy: ProxyConfig,
    }

    #[test]
    fn named_nntp_proxy_survives_toml_and_overrides_global_settings() {
        let mut cfg = ProxyConfig {
            http_proxy: Some("http://localhost:8899".into()),
            no_proxy: vec!["*".into()],
            ..Default::default()
        };
        let url = "socks5h://u:pass@localhost:1080";
        cfg.named_proxies.insert("test".into(), url.into());
        let restored: ProxyConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
        assert_eq!(cfg, restored);
        let mut server = crate::config::ServerConfig::default();
        assert!(restored.nntp_override(&server).unwrap().is_none());
        server.proxy_name = "test".into();
        let route = restored.nntp_override(&server).unwrap().unwrap();
        assert_eq!(route.socks5_url.as_deref(), Some(url));
        assert!(route.http_proxy.is_none() && route.no_proxy.is_empty());
        assert!(!ProxyConfig::valid_named_endpoint(
            "http://localhost:8080/?secret=test"
        ));
        assert!(!ProxyConfig::valid_named_endpoint("https://localhost:8080"));
    }

    #[test]
    fn proxy_config_tri_state_defaults_legacy_migration_and_resolution() {
        assert_eq!(
            ProxyConfig::default().nntp_over_http_connect,
            NntpHttpConnectMode::Auto
        );

        // 1. Minimal TOML omitting `nntp_over_http_connect` defaults to Auto and uses http_proxy.
        let parsed: ProxyToml = toml::from_str(
            r#"
            [proxy]
            http_proxy = "http://127.0.0.1:8080"
            "#,
        )
        .unwrap();
        assert_eq!(
            parsed.proxy.nntp_over_http_connect,
            NntpHttpConnectMode::Auto
        );
        assert_eq!(
            parsed.proxy.nntp_http_connect_proxy(),
            Some("http://127.0.0.1:8080")
        );

        // 2. Minimal TOML with only an `https://` proxy stays direct in Auto mode (no breakage).
        let https_only: ProxyToml = toml::from_str(
            r#"
            [proxy]
            https_proxy = "https://proxy.example.com:8443"
            "#,
        )
        .unwrap();
        assert_eq!(
            https_only.proxy.nntp_over_http_connect,
            NntpHttpConnectMode::Auto
        );
        assert_eq!(
            https_only.proxy.resolve_nntp_http_connect(),
            NntpHttpConnectResolution::UnsupportedAutoDirect("https://proxy.example.com:8443")
        );
        assert_eq!(https_only.proxy.nntp_http_connect_proxy(), None);

        // 3. Legacy `nzbrush init` boilerplate (`nntp_over_http_connect = false`, no HTTP proxy)
        //    migrates cleanly to Auto so WebUI/API first-time HTTP proxy setup uses CONNECT.
        let legacy_init: ProxyToml = toml::from_str(
            r#"
            [proxy]
            no_proxy = []
            nntp_over_http_connect = false
            "#,
        )
        .unwrap();
        assert_eq!(
            legacy_init.proxy.nntp_over_http_connect,
            NntpHttpConnectMode::Auto
        );

        // 4. Legacy config with an active HTTP proxy + `false` stays Disabled.
        let legacy_disabled: ProxyToml = toml::from_str(
            r#"
            [proxy]
            http_proxy = "http://127.0.0.1:8080"
            nntp_over_http_connect = false
            "#,
        )
        .unwrap();
        assert_eq!(
            legacy_disabled.proxy.nntp_over_http_connect,
            NntpHttpConnectMode::Disabled
        );
        assert_eq!(legacy_disabled.proxy.nntp_http_connect_proxy(), None);

        // 5. Explicit new string `"disabled"` with no HTTP proxy stays Disabled across restarts.
        let explicit_disabled: ProxyToml = toml::from_str(
            r#"
            [proxy]
            nntp_over_http_connect = "disabled"
            "#,
        )
        .unwrap();
        assert_eq!(
            explicit_disabled.proxy.nntp_over_http_connect,
            NntpHttpConnectMode::Disabled
        );
        let serialized = toml::to_string(&explicit_disabled).unwrap();
        assert!(serialized.contains(r#"nntp_over_http_connect = "disabled""#));

        // 6. Mixed http_proxy (`http://`) + https_proxy (`https://`) picks the `http://` endpoint.
        let mixed = ProxyConfig {
            http_proxy: Some("http://127.0.0.1:8080".into()),
            https_proxy: Some("https://127.0.0.1:8443".into()),
            ..Default::default()
        };
        assert_eq!(
            mixed.nntp_http_connect_proxy(),
            Some("http://127.0.0.1:8080")
        );

        // 7. Explicit `Enabled` with only `https://` still surfaces UseProxy so callers fail loudly.
        let forced_https = ProxyConfig {
            https_proxy: Some("https://127.0.0.1:8443".into()),
            nntp_over_http_connect: NntpHttpConnectMode::Enabled,
            ..Default::default()
        };
        assert_eq!(
            forced_https.nntp_http_connect_proxy(),
            Some("https://127.0.0.1:8443")
        );

        // 8. Typos, invalid IPv4, port 0, hostless URLs, and mixed valid+malformed configs in
        //    Auto mode MUST NOT fall back to direct (`UseProxy` fails loudly everywhere).
        for bad in [
            "htp://127.0.0.1:8080",
            "https://",
            "http://",
            "https://192.168.1.256:8080",
            "http://127.0.0.1:0",
        ] {
            let typo = ProxyConfig {
                http_proxy: Some(bad.into()),
                ..Default::default()
            };
            assert_eq!(
                typo.resolve_nntp_http_connect(),
                NntpHttpConnectResolution::UseProxy(bad),
                "malformed/typo URL {bad:?} must not fall back to UnsupportedAutoDirect"
            );
            assert!(validate_nntp_http_connect_proxy_url(bad).is_err());
        }
        let mixed_legacy_typo = ProxyConfig {
            http_proxy: Some("htp://127.0.0.1:8080".into()),
            https_proxy: Some("https://127.0.0.1:8443".into()),
            ..Default::default()
        };
        assert_eq!(
            mixed_legacy_typo.resolve_nntp_http_connect(),
            NntpHttpConnectResolution::UseProxy("htp://127.0.0.1:8080")
        );
        let invalid_ipv4_https = ProxyConfig {
            https_proxy: Some("https://192.168.1.256:8080".into()),
            ..Default::default()
        };
        assert_eq!(
            invalid_ipv4_https.resolve_nntp_http_connect(),
            NntpHttpConnectResolution::UseProxy("https://192.168.1.256:8080")
        );

        // 9. Blank/whitespace proxy strings in handwritten TOML normalize to `None`.
        let blank_socks: ProxyToml = toml::from_str(
            r#"
            [proxy]
            socks5_url = "   "
            http_proxy = "http://127.0.0.1:2081"
            https_proxy = ""
            "#,
        )
        .unwrap();
        assert_eq!(blank_socks.proxy.socks5_url, None);
        assert_eq!(
            blank_socks.proxy.http_proxy.as_deref(),
            Some("http://127.0.0.1:2081")
        );
        assert_eq!(blank_socks.proxy.https_proxy, None);
    }
}
