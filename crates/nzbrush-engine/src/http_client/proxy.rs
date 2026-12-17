use crate::http_redirect::sanitize_reqwest_error;
use nzbrush_core::config::{redact_url_secrets, ProxyConfig};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_nntp::proxy::is_no_proxy;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProxyRouteExplanation {
    pub target_url: String,
    pub target_host: String,
    pub mode: String,
    pub proxy_url: Option<String>,
    pub bypassed: bool,
    pub reason: String,
}

pub(super) fn is_https_url(url: &str) -> bool {
    url.trim()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

pub(super) fn is_http_or_https_url(url: &str) -> bool {
    let t = url.trim();
    t.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || t.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

#[derive(Debug, Clone)]
pub(super) struct HttpProxyEnvSnapshot {
    pub(super) env_http: Option<String>,
    pub(super) env_https: Option<String>,
    pub(super) env_no_proxy: Vec<String>,
}

impl HttpProxyEnvSnapshot {
    pub(super) fn from_env(has_explicit_proxy: bool) -> Self {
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
pub(super) struct SelectedHttpProxyRoute {
    pub(super) mode: &'static str,
    pub(super) proxy_url: Option<String>,
    pub(super) bypassed: bool,
    pub(super) reason: &'static str,
}

pub(super) fn non_empty_trimmed(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn has_explicit_http_proxy_config(proxy: &ProxyConfig) -> bool {
    non_empty_trimmed(proxy.socks5_url.as_deref()).is_some()
        || non_empty_trimmed(proxy.http_proxy.as_deref()).is_some()
        || non_empty_trimmed(proxy.https_proxy.as_deref()).is_some()
}

pub(super) fn has_wildcard_all_no_proxy(entries: &[String]) -> bool {
    entries
        .iter()
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim() == "*")
}

/// Shared per-URL HTTP proxy routing selector used by both [`explain_http_proxy_route`] and
/// [`build_http_client`]'s `reqwest::Proxy::custom` callback so diagnostics and actual network
/// hops (including 30x redirects) never diverge.
pub(super) fn select_effective_http_proxy_route(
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

pub(super) fn validate_proxy_url_for_reqwest(
    raw_or_normalized: &str,
    label: &str,
) -> Result<reqwest::Url> {
    let normalized = normalize_socks5_url(raw_or_normalized);
    let safe_proxy = redact_url_secrets(&normalized);
    let _ = reqwest::Proxy::all(&normalized).map_err(|e| {
        let clean = sanitize_reqwest_error(e, &normalized, &safe_proxy);
        NzbError::Config(format!("Invalid {label} URL {safe_proxy}: {clean}"))
    })?;
    parse_proxy_url_for_reqwest_ok(&normalized)
        .ok_or_else(|| NzbError::Config(format!("Invalid {label} URL {safe_proxy}")))
}

pub(super) fn parse_proxy_url_for_reqwest_ok(normalized: &str) -> Option<reqwest::Url> {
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

pub(super) fn normalize_socks5_url(raw: &str) -> String {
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
pub(super) fn resolve_env_proxy(target_url: &str) -> Option<String> {
    if is_https_url(target_url) {
        env_var_nonempty(&["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"])
    } else {
        env_var_nonempty(&["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"])
    }
}

pub(super) fn parse_env_no_proxy() -> Vec<String> {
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
pub(super) fn is_http_no_proxy(
    target_host: &str,
    target_port: Option<u16>,
    entries: &[String],
) -> bool {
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
pub(super) fn is_env_no_proxy(
    target_host: &str,
    target_port: Option<u16>,
    entries: &[String],
) -> bool {
    is_http_no_proxy(target_host, target_port, entries)
}
