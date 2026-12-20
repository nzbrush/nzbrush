mod ca;
mod https;
pub mod indexer_policy;
mod proxy;
mod rss;
pub use ca::{https_ca_roots, validate_https_ca_pem};
pub use rss::{FeedOptions, RssCategorySource, RssFeedConfig, RssFilterAction, RssFilterRule};
pub mod secret_store;
pub use https::*;
mod secrets;

pub use indexer_policy::{
    IndexerConfig, DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS, MAX_INDEXER_API_LIMIT_WINDOW_HOURS,
    SECRET_MASK,
};
pub use proxy::{
    has_http_scheme_prefix, validate_http_proxy_url, validate_nntp_http_connect_proxy_url,
    validate_socks5_proxy_url, NntpHttpConnectMode, NntpHttpConnectResolution, ProxyConfig,
};
pub use secrets::{
    collect_config_secret_refs, collect_config_secrets, collect_url_secret_values,
    external_url_requires_secret_store, is_sensitive_header_name, is_sensitive_or_signed_query_key,
    persist_config_with_secrets, redact_external_download_url, resolve_config_secret_refs,
    sanitize_upstream_field, scrub_secrets_in_text, url_contains_secrets, ConfigSecretRefs,
    MissingCredential, ResolvedConfigSecrets,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

mod access;
use access::{deserialize_host_whitelist, deserialize_local_ranges};
pub use access::{frame_origins, validate_host_whitelist_entry, validate_local_range_entry};

fn deserialize_quota_timezone<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let zone = String::deserialize(d)?;
    jiff::tz::TimeZone::get(zone.trim())
        .map_err(|_| serde::de::Error::custom("Expected an IANA quota time zone"))?;
    Ok(zone.trim().into())
}

fn deserialize_ssdp_interval<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let seconds = u32::deserialize(d)?;
    if !(1..=600).contains(&seconds) {
        return Err(serde::de::Error::custom(
            "ssdp_broadcast_interval must be 1..=600 seconds",
        ));
    }
    Ok(seconds)
}

/// Post-processing level for job options.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostProcessLevel {
    /// 0: Download only
    Download = 0,
    /// 1: +Repair (verify / PAR2 repair / SFV)
    Repair = 1,
    /// 2: +Unpack (keep archives)
    Unpack = 2,
    /// 3: +Delete (unpack and delete archives)
    #[default]
    Delete = 3,
}

impl PostProcessLevel {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Download),
            1 => Some(Self::Repair),
            2 => Some(Self::Unpack),
            3 => Some(Self::Delete),
            _ => None,
        }
    }

    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Job scheduling priority.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Priority {
    Paused = -2,
    Low = -1,
    #[default]
    Normal = 0,
    High = 1,
    Force = 2,
    Duplicate = -3,
    Stop = -4,
}

impl Priority {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            -4 => Some(Self::Stop),
            -3 => Some(Self::Duplicate),
            -2 => Some(Self::Paused),
            -1 => Some(Self::Low),
            0 => Some(Self::Normal),
            1 => Some(Self::High),
            2 => Some(Self::Force),
            _ => None,
        }
    }

    pub fn as_i32(self) -> i32 {
        self as i32
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Force => "Force",
            Self::High => "High",
            Self::Normal => "Normal",
            Self::Low => "Low",
            Self::Paused => "Paused",
            Self::Duplicate => "Duplicate",
            Self::Stop => "Stop",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpVersion {
    #[default]
    Auto,
    V4Only,
    V6Only,
}

/// TLS certificate verification level.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsVerifyLevel {
    /// 0: Disable certificate verification
    Disabled = 0,
    /// 1: Minimal (verify chain if possible, ignore hostname mismatch)
    Minimal = 1,
    /// 2: Medium (verify chain and hostname)
    #[default]
    Medium = 2,
    /// 3: Strict (verify chain, hostname, strict TLS 1.2+)
    Strict = 3,
}

/// NNTP server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    pub host: String,
    #[serde(default = "default_nntp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_connections")]
    pub connections: usize,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub ssl: bool,
    #[serde(default)]
    pub ssl_verify: TlsVerifyLevel,
    #[serde(default)]
    pub ssl_ciphers: String,
    /// Optional custom CA PEM (primarily for local TLS test harnesses).
    #[serde(default)]
    pub custom_ca_pem: Option<String>,
    #[serde(default)]
    pub ip_version: IpVersion,
    #[serde(default)]
    pub retention_days: u32,
    /// Positive values identify servers sharing the same article inventory.
    #[serde(default)]
    pub server_group: u16,
    /// Inherit global NNTP routing unless this endpoint explicitly opts out.
    #[serde(default = "default_true")]
    pub use_proxy: bool,
    /// Empty inherits global NNTP routing. A missing named proxy fails closed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proxy_name: String,
    /// Priority 0 (highest) to 99 (lowest).
    #[serde(default)]
    pub priority: u8,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// If true, connection failures pause the queue.
    #[serde(default)]
    pub required: bool,
    /// If true, repeated failures temporarily skip this server.
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub send_group: bool,
    #[serde(default)]
    pub notes: String,
    /// Optional per-server byte quota (0 = unlimited).
    #[serde(default)]
    pub quota_bytes: u64,
    /// Optional expiration date (YYYY-MM-DD) for alerts.
    #[serde(default)]
    pub expire_date: Option<String>,
    /// Optional per-server pipelining depth override.
    #[serde(default)]
    pub articles_per_request: Option<usize>,
    /// Automatically scale per-connection NNTP pipeline depth based on RTT, throughput,
    /// backlog, and transient error / backpressure signals.
    #[serde(default = "default_true")]
    pub adaptive_pipeline: bool,
    /// Explicit enable overrides a disabled global default. Legacy false stays fixed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive_pipeline_override: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive_connections: Option<bool>,
    /// Upper ceiling for adaptive NNTP pipeline depth (`0` = automatic ceiling `12`;
    /// when `> 0`, clamped to `1..=64`).
    #[serde(default)]
    pub max_pipeline_depth: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: "default".to_string(),
            display_name: "Default".to_string(),
            host: "127.0.0.1".to_string(),
            port: default_nntp_port(),
            username: String::new(),
            password: String::new(),
            connections: default_connections(),
            timeout_secs: default_timeout_secs(),
            ssl: false,
            ssl_verify: TlsVerifyLevel::Medium,
            ssl_ciphers: String::new(),
            custom_ca_pem: None,
            ip_version: IpVersion::Auto,
            retention_days: 0,
            server_group: 0,
            use_proxy: true,
            proxy_name: String::new(),
            priority: 0,
            enabled: true,
            required: false,
            optional: false,
            send_group: false,
            notes: String::new(),
            quota_bytes: 0,
            expire_date: None,
            articles_per_request: None,
            adaptive_pipeline: true,
            adaptive_pipeline_override: None,
            adaptive_connections: None,
            max_pipeline_depth: 0,
        }
    }
}

/// Category definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryConfig {
    pub name: String,
    #[serde(default)]
    pub order: i32,
    /// Optional post-processing override; None inherits global default.
    #[serde(default)]
    pub pp: Option<PostProcessLevel>,
    #[serde(default)]
    pub script: Option<String>,
    /// Relative to complete_dir, or absolute path. Trailing `*` omits job subdir.
    #[serde(default)]
    pub dir: String,
    #[serde(default)]
    pub priority: Option<Priority>,
    /// Prefix/wildcard matching patterns for NZB tags or newsgroups.
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
}

impl Default for CategoryConfig {
    fn default() -> Self {
        Self {
            name: "*".to_string(),
            order: 0,
            pp: None,
            script: None,
            dir: String::new(),
            priority: None,
            groups: Vec::new(),
            aliases: Vec::new(),
        }
    }
}

/// Sorting rule definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SortingRule {
    pub name: String,
    pub enabled: bool,
    pub sort_type: SortType,
    pub template: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub min_size_bytes: u64,
    #[serde(default)]
    pub multipart_label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortType {
    Movie,
    Tv,
    Date,
    Generic,
}

/// External access exposure level.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InetExposure {
    /// 0: Local network only
    LocalOnly = 0,
    /// 1: Add NZB only (nzbkey)
    AddNzb = 1,
    /// 2: API only (apikey)
    ApiOnly = 2,
    /// 3: Full API
    FullApi = 3,
    /// 4: Full Web UI (no config)
    FullWebNoConfig = 4,
    /// 5: Full Web UI (including config)
    #[default]
    FullWeb = 5,
}

/// Password-protected RAR handling policy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptedArchivePolicy {
    /// 0: Ignore / try anyway
    #[default]
    Ignore = 0,
    /// 1: Pause job
    Pause = 1,
    /// 2: Abort / fail job
    Abort = 2,
}

/// Name collision policy for files published to a shared output directory.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublishConflict {
    #[default]
    Rename,
    Skip,
    Overwrite,
    Fail,
}

/// Unwanted extensions action.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnwantedExtAction {
    #[default]
    Off = 0,
    Pause = 1,
    Fail = 2,
}

/// Duplicate detection action.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DupAction {
    #[default]
    Off = 0,
    Ignore = 1,
    Pause = 2,
    Fail = 3,
    Tag = 4,
}

/// Return `SECRET_MASK` when a secret is non-empty, or `""` when unset.
pub fn mask_secret(val: &str) -> &'static str {
    if val.is_empty() {
        ""
    } else {
        SECRET_MASK
    }
}

fn push_redacted_authority(out: &mut String, authority: &str) {
    if let Some(at_pos) = authority.rfind('@') {
        let userinfo = &authority[..at_pos];
        if let Some(colon) = userinfo.find(':') {
            out.push_str(&userinfo[..colon + 1]);
            out.push_str(SECRET_MASK);
        } else {
            out.push_str(SECRET_MASK);
        }
        out.push('@');
        out.push_str(&authority[at_pos + 1..]);
    } else {
        out.push_str(authority);
    }
}

fn is_slack_id_segment(seg: &str, prefixes: &[u8]) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2
        && prefixes.contains(&bytes[0])
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_telegram_bot_segment(seg: &str, is_telegram_host: bool) -> bool {
    if seg.len() <= 3 || !seg.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("bot")) {
        return false;
    }
    if is_telegram_host {
        return true;
    }
    let mut rest = &seg[3..];
    if rest.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("bot")) {
        rest = &rest[3..];
    }
    let digit_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_end == 0 {
        return false;
    }
    let after_digits = &rest[digit_end..];
    if let Some(tok) = after_digits.strip_prefix(':') {
        !tok.is_empty()
    } else if after_digits
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case("%3a"))
    {
        after_digits.len() > 3
    } else {
        false
    }
}

fn is_discord_api_version(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2
        && (bytes[0] == b'v' || bytes[0] == b'V')
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
}

fn redact_nth_non_empty_path_segment(path: &str, target_ordinal: usize) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    let mut seen = 0usize;
    let mut changed = false;
    for seg in &mut segs {
        if !seg.is_empty() {
            if seen == target_ordinal {
                *seg = SECRET_MASK;
                changed = true;
                break;
            }
            seen += 1;
        }
    }
    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

fn redact_last_non_empty_path_segment(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    for seg in segs.iter_mut().rev() {
        if !seg.is_empty() {
            *seg = SECRET_MASK;
            return segs.join("/");
        }
    }
    path.to_string()
}

fn is_slack_token_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let is_xox = bytes.len() >= 6
        && bytes[..3].eq_ignore_ascii_case(b"xox")
        && bytes[3].is_ascii_alphabetic()
        && matches!(bytes[4], b'-' | b'.');
    let is_xapp = bytes.len() >= 6 && bytes[..5].eq_ignore_ascii_case(b"xapp-");
    is_xox || is_xapp
}

fn redact_all_non_empty_path_segments(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    let mut changed = false;
    for seg in &mut segs {
        if !seg.is_empty() {
            *seg = SECRET_MASK;
            changed = true;
        }
    }
    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

fn redact_slack_apprise_path(path: &str, host_is_bot_token: bool) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    let mut changed = false;
    for seg in &mut segs {
        if seg.is_empty() || seg.starts_with('#') || seg.starts_with('@') {
            continue;
        }
        if host_is_bot_token && !is_slack_token_segment(seg) {
            continue;
        }
        *seg = SECRET_MASK;
        changed = true;
    }
    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

fn redact_webhook_path(path: &str, host_lower: &str) -> String {
    if path.is_empty() || !path.contains('/') {
        return path.to_string();
    }
    let mut segs: Vec<std::borrow::Cow<'_, str>> =
        path.split('/').map(std::borrow::Cow::Borrowed).collect();
    let mut changed = false;

    // 1. Telegram Bot API (`.../bot<id>:<token>/...`, plus malformed/percent-encoded variants
    //    and any `bot<non-empty>` segment on `api.telegram.org`) and Slack OAuth/Bot tokens
    //    (`xox*-...`, `xapp-...`)
    let is_telegram_host = host_lower.trim_end_matches('.') == "api.telegram.org";
    for seg in &mut segs {
        if is_telegram_bot_segment(seg, is_telegram_host) {
            *seg = std::borrow::Cow::Owned(format!("bot{SECRET_MASK}"));
            changed = true;
        } else if is_slack_token_segment(seg) {
            *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
            changed = true;
        }
    }

    // 2. Discord webhooks: `/api/webhooks/<id>/<token>` or `/api/v<N>/webhooks/<id>/<token>`
    let len = segs.len();
    for idx in 0..len {
        if segs[idx].eq_ignore_ascii_case("api") {
            if idx + 3 < len
                && segs[idx + 1].eq_ignore_ascii_case("webhooks")
                && !segs[idx + 2].is_empty()
                && !segs[idx + 3].is_empty()
            {
                segs[idx + 3] = std::borrow::Cow::Borrowed(SECRET_MASK);
                changed = true;
            } else if idx + 4 < len
                && is_discord_api_version(&segs[idx + 1])
                && segs[idx + 2].eq_ignore_ascii_case("webhooks")
                && !segs[idx + 3].is_empty()
                && !segs[idx + 4].is_empty()
            {
                segs[idx + 4] = std::borrow::Cow::Borrowed(SECRET_MASK);
                changed = true;
            }
        }
    }

    // Mattermost incoming webhooks can live under a reverse proxy prefix.
    for idx in 1..len {
        if segs[idx - 1].eq_ignore_ascii_case("hooks") && !segs[idx].is_empty() {
            segs[idx] = std::borrow::Cow::Borrowed(SECRET_MASK);
            changed = true;
        }
    }

    // 3. Slack HTTPS webhooks:
    //    - `/services/<T...>/<B...>/<TOKEN>[/...]` -> preserve `<T...>/<B...>`, mask `<TOKEN>`
    //    - `/services/xox*[/...]` -> mask the `xox*` token and any subsequent segments
    //    - `/triggers/<...>` and `/workflows/<...>` -> mask secret path segments
    let is_slack_host = host_lower.contains("slack");
    for idx in 0..len {
        if segs[idx].eq_ignore_ascii_case("services") {
            if idx + 1 < len && segs[idx + 1] == SECRET_MASK {
                for seg in &mut segs[idx + 2..] {
                    if !seg.is_empty() {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            } else if idx + 3 < len
                && !segs[idx + 1].is_empty()
                && !segs[idx + 2].is_empty()
                && !segs[idx + 3].is_empty()
            {
                let looks_like_slack = (is_slack_id_segment(&segs[idx + 1], b"TE")
                    && is_slack_id_segment(&segs[idx + 2], b"B"))
                    || is_slack_host;
                if looks_like_slack {
                    for seg in &mut segs[idx + 3..] {
                        if !seg.is_empty() {
                            *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                            changed = true;
                        }
                    }
                }
            } else if is_slack_host {
                for seg in &mut segs[idx + 1..] {
                    if !seg.is_empty() && !is_slack_id_segment(seg, b"TEB") {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            }
        } else if segs[idx].eq_ignore_ascii_case("triggers")
            || segs[idx].eq_ignore_ascii_case("workflows")
        {
            if is_slack_host {
                for seg in &mut segs[idx + 1..] {
                    if !seg.is_empty() {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            } else if idx + 2 < len && is_slack_id_segment(&segs[idx + 1], b"TE") {
                for seg in &mut segs[idx + 2..] {
                    if !seg.is_empty() {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            }
        }
    }

    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

/// Mask userinfo credentials, webhook/bot path tokens, and sensitive query parameters in a URL
/// for safe API display and runtime logging.
pub fn redact_url_secrets(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let Some(scheme_pos) = raw.find("://") else {
        return SECRET_MASK.to_string();
    };
    let scheme_lower = raw[..scheme_pos].to_ascii_lowercase();
    let after_scheme = scheme_pos + 3;
    let mut out = String::with_capacity(raw.len());
    out.push_str(&raw[..after_scheme]);
    let rest = &raw[after_scheme..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    let (before_frag, frag) = if scheme_lower == "slack" {
        // In Apprise `slack://` URLs, `#channel` is a channel target in the path rather than a
        // URI fragment, and query parameters may follow `#channel`.
        (tail, "")
    } else {
        match tail.find('#') {
            Some(f) => (&tail[..f], &tail[f..]),
            None => (tail, ""),
        }
    };
    let (path, query) = match before_frag.find('?') {
        Some(q) => (&before_frag[..q], Some(&before_frag[q + 1..])),
        None => (before_frag, None),
    };

    match scheme_lower.as_str() {
        // String-level authority scrubbing avoids `url::Url::parse` failures on `tgram://`
        // bot tokens containing `:` (which otherwise fail with `InvalidPort`).
        "tgram" | "pbul" => {
            if !authority.is_empty() {
                out.push_str(SECRET_MASK);
            }
            out.push_str(path);
        }
        "pover" => {
            if authority.contains('@') {
                out.push_str(SECRET_MASK);
                out.push('@');
                out.push_str(SECRET_MASK);
            } else if !authority.is_empty() {
                out.push_str(SECRET_MASK);
            }
            out.push_str(path);
        }
        "discord" => {
            push_redacted_authority(&mut out, authority);
            out.push_str(&redact_nth_non_empty_path_segment(path, 0));
        }
        "slack" => {
            let authority_host = if let Some((user, host)) = authority.rsplit_once('@') {
                if !user.is_empty() {
                    out.push_str(SECRET_MASK);
                }
                out.push('@');
                if !host.is_empty() {
                    out.push_str(SECRET_MASK);
                }
                host
            } else {
                if !authority.is_empty() {
                    out.push_str(SECRET_MASK);
                }
                authority
            };
            let host_is_bot_token = is_slack_token_segment(authority_host);
            out.push_str(&redact_slack_apprise_path(path, host_is_bot_token));
        }
        "gotify" | "gotifys" | "mmost" | "mmosts" => {
            push_redacted_authority(&mut out, authority);
            out.push_str(&redact_last_non_empty_path_segment(path));
        }
        "ntfy" | "ntfys" => {
            // Topic names can be access secrets, including the bare cloud shorthand.
            if path.trim_matches('/').is_empty() {
                out.push_str(SECRET_MASK);
            } else {
                push_redacted_authority(&mut out, authority);
                out.push_str(&redact_all_non_empty_path_segments(path));
            }
        }
        "bark" | "barks" => {
            push_redacted_authority(&mut out, authority);
            out.push_str(&redact_all_non_empty_path_segments(path));
        }
        _ => {
            push_redacted_authority(&mut out, authority);
            let host_port = authority
                .rfind('@')
                .map(|at| &authority[at + 1..])
                .unwrap_or(authority);
            let host_lower = host_port
                .split(':')
                .next()
                .unwrap_or(host_port)
                .to_ascii_lowercase();
            out.push_str(&redact_webhook_path(path, &host_lower));
        }
    }

    if let Some(query_str) = query {
        out.push('?');
        for (idx, pair) in query_str.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, v)) = pair.split_once('=') {
                if !v.is_empty() && secrets::is_sensitive_or_signed_query_key(k) {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(SECRET_MASK);
                } else {
                    out.push_str(pair);
                }
            } else {
                out.push_str(pair);
            }
        }
    }
    out.push_str(frag);
    out
}

/// Redact credentials, webhook/bot path tokens, and sensitive query parameters from every URL
/// embedded anywhere in `text`, including URLs wrapped in parentheses, quotes, or trailing
/// punctuation (e.g. HTTP client errors and Apprise schemes).
pub fn redact_urls_in_text(text: &str) -> String {
    if !text.contains("://") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix = &rest[..scheme_pos];
        let scheme_start = prefix
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        out.push_str(&prefix[..scheme_start]);
        let url_and_after = &rest[scheme_start..];
        let mut url_end = url_and_after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')'))
            .unwrap_or(url_and_after.len());
        while url_end > 0
            && matches!(
                url_and_after.as_bytes()[url_end - 1],
                b'.' | b',' | b';' | b':' | b']' | b'\\'
            )
        {
            url_end -= 1;
        }
        let raw_url = &url_and_after[..url_end];
        out.push_str(&redact_url_secrets(raw_url));
        rest = &url_and_after[url_end..];
    }
    out.push_str(rest);
    out
}

/// Notification event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyEvent {
    Startup,
    Shutdown,
    PauseResume,
    NzbAdded,
    PostProcessStart,
    Complete,
    Failed,
    QueueDone,
    LoginFailed,
    Warning,
    Error,
    DiskFull,
    QuotaReached,
    Other,
}

impl NotifyEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Shutdown => "shutdown",
            Self::PauseResume => "pause_resume",
            Self::NzbAdded => "download",
            Self::PostProcessStart => "pp",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::QueueDone => "queue_done",
            Self::LoginFailed => "new_login",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::DiskFull => "disk_full",
            Self::QuotaReached => "quota",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    #[default]
    Plain,
    StartTls,
    ImplicitTls,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NotificationChannelKind {
    Smtp {
        host: String,
        port: u16,
        username: String,
        password: String,
        from: String,
        to: Vec<String>,
        template: Option<String>,
        #[serde(default)]
        tls_mode: SmtpTlsMode,
        #[serde(default)]
        custom_ca_pem: Option<String>,
    },
    Webhook {
        url: String,
        #[serde(default)]
        headers: HashMap<String, String>,
    },
    Apprise {
        urls: Vec<String>,
    },
    Script {
        script_name: String,
    },
    Desktop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationChannel {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub kind: NotificationChannelKind,
    /// Events enabled on this channel; empty means all events.
    #[serde(default)]
    pub events: Vec<NotifyEvent>,
    /// Category filter for job events; empty or containing "*" means all categories.
    #[serde(default)]
    pub categories: Vec<String>,
}

/// Schedule action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ScheduleAction {
    PauseDownload,
    ResumeDownload,
    PausePostProc,
    ResumePostProc,
    SpeedLimit {
        bps: u64,
    },
    EnableServer {
        server: String,
    },
    DisableServer {
        server: String,
    },
    PauseCategory {
        category: String,
    },
    ResumeCategory {
        category: String,
    },
    SetPriority {
        category: String,
        priority: Priority,
    },
    ScanWatchDir,
    ReadRss,
    Backup,
    PurgeHistory,
    ResetQuota,
    Process {
        program: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleItem {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Days of week (1=Mon..7=Sun), empty = every day.
    #[serde(default)]
    pub days: Vec<u8>,
    pub hour: u8,
    pub minute: u8,
    #[serde(default)]
    pub priority: i32,
    pub action: ScheduleAction,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPeriod {
    #[default]
    None,
    Day,
    Week,
    Month,
    Manual,
}

impl QuotaPeriod {
    /// Calendar day (Monday=1) and reset offset. Blank keeps the original boundary.
    pub fn reset_at(self, input: &str) -> Option<(u8, i64)> {
        let mut parts = input.split_whitespace();
        let first = parts.next().unwrap_or("1");
        let (day, time) = if first.contains(':') {
            (1, first)
        } else {
            (first.parse().ok()?, parts.next().unwrap_or("00:00"))
        };
        let (h, m) = time.split_once(':')?;
        let (h, m) = (h.parse::<u8>().ok()?, m.parse::<u8>().ok()?);
        let max = if self == Self::Week { 7 } else { 31 };
        (parts.next().is_none() && (1..=max).contains(&day) && h < 24 && m < 60)
            .then_some((day, i64::from(h) * 3600 + i64::from(m) * 60))
    }
}

/// Output format for runtime logs written to stderr and rotating log files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" | "compact" => Some(Self::Text),
            "json" | "jsonl" | "ndjson" => Some(Self::Json),
            _ => None,
        }
    }
}

/// Daemon post-processing lanes. Extraction still observes the per-path I/O cap.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PostprocStrategy {
    Serial,
    #[default]
    Balanced,
    Parallel,
}

impl PostprocStrategy {
    pub fn job_limit(self) -> usize {
        match self {
            Self::Serial => 1,
            Self::Balanced => 2,
            Self::Parallel => 3,
        }
    }
}

/// Storage I/O scheduling profile controlling write coalescing, active file concurrency,
/// and multi-archive parallel unpack limits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageIoProfile {
    #[default]
    Auto,
    Ssd,
    Hdd,
}

impl StorageIoProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ssd => "ssd",
            Self::Hdd => "hdd",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "ssd" | "nvme" | "flash" => Some(Self::Ssd),
            "hdd" | "rotational" | "raid" => Some(Self::Hdd),
            _ => None,
        }
    }
}

/// Persistent logging and log-rotation settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// SABnzbd-compatible verbosity level: `0` = WARN/ERROR, `1` = INFO, `2` = DEBUG, `3` = TRACE.
    pub log_level: u8,
    /// Write rotated logs to `<log_dir>/nzbrush.log` (enabled by default).
    pub log_to_file: bool,
    /// Optional custom log directory (defaults to `<admin_dir>/logs`).
    pub log_dir: Option<PathBuf>,
    /// Maximum size in bytes of the active `nzbrush.log` before rotation (default 5 MiB).
    pub max_log_size: u64,
    /// Maximum number of rotated backup files `nzbrush.log.1..N` to retain (default 5).
    pub log_backups: usize,
    /// Output format for stderr and file logs (`"text"` or `"json"`).
    pub log_format: LogFormat,
    /// Emit per-request HTTP API audit logs at `DEBUG` level.
    pub api_logging: bool,
}

impl LoggingConfig {
    pub const DEFAULT_LOG_LEVEL: u8 = 1;
    pub const DEFAULT_MAX_LOG_SIZE: u64 = 5 * 1024 * 1024; // 5 MiB
    pub const MIN_MAX_LOG_SIZE: u64 = 64 * 1024; // 64 KiB
    pub const MAX_MAX_LOG_SIZE: u64 = 512 * 1024 * 1024; // 512 MiB
    pub const DEFAULT_LOG_BACKUPS: usize = 5;
    pub const MAX_LOG_BACKUPS: usize = 50;

    pub fn clamped_log_level(&self) -> u8 {
        self.log_level.min(3)
    }

    pub fn clamped_max_log_size(&self) -> u64 {
        self.max_log_size
            .clamp(Self::MIN_MAX_LOG_SIZE, Self::MAX_MAX_LOG_SIZE)
    }

    pub fn clamped_log_backups(&self) -> usize {
        self.log_backups.min(Self::MAX_LOG_BACKUPS)
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            log_level: Self::DEFAULT_LOG_LEVEL,
            log_to_file: true,
            log_dir: None,
            max_log_size: Self::DEFAULT_MAX_LOG_SIZE,
            log_backups: Self::DEFAULT_LOG_BACKUPS,
            log_format: LogFormat::Text,
            api_logging: false,
        }
    }
}

mod retention;
use retention::deserialize_history_retention;
pub use retention::*;

/// Non-administrative clients authenticated with a high-entropy bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    Read,
    Submit,
    Operator,
    #[serde(untagged)]
    Custom(ClientPermissions),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientPermissions {
    pub queue: bool,
    pub history: bool,
    pub addfile: bool,
    pub addurl: bool,
    pub pause: bool,
    pub priority: bool,
    pub category: bool,
    pub reorder: bool,
}

impl ClientRole {
    pub fn permissions(self) -> ClientPermissions {
        if let Self::Custom(p) = self {
            return p;
        }
        let control = self == Self::Operator;
        ClientPermissions {
            queue: self != Self::Submit,
            history: self != Self::Submit,
            addfile: self != Self::Read,
            addurl: self != Self::Read,
            pause: control,
            priority: control,
            category: control,
            reorder: control,
        }
    }
}

/// Main NZBrush configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    // Directories
    pub download_dir: PathBuf,
    pub complete_dir: PathBuf,
    pub admin_dir: PathBuf,
    pub backup_dir: Option<PathBuf>,
    pub nzb_backup_dir: Option<PathBuf>,
    pub watch_dir: Option<PathBuf>,
    pub script_dir: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    /// Explicit root boundary directories for cleanup/write security checks.
    pub allowed_root_dirs: Vec<PathBuf>,

    // HTTP / API / Reverse proxy
    pub host: String,
    pub port: u16,
    pub url_base: String,
    pub api_key: String,
    /// Lowercase SHA-256 hex of a random token -> role. Never persist bearer tokens.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub scoped_api_keys: std::collections::BTreeMap<String, ClientRole>,
    pub nzb_key: String,
    /// Optional web login username for cookie-backed UI sessions (empty = API key auth only).
    pub web_username: String,
    /// Optional web login password (masked in API reads; empty disables web login).
    pub web_password: String,
    /// Global toggle enabling built-in indexer search.
    pub search_enabled: bool,
    /// Preferred UI language code (e.g. "en", "zh").
    pub language: String,
    /// Preferred UI color scheme ("auto", "dark", "light").
    pub ui_color_scheme: String,
    /// Design theme for browsers without a local preference.
    pub ui_theme: String,
    /// Default UI auto-refresh interval in seconds (0 = off).
    pub ui_refresh_secs: u64,
    /// History retention policy ("all", "keep:<N>", "days:<N>", "archive").
    #[serde(deserialize_with = "deserialize_history_retention")]
    pub history_retention: String,
    pub disable_archive: bool,
    pub config_lock: bool,
    pub inet_exposure: InetExposure,
    pub verify_xff_header: bool,
    pub frame_ancestors: Vec<String>,
    /// Client IPs/CIDRs considered local in addition to loopback. Empty uses private ranges.
    #[serde(default, deserialize_with = "deserialize_local_ranges")]
    pub local_ranges: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_host_whitelist")]
    pub host_whitelist: Vec<String>,
    /// Optional public DNS name for an explicit, direct dual-stack HTTPS check.
    #[serde(default)]
    pub selftest_host: String,
    /// Allow explicit, local administrator initiated IPv4/IPv6 bandwidth tests.
    #[serde(default)]
    pub ipv6_staging: bool,
    /// Optional public test file on the configured HTTPS host (empty means root).
    #[serde(default)]
    pub selftest_path: String,
    /// Send discovery announcements only on an explicitly bound private IPv4 address.
    pub enable_broadcast: bool,
    #[serde(deserialize_with = "deserialize_ssdp_interval")]
    pub ssdp_broadcast_interval: u32,
    /// Trusted reverse-proxy IPs/CIDRs for X-Forwarded-For.
    pub xff_trusted_hosts: Vec<String>,

    // Proxy
    pub proxy: ProxyConfig,

    // Logging
    pub logging: LoggingConfig,

    #[serde(default)]
    pub https: HttpsConfig,

    // Automatic scheduled backups
    #[serde(default)]
    pub auto_backup: AutoBackupConfig,

    // NNTP servers
    pub servers: Vec<ServerConfig>,

    // Download & performance settings
    pub tray_icon: bool,
    pub start_paused: bool,
    pub preserve_paused_state: bool,
    pub pause_on_post_processing: bool,
    pub queue_complete_pers: bool,
    pub auto_sort: String,
    pub rss_odd_titles: Vec<String>,
    pub rss_filenames: bool,
    pub max_url_retries: u8,
    pub size_limit: u64,
    pub replace_underscores: bool,
    pub enable_all_par: bool,
    pub keep_awake: bool,
    pub check_new_rel: bool,
    pub ipv6_hosting: bool,
    pub ipv6_servers: bool,
    pub outgoing_nntp_ip: String,
    pub nomedia_marker: String,
    pub permissions: String,
    pub fulldisk_autoresume: bool,
    pub wait_ext_drive: u32,
    pub wait_for_dfolder: bool,
    pub complete_free: u64,
    pub allow_incomplete_nzb: bool,
    pub new_nzb_on_failure: bool,
    pub articles_per_request: usize,
    pub adaptive_pipeline: bool,
    pub max_pipeline_depth: usize,
    pub adaptive_connections: bool,
    pub tail_hedging: bool,
    pub tail_hedge_delay_ms: u64,
    pub direct_unpack_threads: usize,
    pub max_concurrent_downloads: usize,
    pub max_concurrent_unpack: usize,
    /// Linux post-processing worker nice increment (0 inherits the service setting).
    pub nice: u8,
    /// Linux post-processing I/O scheduling: inherited, idle, or best-effort 0..7.
    pub ionice: String,
    pub download_timeline: bool,
    pub article_cache_limit_bytes: usize,
    pub max_inflight_articles: usize,
    pub max_open_file_handles: usize,
    pub direct_write: bool,
    pub hard_linking: bool,
    pub hard_linking_ignore_ext: Vec<String>,
    pub direct_decode: bool,
    pub storage_io_profile: StorageIoProfile,
    pub propagation_delay_mins: u64,
    pub fast_fail: bool,
    pub no_penalties: bool,
    pub auto_browser: bool,
    pub api_warnings: bool,
    pub helpful_warnings: bool,
    pub req_completion_rate: f64,
    pub pre_check: bool,
    pub fail_hopeless_jobs: bool,
    pub pause_on_missing_data: bool,
    pub watch_stable_secs: u64,
    pub article_retry_ms: u64,
    pub article_read_kib: u64,
    pub max_art_tries: u32,
    pub top_only: bool,
    pub bandwidth_limit_bps: u64,
    /// Configured maximum line speed in bytes/sec (100% reference for percentage `speedlimit`).
    pub bandwidth_max_bps: u64,
    /// Active percentage speed limit (1..=100) when set via percentage `speedlimit`.
    pub speedlimit_percent: Option<u8>,
    pub extension_options:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    /// Environment variable prefixes exported to pre-queue, post-processing, and notification scripts.
    pub script_env_prefixes: Vec<String>,
    pub quota_size_bytes: u64,
    pub quota_day: String,
    #[serde(deserialize_with = "deserialize_quota_timezone")]
    pub quota_timezone: String,
    pub quota_period: QuotaPeriod,
    pub quota_resume: bool,
    pub disconnect_on_empty_queue: bool,
    pub watch_dir_scan_secs: u64,
    pub rss_rate_mins: u64,
    /// Optional sub-minute RSS poll interval override in seconds (takes precedence over rss_rate_mins if set).
    pub rss_rate_secs: Option<u64>,
    pub schedule_poll_ms: u64,
    pub min_free_space_bytes: u64,

    // Post-processing settings
    pub default_pp: PostProcessLevel,
    #[serde(alias = "par2_quick_verify")]
    pub par2_streaming_verify: bool,
    /// When true, require full MD5 + CRC32 verification on every PAR2 slice instead of
    /// CRC32-first quick verification for intact expected-size files.
    pub par2_full_md5_verify: bool,
    pub par2_inplace: bool,
    pub par2_threads: usize,
    pub par2_file_threads: usize,
    pub sequential_postproc: bool,
    pub postproc_strategy: PostprocStrategy,
    pub pause_on_repair: bool,
    pub pause_on_unpack: bool,
    pub pause_on_script: bool,
    pub postproc_success_scripts: Vec<String>,
    pub postproc_failure_scripts: Vec<String>,
    pub par2_time_limit_secs: u32,
    pub par2_memory_mb: usize,
    /// File extensions (case-insensitive, with or without leading `.`) ignored during PAR2
    /// quick-check verification when every non-ignored file in the PAR2 set is intact
    /// (SABnzbd `quick_check_ext_ignore` parity; defaults to `["nfo", "sfv", "srr"]`).
    pub quick_check_ext_ignore: Vec<String>,
    pub only_process_verified: bool,
    pub sfv_check: bool,
    pub enable_par_cleanup: bool,
    pub process_unpacked_par2: bool,
    pub enable_unrar: bool,
    pub enable_7zip: bool,
    pub enable_tar: bool,
    pub enable_filejoin: bool,
    pub enable_tsjoin: bool,
    pub ext_rename_ignore: Vec<String>,
    pub max_foldername_length: usize,
    pub enable_season_sorting: bool,
    pub ignore_unrar_dates: bool,
    pub direct_unpack: bool,
    pub flat_unpack: bool,
    /// Prefer an atomic directory rename when publishing to a new job folder.
    pub folder_rename: bool,
    pub publish_conflict: PublishConflict,
    pub recursive_unpack: bool,
    /// When true, retain intact and partially-extracted files from corrupt or incomplete archives
    /// during post-processing (marking only damaged/truncated files with `.broken` and recording
    /// `Failed` history status with `storage` pointing to the retained output).
    ///
    /// Note: applies to post-processing PAR2/archive corruption (including unrepairable PAR2 with
    /// damaged archives and truncated/corrupt ZIP/RAR/7z/TAR). It does not override download-phase
    /// failures caused by missing Usenet articles when no PAR2 recovery set is present.
    pub keep_broken_archives: bool,
    pub pause_on_pwrar: EncryptedArchivePolicy,
    pub deobfuscate_final_filenames: bool,
    pub replace_spaces: bool,
    pub replace_dots: bool,
    pub replace_illegal: bool,
    pub cleanup_list: Vec<String>,
    pub extension_allowlist: bool,
    pub unwanted_extensions: Vec<String>,
    pub unwanted_extensions_mode: UnwantedExtAction,
    pub ignore_samples: u8,
    pub script_can_fail: bool,
    pub pre_script: Option<String>,
    pub end_queue_script: Option<String>,
    pub script_timeout_secs: u64,
    pub unrar_bin: Option<PathBuf>,
    pub sevenz_bin: Option<PathBuf>,
    /// Legacy TOML field retained for round trips. PAR2 repair always runs internally.
    pub par2_bin: Option<PathBuf>,

    // Categories, Sorting, Dedup, RSS, Indexers, Notifications, Schedules
    pub categories: Vec<CategoryConfig>,
    pub sorting: Vec<SortingRule>,
    pub dupes_propercheck: bool,
    pub warn_dupl_jobs: bool,
    pub backup_for_duplicates: bool,
    pub no_dupes: DupAction,
    pub no_series_dupes: DupAction,
    pub no_smart_dupes: DupAction,
    pub rss_feeds: Vec<RssFeedConfig>,
    pub indexers: Vec<IndexerConfig>,
    #[serde(default)]
    pub indexer_version_counter: u64,
    pub notifications: Vec<NotificationChannel>,
    /// Extra parameters passed to notification scripts via `<PREFIX>NOTIFICATION_PARAMETERS`.
    pub nscript_parameters: String,
    pub schedules: Vec<ScheduleItem>,
}

/// Default filename for the active rotating log file.
pub const LOG_FILE_NAME: &str = "nzbrush.log";
/// Default automatic RSS refresh interval in minutes.
pub const DEFAULT_RSS_RATE_MINS: u64 = 30;
/// Minimum recommended RSS refresh interval in minutes for new feeds.
pub const MIN_RECOMMENDED_RSS_RATE_MINS: u64 = 15;

impl Default for Config {
    fn default() -> Self {
        Self {
            download_dir: PathBuf::new(),
            complete_dir: PathBuf::new(),
            admin_dir: PathBuf::new(),
            backup_dir: None,
            nzb_backup_dir: None,
            watch_dir: None,
            script_dir: None,
            password_file: None,
            allowed_root_dirs: Vec::new(),
            host: "127.0.0.1".to_string(),
            port: 8080,
            url_base: String::new(),
            scoped_api_keys: Default::default(),
            api_key: "nzbrush-api-key".to_string(),
            nzb_key: "nzbrush-nzb-key".to_string(),
            web_username: String::new(),
            web_password: String::new(),
            search_enabled: true,
            language: "en".to_string(),
            ui_color_scheme: "auto".to_string(),
            ui_theme: "rush".to_string(),
            ui_refresh_secs: 2,
            disable_archive: true,
            history_retention: "all".to_string(),
            config_lock: false,
            inet_exposure: InetExposure::FullWeb,
            verify_xff_header: true,
            frame_ancestors: Vec::new(),
            local_ranges: Vec::new(),
            host_whitelist: Vec::new(),
            selftest_host: String::new(),
            ipv6_staging: false,
            selftest_path: String::new(),
            enable_broadcast: false,
            ssdp_broadcast_interval: 15,
            xff_trusted_hosts: Vec::new(),
            proxy: ProxyConfig::default(),
            logging: LoggingConfig::default(),
            https: HttpsConfig::default(),
            auto_backup: AutoBackupConfig::default(),
            servers: Vec::new(),
            tray_icon: false,
            start_paused: false,
            preserve_paused_state: false,
            pause_on_post_processing: false,
            queue_complete_pers: true,
            auto_sort: String::new(),
            rss_odd_titles: Vec::new(),
            rss_filenames: false,
            max_url_retries: 2,
            size_limit: 0,
            replace_underscores: false,
            enable_all_par: false,
            keep_awake: false,
            check_new_rel: false,
            ipv6_hosting: false,
            ipv6_servers: true,
            outgoing_nntp_ip: String::new(),
            nomedia_marker: String::new(),
            permissions: String::new(),
            fulldisk_autoresume: false,
            wait_ext_drive: 5,
            wait_for_dfolder: false,
            complete_free: 0,
            allow_incomplete_nzb: false,
            new_nzb_on_failure: false,
            articles_per_request: 2,
            adaptive_pipeline: true,
            max_pipeline_depth: 0,
            adaptive_connections: true,
            tail_hedging: true,
            tail_hedge_delay_ms: 2000,
            direct_unpack_threads: 0,
            max_concurrent_downloads: 1,
            max_concurrent_unpack: 0,
            nice: 0,
            ionice: String::new(),
            download_timeline: true,
            article_cache_limit_bytes: 64 * 1024 * 1024, // 64 MiB
            max_inflight_articles: 256,
            max_open_file_handles: 64,
            direct_write: true,
            hard_linking: false,
            hard_linking_ignore_ext: [".zip", ".7z", ".rar", "*.7z.###", "*.r##"]
                .into_iter()
                .map(String::from)
                .collect(),
            direct_decode: false,
            storage_io_profile: StorageIoProfile::Auto,
            propagation_delay_mins: 0,
            fast_fail: false,
            no_penalties: false,
            auto_browser: false,
            api_warnings: false,
            helpful_warnings: false,
            req_completion_rate: 0.0,
            pre_check: false,
            fail_hopeless_jobs: true,
            pause_on_missing_data: false,
            watch_stable_secs: 0,
            article_retry_ms: 50,
            article_read_kib: 0,
            max_art_tries: 3,
            top_only: false,
            bandwidth_limit_bps: 0,
            bandwidth_max_bps: 0,
            speedlimit_percent: None,
            extension_options: Default::default(),
            script_env_prefixes: vec!["NZBRUSH_".to_string()],
            quota_size_bytes: 0,
            quota_timezone: "UTC".into(),
            quota_day: String::new(),
            quota_period: QuotaPeriod::None,
            quota_resume: false,
            disconnect_on_empty_queue: true,
            watch_dir_scan_secs: 5,
            rss_rate_mins: DEFAULT_RSS_RATE_MINS,
            rss_rate_secs: None,
            schedule_poll_ms: 1000,
            min_free_space_bytes: 0,
            default_pp: PostProcessLevel::Delete,
            par2_streaming_verify: true,
            par2_full_md5_verify: false,
            par2_inplace: true,
            par2_threads: 0,
            par2_file_threads: 0,
            sequential_postproc: false,
            postproc_strategy: PostprocStrategy::default(),
            pause_on_repair: false,
            pause_on_unpack: false,
            pause_on_script: false,
            postproc_success_scripts: Vec::new(),
            postproc_failure_scripts: Vec::new(),
            par2_time_limit_secs: 0,
            par2_memory_mb: 256,
            quick_check_ext_ignore: vec!["nfo".into(), "sfv".into(), "srr".into()],
            only_process_verified: false,
            sfv_check: true,
            enable_par_cleanup: true,
            process_unpacked_par2: true,
            enable_unrar: true,
            enable_7zip: true,
            enable_tar: true,
            enable_filejoin: false,
            enable_tsjoin: false,
            ext_rename_ignore: Vec::new(),
            max_foldername_length: 245,
            enable_season_sorting: true,
            ignore_unrar_dates: true,
            direct_unpack: true,
            flat_unpack: false,
            folder_rename: true,
            publish_conflict: PublishConflict::Rename,
            recursive_unpack: true,
            keep_broken_archives: false,
            pause_on_pwrar: EncryptedArchivePolicy::Ignore,
            deobfuscate_final_filenames: true,
            replace_spaces: false,
            replace_dots: false,
            replace_illegal: true,
            cleanup_list: Vec::new(),
            extension_allowlist: false,
            unwanted_extensions: Vec::new(),
            unwanted_extensions_mode: UnwantedExtAction::Off,
            ignore_samples: 0,
            script_can_fail: false,
            pre_script: None,
            end_queue_script: None,
            script_timeout_secs: 300,
            unrar_bin: None,
            sevenz_bin: None,
            par2_bin: None,
            categories: Vec::new(),
            sorting: Vec::new(),
            dupes_propercheck: false,
            warn_dupl_jobs: false,
            backup_for_duplicates: false,
            no_dupes: DupAction::Off,
            no_series_dupes: DupAction::Off,
            no_smart_dupes: DupAction::Off,
            rss_feeds: Vec::new(),
            indexers: Vec::new(),
            indexer_version_counter: 0,
            notifications: Vec::new(),
            nscript_parameters: String::new(),
            schedules: Vec::new(),
        }
    }
}

/// Automatic upper ceiling when `ServerConfig::max_pipeline_depth == 0`.
pub const DEFAULT_AUTO_MAX_PIPELINE_DEPTH: usize = 12;
/// Hard safety cap for NNTP command pipeline depth (`1..=64`).
pub const HARD_MAX_PIPELINE_DEPTH: usize = 64;

pub fn pipeline_depth_bounds(raw_base: usize, configured_max: usize) -> (usize, usize) {
    if configured_max > 0 {
        let max_depth = configured_max.clamp(1, HARD_MAX_PIPELINE_DEPTH);
        let effective_base = raw_base.clamp(1, HARD_MAX_PIPELINE_DEPTH).min(max_depth);
        (effective_base, max_depth)
    } else {
        let effective_base = raw_base.clamp(1, HARD_MAX_PIPELINE_DEPTH);
        let max_depth =
            effective_base.clamp(DEFAULT_AUTO_MAX_PIPELINE_DEPTH, HARD_MAX_PIPELINE_DEPTH);
        (effective_base, max_depth)
    }
}

/// Store hostnames only; a feed URL may contain an access token.
pub fn rss_filename_hosts(input: &str) -> Option<Vec<String>> {
    input
        .split(',')
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.contains(['/', '\\', '@', '?', '#']) {
                return None;
            }
            url::Host::parse(s)
                .ok()
                .map(|h| h.to_string().to_ascii_lowercase())
        })
        .collect()
}

pub fn valid_media_marker(name: &str) -> bool {
    !name.starts_with("._nzbrush_")
        && !name.ends_with('.')
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
        && name.len() <= 255
}

pub fn parse_completion_rate(raw: &str) -> Option<f64> {
    raw.trim()
        .parse::<f64>()
        .ok()
        .filter(|v| *v == 0. || (100.0..=200.0).contains(v))
}

pub fn valid_auto_sort(mode: &str) -> bool {
    matches!(
        mode,
        "" | "remaining asc"
            | "remaining_bytes asc"
            | "avg_age desc"
            | "avg_age asc"
            | "name asc"
            | "name desc"
            | "size asc"
            | "size desc"
    )
}

/// Optional Unix mode for completed downloads. Do not accept special bits.
pub fn parse_publish_permissions(raw: &str) -> Option<u32> {
    let raw = raw.trim();
    let digits = if raw.len() == 4 {
        raw.strip_prefix('0')?
    } else {
        raw
    };
    if digits.len() != 3 || !digits.bytes().all(|n| matches!(n, b'0'..=b'7')) {
        return None;
    }
    u32::from_str_radix(digits, 8).ok()
}

pub fn valid_ionice(value: &str) -> bool {
    matches!(value.as_bytes(), b"" | b"idle" | [b'0'..=b'7'])
}

impl Config {
    pub fn effective_postproc_strategy(&self) -> PostprocStrategy {
        if self.sequential_postproc {
            PostprocStrategy::Serial
        } else {
            self.postproc_strategy
        }
    }

    pub fn set_postproc_strategy(&mut self, strategy: PostprocStrategy) {
        self.sequential_postproc = strategy == PostprocStrategy::Serial;
        self.postproc_strategy = strategy;
    }

    pub const MAX_DOWNLOAD_JOBS: usize = 4;

    pub fn download_job_limit(&self) -> usize {
        self.max_concurrent_downloads
            .clamp(1, Self::MAX_DOWNLOAD_JOBS)
    }

    /// Apply global socket defaults only to NNTP connections, never HTTP fetches.
    pub fn nntp_network(&self) -> ProxyConfig {
        ProxyConfig {
            article_read_kib: self.article_read_kib.min(1024) as usize,
            nntp_ipv4_only: !self.ipv6_servers,
            outgoing_nntp_ip: self.outgoing_nntp_ip.trim().to_owned(),
            // HTTPS trust anchors do not affect NNTP sockets or CONNECT tunnels.
            https_ca_pem: String::new(),
            named_proxies: self.proxy.named_proxies.clone(),
            socks5_url: self.proxy.socks5_url.clone(),
            http_proxy: self.proxy.http_proxy.clone(),
            https_proxy: self.proxy.https_proxy.clone(),
            no_proxy: self.proxy.no_proxy.clone(),
            nntp_over_http_connect: self.proxy.nntp_over_http_connect,
        }
    }

    /// Resolve a runtime copy only. Never persist inherited settings as overrides.
    pub fn runtime_server(&self, mut server: ServerConfig) -> ServerConfig {
        let legacy_fixed = !server.adaptive_pipeline && server.adaptive_pipeline_override.is_none();
        server.adaptive_pipeline = server
            .adaptive_pipeline_override
            .unwrap_or(server.adaptive_pipeline && self.adaptive_pipeline);
        server.adaptive_connections = Some(
            server
                .adaptive_connections
                .unwrap_or(!legacy_fixed && self.adaptive_connections),
        );
        if server.max_pipeline_depth == 0 {
            server.max_pipeline_depth = self.max_pipeline_depth;
        }
        server
    }

    /// Limit parallel file scans without changing the repair arithmetic pool.
    pub fn par2_scan_threads(&self) -> usize {
        if self.par2_file_threads == 0 {
            self.par2_threads
        } else {
            self.par2_file_threads.min(64)
        }
    }

    /// Character limit in addition to the filesystem-safe UTF-8 byte caps.
    pub fn folder_component<'a>(&self, component: &'a str) -> &'a str {
        let Some((at, _)) = component
            .char_indices()
            .nth(self.max_foldername_length.clamp(1, 245))
        else {
            return component;
        };
        let shortened = component[..at].trim_end_matches([' ', '.']);
        if shortened.is_empty() {
            "_"
        } else {
            shortened
        }
    }

    pub fn unpack_limit(&self, hdd: bool) -> usize {
        match self.max_concurrent_unpack {
            0 if hdd => 1,
            0 => 2,
            n => n.min(4),
        }
    }

    pub fn download_quota_limit(&self) -> u64 {
        if self.quota_period == QuotaPeriod::None {
            0
        } else {
            self.quota_size_bytes
        }
    }

    pub fn with_base_dir(base: impl AsRef<Path>) -> Self {
        let base = base.as_ref();
        Self {
            download_dir: base.join("incomplete"),
            complete_dir: base.join("complete"),
            admin_dir: base.join("admin"),
            nzb_backup_dir: Some(base.join("nzb_backup")),
            watch_dir: Some(base.join("watch")),
            script_dir: Some(base.join("scripts")),
            allowed_root_dirs: vec![base.to_path_buf()],
            categories: vec![CategoryConfig::default()],
            ..Self::default()
        }
    }

    /// Allocate the next monotonic indexer credential version (never reused even across deletes).
    pub fn next_indexer_credential_version(&mut self) -> u64 {
        indexer_policy::next_credential_version(&self.indexers, &mut self.indexer_version_counter)
    }

    pub fn load_toml(path: &Path) -> crate::error::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let mut cfg = Self::parse_toml(&content)?;
        cfg.validate_required_settings()?;
        normalize_loaded_indexers(&mut cfg);
        Ok(cfg)
    }

    fn parse_toml(content: &str) -> crate::error::Result<Self> {
        toml::from_str(content).map_err(|e| {
            // TOML's Display repeats source lines, including accidentally pasted key material.
            if content.contains("PRIVATE KEY")
                || content.contains("https_ca_pem") && e.message().contains("HTTPS CA")
            {
                crate::error::NzbError::Config(
                    "Invalid HTTPS CA configuration; provide public CA certificates only".into(),
                )
            } else {
                crate::error::NzbError::Config(e.to_string())
            }
        })
    }

    fn validate_required_settings(&self) -> crate::error::Result<()> {
        for (name, dir) in [
            ("download_dir", &self.download_dir),
            ("complete_dir", &self.complete_dir),
            ("admin_dir", &self.admin_dir),
        ] {
            if dir.as_os_str().is_empty() {
                return Err(crate::error::NzbError::Config(format!(
                    "missing field `{name}`"
                )));
            }
        }
        if self.nice > 19 || !valid_ionice(&self.ionice) {
            return Err(crate::error::NzbError::Config(
                "Invalid post-processing nice or ionice setting".into(),
            ));
        }
        Ok(())
    }

    pub fn save_toml(&self, path: &Path) -> crate::error::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = toml::to_string_pretty(self)
            .map_err(|e| crate::error::NzbError::Config(e.to_string()))?;
        let base_name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "nzbrush.toml".to_string());
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".{base_name}.tmp.{}.{unique}", std::process::id());
        let tmp_path = path.with_file_name(tmp_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let write_res = (|| -> std::io::Result<()> {
            let mut file = opts.open(&tmp_path)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    pub fn ensure_dirs(&self) -> crate::error::Result<()> {
        if self.wait_for_dfolder {
            std::fs::read_dir(&self.download_dir)?;
        } else {
            std::fs::create_dir_all(&self.download_dir)?;
        }
        std::fs::create_dir_all(&self.complete_dir)?;
        std::fs::create_dir_all(&self.admin_dir)?;
        if let Some(ref d) = self.nzb_backup_dir {
            std::fs::create_dir_all(d)?;
        }
        if let Some(ref d) = self.watch_dir {
            std::fs::create_dir_all(d)?;
        }
        if let Some(ref d) = self.script_dir {
            std::fs::create_dir_all(d)?;
        }
        if self.logging.log_to_file {
            // Best-effort: an unwritable custom log_dir must not abort daemon startup.
            let _ = std::fs::create_dir_all(self.effective_log_dir());
        }
        Ok(())
    }

    /// Resolve the active log directory (`logging.log_dir` if configured, otherwise `<admin_dir>/logs`).
    pub fn effective_log_dir(&self) -> PathBuf {
        match self.logging.log_dir.as_ref() {
            Some(dir) if !dir.as_os_str().is_empty() => {
                if dir.is_absolute() {
                    dir.clone()
                } else {
                    self.admin_dir.join(dir)
                }
            }
            _ => self.admin_dir.join("logs"),
        }
    }

    /// Resolve the active rotating log file path (`<effective_log_dir>/nzbrush.log`).
    pub fn log_file_path(&self) -> PathBuf {
        self.effective_log_dir().join(LOG_FILE_NAME)
    }

    /// Returns all effective allowed root directories for filesystem safety checks.
    pub fn effective_root_dirs(&self) -> Vec<PathBuf> {
        let mut roots = self.allowed_root_dirs.clone();
        roots.push(self.download_dir.clone());
        roots.push(self.complete_dir.clone());
        roots.push(self.admin_dir.clone());
        for cat in &self.categories {
            if !cat.dir.is_empty() {
                let cleaned = cat.dir.trim_end_matches('*');
                let p = PathBuf::from(cleaned);
                if p.is_absolute() {
                    roots.push(p);
                }
            }
        }
        roots
    }
}

fn default_nntp_port() -> u16 {
    119
}
fn default_connections() -> usize {
    4
}
fn default_timeout_secs() -> u64 {
    60
}
fn default_true() -> bool {
    true
}

/// Normalize all indexers on a loaded `Config` (IDs, versions, mask cleanup, legacy URL migration).
pub fn normalize_loaded_indexers(cfg: &mut Config) -> bool {
    indexer_policy::normalize_indexer_list(&mut cfg.indexers, &mut cfg.indexer_version_counter)
}

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DupeMode {
    #[default]
    Score,
    All,
    Force,
}
impl DupeMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "score" => Some(Self::Score),
            "all" => Some(Self::All),
            "force" => Some(Self::Force),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Score => "SCORE",
            Self::All => "ALL",
            Self::Force => "FORCE",
        }
    }
}
