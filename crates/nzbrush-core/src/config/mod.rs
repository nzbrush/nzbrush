pub mod indexer_policy;
pub mod secret_store;
mod secrets;

pub use indexer_policy::{
    IndexerConfig, DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS, MAX_INDEXER_API_LIMIT_WINDOW_HOURS,
    SECRET_MASK,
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

/// RSS filter rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssFilterRule {
    pub action: RssFilterAction,
    pub pattern: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub pp: Option<PostProcessLevel>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub priority: Option<Priority>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RssFilterAction {
    Accept,
    Reject,
    Requires,
    RequiresCat,
    MinSize,
    MaxSize,
    MaxAge,
    FromSeasonEpisode,
}

/// RSS feed definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssFeedConfig {
    pub name: String,
    pub uri: String,
    /// Optional additional URLs for the same RSS feed (multi-URL feed support).
    #[serde(default)]
    pub uris: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub pp: Option<PostProcessLevel>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub priority: Option<Priority>,
    #[serde(default)]
    pub filters: Vec<RssFilterRule>,
    /// True if this feed is an indexer cart feed (items are cleared after fetch).
    #[serde(default)]
    pub is_cart: bool,
    /// Allow downloading duplicate RSS items.
    #[serde(default)]
    pub allow_duplicates: bool,
}

impl RssFeedConfig {
    /// Return all non-empty deduplicated URLs configured on this feed.
    pub fn effective_uris(&self) -> Vec<String> {
        let mut out = Vec::new();
        let primary = self.uri.trim();
        if !primary.is_empty() {
            out.push(primary.to_string());
        }
        for u in &self.uris {
            let trimmed = u.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }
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
        "gotify" | "gotifys" => {
            push_redacted_authority(&mut out, authority);
            out.push_str(&redact_last_non_empty_path_segment(path));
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
}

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
    socks5_url: Option<String>,
    http_proxy: Option<String>,
    https_proxy: Option<String>,
    no_proxy: Vec<String>,
    nntp_over_http_connect: Option<RawNntpHttpConnectValue>,
}

/// Proxy settings.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProxyConfig {
    /// SOCKS5 URL e.g. `socks5://user:pass@127.0.0.1:1080` or `socks5h://...`.
    pub socks5_url: Option<String>,
    /// HTTP/HTTPS forward proxy URL (NZBrush extension).
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    /// Comma-separated host patterns bypassing proxy.
    pub no_proxy: Vec<String>,
    /// Controls NNTP over HTTP CONNECT when an HTTP/HTTPS proxy is configured (`Auto` by default).
    pub nntp_over_http_connect: NntpHttpConnectMode,
}

impl<'de> Deserialize<'de> for ProxyConfig {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = ProxyConfigWire::deserialize(deserializer)?;
        let norm = |opt: Option<String>| {
            opt.and_then(|s| (!s.trim().is_empty()).then(|| s.trim().to_string()))
        };
        let (socks5_url, http_proxy, https_proxy) = (
            norm(raw.socks5_url),
            norm(raw.http_proxy),
            norm(raw.https_proxy),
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
            socks5_url,
            http_proxy,
            https_proxy,
            no_proxy: raw.no_proxy,
            nntp_over_http_connect: mode,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRetention {
    All,
    Archive,
    Keep(std::num::NonZeroU32),
    Days(std::num::NonZeroU32),
}

impl std::fmt::Display for HistoryRetention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::All => f.write_str("all"),
            Self::Archive => f.write_str("archive"),
            Self::Keep(n) => write!(f, "keep:{n}"),
            Self::Days(n) => write!(f, "days:{n}"),
        }
    }
}

impl HistoryRetention {
    pub fn parse(raw: &str) -> Option<Self> {
        let value = raw.trim().to_ascii_lowercase();
        match value.as_str() {
            "" | "all" => Some(Self::All),
            "archive" => Some(Self::Archive),
            _ => {
                let (unit, amount) = value.split_once(':')?;
                if !amount.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let n = amount.parse().ok()?;
                match unit {
                    "keep" => Some(Self::Keep(n)),
                    "days" => Some(Self::Days(n)),
                    _ => None,
                }
            }
        }
    }
}

fn deserialize_history_retention<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<String, D::Error> {
    // Older releases accepted arbitrary strings. Never delete on an invalid legacy value.
    let raw = String::deserialize(d)?;
    Ok(HistoryRetention::parse(&raw)
        .unwrap_or(HistoryRetention::All)
        .to_string())
}

/// Default number of automatic backups retained per backup kind (config TOML and state DB).
pub const DEFAULT_AUTO_BACKUP_RETENTION: usize = 7;
/// Minimum valid retention count for automatic backups.
pub const MIN_AUTO_BACKUP_RETENTION: usize = 1;
/// Maximum valid retention count for automatic backups.
pub const MAX_AUTO_BACKUP_RETENTION: usize = 365;

/// Automatic scheduled backup interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoBackupInterval {
    #[default]
    Daily,
    Weekly,
}

impl AutoBackupInterval {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    pub const fn interval_secs(self) -> i64 {
        match self {
            Self::Daily => 86_400,
            Self::Weekly => 604_800,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "daily" => Some(Self::Daily),
            "weekly" => Some(Self::Weekly),
            _ => None,
        }
    }
}

/// Automatic scheduled backup and retention policy for redacted TOML config and SQLite state DB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoBackupConfig {
    pub enabled: bool,
    pub interval: AutoBackupInterval,
    pub retention_count: usize,
    pub include_config: bool,
    pub include_state_db: bool,
}

impl Default for AutoBackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: AutoBackupInterval::Daily,
            retention_count: DEFAULT_AUTO_BACKUP_RETENTION,
            include_config: true,
            include_state_db: true,
        }
    }
}

impl AutoBackupConfig {
    /// Retention count clamped to the valid range `1..=365`.
    pub fn effective_retention_count(&self) -> usize {
        self.retention_count
            .clamp(MIN_AUTO_BACKUP_RETENTION, MAX_AUTO_BACKUP_RETENTION)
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
    pub config_lock: bool,
    pub inet_exposure: InetExposure,
    /// Trusted reverse-proxy IPs/CIDRs for X-Forwarded-For.
    pub xff_trusted_hosts: Vec<String>,

    // Proxy
    pub proxy: ProxyConfig,

    // Logging
    pub logging: LoggingConfig,

    // Automatic scheduled backups
    #[serde(default)]
    pub auto_backup: AutoBackupConfig,

    // NNTP servers
    pub servers: Vec<ServerConfig>,

    // Download & performance settings
    pub allow_incomplete_nzb: bool,
    pub new_nzb_on_failure: bool,
    pub articles_per_request: usize,
    pub article_cache_limit_bytes: usize,
    pub max_inflight_articles: usize,
    pub max_open_file_handles: usize,
    pub direct_write: bool,
    pub storage_io_profile: StorageIoProfile,
    pub propagation_delay_mins: u64,
    pub pre_check: bool,
    pub fail_hopeless_jobs: bool,
    pub max_art_tries: u32,
    pub top_only: bool,
    pub bandwidth_limit_bps: u64,
    /// Configured maximum line speed in bytes/sec (100% reference for percentage `speedlimit`).
    pub bandwidth_max_bps: u64,
    /// Active percentage speed limit (1..=100) when set via percentage `speedlimit`.
    pub speedlimit_percent: Option<u8>,
    /// Environment variable prefixes exported to pre-queue, post-processing, and notification scripts.
    pub script_env_prefixes: Vec<String>,
    pub quota_size_bytes: u64,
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
    pub par2_streaming_verify: bool,
    /// When true, require full MD5 + CRC32 verification on every PAR2 slice instead of
    /// CRC32-first quick verification for intact expected-size files.
    pub par2_full_md5_verify: bool,
    pub par2_inplace: bool,
    pub par2_threads: usize,
    pub par2_memory_mb: usize,
    /// File extensions (case-insensitive, with or without leading `.`) ignored during PAR2
    /// quick-check verification when every non-ignored file in the PAR2 set is intact
    /// (SABnzbd `quick_check_ext_ignore` parity; defaults to `["nfo", "sfv", "srr"]`).
    pub quick_check_ext_ignore: Vec<String>,
    pub only_process_verified: bool,
    pub sfv_check: bool,
    pub direct_unpack: bool,
    pub flat_unpack: bool,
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
            nzb_backup_dir: None,
            watch_dir: None,
            script_dir: None,
            password_file: None,
            allowed_root_dirs: Vec::new(),
            host: "127.0.0.1".to_string(),
            port: 8080,
            url_base: String::new(),
            api_key: "nzbrush-api-key".to_string(),
            nzb_key: "nzbrush-nzb-key".to_string(),
            web_username: String::new(),
            web_password: String::new(),
            search_enabled: true,
            language: "en".to_string(),
            ui_color_scheme: "auto".to_string(),
            ui_theme: "rush".to_string(),
            ui_refresh_secs: 2,
            history_retention: "all".to_string(),
            config_lock: false,
            inet_exposure: InetExposure::FullWeb,
            xff_trusted_hosts: Vec::new(),
            proxy: ProxyConfig::default(),
            logging: LoggingConfig::default(),
            auto_backup: AutoBackupConfig::default(),
            servers: Vec::new(),
            allow_incomplete_nzb: false,
            new_nzb_on_failure: false,
            articles_per_request: 2,
            article_cache_limit_bytes: 64 * 1024 * 1024, // 64 MiB
            max_inflight_articles: 256,
            max_open_file_handles: 64,
            direct_write: true,
            storage_io_profile: StorageIoProfile::Auto,
            propagation_delay_mins: 0,
            pre_check: false,
            fail_hopeless_jobs: true,
            max_art_tries: 3,
            top_only: false,
            bandwidth_limit_bps: 0,
            bandwidth_max_bps: 0,
            speedlimit_percent: None,
            script_env_prefixes: vec!["NZBRUSH_".to_string()],
            quota_size_bytes: 0,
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
            par2_memory_mb: 256,
            quick_check_ext_ignore: vec!["nfo".into(), "sfv".into(), "srr".into()],
            only_process_verified: false,
            sfv_check: true,
            direct_unpack: true,
            flat_unpack: false,
            recursive_unpack: true,
            keep_broken_archives: false,
            pause_on_pwrar: EncryptedArchivePolicy::Ignore,
            deobfuscate_final_filenames: true,
            replace_spaces: false,
            replace_dots: false,
            replace_illegal: true,
            cleanup_list: Vec::new(),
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

impl Config {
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
        let mut cfg: Self =
            toml::from_str(&content).map_err(|e| crate::error::NzbError::Config(e.to_string()))?;
        for (name, dir) in [
            ("download_dir", &cfg.download_dir),
            ("complete_dir", &cfg.complete_dir),
            ("admin_dir", &cfg.admin_dir),
        ] {
            if dir.as_os_str().is_empty() {
                return Err(crate::error::NzbError::Config(format!(
                    "missing field `{name}`"
                )));
            }
        }
        normalize_loaded_indexers(&mut cfg);
        Ok(cfg)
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
        std::fs::create_dir_all(&self.download_dir)?;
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
mod tests {
    use super::*;

    #[test]
    fn redact_url_secrets_redacts_exact_api_query_param() {
        assert_eq!(
            redact_url_secrets("https://api.example.org/nzb/?id=123&user=alice&api=SecretVal99"),
            format!("https://api.example.org/nzb/?id=123&user=alice&api={SECRET_MASK}")
        );
        // Case-insensitive exact match preserves original parameter casing.
        assert_eq!(
            redact_url_secrets("https://api.example.org/nzb/?id=123&API=SecretVal99&Api=OtherVal"),
            format!("https://api.example.org/nzb/?id=123&API={SECRET_MASK}&Api={SECRET_MASK}")
        );
        // Empty `api=` value stays unchanged.
        assert_eq!(
            redact_url_secrets("https://api.example.org/nzb/?id=123&api="),
            "https://api.example.org/nzb/?id=123&api="
        );
        // Substring matches containing "api" (not exact key "api") must NOT be falsely redacted.
        assert_eq!(
            redact_url_secrets(
                "https://api.example.org/nzb/?capital=foo&rapid=bar&api=SecretVal99#frag"
            ),
            format!("https://api.example.org/nzb/?capital=foo&rapid=bar&api={SECRET_MASK}#frag")
        );
        assert_eq!(
            redact_url_secrets("https://api.example.org/nzb/?capital=foo&rapid=bar"),
            "https://api.example.org/nzb/?capital=foo&rapid=bar"
        );
    }

    #[test]
    fn redact_urls_in_text_redacts_api_query_param_in_error_text() {
        let err = "URL fetch failed for (https://api.example.org/nzb/?id=123&user=alice&api=SecretVal99&capital=foo&rapid=bar): HTTP 500";
        let scrubbed = redact_urls_in_text(err);
        assert!(!scrubbed.contains("SecretVal99"), "{scrubbed}");
        assert_eq!(
            scrubbed,
            format!(
                "URL fetch failed for (https://api.example.org/nzb/?id=123&user=alice&api={SECRET_MASK}&capital=foo&rapid=bar): HTTP 500"
            )
        );
        assert_eq!(crate::logging::redact_log_message(err), scrubbed);
    }

    #[test]
    fn proxy_config_tri_state_defaults_legacy_migration_and_resolution() {
        assert_eq!(
            ProxyConfig::default().nntp_over_http_connect,
            NntpHttpConnectMode::Auto
        );

        // 1. Minimal TOML omitting `nntp_over_http_connect` defaults to Auto and uses http_proxy.
        let parsed: Config = toml::from_str(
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
        let https_only: Config = toml::from_str(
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
        let legacy_init: Config = toml::from_str(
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
        let legacy_disabled: Config = toml::from_str(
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
        let explicit_disabled: Config = toml::from_str(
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
        let blank_socks: Config = toml::from_str(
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

    #[test]
    fn auto_backup_config_defaults_and_backward_compat() {
        // Legacy TOML without [auto_backup] loads cleanly with defaults.
        let legacy: Config = toml::from_str(
            r#"
            download_dir = "/tmp/dl"
            complete_dir = "/tmp/done"
            admin_dir = "/tmp/admin"
            "#,
        )
        .unwrap();
        assert_eq!(legacy.auto_backup, AutoBackupConfig::default());
        assert!(!legacy.auto_backup.enabled);
        assert_eq!(legacy.auto_backup.interval, AutoBackupInterval::Daily);
        assert_eq!(legacy.auto_backup.retention_count, 7);
        assert!(legacy.auto_backup.include_config);
        assert!(legacy.auto_backup.include_state_db);

        // Partial [auto_backup] fills missing fields from defaults.
        let partial: Config = toml::from_str(
            r#"
            [auto_backup]
            enabled = true
            interval = "weekly"
            "#,
        )
        .unwrap();
        assert!(partial.auto_backup.enabled);
        assert_eq!(partial.auto_backup.interval, AutoBackupInterval::Weekly);
        assert_eq!(partial.auto_backup.retention_count, 7);
        assert!(partial.auto_backup.include_config);
        assert!(partial.auto_backup.include_state_db);

        // Effective retention clamps out-of-range handwritten TOML values.
        let low = AutoBackupConfig {
            retention_count: 0,
            ..Default::default()
        };
        assert_eq!(low.effective_retention_count(), 1);
        let high = AutoBackupConfig {
            retention_count: 9999,
            ..Default::default()
        };
        assert_eq!(high.effective_retention_count(), 365);

        // Parse & round-trip interval.
        assert_eq!(
            AutoBackupInterval::parse("DAILY"),
            Some(AutoBackupInterval::Daily)
        );
        assert_eq!(
            AutoBackupInterval::parse(" weekly "),
            Some(AutoBackupInterval::Weekly)
        );
        assert_eq!(AutoBackupInterval::parse("hourly"), None);
        assert_eq!(AutoBackupInterval::Daily.interval_secs(), 86_400);
        assert_eq!(AutoBackupInterval::Weekly.interval_secs(), 604_800);
    }
}
