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
            port: 119,
            username: String::new(),
            password: String::new(),
            connections: 4,
            timeout_secs: 60,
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

/// Built-in indexer configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexerConfig {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub categories: Vec<String>,
}

/// Mask placeholder returned by API endpoints instead of plaintext secrets.
pub const SECRET_MASK: &str = "**********";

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
                let kl = k.to_ascii_lowercase();
                if !v.is_empty()
                    && (kl.contains("token")
                        || kl.contains("key")
                        || kl.contains("secret")
                        || kl.contains("pass")
                        || kl.contains("auth")
                        || kl == "api")
                {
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

/// Proxy settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// SOCKS5 URL e.g. `socks5://user:pass@127.0.0.1:1080` or `socks5h://...`.
    #[serde(default)]
    pub socks5_url: Option<String>,
    /// HTTP/HTTPS forward proxy URL (NZBrush extension).
    #[serde(default)]
    pub http_proxy: Option<String>,
    #[serde(default)]
    pub https_proxy: Option<String>,
    /// Comma-separated host patterns bypassing proxy.
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Whether NNTP connections use HTTP CONNECT when http_proxy is configured.
    #[serde(default)]
    pub nntp_over_http_connect: bool,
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
pub struct LoggingConfig {
    /// SABnzbd-compatible verbosity level: `0` = WARN/ERROR, `1` = INFO, `2` = DEBUG, `3` = TRACE.
    #[serde(default = "default_log_level")]
    pub log_level: u8,
    /// Write rotated logs to `<log_dir>/nzbrush.log` (enabled by default).
    #[serde(default = "default_true")]
    pub log_to_file: bool,
    /// Optional custom log directory (defaults to `<admin_dir>/logs`).
    #[serde(default)]
    pub log_dir: Option<PathBuf>,
    /// Maximum size in bytes of the active `nzbrush.log` before rotation (default 5 MiB).
    #[serde(default = "default_max_log_size")]
    pub max_log_size: u64,
    /// Maximum number of rotated backup files `nzbrush.log.1..N` to retain (default 5).
    #[serde(default = "default_log_backups")]
    pub log_backups: usize,
    /// Output format for stderr and file logs (`"text"` or `"json"`).
    #[serde(default)]
    pub log_format: LogFormat,
    /// Emit per-request HTTP API audit logs at `DEBUG` level.
    #[serde(default)]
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

/// Main NZBrush configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    // Directories
    pub download_dir: PathBuf,
    pub complete_dir: PathBuf,
    pub admin_dir: PathBuf,
    #[serde(default)]
    pub nzb_backup_dir: Option<PathBuf>,
    #[serde(default)]
    pub watch_dir: Option<PathBuf>,
    #[serde(default)]
    pub script_dir: Option<PathBuf>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Explicit root boundary directories for cleanup/write security checks.
    #[serde(default)]
    pub allowed_root_dirs: Vec<PathBuf>,

    // HTTP / API / Reverse proxy
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub url_base: String,
    #[serde(default = "default_api_key")]
    pub api_key: String,
    #[serde(default = "default_nzb_key")]
    pub nzb_key: String,
    /// Optional web login username for cookie-backed UI sessions (empty = API key auth only).
    #[serde(default)]
    pub web_username: String,
    /// Optional web login password (masked in API reads; empty disables web login).
    #[serde(default)]
    pub web_password: String,
    /// Global toggle enabling built-in indexer search.
    #[serde(default = "default_true")]
    pub search_enabled: bool,
    /// Preferred UI language code (e.g. "en", "zh").
    #[serde(default = "default_language")]
    pub language: String,
    /// Preferred UI color scheme ("auto", "dark", "light").
    #[serde(default = "default_color_scheme")]
    pub ui_color_scheme: String,
    /// Default UI auto-refresh interval in seconds (0 = off).
    #[serde(default = "default_ui_refresh_secs")]
    pub ui_refresh_secs: u64,
    /// History retention policy ("all", "keep:<N>", "days:<N>", "archive").
    #[serde(default = "default_history_retention")]
    pub history_retention: String,
    #[serde(default)]
    pub config_lock: bool,
    #[serde(default)]
    pub inet_exposure: InetExposure,
    /// Trusted reverse-proxy IPs/CIDRs for X-Forwarded-For.
    #[serde(default)]
    pub xff_trusted_hosts: Vec<String>,

    // Proxy
    #[serde(default)]
    pub proxy: ProxyConfig,

    // Logging
    #[serde(default)]
    pub logging: LoggingConfig,

    // NNTP servers
    #[serde(default)]
    pub servers: Vec<ServerConfig>,

    // Download & performance settings
    #[serde(default)]
    pub allow_incomplete_nzb: bool,
    #[serde(default)]
    pub new_nzb_on_failure: bool,
    #[serde(default = "default_pipeline_depth")]
    pub articles_per_request: usize,
    #[serde(default = "default_article_cache")]
    pub article_cache_limit_bytes: usize,
    #[serde(default = "default_max_inflight")]
    pub max_inflight_articles: usize,
    #[serde(default = "default_max_open_handles")]
    pub max_open_file_handles: usize,
    #[serde(default = "default_true")]
    pub direct_write: bool,
    #[serde(default)]
    pub storage_io_profile: StorageIoProfile,
    #[serde(default)]
    pub propagation_delay_mins: u64,
    #[serde(default)]
    pub pre_check: bool,
    #[serde(default = "default_true")]
    pub fail_hopeless_jobs: bool,
    #[serde(default = "default_art_tries")]
    pub max_art_tries: u32,
    #[serde(default)]
    pub top_only: bool,
    #[serde(default)]
    pub bandwidth_limit_bps: u64,
    /// Configured maximum line speed in bytes/sec (100% reference for percentage `speedlimit`).
    #[serde(default)]
    pub bandwidth_max_bps: u64,
    /// Active percentage speed limit (1..=100) when set via percentage `speedlimit`.
    #[serde(default)]
    pub speedlimit_percent: Option<u8>,
    /// Environment variable prefixes exported to pre-queue, post-processing, and notification scripts.
    #[serde(default = "default_script_env_prefixes")]
    pub script_env_prefixes: Vec<String>,
    #[serde(default)]
    pub quota_size_bytes: u64,
    #[serde(default)]
    pub quota_period: QuotaPeriod,
    #[serde(default)]
    pub quota_resume: bool,
    #[serde(default = "default_true")]
    pub disconnect_on_empty_queue: bool,
    #[serde(default = "default_watch_interval")]
    pub watch_dir_scan_secs: u64,
    #[serde(default = "default_rss_interval")]
    pub rss_rate_mins: u64,
    /// Optional sub-minute RSS poll interval override in seconds (takes precedence over rss_rate_mins if set).
    #[serde(default)]
    pub rss_rate_secs: Option<u64>,
    #[serde(default = "default_schedule_poll_ms")]
    pub schedule_poll_ms: u64,
    #[serde(default)]
    pub min_free_space_bytes: u64,

    // Post-processing settings
    #[serde(default)]
    pub default_pp: PostProcessLevel,
    #[serde(default = "default_true")]
    pub par2_streaming_verify: bool,
    /// When true, require full MD5 + CRC32 verification on every PAR2 slice instead of
    /// CRC32-first quick verification for intact expected-size files.
    #[serde(default)]
    pub par2_full_md5_verify: bool,
    #[serde(default = "default_true")]
    pub par2_inplace: bool,
    #[serde(default = "default_par2_threads")]
    pub par2_threads: usize,
    #[serde(default = "default_par2_mem")]
    pub par2_memory_mb: usize,
    /// File extensions (case-insensitive, with or without leading `.`) ignored during PAR2
    /// quick-check verification when every non-ignored file in the PAR2 set is intact
    /// (SABnzbd `quick_check_ext_ignore` parity; defaults to `["nfo", "sfv", "srr"]`).
    #[serde(default = "default_quick_check_ext_ignore")]
    pub quick_check_ext_ignore: Vec<String>,
    #[serde(default)]
    pub only_process_verified: bool,
    #[serde(default = "default_true")]
    pub sfv_check: bool,
    #[serde(default = "default_true")]
    pub direct_unpack: bool,
    #[serde(default)]
    pub flat_unpack: bool,
    #[serde(default = "default_true")]
    pub recursive_unpack: bool,
    /// When true, retain intact and partially-extracted files from corrupt or incomplete archives
    /// during post-processing (marking only damaged/truncated files with `.broken` and recording
    /// `Failed` history status with `storage` pointing to the retained output).
    ///
    /// Note: applies to post-processing PAR2/archive corruption (including unrepairable PAR2 with
    /// damaged archives and truncated/corrupt ZIP/RAR/7z/TAR). It does not override download-phase
    /// failures caused by missing Usenet articles when no PAR2 recovery set is present.
    #[serde(default)]
    pub keep_broken_archives: bool,
    #[serde(default)]
    pub pause_on_pwrar: EncryptedArchivePolicy,
    #[serde(default = "default_true")]
    pub deobfuscate_final_filenames: bool,
    #[serde(default)]
    pub replace_spaces: bool,
    #[serde(default)]
    pub replace_dots: bool,
    #[serde(default = "default_true")]
    pub replace_illegal: bool,
    #[serde(default)]
    pub cleanup_list: Vec<String>,
    #[serde(default)]
    pub unwanted_extensions: Vec<String>,
    #[serde(default)]
    pub unwanted_extensions_mode: UnwantedExtAction,
    #[serde(default)]
    pub ignore_samples: u8,
    #[serde(default)]
    pub script_can_fail: bool,
    #[serde(default)]
    pub pre_script: Option<String>,
    #[serde(default)]
    pub end_queue_script: Option<String>,
    #[serde(default = "default_script_timeout")]
    pub script_timeout_secs: u64,
    #[serde(default)]
    pub unrar_bin: Option<PathBuf>,
    #[serde(default)]
    pub sevenz_bin: Option<PathBuf>,
    #[serde(default)]
    pub par2_bin: Option<PathBuf>,

    // Categories, Sorting, Dedup, RSS, Indexers, Notifications, Schedules
    #[serde(default)]
    pub categories: Vec<CategoryConfig>,
    #[serde(default)]
    pub sorting: Vec<SortingRule>,
    #[serde(default)]
    pub no_dupes: DupAction,
    #[serde(default)]
    pub no_series_dupes: DupAction,
    #[serde(default)]
    pub no_smart_dupes: DupAction,
    #[serde(default)]
    pub rss_feeds: Vec<RssFeedConfig>,
    #[serde(default)]
    pub indexers: Vec<IndexerConfig>,
    #[serde(default)]
    pub notifications: Vec<NotificationChannel>,
    /// Extra parameters passed to notification scripts via `<PREFIX>NOTIFICATION_PARAMETERS`.
    #[serde(default)]
    pub nscript_parameters: String,
    #[serde(default)]
    pub schedules: Vec<ScheduleItem>,
}

/// Default filename for the active rotating log file.
pub const LOG_FILE_NAME: &str = "nzbrush.log";

impl Config {
    pub fn with_base_dir(base: impl AsRef<Path>) -> Self {
        let base = base.as_ref();
        Self {
            download_dir: base.join("incomplete"),
            complete_dir: base.join("complete"),
            admin_dir: base.join("admin"),
            nzb_backup_dir: Some(base.join("nzb_backup")),
            watch_dir: Some(base.join("watch")),
            script_dir: Some(base.join("scripts")),
            password_file: None,
            allowed_root_dirs: vec![base.to_path_buf()],
            host: default_host(),
            port: default_port(),
            url_base: String::new(),
            api_key: default_api_key(),
            nzb_key: default_nzb_key(),
            web_username: String::new(),
            web_password: String::new(),
            search_enabled: true,
            language: default_language(),
            ui_color_scheme: default_color_scheme(),
            ui_refresh_secs: default_ui_refresh_secs(),
            history_retention: default_history_retention(),
            config_lock: false,
            inet_exposure: InetExposure::FullWeb,
            xff_trusted_hosts: Vec::new(),
            proxy: ProxyConfig::default(),
            logging: LoggingConfig::default(),
            servers: Vec::new(),
            allow_incomplete_nzb: false,
            new_nzb_on_failure: false,
            articles_per_request: default_pipeline_depth(),
            article_cache_limit_bytes: default_article_cache(),
            max_inflight_articles: default_max_inflight(),
            max_open_file_handles: default_max_open_handles(),
            direct_write: true,
            storage_io_profile: StorageIoProfile::Auto,
            propagation_delay_mins: 0,
            pre_check: false,
            fail_hopeless_jobs: true,
            max_art_tries: default_art_tries(),
            top_only: false,
            bandwidth_limit_bps: 0,
            bandwidth_max_bps: 0,
            speedlimit_percent: None,
            script_env_prefixes: default_script_env_prefixes(),
            quota_size_bytes: 0,
            quota_period: QuotaPeriod::None,
            quota_resume: false,
            disconnect_on_empty_queue: true,
            watch_dir_scan_secs: default_watch_interval(),
            rss_rate_mins: default_rss_interval(),
            rss_rate_secs: None,
            schedule_poll_ms: default_schedule_poll_ms(),
            min_free_space_bytes: 0,
            default_pp: PostProcessLevel::Delete,
            par2_streaming_verify: true,
            par2_full_md5_verify: false,
            par2_inplace: true,
            par2_threads: default_par2_threads(),
            par2_memory_mb: default_par2_mem(),
            quick_check_ext_ignore: default_quick_check_ext_ignore(),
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
            script_timeout_secs: default_script_timeout(),
            unrar_bin: None,
            sevenz_bin: None,
            par2_bin: None,
            categories: vec![CategoryConfig::default()],
            sorting: Vec::new(),
            no_dupes: DupAction::Off,
            no_series_dupes: DupAction::Off,
            no_smart_dupes: DupAction::Off,
            rss_feeds: Vec::new(),
            indexers: Vec::new(),
            notifications: Vec::new(),
            nscript_parameters: String::new(),
            schedules: Vec::new(),
        }
    }

    pub fn load_toml(path: &Path) -> crate::error::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        toml::from_str(&content).map_err(|e| crate::error::NzbError::Config(e.to_string()))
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
fn default_host() -> String {
    "127.0.0.1".to_string()
}
fn default_port() -> u16 {
    8080
}
fn default_api_key() -> String {
    "nzbrush-api-key".to_string()
}
fn default_nzb_key() -> String {
    "nzbrush-nzb-key".to_string()
}
fn default_pipeline_depth() -> usize {
    2
}
fn default_article_cache() -> usize {
    64 * 1024 * 1024 // 64 MiB
}
fn default_max_inflight() -> usize {
    256
}
fn default_max_open_handles() -> usize {
    64
}
fn default_art_tries() -> u32 {
    3
}
fn default_script_env_prefixes() -> Vec<String> {
    vec!["NZBRUSH_".to_string()]
}
fn default_watch_interval() -> u64 {
    5
}
fn default_rss_interval() -> u64 {
    60
}
fn default_schedule_poll_ms() -> u64 {
    1000
}
fn default_par2_threads() -> usize {
    0
}
fn default_par2_mem() -> usize {
    256
}
fn default_quick_check_ext_ignore() -> Vec<String> {
    vec!["nfo".into(), "sfv".into(), "srr".into()]
}
fn default_script_timeout() -> u64 {
    300
}
fn default_language() -> String {
    "en".to_string()
}
fn default_color_scheme() -> String {
    "auto".to_string()
}
fn default_ui_refresh_secs() -> u64 {
    2
}
fn default_history_retention() -> String {
    "all".to_string()
}
fn default_log_level() -> u8 {
    LoggingConfig::DEFAULT_LOG_LEVEL
}
fn default_max_log_size() -> u64 {
    LoggingConfig::DEFAULT_MAX_LOG_SIZE
}
fn default_log_backups() -> usize {
    LoggingConfig::DEFAULT_LOG_BACKUPS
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
}
