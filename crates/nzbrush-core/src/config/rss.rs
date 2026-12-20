use super::{default_true, PostProcessLevel, Priority};
use serde::{Deserialize, Serialize};

/// RSS filter rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssFilterRule {
    #[serde(default)]
    pub dupe_mode: Option<super::DupeMode>,
    #[serde(default)]
    pub dupe_score: Option<i32>,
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
    AcceptExpression,
    RejectExpression,
    RequiresExpression,
    OptionsExpression,
    Reject,
    Requires,
    RequiresCat,
    MinSize,
    MaxSize,
    MaxAge,
    FromSeasonEpisode,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RssCategorySource {
    #[default]
    FeedFirst,
    NzbFirst,
    FeedOnly,
    NzbOnly,
}

/// RSS feed definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssFeedConfig {
    #[serde(default)]
    pub feed_script: Option<String>,
    #[serde(default = "default_true")]
    pub cert_verification: bool,
    #[serde(default)]
    pub dupe_by_media: bool,
    #[serde(default)]
    pub dupe_score: i32,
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
    /// Zero inherits the global cadence.
    #[serde(default)]
    pub poll_minutes: u16,
    #[serde(default)]
    pub download_initial: bool,
    #[serde(default)]
    pub category_source: RssCategorySource,
    /// True if this feed is an indexer cart feed (items are cleared after fetch).
    #[serde(default)]
    pub is_cart: bool,
    /// Allow downloading duplicate RSS items.
    #[serde(default)]
    pub allow_duplicates: bool,
}

impl RssFeedConfig {
    pub fn interval_secs(&self, global: u64) -> u64 {
        if self.poll_minutes == 0 {
            global.max(1)
        } else {
            u64::from(self.poll_minutes) * 60
        }
    }

    pub fn skip_first_poll(&self) -> bool {
        !self.is_cart && !self.download_initial
    }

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

/// Parsed NZBGet RSS options shared by importer, preview and poll.
#[derive(Debug, Default)]
pub struct FeedOptions<'a> {
    pub key: Option<&'a str>,
    pub series: Option<&'a str>,
    pub append: Vec<&'a str>,
    pub score: Option<i32>,
    pub score_delta: i32,
    pub priority: Option<i32>,
    pub priority_delta: i32,
    pub category: Option<&'a str>,
    pub mode: Option<super::DupeMode>,
    pub pause: Option<bool>,
}

impl<'a> FeedOptions<'a> {
    pub fn parse(opts: &'a str) -> Option<Self> {
        use super::DupeMode;
        let mut o = Self::default();
        if opts.len() > 1024 {
            return None;
        }
        for opt in opts.split(',').map(str::trim) {
            let (k, v) = Self::option_pair(opt)?;
            Self::validate_template(v)?;
            match k.trim().to_ascii_lowercase().as_str() {
                "category" | "cat" | "c" => o.category = Some(v),
                "priority" | "pr" | "r" => {
                    o.priority = Some(v.parse().ok()?);
                    o.priority_delta = 0
                }
                "priority+" | "pr+" | "r+" => {
                    o.priority_delta = o.priority_delta.checked_add(v.parse().ok()?)?
                }
                "dupescore" | "ds" | "s" => {
                    o.score = Some(v.parse().ok()?);
                    o.score_delta = 0
                }
                "dupescore+" | "ds+" | "s+" => {
                    o.score_delta = o.score_delta.checked_add(v.parse().ok()?)?
                }
                "dupekey" | "dk" | "k" => {
                    o.key = Some(v);
                    o.series = None;
                    o.append.clear()
                }
                "dupekey+" | "dk+" | "k+" => o.append.push(v),
                "series" => {
                    o.series = Some(v);
                    o.key = None;
                    o.append.clear()
                }
                "pause" | "p" => {
                    o.pause = Some(match v.to_ascii_lowercase().as_str() {
                        "y" | "yes" | "on" | "true" | "1" => true,
                        "n" | "no" | "off" | "false" | "0" => false,
                        _ => return None,
                    })
                }
                "dupemode" | "dm" | "m" => {
                    o.mode = Some(match v.to_ascii_lowercase().as_str() {
                        "s" => DupeMode::Score,
                        "a" => DupeMode::All,
                        "f" => DupeMode::Force,
                        _ => DupeMode::parse(v)?,
                    })
                }
                _ => return None,
            }
        }
        Some(o)
    }
    pub fn priority_level(n: i32) -> Priority {
        match n {
            900.. => Priority::Force,
            1..=899 => Priority::High,
            0 => Priority::Normal,
            _ => Priority::Low,
        }
    }
}

impl<'a> FeedOptions<'a> {
    fn option_pair(opt: &'a str) -> Option<(&'a str, &'a str)> {
        let (k, v) = opt.split_once([':', '=']).unwrap_or(("category", opt));
        let v = v.trim();
        if v.is_empty() || v.len() > 256 || v.chars().any(char::is_control) {
            return None;
        }
        if v.contains("://") || v.contains(['?', '&', '/', '\\']) {
            return None;
        }
        Some((k, v))
    }

    fn validate_template(v: &str) -> Option<()> {
        let mut rest = v;
        while let Some((_, tail)) = rest.split_once("${") {
            let (name, next) = tail.split_once('}')?;
            if !matches!(name, "season" | "episode")
                && !name.parse::<u8>().is_ok_and(|n| (1..=32).contains(&n))
            {
                return None;
            }
            rest = next;
        }
        Some(())
    }
}

#[cfg(test)]
#[test]
fn feed_option_preserves_key_components_and_validates_placeholders() {
    assert_eq!(
        FeedOptions::parse("k=episode:${season}:${1}").unwrap().key,
        Some("episode:${season}:${1}")
    );
    for invalid in [
        "k:${0}",
        "k:${33}",
        "k:${x}",
        "k:${1",
        "k=https://example.invalid",
    ] {
        assert!(FeedOptions::parse(invalid).is_none());
    }
}
