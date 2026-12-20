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
