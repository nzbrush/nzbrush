mod diagnostics;
pub mod metadata;
use crate::http_client::{
    parse_retry_after_header, read_bounded_response_text, send_http_get_scheduled_detailed,
};
use crate::http_redirect::{
    url_has_credentials_or_signature, validate_credentialed_http_scheme, PreSendCheck,
    RedirectRequestConfig,
};
use crate::origin_rate_limit::{duration_ceil_secs, AuthScopeKey, OriginHttpScheduler};
use crate::rss::{
    detect_newznab_xml_error, parse_rss_xml, NewznabErrorKind, MAX_XML_RESPONSE_BYTES,
};
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, Config, IndexerConfig};
use nzbrush_core::error::NzbError;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use url::Url;

/// Default wall-clock budget for multi-indexer searches before returning partial fast results.
pub const DEFAULT_SEARCH_BUDGET: Duration = Duration::from_secs(12);

/// Maximum number of categories retained when parsing a Newznab `t=caps` response.
pub const MAX_CAPS_CATEGORIES: usize = 100;

/// Maximum number of deduplicated search parameters retained from a Newznab `t=caps` response.
pub const MAX_CAPS_SUPPORTED_PARAMS: usize = 64;

/// Single category or subcategory entry parsed from a Newznab `t=caps` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerCategoryCap {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
}

/// Structured capabilities parsed from a Newznab `t=caps` XML response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerCaps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_limit: Option<usize>,
    #[serde(default)]
    pub supported_params: Vec<String>,
    #[serde(default)]
    pub categories: Vec<IndexerCategoryCap>,
    #[serde(default)]
    pub search_available: bool,
    #[serde(default)]
    pub tv_search_available: bool,
    #[serde(default)]
    pub movie_search_available: bool,
    #[serde(default)]
    pub music_search_available: bool,
    #[serde(default)]
    pub audio_search_available: bool,
    #[serde(default)]
    pub book_search_available: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_supported_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tv_supported_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub movie_supported_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub music_supported_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audio_supported_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub book_supported_params: Vec<String>,
}

/// Only fixed stages and numeric observations may enter a test trace.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStage {
    #[default]
    Config,
    Quota,
    Request,
    Http,
    Body,
    Newznab,
    Html,
    Parse,
    Caps,
    Feed,
}

#[derive(Debug, Default, Serialize)]
pub struct IndexerTestDiagnostics {
    pub stage: TestStage,
    pub search_probe: bool,
    pub http_status: Option<u16>,
    pub decoded_bytes: Option<usize>,
    pub api_code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<diagnostics::Connection>,
}

/// Outcome of testing an indexer configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexerTestResult {
    pub items_found: usize,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps: Option<IndexerCaps>,
}

fn xml_local_name_lower(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let local = s.rsplit(':').next().unwrap_or(s.as_ref());
    local.to_ascii_lowercase()
}

fn for_each_caps_attr(e: &BytesStart<'_>, mut visit: impl FnMut(&str, String)) {
    for attr in e.attributes().flatten() {
        let key = xml_local_name_lower(attr.key.as_ref());
        let val = attr
            .unescape_value()
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(attr.value.as_ref()).into_owned());
        visit(&key, val);
    }
}

/// Parse a Newznab `t=caps` XML document into [`IndexerCaps`].
///
/// Returns `Ok(None)` when the document's root element is not `<caps>` (e.g. an RSS/Atom feed),
/// allowing callers to fall back to RSS parsing without issuing another HTTP request.
pub fn parse_newznab_caps_xml(xml: &str) -> Result<Option<IndexerCaps>, String> {
    let trimmed = xml.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut reader = Reader::from_str(trimmed);
    reader.config_mut().trim_text(true);
    reader.config_mut().check_end_names = false;

    let mut saw_caps_root = false;
    let mut depth: usize = 0;
    let mut in_searching = false;
    let mut in_categories = false;
    let mut parent_category_id: Option<String> = None;
    let mut parent_category_name: Option<String> = None;

    let mut caps = IndexerCaps::default();
    let mut seen_params: HashSet<String> = HashSet::new();
    let mut seen_cat_ids: HashSet<String> = HashSet::new();

    let handle_element = |e: &BytesStart<'_>,
                          is_empty: bool,
                          depth: usize,
                          in_searching: &mut bool,
                          in_categories: &mut bool,
                          parent_category_id: &mut Option<String>,
                          parent_category_name: &mut Option<String>,
                          caps: &mut IndexerCaps,
                          seen_params: &mut HashSet<String>,
                          seen_cat_ids: &mut HashSet<String>| {
        let name = xml_local_name_lower(e.name().as_ref());
        match name.as_str() {
            "limits" if depth == 2 => {
                for_each_caps_attr(e, |k, v| match k {
                    "default" => {
                        if let Ok(n) = v.trim().parse::<usize>() {
                            if n > 0 {
                                caps.default_limit = Some(n);
                            }
                        }
                    }
                    "max" => {
                        if let Ok(n) = v.trim().parse::<usize>() {
                            if n > 0 {
                                caps.max_limit = Some(n);
                            }
                        }
                    }
                    _ => {}
                });
            }
            "searching" if depth == 2 && !is_empty => {
                *in_searching = true;
            }
            "search" | "tv-search" | "movie-search" | "music-search" | "audio-search"
            | "book-search"
                if *in_searching =>
            {
                let mut available = true;
                let mut raw_params = String::new();
                for_each_caps_attr(e, |k, v| match k {
                    "available" => {
                        let lv = v.trim().to_ascii_lowercase();
                        if matches!(lv.as_str(), "no" | "false" | "0") {
                            available = false;
                        } else if matches!(lv.as_str(), "yes" | "true" | "1") {
                            available = true;
                        }
                    }
                    "supportedparams" => {
                        raw_params = v;
                    }
                    _ => {}
                });
                let mode_params_target = match name.as_str() {
                    "search" => {
                        caps.search_available = available;
                        &mut caps.search_supported_params
                    }
                    "tv-search" => {
                        caps.tv_search_available = available;
                        &mut caps.tv_supported_params
                    }
                    "movie-search" => {
                        caps.movie_search_available = available;
                        &mut caps.movie_supported_params
                    }
                    "music-search" => {
                        caps.music_search_available = available;
                        &mut caps.music_supported_params
                    }
                    "audio-search" => {
                        caps.audio_search_available = available;
                        &mut caps.audio_supported_params
                    }
                    "book-search" => {
                        caps.book_search_available = available;
                        &mut caps.book_supported_params
                    }
                    _ => unreachable!(),
                };
                if available && !raw_params.is_empty() {
                    let mut mode_seen: HashSet<String> =
                        mode_params_target.iter().cloned().collect();
                    for p in raw_params.split(',') {
                        let norm = p.trim().to_ascii_lowercase();
                        if norm.is_empty() {
                            continue;
                        }
                        if mode_params_target.len() < MAX_CAPS_SUPPORTED_PARAMS
                            && mode_seen.insert(norm.clone())
                        {
                            mode_params_target.push(norm.clone());
                        }
                        if caps.supported_params.len() < MAX_CAPS_SUPPORTED_PARAMS
                            && seen_params.insert(norm.clone())
                        {
                            caps.supported_params.push(norm);
                        }
                    }
                }
            }
            "categories" if depth == 2 && !is_empty => {
                *in_categories = true;
            }
            "category" if *in_categories => {
                let mut id = String::new();
                let mut cat_name = String::new();
                for_each_caps_attr(e, |k, v| match k {
                    "id" => id = v.trim().to_string(),
                    "name" => cat_name = v.trim().to_string(),
                    _ => {}
                });
                if !is_empty {
                    *parent_category_id = if id.is_empty() {
                        None
                    } else {
                        Some(id.clone())
                    };
                    *parent_category_name = if cat_name.is_empty() {
                        None
                    } else {
                        Some(cat_name.clone())
                    };
                }
                if !id.is_empty()
                    && !cat_name.is_empty()
                    && caps.categories.len() < MAX_CAPS_CATEGORIES
                    && seen_cat_ids.insert(id.clone())
                {
                    caps.categories.push(IndexerCategoryCap {
                        id,
                        name: cat_name,
                        parent_id: None,
                    });
                }
            }
            "subcat" if *in_categories => {
                let mut id = String::new();
                let mut sub_name = String::new();
                for_each_caps_attr(e, |k, v| match k {
                    "id" => id = v.trim().to_string(),
                    "name" => sub_name = v.trim().to_string(),
                    _ => {}
                });
                if !id.is_empty()
                    && !sub_name.is_empty()
                    && caps.categories.len() < MAX_CAPS_CATEGORIES
                    && seen_cat_ids.insert(id.clone())
                {
                    let display_name = match parent_category_name.as_deref() {
                        Some(parent)
                            if !parent.is_empty()
                                && !sub_name
                                    .to_ascii_lowercase()
                                    .starts_with(&parent.to_ascii_lowercase()) =>
                        {
                            format!("{parent} > {sub_name}")
                        }
                        _ => sub_name,
                    };
                    caps.categories.push(IndexerCategoryCap {
                        id,
                        name: display_name,
                        parent_id: parent_category_id.clone(),
                    });
                }
            }
            _ => {}
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if !saw_caps_root {
                    if xml_local_name_lower(e.name().as_ref()) != "caps" {
                        return Ok(None);
                    }
                    saw_caps_root = true;
                    depth = 1;
                    continue;
                }
                depth += 1;
                handle_element(
                    &e,
                    false,
                    depth,
                    &mut in_searching,
                    &mut in_categories,
                    &mut parent_category_id,
                    &mut parent_category_name,
                    &mut caps,
                    &mut seen_params,
                    &mut seen_cat_ids,
                );
            }
            Ok(Event::Empty(e)) => {
                if !saw_caps_root {
                    if xml_local_name_lower(e.name().as_ref()) != "caps" {
                        return Ok(None);
                    }
                    return Ok(Some(caps));
                }
                handle_element(
                    &e,
                    true,
                    depth + 1,
                    &mut in_searching,
                    &mut in_categories,
                    &mut parent_category_id,
                    &mut parent_category_name,
                    &mut caps,
                    &mut seen_params,
                    &mut seen_cat_ids,
                );
            }
            Ok(Event::End(e)) => {
                if !saw_caps_root {
                    continue;
                }
                let name = xml_local_name_lower(e.name().as_ref());
                match name.as_str() {
                    "searching" if depth == 2 => in_searching = false,
                    "categories" if depth == 2 => {
                        in_categories = false;
                        parent_category_id = None;
                        parent_category_name = None;
                    }
                    "category" if in_categories => {
                        parent_category_id = None;
                        parent_category_name = None;
                    }
                    _ => {}
                }
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(Some(caps));
                }
            }
            Ok(Event::Eof) => {
                if !saw_caps_root {
                    return Ok(None);
                }
                return Err("Truncated Newznab caps XML".to_string());
            }
            Ok(_) => {}
            Err(e) => {
                if !saw_caps_root {
                    return Ok(None);
                }
                return Err(format!("Invalid Newznab caps XML: {e}"));
            }
        }
    }
}

/// Supported Newznab search modes (`t=search`, `t=tvsearch`, `t=movie`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NewznabSearchType {
    #[default]
    Search,
    TvSearch,
    Movie,
}

impl NewznabSearchType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::TvSearch => "tvsearch",
            Self::Movie => "movie",
        }
    }

    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let trimmed = raw.unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("search") {
            Ok(Self::Search)
        } else if trimmed.eq_ignore_ascii_case("tvsearch")
            || trimmed.eq_ignore_ascii_case("tv-search")
            || trimmed.eq_ignore_ascii_case("tv")
        {
            Ok(Self::TvSearch)
        } else if trimmed.eq_ignore_ascii_case("movie")
            || trimmed.eq_ignore_ascii_case("movie-search")
        {
            Ok(Self::Movie)
        } else {
            Err("Invalid search_type: expected 'search', 'tvsearch', or 'movie'".to_string())
        }
    }
}

/// Validated and normalized structured Newznab search query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IndexerSearchQuery {
    pub search_type: NewznabSearchType,
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub season: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ep: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imdbid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tvdbid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmdbid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traktid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tvmazeid: Option<String>,
}

fn normalize_imdb_id(raw: Option<&str>) -> Result<Option<String>, String> {
    let raw_s = raw.unwrap_or("");
    if raw_s.chars().any(|c| c.is_control()) {
        return Err("Invalid imdbid: control characters are not allowed".to_string());
    }
    let s = raw_s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let digits = if s
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tt"))
    {
        &s[2..]
    } else {
        s
    };
    if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(
            "Invalid imdbid: expected 1-16 ASCII digits (optional 'tt' prefix)".to_string(),
        );
    }
    Ok(Some(digits.to_string()))
}

fn normalize_numeric_id(field: &str, raw: Option<&str>) -> Result<Option<String>, String> {
    let raw_s = raw.unwrap_or("");
    if raw_s.chars().any(|c| c.is_control()) {
        return Err(format!(
            "Invalid {field}: control characters are not allowed"
        ));
    }
    let s = raw_s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > 16 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid {field}: expected 1-16 ASCII digits"));
    }
    Ok(Some(s.to_string()))
}

fn normalize_season_or_ep(field: &str, raw: Option<&str>) -> Result<Option<String>, String> {
    let raw_s = raw.unwrap_or("");
    if raw_s.chars().any(|c| c.is_control()) {
        return Err(format!(
            "Invalid {field}: control characters are not allowed"
        ));
    }
    let s = raw_s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > 16 || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(format!(
            "Invalid {field}: expected 1-16 ASCII alphanumeric or '-' characters"
        ));
    }
    Ok(Some(s.to_string()))
}

fn normalize_category_param(raw: Option<&str>) -> Result<Option<String>, String> {
    let raw_s = raw.unwrap_or("");
    if raw_s.chars().any(|c| c.is_control()) {
        return Err(
            "Invalid cat: contains control characters or exceeds maximum length".to_string(),
        );
    }
    let s = raw_s.trim();
    if s.is_empty() || s == "*" {
        return Ok(None);
    }
    if s.len() > 128 {
        return Err(
            "Invalid cat: contains control characters or exceeds maximum length".to_string(),
        );
    }
    let tokens: Vec<&str> = s
        .split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && *tok != "*")
        .collect();
    if tokens.is_empty() {
        return Ok(None);
    }
    Ok(Some(tokens.join(",")))
}

impl IndexerSearchQuery {
    /// Construct a simple `t=search` query while preserving backward compatibility for callers.
    pub fn simple(query: &str, category: Option<&str>) -> Self {
        let cat = category
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
            .map(ToString::to_string);
        Self {
            search_type: NewznabSearchType::Search,
            query: query.trim().to_string(),
            category: cat,
            ..Default::default()
        }
    }

    /// Parse, validate, and normalize raw HTTP/API search parameters into an [`IndexerSearchQuery`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_params(
        search_type: Option<&str>,
        query: Option<&str>,
        category: Option<&str>,
        season: Option<&str>,
        ep: Option<&str>,
        imdbid: Option<&str>,
        tvdbid: Option<&str>,
        tmdbid: Option<&str>,
    ) -> Result<Self, String> {
        let search_type = NewznabSearchType::parse(search_type)?;
        let query = query.unwrap_or("").trim().to_string();
        let category = normalize_category_param(category)?;
        let season = normalize_season_or_ep("season", season)?;
        let ep = normalize_season_or_ep("ep", ep)?;
        let imdbid = normalize_imdb_id(imdbid)?;
        let tvdbid = normalize_numeric_id("tvdbid", tvdbid)?;
        let tmdbid = normalize_numeric_id("tmdbid", tmdbid)?;

        let normalized = match search_type {
            NewznabSearchType::Search => Self {
                search_type,
                query,
                category,
                season: None,
                ep: None,
                imdbid: None,
                tvdbid: None,
                ..Default::default()
            },
            NewznabSearchType::TvSearch => Self {
                search_type,
                query,
                category,
                season,
                ep,
                imdbid,
                tvdbid,
                tmdbid,
                ..Default::default()
            },
            NewznabSearchType::Movie => Self {
                search_type,
                query,
                category,
                season: None,
                ep: None,
                imdbid,
                tvdbid: None,
                tmdbid,
                ..Default::default()
            },
        };
        Ok(normalized)
    }

    pub fn with_tv_ids(
        mut self,
        rid: Option<&str>,
        trakt: Option<&str>,
        maze: Option<&str>,
    ) -> Result<Self, String> {
        if self.search_type == NewznabSearchType::TvSearch {
            self.rid = normalize_numeric_id("rid", rid)?;
            self.traktid = normalize_numeric_id("traktid", trakt)?;
            self.tvmazeid = normalize_numeric_id("tvmazeid", maze)?;
        }
        Ok(self)
    }

    /// Return whether at least one structured media ID applicable to `search_type` is present.
    pub fn has_active_structured_id(&self) -> bool {
        match self.search_type {
            NewznabSearchType::Search => false,
            NewznabSearchType::TvSearch => {
                self.imdbid.is_some()
                    || self.tvdbid.is_some()
                    || self.rid.is_some()
                    || self.tvmazeid.is_some()
                    || self.traktid.is_some()
                    || self.tmdbid.is_some()
            }
            NewznabSearchType::Movie => self.imdbid.is_some() || self.tmdbid.is_some(),
        }
    }

    /// Ensure the query has either a non-empty `q` or an applicable structured ID for `tvsearch`/`movie`.
    pub fn validate_executable(&self) -> Result<(), String> {
        if self.query.is_empty() && !self.has_active_structured_id() {
            return Err(
                "Search query 'q' is required (or provide a supported TV or movie ID)".to_string(),
            );
        }
        Ok(())
    }
}

/// Single normalized search hit from a built-in Newznab indexer.
#[derive(Clone, Serialize, Deserialize)]
pub struct IndexerSearchItem {
    pub indexer: String,
    pub guid: String,
    pub title: String,
    pub download_url: String,
    #[serde(default)]
    pub details_url: String,
    #[serde(skip)]
    pub metadata: metadata::SearchMetadata,
    #[serde(default)]
    pub password: bool,
    pub category: String,
    pub size_bytes: u64,
    pub pub_date: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thumbnail_candidates: Vec<String>,
}

impl std::fmt::Debug for IndexerSearchItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexerSearchItem")
            .field("size_bytes", &self.size_bytes)
            .field("pub_date", &self.pub_date)
            .finish_non_exhaustive()
    }
}

/// Record of an enabled indexer that was intentionally not queried because its
/// configured rolling-window API call quota was already reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerQuotaSkipped {
    pub indexer: String,
    pub used: u32,
    pub limit: u32,
    pub window_hours: u32,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexerSearchResponse {
    pub items: Vec<IndexerSearchItem>,
    /// Sum of successful sources' totals, less duplicate downloads observed on this page.
    #[serde(default)]
    pub total_available: u64,
    pub errors: Vec<(String, String)>,
    #[serde(default)]
    pub quota_skipped: Vec<IndexerQuotaSkipped>,
}

/// Decision returned by a per-indexer pre-dispatch quota hook before issuing an outbound query.
pub enum IndexerSearchQuotaDecision {
    /// Proceed with the outbound query. If `on_abort` is `Some`, invoke it if the
    /// request is aborted locally before sending on the wire (e.g. validation error,
    /// `pre_send_check` failure, scheduler rejection, or cancellation before permit acquisition).
    Proceed {
        on_abort: Option<Box<dyn FnOnce() + Send>>,
    },
    /// Do NOT send any outbound HTTP request; report this indexer in `quota_skipped`.
    Skipped(IndexerQuotaSkipped),
}

/// Factory producing an [`IndexerSearchQuotaDecision`] for each enabled indexer before
/// spawning its outbound search task.
pub type IndexerQuotaCheckFactory =
    Arc<dyn Fn(&IndexerConfig) -> IndexerSearchQuotaDecision + Send + Sync>;

/// Factory producing an optional [`PreSendCheck`] for each enabled saved indexer before
/// sending an outbound search request (and before any redirect hop).
pub type IndexerPreSendCheckFactory =
    Arc<dyn Fn(&IndexerConfig) -> Option<PreSendCheck> + Send + Sync>;

/// Query all enabled configured indexers concurrently with pagination and partial-failure tolerance.
pub async fn search_indexers(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
) -> IndexerSearchResponse {
    search_indexers_scheduled(cfg, query, category, offset, limit, None, None).await
}

/// Query all enabled configured indexers concurrently through the shared per-origin scheduler.
///
/// Uses `fail_fast_on_cooldown = true` so a cooled-down/rate-limited origin immediately returns
/// its remaining retry seconds without delaying other origins' completed search results, and
/// caps total wait at [`DEFAULT_SEARCH_BUDGET`] so slow indexers return partial fast results.
pub async fn search_indexers_scheduled(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
) -> IndexerSearchResponse {
    search_indexers_scheduled_with_budget(
        cfg,
        query,
        category,
        offset,
        limit,
        scheduler,
        cancel,
        DEFAULT_SEARCH_BUDGET,
    )
    .await
}

/// Query all enabled configured indexers concurrently through the shared per-origin scheduler
/// within `search_budget`. If the budget expires while some indexers are still in flight, those
/// slow tasks are aborted cleanly (releasing any held origin permits/waiters) and partial results
/// from completed faster indexers are returned immediately.
#[allow(clippy::too_many_arguments)]
pub async fn search_indexers_scheduled_with_budget(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
    search_budget: Duration,
) -> IndexerSearchResponse {
    search_indexers_scheduled_with_checks(
        cfg,
        query,
        category,
        offset,
        limit,
        scheduler,
        cancel,
        search_budget,
        None,
    )
    .await
}

/// Query all enabled configured indexers concurrently through the shared per-origin scheduler
/// within `search_budget`, attaching an optional per-indexer [`PreSendCheck`] re-validated
/// immediately after acquiring each origin permit and before every redirect hop.
#[allow(clippy::too_many_arguments)]
pub async fn search_indexers_scheduled_with_checks(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
    search_budget: Duration,
    pre_send_check_factory: Option<IndexerPreSendCheckFactory>,
) -> IndexerSearchResponse {
    search_indexers_scheduled_with_hooks(
        cfg,
        query,
        category,
        offset,
        limit,
        scheduler,
        cancel,
        search_budget,
        pre_send_check_factory,
        None,
    )
    .await
}

/// Query all enabled configured indexers concurrently using a structured [`IndexerSearchQuery`].
pub async fn search_indexers_query(
    cfg: &Config,
    query: &IndexerSearchQuery,
    offset: usize,
    limit: usize,
) -> IndexerSearchResponse {
    search_indexers_query_scheduled_with_hooks(
        cfg,
        query,
        offset,
        limit,
        None,
        None,
        DEFAULT_SEARCH_BUDGET,
        None,
        None,
    )
    .await
}

/// Query all enabled configured indexers concurrently through the shared per-origin scheduler
/// within `search_budget`, supporting both an optional per-indexer [`PreSendCheck`] factory and
/// an optional pre-dispatch quota hook (`quota_check_factory`) that can fast-skip over-quota
/// indexers without spawning any HTTP task or acquiring any origin permit.
#[allow(clippy::too_many_arguments)]
pub async fn search_indexers_scheduled_with_hooks(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
    search_budget: Duration,
    pre_send_check_factory: Option<IndexerPreSendCheckFactory>,
    quota_check_factory: Option<IndexerQuotaCheckFactory>,
) -> IndexerSearchResponse {
    let structured = IndexerSearchQuery::simple(query, category);
    search_indexers_query_scheduled_with_hooks(
        cfg,
        &structured,
        offset,
        limit,
        scheduler,
        cancel,
        search_budget,
        pre_send_check_factory,
        quota_check_factory,
    )
    .await
}

/// Structured equivalent of [`search_indexers_scheduled_with_hooks`] supporting `t=search`,
/// `t=tvsearch`, and `t=movie` queries with optional structured media identifiers.
#[allow(clippy::too_many_arguments)]
pub async fn search_indexers_query_scheduled_with_hooks(
    cfg: &Config,
    query: &IndexerSearchQuery,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
    search_budget: Duration,
    pre_send_check_factory: Option<IndexerPreSendCheckFactory>,
    quota_check_factory: Option<IndexerQuotaCheckFactory>,
) -> IndexerSearchResponse {
    search_with_progress(
        cfg,
        query,
        offset,
        limit,
        scheduler,
        cancel,
        search_budget,
        pre_send_check_factory,
        quota_check_factory,
        &mut |_| {},
    )
    .await
}

/// A single terminal observation. Borrowed items are only used for a redacted
/// preview. Final ordering, deduplication and token issuance remain unchanged.
pub struct SearchStep<'a> {
    pub index: usize,
    pub state: &'static str,
    pub elapsed_ms: u64,
    pub items: &'a [IndexerSearchItem],
}

pub type SearchObserver<'a> = dyn FnMut(SearchStep<'_>) + Send + 'a;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn search_with_progress(
    cfg: &Config,
    query: &IndexerSearchQuery,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
    search_budget: Duration,
    pre_send_check_factory: Option<IndexerPreSendCheckFactory>,
    quota_check_factory: Option<IndexerQuotaCheckFactory>,
    observe: &mut SearchObserver<'_>,
) -> IndexerSearchResponse {
    let started = tokio::time::Instant::now();
    let elapsed = || started.elapsed().as_millis() as u64;
    let mut resp = IndexerSearchResponse::default();
    if !cfg.search_enabled {
        return resp;
    }

    let enabled: Vec<IndexerConfig> = cfg.indexers.iter().filter(|i| i.enabled).cloned().collect();
    if enabled.is_empty() {
        return resp;
    }

    let mut pending: BTreeMap<usize, String> = BTreeMap::new();
    let mut join_set = tokio::task::JoinSet::new();
    for (order_idx, idx) in enabled.into_iter().enumerate() {
        let on_abort = if let Some(ref quota_factory) = quota_check_factory {
            match quota_factory(&idx) {
                IndexerSearchQuotaDecision::Skipped(skipped) => {
                    observe(SearchStep {
                        index: order_idx,
                        state: "skipped",
                        elapsed_ms: 0,
                        items: &[],
                    });
                    resp.quota_skipped.push(skipped);
                    continue;
                }
                IndexerSearchQuotaDecision::Proceed { on_abort } => on_abort,
            }
        } else {
            None
        };

        pending.insert(order_idx, idx.name.clone());
        let cfg_clone = cfg.clone();
        let query_clone = query.clone();
        let sched_clone = scheduler.cloned();
        let cancel_clone = cancel.cloned();
        let pre_send_check = pre_send_check_factory.as_ref().and_then(|f| f(&idx));
        // Own the reservation even if the task is dropped before its first poll.
        let guard = LocalAbortGuard::new(on_abort);
        join_set.spawn(async move {
            let name = idx.name.clone();
            let auth_scope = AuthScopeKey::for_indexer(&idx.id, &idx.name, idx.credential_version);
            let result = query_single_indexer_scheduled(
                &cfg_clone,
                &idx,
                &query_clone,
                offset,
                limit,
                sched_clone.as_deref(),
                cancel_clone.as_ref(),
                Some(auth_scope),
                pre_send_check,
                guard,
            )
            .await;
            (
                order_idx,
                name,
                result,
                started.elapsed().as_millis() as u64,
            )
        });
    }

    let deadline = tokio::time::Instant::now() + search_budget;
    let mut outcomes = Vec::with_capacity(pending.len());
    while !join_set.is_empty() {
        match tokio::time::timeout_at(deadline, join_set.join_next()).await {
            Ok(Some(Ok((index, name, result, elapsed_ms)))) => {
                pending.remove(&index);
                let (state, items) = match &result {
                    Ok((items, _)) => ("success", items.as_slice()),
                    Err(_) => ("failed", &[][..]),
                };
                observe(SearchStep {
                    index,
                    state,
                    elapsed_ms,
                    items,
                });
                outcomes.push((index, name, result));
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_elapsed) => {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                let budget_secs = duration_ceil_secs(search_budget).max(1);
                let timeout_msg = format!(
                    "Search timed out after {budget_secs}s; partial results returned from faster indexers"
                );
                for (order_idx, name) in std::mem::take(&mut pending) {
                    observe(SearchStep {
                        index: order_idx,
                        state: "timeout",
                        elapsed_ms: elapsed(),
                        items: &[],
                    });
                    outcomes.push((order_idx, name, Err(timeout_msg.clone())));
                }
                break;
            }
        }
    }
    for (index, name) in pending {
        observe(SearchStep {
            index,
            state: "failed",
            elapsed_ms: elapsed(),
            items: &[],
        });
        outcomes.push((index, name, Err("Search worker stopped".into())));
    }
    outcomes.sort_by_key(|(order_idx, _, _)| *order_idx);

    let mut seen_urls = std::collections::HashSet::new();
    for (_, name, result) in outcomes {
        match result {
            Ok((items, total)) => {
                let previous = resp.items.len();
                let page_len = items.len();
                for item in items {
                    if seen_urls.insert(item.download_url.clone()) {
                        resp.items.push(item);
                    }
                }
                let duplicates = page_len - (resp.items.len() - previous);
                resp.total_available = resp.total_available.saturating_add(
                    total.unwrap_or_default().max(page_len as u64) - duplicates as u64,
                );
            }
            Err(err) => {
                resp.errors.push((name, err));
            }
        }
    }

    resp
}

// Resolve at request time so stored URLs and credential bindings remain unchanged.
fn indexer_endpoint(raw: &str) -> Result<Url, url::ParseError> {
    let mut url = Url::parse(raw)?;
    if url.path() == "/" {
        url.set_path("/api");
    }
    Ok(url)
}

/// Test a single indexer configuration without modifying saved config.
pub async fn test_indexer(cfg: &Config, idx: &IndexerConfig) -> Result<(usize, u64), String> {
    test_indexer_scheduled(cfg, idx, None, None).await
}

/// Test a single indexer configuration through the shared per-origin HTTP scheduler.
///
/// Passes `auth_scope = None` so a failing draft test still shares per-origin rate limiting
/// and 429 cooldowns, but never blocks saved indexers on the same origin.
pub async fn test_indexer_scheduled(
    cfg: &Config,
    idx: &IndexerConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
) -> Result<(usize, u64), String> {
    test_indexer_scheduled_with_check(cfg, idx, scheduler, cancel, None).await
}

/// Test a single indexer configuration through the shared per-origin HTTP scheduler with an
/// optional [`PreSendCheck`] re-validated after permit acquisition and before redirect hops.
pub async fn test_indexer_scheduled_with_check(
    cfg: &Config,
    idx: &IndexerConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    pre_send_check: Option<PreSendCheck>,
) -> Result<(usize, u64), String> {
    let res =
        test_indexer_detailed_scheduled_with_check(cfg, idx, scheduler, cancel, pre_send_check)
            .await?;
    Ok((res.items_found, res.latency_ms))
}

/// Test a single indexer configuration via a single Newznab `t=caps` request (with fallback RSS
/// parsing for endpoints/mocks that return RSS XML), returning latency, sample count, and any
/// detected [`IndexerCaps`].
pub async fn test_indexer_detailed_scheduled_with_check(
    cfg: &Config,
    idx: &IndexerConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    pre_send_check: Option<PreSendCheck>,
) -> Result<IndexerTestResult, String> {
    test_indexer_traced(
        cfg,
        idx,
        scheduler,
        cancel,
        pre_send_check,
        &mut IndexerTestDiagnostics::default(),
    )
    .await
}

pub(crate) async fn test_indexer_traced(
    cfg: &Config,
    idx: &IndexerConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    pre_send_check: Option<PreSendCheck>,
    trace: &mut IndexerTestDiagnostics,
) -> Result<IndexerTestResult, String> {
    trace.stage = TestStage::Config;
    let started = std::time::Instant::now();
    let mut url = indexer_endpoint(&idx.url).map_err(|e| format!("Invalid indexer URL: {e}"))?;
    let has_credentials = !idx.api_key.is_empty() || url_has_credentials_or_signature(&url);
    validate_credentialed_http_scheme(&url, has_credentials)
        .map_err(|e| redact_urls_in_text(&e.to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        if trace.search_probe {
            pairs
                .append_pair("t", "search")
                .append_pair("limit", "1")
                .append_pair("o", "xml");
        } else {
            pairs.append_pair("t", "caps");
        }
        if !idx.api_key.is_empty() {
            pairs.append_pair("apikey", &idx.api_key);
        }
    }
    let (body, permit) = fetch_indexer_xml_scheduled(
        cfg,
        idx,
        url,
        has_credentials,
        scheduler,
        cancel,
        None,
        pre_send_check,
        LocalAbortGuard::new(None),
        false,
        Some(trace),
    )
    .await?;

    trace.stage = TestStage::Parse;
    if let Some(caps) = parse_newznab_caps_xml(&body).map_err(|e| redact_urls_in_text(&e))? {
        if trace.search_probe {
            return Err("Expected a search feed, received capabilities".into());
        }
        if let Some(p) = permit {
            p.finish_success();
        }
        trace.stage = TestStage::Caps;
        return Ok(IndexerTestResult {
            items_found: 0,
            latency_ms: started.elapsed().as_millis() as u64,
            caps: Some(caps),
        });
    }

    let parsed = parse_rss_xml(&body).map_err(|e| {
        let head = body.trim_start_matches('\u{feff}').trim_start();
        if ["<html", "<!doctype html"].iter().any(|prefix| {
            head.get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        }) {
            trace.stage = TestStage::Html;
        }
        redact_urls_in_text(&e.to_string())
    })?;
    trace.stage = TestStage::Feed;
    if let Some(p) = permit {
        p.finish_success();
    }
    Ok(IndexerTestResult {
        items_found: parsed.len(),
        latency_ms: started.elapsed().as_millis() as u64,
        caps: None,
    })
}

struct LocalAbortGuard {
    on_abort: Option<Box<dyn FnOnce() + Send>>,
    request_dispatched: Arc<AtomicBool>,
}

impl LocalAbortGuard {
    fn new(on_abort: Option<Box<dyn FnOnce() + Send>>) -> Self {
        Self {
            on_abort,
            request_dispatched: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Drop for LocalAbortGuard {
    fn drop(&mut self) {
        if !self.request_dispatched.load(Ordering::Acquire) {
            if let Some(cb) = self.on_abort.take() {
                cb();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_indexer_xml_scheduled(
    cfg: &Config,
    idx: &IndexerConfig,
    url: Url,
    has_credentials: bool,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    auth_scope: Option<AuthScopeKey>,
    pre_send_check: Option<PreSendCheck>,
    guard: LocalAbortGuard,
    raw_nfo: bool,
    mut trace: Option<&mut IndexerTestDiagnostics>,
) -> Result<(String, Option<crate::origin_rate_limit::OriginPermitGuard>), String> {
    let url_str = url.to_string();
    let safe_url = redact_url_secrets(&url_str);
    let mut redirect_cfg = if has_credentials {
        RedirectRequestConfig::same_origin_strict(20)
    } else {
        RedirectRequestConfig::cross_origin_guarded(20, true)
    };
    if !idx.api_key.is_empty() {
        redirect_cfg.extra_secrets.push(idx.api_key.clone());
    }
    redirect_cfg.auth_scope = auth_scope.clone();
    redirect_cfg.pre_send_check = if guard.on_abort.is_some() {
        let dispatched = Arc::clone(&guard.request_dispatched);
        Some(Arc::new(move || {
            if let Some(ref check) = pre_send_check {
                check()?;
            }
            dispatched.store(true, Ordering::Release);
            Ok(())
        }))
    } else {
        pre_send_check
    };
    let direct_proxy;
    let effective_proxy = if idx.use_proxy {
        &cfg.proxy
    } else {
        direct_proxy = cfg.proxy.direct_http();
        &direct_proxy
    };
    if let Some(t) = trace.as_deref_mut() {
        t.stage = TestStage::Request;
        t.connection = Some(diagnostics::Connection::new(&url, effective_proxy));
    }
    let mut guarded = send_http_get_scheduled_detailed(
        effective_proxy,
        &url_str,
        &redirect_cfg,
        scheduler,
        cancel,
        true,
    )
    .await
    .map_err(|e| match NzbError::from(e) {
        NzbError::Storage(msg) | NzbError::Config(msg) => redact_urls_in_text(&msg),
        other => redact_urls_in_text(&other.to_string()),
    })?;

    let status = guarded.response.status();
    let code = status.as_u16();
    if let Some(t) = trace.as_deref_mut() {
        t.stage = TestStage::Http;
        t.http_status = Some(code);
        if let Some(info) = t.connection.as_mut() {
            info.observe(&guarded, effective_proxy);
        }
    }
    let headers = guarded.response.headers().clone();

    if code == 429 {
        let retry_after = parse_retry_after_header(&headers, scheduler);
        let permit = guarded.permit.take();
        let wait = match permit {
            Some(p) => p.finish_rate_limited(retry_after),
            None => retry_after.unwrap_or_else(|| std::time::Duration::from_secs(2)),
        };
        if let Some(info) = trace.and_then(|t| t.connection.as_mut()) {
            info.inspect_denial(&mut guarded.response).await;
        }
        let secs = duration_ceil_secs(wait).max(1);
        return Err(format!("Rate limited; retry after {secs}s"));
    }
    if code == 401 || code == 403 {
        let permit = guarded.permit.take();
        if let Some(p) = permit {
            p.finish_auth_failed(auth_scope.as_ref(), format!("HTTP {status}"));
        }
        if let Some(info) = trace.and_then(|t| t.connection.as_mut()) {
            info.inspect_denial(&mut guarded.response).await;
            if code == 403 {
                return Err(format!("Access denied (HTTP {status})"));
            }
        }
        return Err(format!("Authentication failed (HTTP {status})"));
    }
    if !status.is_success() {
        drop(guarded.permit.take());
        if let Some(info) = trace.and_then(|t| t.connection.as_mut()) {
            info.inspect_denial(&mut guarded.response).await;
        }
        return Err(format!("HTTP {status}"));
    }

    if let Some(t) = trace.as_deref_mut() {
        t.stage = TestStage::Body;
    }
    // Keep `guarded.permit` alive across the entire bounded streaming XML read and settlement.
    let body = if raw_nfo {
        crate::http_client::read_bounded_response_bytes(
            &mut guarded.response,
            256 * 1024,
            &url_str,
            &safe_url,
        )
        .await
        .map(metadata::decode_nfo)
    } else {
        read_bounded_response_text(
            &mut guarded.response,
            MAX_XML_RESPONSE_BYTES,
            &url_str,
            &safe_url,
        )
        .await
    }
    .map_err(|e| redact_urls_in_text(&e.to_string()))?;
    let permit = guarded.permit.take();
    drop(guarded);

    if let Some(t) = trace.as_deref_mut() {
        t.decoded_bytes = Some(body.len());
        if let Some(info) = t.connection.as_mut() {
            info.inspect_body(body.as_bytes());
        }
    }
    if let Some(api_err) = detect_newznab_xml_error(&body) {
        if let Some(t) = trace {
            t.stage = TestStage::Newznab;
            t.api_code = api_err.code;
        }
        let msg = api_err.safe_message();
        match api_err.kind {
            NewznabErrorKind::Auth => {
                if let Some(p) = permit {
                    p.finish_auth_failed(auth_scope.as_ref(), msg.clone());
                }
                return Err(msg);
            }
            NewznabErrorKind::RateLimit => {
                let retry_after = parse_retry_after_header(&headers, scheduler);
                let wait = match permit {
                    Some(p) => p.finish_rate_limited(retry_after),
                    None => retry_after.unwrap_or_else(|| std::time::Duration::from_secs(2)),
                };
                let secs = duration_ceil_secs(wait).max(1);
                return Err(format!("Rate limited; retry after {secs}s ({msg})"));
            }
            NewznabErrorKind::Other => {
                drop(permit);
                return Err(msg);
            }
        }
    }

    Ok((body, permit))
}

#[allow(clippy::too_many_arguments)]
async fn query_single_indexer_scheduled(
    cfg: &Config,
    idx: &IndexerConfig,
    query: &IndexerSearchQuery,
    offset: usize,
    limit: usize,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    auth_scope: Option<AuthScopeKey>,
    pre_send_check: Option<PreSendCheck>,
    guard: LocalAbortGuard,
) -> Result<(Vec<IndexerSearchItem>, Option<u64>), String> {
    let mut url = indexer_endpoint(&idx.url).map_err(|e| format!("Invalid indexer URL: {e}"))?;
    let has_credentials = !idx.api_key.is_empty() || url_has_credentials_or_signature(&url);
    validate_credentialed_http_scheme(&url, has_credentials)
        .map_err(|e| redact_urls_in_text(&e.to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("t", query.search_type.as_str());
        if !query.query.is_empty() {
            pairs.append_pair("q", &query.query);
        }
        if !idx.api_key.is_empty() {
            pairs.append_pair("apikey", &idx.api_key);
        }
        if let Some(cat) = query.category.as_deref() {
            if !cat.is_empty() && cat != "*" {
                pairs.append_pair("cat", cat);
            }
        }
        match query.search_type {
            NewznabSearchType::TvSearch => {
                if let Some(ref s) = query.season {
                    if !s.is_empty() {
                        pairs.append_pair("season", s);
                    }
                }
                if let Some(ref ep) = query.ep {
                    if !ep.is_empty() {
                        pairs.append_pair("ep", ep);
                    }
                }
                for (name, value) in [
                    ("rid", &query.rid),
                    ("traktid", &query.traktid),
                    ("tvmazeid", &query.tvmazeid),
                ] {
                    if let Some(v) = value {
                        pairs.append_pair(name, v);
                    }
                }
                if let Some(ref tvdb) = query.tvdbid {
                    if !tvdb.is_empty() {
                        pairs.append_pair("tvdbid", tvdb);
                    }
                }
                if let Some(ref imdb) = query.imdbid {
                    if !imdb.is_empty() {
                        pairs.append_pair("imdbid", imdb);
                    }
                }
                if let Some(ref tmdb) = query.tmdbid {
                    if !tmdb.is_empty() {
                        pairs.append_pair("tmdbid", tmdb);
                    }
                }
            }
            NewznabSearchType::Movie => {
                if let Some(ref imdb) = query.imdbid {
                    if !imdb.is_empty() {
                        pairs.append_pair("imdbid", imdb);
                    }
                }
                if let Some(ref tmdb) = query.tmdbid {
                    if !tmdb.is_empty() {
                        pairs.append_pair("tmdbid", tmdb);
                    }
                }
            }
            NewznabSearchType::Search => {}
        }
        pairs.append_pair("extended", "1");
        pairs.append_pair("offset", &offset.to_string());
        pairs.append_pair("limit", &limit.to_string());
    }
    let (body, permit) = fetch_indexer_xml_scheduled(
        cfg,
        idx,
        url,
        has_credentials,
        scheduler,
        cancel,
        auth_scope,
        pre_send_check,
        guard,
        false,
        None,
    )
    .await?;

    let (parsed, total) =
        crate::rss::parse_rss_page(&body).map_err(|e| redact_urls_in_text(&e.to_string()))?;
    if let Some(p) = permit {
        p.finish_success();
    }
    Ok((
        parsed
            .into_iter()
            .map(|e| IndexerSearchItem {
                indexer: idx.name.clone(),
                guid: e.guid,
                title: e.title,
                download_url: e.url,
                details_url: if !idx.api_key.is_empty() && e.details_url.contains(&idx.api_key) {
                    String::new()
                } else {
                    e.details_url
                },
                metadata: e.metadata,
                password: e.password,
                category: e.category,
                size_bytes: e.size_bytes,
                pub_date: e.pub_date,
                thumbnail_url: e.thumbnail_url,
                thumbnail_candidates: e.thumbnail_candidates,
            })
            .collect(),
        total,
    ))
}

#[cfg(test)]
mod tests;
