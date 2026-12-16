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
use nzbrush_core::config::{
    redact_url_secrets, redact_urls_in_text, Config, IndexerConfig, ProxyConfig,
};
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
                tmdbid: None,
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
            },
        };
        Ok(normalized)
    }

    /// Return whether at least one structured media ID applicable to `search_type` is present.
    pub fn has_active_structured_id(&self) -> bool {
        match self.search_type {
            NewznabSearchType::Search => false,
            NewznabSearchType::TvSearch => {
                self.imdbid.is_some() || self.tvdbid.is_some() || self.tmdbid.is_some()
            }
            NewznabSearchType::Movie => self.imdbid.is_some() || self.tmdbid.is_some(),
        }
    }

    /// Ensure the query has either a non-empty `q` or an applicable structured ID for `tvsearch`/`movie`.
    pub fn validate_executable(&self) -> Result<(), String> {
        if self.query.is_empty() && !self.has_active_structured_id() {
            return Err(
                "Search query 'q' is required (or provide imdbid, tvdbid, or tmdbid for tvsearch/movie)"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// Single normalized search hit from a built-in Newznab indexer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexerSearchItem {
    pub indexer: String,
    pub guid: String,
    pub title: String,
    pub download_url: String,
    pub category: String,
    pub size_bytes: u64,
    pub pub_date: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thumbnail_candidates: Vec<String>,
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
                on_abort,
            )
            .await;
            (order_idx, name, result)
        });
    }

    let deadline = tokio::time::Instant::now() + search_budget;
    let mut outcomes = Vec::with_capacity(pending.len());
    while !join_set.is_empty() {
        match tokio::time::timeout_at(deadline, join_set.join_next()).await {
            Ok(Some(Ok(outcome))) => {
                pending.remove(&outcome.0);
                outcomes.push(outcome);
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
                for (order_idx, name) in pending {
                    outcomes.push((order_idx, name, Err(timeout_msg.clone())));
                }
                break;
            }
        }
    }
    outcomes.sort_by_key(|(order_idx, _, _)| *order_idx);

    let mut seen_urls = std::collections::HashSet::new();
    for (_, name, result) in outcomes {
        match result {
            Ok(items) => {
                for item in items {
                    if seen_urls.insert(item.download_url.clone()) {
                        resp.items.push(item);
                    }
                }
            }
            Err(err) => {
                resp.errors.push((name, err));
            }
        }
    }

    resp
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
    let started = std::time::Instant::now();
    let mut url = Url::parse(&idx.url).map_err(|e| format!("Invalid indexer URL: {e}"))?;
    let has_credentials = !idx.api_key.is_empty() || url_has_credentials_or_signature(&url);
    validate_credentialed_http_scheme(&url, has_credentials)
        .map_err(|e| redact_urls_in_text(&e.to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("t", "caps");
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
        None,
    )
    .await?;

    if let Some(caps) = parse_newznab_caps_xml(&body).map_err(|e| redact_urls_in_text(&e))? {
        if let Some(p) = permit {
            p.finish_success();
        }
        return Ok(IndexerTestResult {
            items_found: 0,
            latency_ms: started.elapsed().as_millis() as u64,
            caps: Some(caps),
        });
    }

    let parsed = parse_rss_xml(&body).map_err(|e| redact_urls_in_text(&e.to_string()))?;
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
    on_abort: Option<Box<dyn FnOnce() + Send>>,
) -> Result<(String, Option<crate::origin_rate_limit::OriginPermitGuard>), String> {
    let request_dispatched = Arc::new(AtomicBool::new(false));
    let _abort_guard = LocalAbortGuard {
        on_abort,
        request_dispatched: Arc::clone(&request_dispatched),
    };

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
    redirect_cfg.pre_send_check = if _abort_guard.on_abort.is_some() {
        let dispatched = Arc::clone(&request_dispatched);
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
        direct_proxy = ProxyConfig {
            no_proxy: vec!["*".to_string()],
            ..ProxyConfig::default()
        };
        &direct_proxy
    };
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
    let headers = guarded.response.headers().clone();

    if code == 429 {
        let retry_after = parse_retry_after_header(&headers, scheduler);
        let permit = guarded.permit.take();
        drop(guarded);
        let wait = match permit {
            Some(p) => p.finish_rate_limited(retry_after),
            None => retry_after.unwrap_or_else(|| std::time::Duration::from_secs(2)),
        };
        let secs = duration_ceil_secs(wait).max(1);
        return Err(format!("Rate limited; retry after {secs}s"));
    }
    if code == 401 || code == 403 {
        let permit = guarded.permit.take();
        drop(guarded);
        if let Some(p) = permit {
            p.finish_auth_failed(auth_scope.as_ref(), format!("HTTP {status}"));
        }
        return Err(format!("Authentication failed (HTTP {status})"));
    }
    if !status.is_success() {
        drop(guarded);
        return Err(format!("HTTP {status}"));
    }

    // Keep `guarded.permit` alive across the entire bounded streaming XML read and settlement.
    let body = read_bounded_response_text(
        &mut guarded.response,
        MAX_XML_RESPONSE_BYTES,
        &url_str,
        &safe_url,
    )
    .await
    .map_err(|e| redact_urls_in_text(&e.to_string()))?;
    let permit = guarded.permit.take();
    drop(guarded);

    if let Some(api_err) = detect_newznab_xml_error(&body) {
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
    on_abort: Option<Box<dyn FnOnce() + Send>>,
) -> Result<Vec<IndexerSearchItem>, String> {
    let mut url = Url::parse(&idx.url).map_err(|e| format!("Invalid indexer URL: {e}"))?;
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
        on_abort,
    )
    .await?;

    let parsed = parse_rss_xml(&body).map_err(|e| redact_urls_in_text(&e.to_string()))?;
    if let Some(p) = permit {
        p.finish_success();
    }
    Ok(parsed
        .into_iter()
        .map(|e| IndexerSearchItem {
            indexer: idx.name.clone(),
            guid: e.guid,
            title: e.title,
            download_url: e.url,
            category: e.category,
            size_bytes: e.size_bytes,
            pub_date: e.pub_date,
            thumbnail_url: e.thumbnail_url,
            thumbnail_candidates: e.thumbnail_candidates,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin_rate_limit::{OriginKey, OriginSchedulerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_delayed_mock(
        delay: Duration,
        body: String,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let resp_body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn search_budget_returns_partial_fast_results_and_releases_slow_permits() {
        let fast_xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Fast.Indexer.Release</title><guid>fast-1</guid><enclosure url="http://127.0.0.1:9/fast.nzb" length="2048" type="application/x-nzb"/></item></channel></rss>"#.to_string();
        let slow_xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Slow.Indexer.Release</title><guid>slow-1</guid><enclosure url="http://127.0.0.1:9/slow.nzb" length="2048" type="application/x-nzb"/></item></channel></rss>"#.to_string();

        let (fast_port, fast_handle) =
            spawn_delayed_mock(Duration::from_millis(10), fast_xml).await;
        let (slow_port, slow_handle) = spawn_delayed_mock(Duration::from_secs(10), slow_xml).await;

        let scheduler = Arc::new(OriginHttpScheduler::new(OriginSchedulerConfig {
            min_start_interval: Duration::ZERO,
            ..Default::default()
        }));

        let slow_url = format!("http://127.0.0.1:{slow_port}/api");
        let origin_b = OriginKey::from_url_str(&slow_url).unwrap();

        let cfg = Config {
            search_enabled: true,
            proxy: ProxyConfig {
                no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
                ..Default::default()
            },
            indexers: vec![
                IndexerConfig {
                    id: "fast-id".into(),
                    credential_version: 1,
                    name: "fast_idx".into(),
                    url: format!("http://127.0.0.1:{fast_port}/api"),
                    api_key: "FastKey1".into(),
                    enabled: true,
                    ..Default::default()
                },
                IndexerConfig {
                    id: "slow-id".into(),
                    credential_version: 1,
                    name: "slow_idx".into(),
                    url: slow_url,
                    api_key: "SlowKey1".into(),
                    enabled: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let started = std::time::Instant::now();
        let resp = search_indexers_scheduled_with_budget(
            &cfg,
            "sample",
            None,
            0,
            10,
            Some(&scheduler),
            None,
            Duration::from_millis(250),
        )
        .await;
        let elapsed = started.elapsed();

        fast_handle.abort();
        slow_handle.abort();

        assert!(
            elapsed < Duration::from_millis(600),
            "expected budgeted search to return < 600ms, took {elapsed:?}"
        );
        assert_eq!(resp.items.len(), 1, "items={:?}", resp.items);
        assert_eq!(resp.items[0].indexer, "fast_idx");
        assert_eq!(resp.items[0].title, "Fast.Indexer.Release");

        assert_eq!(resp.errors.len(), 1, "errors={:?}", resp.errors);
        assert_eq!(resp.errors[0].0, "slow_idx");
        assert!(
            resp.errors[0].1.contains(
                "Search timed out after 1s; partial results returned from faster indexers"
            ),
            "unexpected timeout error: {}",
            resp.errors[0].1
        );

        // Aborted slow task MUST have dropped its OriginPermitGuard cleanly (ZERO leaked permits).
        assert_eq!(scheduler.active_permits_for(&origin_b), 0);
        assert_eq!(scheduler.waiter_count_for(&origin_b), 0);
        let permit_after = scheduler
            .acquire(&origin_b, None, Duration::from_secs(1), None, false)
            .await
            .expect("origin B must accept new permits immediately after aborted slow search");
        permit_after.finish_success();
        assert_eq!(scheduler.active_permits_for(&origin_b), 0);
    }

    async fn spawn_recording_mock(
        body: String,
    ) -> (
        u16,
        Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let resp_body = body.clone();
                let rec = Arc::clone(&recorded_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    rec.lock().unwrap().push(first_line);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        (port, recorded, handle)
    }

    #[tokio::test]
    async fn search_sends_extended_param_and_populates_thumbnail_url() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Extended.Cover.Release</title>
      <guid>ext-1</guid>
      <enclosure url="http://127.0.0.1:9/ext-1.nzb" length="4096" type="application/x-nzb"/>
      <newznab:attr name="coverurl" value="https://cdn.example/covers/ext-1.jpg"/>
    </item>
  </channel>
</rss>"#
            .to_string();
        let (port, recorded, handle) = spawn_recording_mock(xml).await;

        let cfg = Config {
            search_enabled: true,
            proxy: ProxyConfig {
                no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
                ..Default::default()
            },
            indexers: vec![IndexerConfig {
                id: "ext-id".into(),
                credential_version: 1,
                name: "ext_idx".into(),
                url: format!("http://127.0.0.1:{port}/api"),
                api_key: "ExtKey1".into(),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        };

        let resp = search_indexers(&cfg, "ubuntu", None, 0, 25).await;
        handle.abort();

        assert!(resp.errors.is_empty(), "errors={:?}", resp.errors);
        assert!(resp.quota_skipped.is_empty());
        assert_eq!(resp.items.len(), 1);
        assert_eq!(resp.items[0].title, "Extended.Cover.Release");
        assert_eq!(
            resp.items[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/covers/ext-1.jpg")
        );

        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].contains("extended=1"),
            "expected extended=1 in request line, got: {}",
            reqs[0]
        );
    }

    #[tokio::test]
    async fn search_quota_hook_skips_over_limit_indexer_and_rolls_back_on_local_abort() {
        let xml_a = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>IdxA.Item</title><guid>a-1</guid><enclosure url="http://127.0.0.1:9/a.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
        let xml_b = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>IdxB.Item</title><guid>b-1</guid><enclosure url="http://127.0.0.1:9/b.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
        let xml_c = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>IdxC.Item</title><guid>c-1</guid><enclosure url="http://127.0.0.1:9/c.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();

        let (port_a, rec_a, handle_a) = spawn_recording_mock(xml_a).await;
        let (port_b, rec_b, handle_b) = spawn_recording_mock(xml_b).await;
        let (port_c, rec_c, handle_c) = spawn_recording_mock(xml_c).await;

        let cfg = Config {
            search_enabled: true,
            proxy: ProxyConfig {
                no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
                ..Default::default()
            },
            indexers: vec![
                IndexerConfig {
                    id: "idx-a".into(),
                    credential_version: 1,
                    name: "idx_a".into(),
                    url: format!("http://127.0.0.1:{port_a}/api"),
                    api_key: "KeyA1".into(),
                    enabled: true,
                    ..Default::default()
                },
                IndexerConfig {
                    id: "idx-b".into(),
                    credential_version: 1,
                    name: "idx_b".into(),
                    url: format!("http://127.0.0.1:{port_b}/api"),
                    api_key: "KeyB1".into(),
                    enabled: true,
                    ..Default::default()
                },
                IndexerConfig {
                    id: "idx-c".into(),
                    credential_version: 1,
                    name: "idx_c".into(),
                    url: format!("http://127.0.0.1:{port_c}/api"),
                    api_key: "KeyC1".into(),
                    enabled: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let b_aborted = Arc::new(AtomicBool::new(false));
        let c_aborted = Arc::new(AtomicBool::new(false));
        let b_aborted_cb = Arc::clone(&b_aborted);
        let c_aborted_cb = Arc::clone(&c_aborted);

        let quota_factory: IndexerQuotaCheckFactory = Arc::new(move |idx: &IndexerConfig| {
            if idx.name == "idx_a" {
                IndexerSearchQuotaDecision::Skipped(IndexerQuotaSkipped {
                    indexer: idx.name.clone(),
                    used: 100,
                    limit: 100,
                    window_hours: 24,
                    retry_after_secs: 600,
                })
            } else if idx.name == "idx_b" {
                let flag = Arc::clone(&b_aborted_cb);
                IndexerSearchQuotaDecision::Proceed {
                    on_abort: Some(Box::new(move || {
                        flag.store(true, Ordering::SeqCst);
                    })),
                }
            } else {
                let flag = Arc::clone(&c_aborted_cb);
                IndexerSearchQuotaDecision::Proceed {
                    on_abort: Some(Box::new(move || {
                        flag.store(true, Ordering::SeqCst);
                    })),
                }
            }
        });

        let pre_send_factory: IndexerPreSendCheckFactory = Arc::new(|idx: &IndexerConfig| {
            if idx.name == "idx_c" {
                Some(Arc::new(|| Err("Indexer changed before send".to_string())))
            } else {
                None
            }
        });

        let resp = search_indexers_scheduled_with_hooks(
            &cfg,
            "linux",
            None,
            0,
            10,
            None,
            None,
            DEFAULT_SEARCH_BUDGET,
            Some(pre_send_factory),
            Some(quota_factory),
        )
        .await;

        handle_a.abort();
        handle_b.abort();
        handle_c.abort();

        // Indexer A was skipped by quota with 0 outbound HTTP requests.
        assert_eq!(rec_a.lock().unwrap().len(), 0);
        assert_eq!(
            resp.quota_skipped,
            vec![IndexerQuotaSkipped {
                indexer: "idx_a".into(),
                used: 100,
                limit: 100,
                window_hours: 24,
                retry_after_secs: 600,
            }]
        );

        // Indexer B proceeded normally and did NOT trigger on_abort.
        assert_eq!(rec_b.lock().unwrap().len(), 1);
        assert!(!b_aborted.load(Ordering::SeqCst));
        assert_eq!(resp.items.len(), 1);
        assert_eq!(resp.items[0].indexer, "idx_b");
        assert_eq!(resp.items[0].title, "IdxB.Item");

        // Indexer C failed pre_send_check locally -> 0 outbound HTTP requests AND on_abort fired.
        assert_eq!(rec_c.lock().unwrap().len(), 0);
        assert!(c_aborted.load(Ordering::SeqCst));
        assert_eq!(resp.errors.len(), 1);
        assert_eq!(resp.errors[0].0, "idx_c");
        assert!(resp.errors[0].1.contains("Indexer changed before send"));
    }

    #[tokio::test]
    async fn indexer_use_proxy_false_bypasses_unreachable_proxy_while_true_routes_through_it() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Direct.Bypass.Release</title><guid>direct-1</guid><enclosure url="http://127.0.0.1:9/direct.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
        let (mock_port, recorded, mock_handle) = spawn_recording_mock(xml).await;

        // Bind and immediately drop a local listener to obtain a guaranteed-closed proxy port.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_proxy_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let cfg = Config {
            search_enabled: true,
            proxy: ProxyConfig {
                http_proxy: Some(format!("http://127.0.0.1:{dead_proxy_port}")),
                no_proxy: Vec::new(),
                ..Default::default()
            },
            indexers: vec![
                IndexerConfig {
                    id: "direct-id".into(),
                    credential_version: 1,
                    name: "direct_idx".into(),
                    url: format!("http://127.0.0.1:{mock_port}/api"),
                    api_key: "DirectKey1".into(),
                    enabled: true,
                    use_proxy: false,
                    ..Default::default()
                },
                IndexerConfig {
                    id: "proxied-id".into(),
                    credential_version: 1,
                    name: "proxied_idx".into(),
                    url: format!("http://127.0.0.1:{mock_port}/api"),
                    api_key: "ProxiedKey1".into(),
                    enabled: true,
                    use_proxy: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let resp = search_indexers(&cfg, "sample", None, 0, 10).await;

        // Direct indexer bypassed the unreachable proxy and succeeded.
        assert_eq!(resp.items.len(), 1, "items={:?}", resp.items);
        assert_eq!(resp.items[0].indexer, "direct_idx");
        assert_eq!(resp.items[0].title, "Direct.Bypass.Release");

        // Proxied indexer routed through the unreachable proxy and failed instead of bypassing.
        assert_eq!(resp.errors.len(), 1, "errors={:?}", resp.errors);
        assert_eq!(resp.errors[0].0, "proxied_idx");
        assert_eq!(
            recorded.lock().unwrap().len(),
            1,
            "only direct_idx should have reached the mock server directly"
        );

        // Also verify test_indexer honors use_proxy identically.
        let direct_test = test_indexer(&cfg, &cfg.indexers[0]).await;
        assert!(
            direct_test.is_ok(),
            "use_proxy=false test_indexer must bypass proxy: {direct_test:?}"
        );
        let proxied_test = test_indexer(&cfg, &cfg.indexers[1]).await;
        assert!(
            proxied_test.is_err(),
            "use_proxy=true test_indexer must fail against unreachable proxy"
        );

        mock_handle.abort();
    }

    #[test]
    fn parse_newznab_caps_xml_extracts_limits_params_and_categories_with_cap() {
        let mut extra_cats = String::new();
        for i in 0..120 {
            extra_cats.push_str(&format!(r#"<subcat id="{}" name="Sub{i}"/>"#, 9000 + i));
        }
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <server version="0.1" title="TestIdx"/>
  <limits max="100" default="50"/>
  <searching>
    <search available="yes" supportedParams="q"/>
    <tv-search available="yes" supportedParams="q, season, ep, tvdbid"/>
    <movie-search available="yes" supportedParams="q, imdbid, tmdbid"/>
    <music-search available="no" supportedParams="artist,album"/>
  </searching>
  <categories>
    <category id="2000" name="Movies">
      <subcat id="2040" name="HD"/>
      <subcat id="2045" name="UHD"/>
    </category>
    <category id="5000" name="TV">
      <subcat id="5040" name="HD"/>
      {extra_cats}
    </category>
  </categories>
</caps>"#
        );

        let caps = parse_newznab_caps_xml(&xml)
            .expect("valid caps XML")
            .expect("caps detected");
        assert_eq!(caps.default_limit, Some(50));
        assert_eq!(caps.max_limit, Some(100));
        assert!(caps.search_available);
        assert!(caps.tv_search_available);
        assert!(caps.movie_search_available);
        assert!(!caps.music_search_available);
        assert_eq!(caps.search_supported_params, vec!["q"]);
        assert_eq!(
            caps.tv_supported_params,
            vec!["q", "season", "ep", "tvdbid"]
        );
        assert_eq!(caps.movie_supported_params, vec!["q", "imdbid", "tmdbid"]);
        assert!(caps.music_supported_params.is_empty());
        assert_eq!(
            caps.supported_params,
            vec!["q", "season", "ep", "tvdbid", "imdbid", "tmdbid"]
        );
        assert_eq!(caps.categories.len(), MAX_CAPS_CATEGORIES);
        assert_eq!(
            caps.categories[0],
            IndexerCategoryCap {
                id: "2000".into(),
                name: "Movies".into(),
                parent_id: None,
            }
        );
        assert_eq!(
            caps.categories[1],
            IndexerCategoryCap {
                id: "2040".into(),
                name: "Movies > HD".into(),
                parent_id: Some("2000".into()),
            }
        );
        assert_eq!(
            caps.categories[3],
            IndexerCategoryCap {
                id: "5000".into(),
                name: "TV".into(),
                parent_id: None,
            }
        );
        assert_eq!(
            caps.categories[4],
            IndexerCategoryCap {
                id: "5040".into(),
                name: "TV > HD".into(),
                parent_id: Some("5000".into()),
            }
        );

        // Non-caps RSS document returns Ok(None) for clean RSS fallback.
        let rss = r#"<?xml version="1.0"?><rss version="2.0"><channel></channel></rss>"#;
        assert!(parse_newznab_caps_xml(rss).unwrap().is_none());

        // Truncated <caps> XML returns Err.
        assert!(parse_newznab_caps_xml("<caps><limits max=\"100\"/>").is_err());
    }

    #[tokio::test]
    async fn test_indexer_detailed_fetches_caps_in_single_request() {
        let caps_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <limits default="25" max="100"/>
  <searching>
    <search available="yes" supportedParams="q"/>
    <tv-search available="yes" supportedParams="q,season,ep"/>
    <movie-search available="yes" supportedParams="q,imdbid"/>
  </searching>
  <categories>
    <category id="2000" name="Movies">
      <subcat id="2040" name="HD"/>
    </category>
  </categories>
</caps>"#;
        let (port, recorded, handle) = spawn_recording_mock(caps_xml.to_string()).await;
        let idx = IndexerConfig {
            id: "caps-idx".into(),
            credential_version: 1,
            name: "caps_idx".into(),
            url: format!("http://127.0.0.1:{port}/api"),
            api_key: "CapsKey123".into(),
            enabled: true,
            ..Default::default()
        };
        let cfg = Config {
            proxy: ProxyConfig {
                no_proxy: vec!["*".into()],
                ..Default::default()
            },
            indexers: vec![idx.clone()],
            ..Default::default()
        };

        let res = test_indexer_detailed_scheduled_with_check(&cfg, &idx, None, None, None)
            .await
            .expect("caps test should succeed");
        assert_eq!(res.items_found, 0);
        let caps = res.caps.expect("caps should be populated");
        assert_eq!(caps.default_limit, Some(25));
        assert_eq!(caps.max_limit, Some(100));
        assert_eq!(caps.supported_params, vec!["q", "season", "ep", "imdbid"]);
        assert_eq!(caps.categories.len(), 2);

        let reqs = recorded.lock().unwrap().clone();
        assert_eq!(
            reqs.len(),
            1,
            "expected exactly 1 outbound request: {reqs:?}"
        );
        assert!(reqs[0].contains("t=caps"), "expected t=caps: {reqs:?}");
        assert!(
            reqs[0].contains("apikey=CapsKey123"),
            "expected apikey: {reqs:?}"
        );

        handle.abort();
    }

    #[test]
    fn parse_newznab_caps_xml_records_all_searching_modes_and_per_mode_params() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<caps>
  <limits default="50" max="200"/>
  <searching>
    <search available="yes" supportedParams="q"/>
    <tv-search available="yes" supportedParams="q,tvdbid,season,ep,imdbid"/>
    <movie-search available="no" supportedParams="q,imdbid,tmdbid"/>
    <music-search available="yes" supportedParams="q,artist,album"/>
    <audio-search available="yes" supportedParams="q,track"/>
    <book-search available="yes" supportedParams="q,author,title"/>
  </searching>
  <categories>
    <category id="2000" name="Movies">
      <subcat id="2040" name="HD"/>
    </category>
    <category id="5000" name="TV">
      <subcat id="5040" name="TV > HD"/>
    </category>
  </categories>
</caps>"#;
        let caps = parse_newznab_caps_xml(xml)
            .expect("valid caps")
            .expect("caps present");
        assert!(caps.search_available);
        assert!(caps.tv_search_available);
        assert!(!caps.movie_search_available);
        assert!(caps.music_search_available);
        assert!(caps.audio_search_available);
        assert!(caps.book_search_available);
        assert_eq!(caps.search_supported_params, vec!["q"]);
        assert_eq!(
            caps.tv_supported_params,
            vec!["q", "tvdbid", "season", "ep", "imdbid"]
        );
        assert!(caps.movie_supported_params.is_empty());
        assert_eq!(caps.music_supported_params, vec!["q", "artist", "album"]);
        assert_eq!(caps.audio_supported_params, vec!["q", "track"]);
        assert_eq!(caps.book_supported_params, vec!["q", "author", "title"]);
        assert_eq!(caps.categories[0].parent_id, None);
        assert_eq!(caps.categories[1].parent_id.as_deref(), Some("2000"));
        assert_eq!(caps.categories[1].name, "Movies > HD");
        assert_eq!(caps.categories[3].parent_id.as_deref(), Some("5000"));
        assert_eq!(caps.categories[3].name, "TV > HD");
    }

    #[test]
    fn structured_search_query_validates_and_normalizes_fields() {
        let movie = IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some("  "),
            Some(" 2000 , 2040 "),
            Some("1"),
            Some("2"),
            Some(" TT0944947 "),
            Some("12345"),
            Some(" 603 "),
        )
        .expect("valid movie query");
        assert_eq!(movie.search_type, NewznabSearchType::Movie);
        assert_eq!(movie.query, "");
        assert_eq!(movie.category.as_deref(), Some("2000,2040"));
        assert_eq!(movie.imdbid.as_deref(), Some("0944947"));
        assert_eq!(movie.tmdbid.as_deref(), Some("603"));
        // Movie mode clears TV-only fields after validating them.
        assert_eq!(movie.season, None);
        assert_eq!(movie.ep, None);
        assert_eq!(movie.tvdbid, None);
        assert!(movie.validate_executable().is_ok());

        let tv = IndexerSearchQuery::from_raw_params(
            Some("tvsearch"),
            Some(""),
            None,
            Some("2025"),
            Some("E01-E02"),
            None,
            Some("121361"),
            None,
        )
        .expect("valid tv query");
        assert_eq!(tv.search_type, NewznabSearchType::TvSearch);
        assert_eq!(tv.season.as_deref(), Some("2025"));
        assert_eq!(tv.ep.as_deref(), Some("E01-E02"));
        assert_eq!(tv.tvdbid.as_deref(), Some("121361"));
        assert!(tv.validate_executable().is_ok());

        // Reject invalid IDs and control chars
        assert!(IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some("x"),
            None,
            None,
            None,
            Some("tt"),
            None,
            None
        )
        .is_err());
        assert!(IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some("x"),
            None,
            None,
            None,
            Some("tt123abc"),
            None,
            None
        )
        .is_err());
        // Non-ASCII multi-byte UTF-8 inputs (full-width digits, CJK, emoji) must return Err, never panic.
        for bad_imdb in [
            "１２３４５６７",
            "编号0133093",
            "映画0133093",
            "🎬0133093",
            "t１234567",
            "ｔｔ0133093",
        ] {
            assert!(
                IndexerSearchQuery::from_raw_params(
                    Some("movie"),
                    Some(""),
                    None,
                    None,
                    None,
                    Some(bad_imdb),
                    None,
                    None,
                )
                .is_err(),
                "expected Err for non-ASCII imdbid {bad_imdb:?}"
            );
        }
        // Mixed-case ASCII 'Tt' / 'tT' prefix is accepted and normalized cleanly.
        for good_imdb in ["tt0133093", "TT0133093", "Tt0133093", "tT0133093"] {
            let q = IndexerSearchQuery::from_raw_params(
                Some("movie"),
                Some(""),
                None,
                None,
                None,
                Some(good_imdb),
                None,
                None,
            )
            .expect("mixed-case tt prefix should parse");
            assert_eq!(q.imdbid.as_deref(), Some("0133093"));
        }
        assert!(IndexerSearchQuery::from_raw_params(
            Some("tvsearch"),
            Some("x"),
            None,
            None,
            None,
            None,
            Some("abc"),
            None
        )
        .is_err());
        assert!(IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some("x"),
            None,
            None,
            None,
            None,
            None,
            Some("12345678901234567")
        )
        .is_err());
        assert!(IndexerSearchQuery::from_raw_params(
            Some("tvsearch"),
            Some("x"),
            None,
            Some("1\r\n"),
            None,
            None,
            None,
            None
        )
        .is_err());
        assert!(IndexerSearchQuery::from_raw_params(
            Some("bogus"),
            Some("x"),
            None,
            None,
            None,
            None,
            None,
            None
        )
        .is_err());

        // Empty query without structured ID fails validate_executable
        let empty_search = IndexerSearchQuery::from_raw_params(
            Some("search"),
            Some("  "),
            None,
            None,
            None,
            Some("tt0944947"),
            None,
            None,
        )
        .unwrap();
        assert!(empty_search.validate_executable().is_err());
    }

    #[tokio::test]
    async fn structured_tvsearch_and_movie_send_expected_newznab_urls() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Structured.Hit</title><guid>s-1</guid><enclosure url="http://127.0.0.1:9/s.nzb" length="1024" type="application/x-nzb"/></item></channel></rss>"#.to_string();
        let (port, recorded, handle) = spawn_recording_mock(xml).await;

        let cfg = Config {
            search_enabled: true,
            proxy: ProxyConfig {
                no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
                ..Default::default()
            },
            indexers: vec![IndexerConfig {
                id: "struct-id".into(),
                credential_version: 1,
                name: "struct_idx".into(),
                url: format!("http://127.0.0.1:{port}/api"),
                api_key: "StructKey1".into(),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        };

        let tv_q = IndexerSearchQuery::from_raw_params(
            Some("tvsearch"),
            Some("Game of Thrones"),
            Some("5040"),
            Some("1"),
            Some("02"),
            Some("tt0944947"),
            Some("121361"),
            Some("1399"),
        )
        .unwrap();
        let r_tv = search_indexers_query(&cfg, &tv_q, 0, 25).await;
        assert!(r_tv.errors.is_empty());
        assert_eq!(r_tv.items.len(), 1);

        let movie_q = IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some(""),
            Some("2040"),
            None,
            None,
            Some("TT0133093"),
            None,
            Some("603"),
        )
        .unwrap();
        let r_movie = search_indexers_query(&cfg, &movie_q, 0, 10).await;
        assert!(r_movie.errors.is_empty());
        assert_eq!(r_movie.items.len(), 1);

        handle.abort();

        let reqs = recorded.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2, "reqs={reqs:?}");
        assert!(reqs[0].contains("t=tvsearch"), "req0={}", reqs[0]);
        assert!(reqs[0].contains("q=Game+of+Thrones"), "req0={}", reqs[0]);
        assert!(reqs[0].contains("cat=5040"), "req0={}", reqs[0]);
        assert!(reqs[0].contains("season=1"), "req0={}", reqs[0]);
        assert!(reqs[0].contains("ep=02"), "req0={}", reqs[0]);
        assert!(reqs[0].contains("tvdbid=121361"), "req0={}", reqs[0]);
        assert!(reqs[0].contains("imdbid=0944947"), "req0={}", reqs[0]);
        assert!(reqs[0].contains("tmdbid=1399"), "req0={}", reqs[0]);

        assert!(reqs[1].contains("t=movie"), "req1={}", reqs[1]);
        assert!(
            !reqs[1].contains("&q=") && !reqs[1].contains("?q="),
            "empty q must be omitted: {}",
            reqs[1]
        );
        assert!(reqs[1].contains("cat=2040"), "req1={}", reqs[1]);
        assert!(reqs[1].contains("imdbid=0133093"), "req1={}", reqs[1]);
        assert!(reqs[1].contains("tmdbid=603"), "req1={}", reqs[1]);
    }
}
