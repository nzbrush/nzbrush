//! Bounded, TTL-enforced in-memory cache for indexer search results.
//!
//! Security invariant: this cache NEVER stores plaintext indexer API keys.
//! Each cached item holds only pre-scrubbed display fields plus a [`TokenResourceRef`]
//! (which strips same-origin indexer API keys from RAM) bound to `(indexer_id, credential_version)`.
//! On a cache hit, callers verify each item against the live enabled indexer configuration and
//! mint fresh single-use download tokens via `SearchTokenStore::mint_from_resource`.

use crate::search_tokens::{sanitize_upstream_field, TokenResourceRef};
use nzbrush_core::config::Config;
use nzbrush_engine::indexer::{IndexerCaps, IndexerSearchQuery, NewznabSearchType};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use url::Url;

/// Time-to-live for cached search result pages (5 minutes).
pub const SEARCH_CACHE_TTL_SECS: u64 = 300;

/// Maximum number of cached search result pages retained in memory.
pub const SEARCH_CACHE_MAX_ENTRIES: usize = 64;

/// Time-to-live for cached indexer `t=caps` capabilities (1 hour).
pub const INDEXER_CAPS_CACHE_TTL_SECS: u64 = 3600;

/// Maximum number of cached indexer `t=caps` entries retained in memory.
pub const INDEXER_CAPS_CACHE_MAX_ENTRIES: usize = 64;

/// Stable fingerprint of a single enabled indexer's search-relevant configuration.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnabledIndexerFingerprint {
    pub id: String,
    pub name: String,
    pub url: String,
    pub credential_version: u64,
    pub revision: u64,
    pub use_proxy: bool,
    pub api_limit_enabled: bool,
    pub api_limit_count: Option<u32>,
    pub api_limit_window_hours: Option<u32>,
}

impl std::fmt::Debug for EnabledIndexerFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url_origin = Url::parse(self.url.trim())
            .ok()
            .and_then(|u| {
                u.host_str().map(|host| match u.port() {
                    Some(port) => format!("{}://{host}:{port}", u.scheme()),
                    None => format!("{}://{host}", u.scheme()),
                })
            })
            .unwrap_or_else(|| "<redacted>".to_string());
        f.debug_struct("EnabledIndexerFingerprint")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("url_origin", &url_origin)
            .field("credential_version", &self.credential_version)
            .field("revision", &self.revision)
            .field("use_proxy", &self.use_proxy)
            .field("api_limit_enabled", &self.api_limit_enabled)
            .field("api_limit_count", &self.api_limit_count)
            .field("api_limit_window_hours", &self.api_limit_window_hours)
            .finish()
    }
}

/// Stable fingerprint of global search enablement plus all currently enabled indexers.
///
/// Any indexer mutation, enable/disable toggle, credential/key change, URL change, quota change,
/// proxy toggle, or deletion changes this fingerprint and automatically misses the cache.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnabledIndexersFingerprint {
    pub search_enabled: bool,
    pub indexers: Vec<EnabledIndexerFingerprint>,
}

impl EnabledIndexersFingerprint {
    pub fn from_config(cfg: &Config) -> Self {
        let mut indexers: Vec<EnabledIndexerFingerprint> = cfg
            .indexers
            .iter()
            .filter(|idx| idx.enabled)
            .map(|idx| EnabledIndexerFingerprint {
                id: idx.id.clone(),
                name: idx.name.clone(),
                url: idx.url.clone(),
                credential_version: idx.credential_version,
                revision: idx.revision,
                use_proxy: idx.use_proxy,
                api_limit_enabled: idx.api_limit_count.is_some(),
                api_limit_count: idx.api_limit_count,
                api_limit_window_hours: idx.api_limit_window_hours,
            })
            .collect();
        indexers.sort();
        Self {
            search_enabled: cfg.search_enabled,
            indexers,
        }
    }
}

/// Normalized cache lookup key for `mode=search_indexers`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SearchCacheKey {
    pub search_type: NewznabSearchType,
    pub query: String,
    pub category: String,
    pub season: String,
    pub ep: String,
    pub imdbid: String,
    pub tvdbid: String,
    pub rid: String,
    pub traktid: String,
    pub tvmazeid: String,
    pub tmdbid: String,
    pub offset: usize,
    pub limit: usize,
    pub fingerprint: EnabledIndexersFingerprint,
}

impl SearchCacheKey {
    pub fn from_request(
        query: &str,
        category: Option<&str>,
        offset: usize,
        limit: usize,
        cfg: &Config,
    ) -> Self {
        let req = IndexerSearchQuery::simple(query, category);
        Self::from_structured_request(&req, offset, limit, cfg)
    }

    pub fn from_structured_request(
        req: &IndexerSearchQuery,
        offset: usize,
        limit: usize,
        cfg: &Config,
    ) -> Self {
        let norm_opt =
            |opt: &Option<String>| opt.as_deref().unwrap_or("").trim().to_ascii_lowercase();
        Self {
            search_type: req.search_type,
            query: req.query.trim().to_ascii_lowercase(),
            category: norm_opt(&req.category),
            season: norm_opt(&req.season),
            ep: norm_opt(&req.ep),
            imdbid: norm_opt(&req.imdbid),
            tvdbid: norm_opt(&req.tvdbid),
            rid: norm_opt(&req.rid),
            traktid: norm_opt(&req.traktid),
            tvmazeid: norm_opt(&req.tvmazeid),
            tmdbid: norm_opt(&req.tmdbid),
            offset,
            limit,
            fingerprint: EnabledIndexersFingerprint::from_config(cfg),
        }
    }
}

/// Pre-scrubbed search result item stored in the in-memory search cache.
///
/// Never holds plaintext indexer API keys or sensitive/external resource URLs; `resource`
/// must satisfy `TokenResourceRef::is_cache_safe` (stripping same-origin API keys from RAM
/// and re-attaching them only upon single-use token redemption).
#[derive(Clone, PartialEq, Eq)]
pub struct CachedSearchItem {
    pub indexer_id: String,
    pub credential_version: u64,
    pub resource: TokenResourceRef,
    pub indexer: String,
    pub guid: String,
    pub release_id: Option<String>,
    pub title: String,
    pub download_url: String,
    pub details_url: String,
    pub metadata_key: Option<String>,
    pub metadata: nzbrush_engine::indexer::metadata::SearchMetadata,
    pub password: bool,
    pub thumbnail_url: Option<String>,
    pub category: String,
    pub size_bytes: u64,
    pub pub_date: i64,
}

impl std::fmt::Debug for CachedSearchItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedSearchItem")
            .field("indexer_id", &self.indexer_id)
            .field("credential_version", &self.credential_version)
            .field("resource", &self.resource)
            .field("indexer", &self.indexer)
            .field("guid", &"<redacted>")
            .field("title", &self.title)
            .field("download_url", &"<redacted>")
            .field("has_thumbnail_url", &self.thumbnail_url.is_some())
            .field("category", &self.category)
            .field("size_bytes", &self.size_bytes)
            .field("pub_date", &self.pub_date)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct CachedSearchEntry {
    items: Vec<CachedSearchItem>,
    total_available: u64,
    inserted_at: Instant,
    last_accessed: Instant,
    access_seq: u64,
}

/// Bounded, TTL-enforced LRU cache for search result pages.
pub struct SearchResultCache {
    entries: HashMap<SearchCacheKey, CachedSearchEntry>,
    max_capacity: usize,
    ttl: Duration,
    next_seq: u64,
}

impl std::fmt::Debug for SearchResultCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchResultCache")
            .field("entries_len", &self.entries.len())
            .field("max_capacity", &self.max_capacity)
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl Default for SearchResultCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SearchResultCache {
    pub fn new() -> Self {
        Self::with_limits(
            SEARCH_CACHE_MAX_ENTRIES,
            Duration::from_secs(SEARCH_CACHE_TTL_SECS),
        )
    }

    pub fn with_limits(max_capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_capacity: max_capacity.max(1),
            ttl: ttl.max(Duration::from_secs(1)),
            next_seq: 0,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    pub fn prune_expired_at(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.inserted_at) < ttl);
    }

    /// Lookup `key` using the current monotonic clock, returning `(items, total_available, age_secs)` on hit.
    pub fn get(&mut self, key: &SearchCacheKey) -> Option<(Vec<CachedSearchItem>, u64, u64)> {
        self.get_at(key, Instant::now())
    }

    /// Lookup `key` at an explicit monotonic timestamp `now`, returning `(items, total_available, age_secs)` on hit.
    pub fn get_at(
        &mut self,
        key: &SearchCacheKey,
        now: Instant,
    ) -> Option<(Vec<CachedSearchItem>, u64, u64)> {
        let age = {
            let entry = self.entries.get(key)?;
            now.saturating_duration_since(entry.inserted_at)
        };
        if age >= self.ttl {
            self.entries.remove(key);
            return None;
        }
        let seq = self.alloc_seq();
        let entry = self.entries.get_mut(key)?;
        entry.last_accessed = now;
        entry.access_seq = seq;
        Some((entry.items.clone(), entry.total_available, age.as_secs()))
    }

    /// Insert or refresh `key` with `items` using the current monotonic clock.
    pub fn insert(
        &mut self,
        key: SearchCacheKey,
        items: Vec<CachedSearchItem>,
        total_available: u64,
    ) {
        self.insert_at(key, items, total_available, Instant::now());
    }

    /// Insert or refresh `key` at an explicit monotonic timestamp `now`, pruning expired entries
    /// and evicting the least-recently-used entry when at capacity.
    pub fn insert_at(
        &mut self,
        key: SearchCacheKey,
        items: Vec<CachedSearchItem>,
        total_available: u64,
        now: Instant,
    ) {
        self.prune_expired_at(now);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_capacity {
            let target_len = self.max_capacity.saturating_sub(1);
            while self.entries.len() > target_len {
                let oldest_key = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| (e.last_accessed, e.access_seq))
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest_key {
                    self.entries.remove(&k);
                } else {
                    break;
                }
            }
        }
        let seq = self.alloc_seq();
        self.entries.insert(
            key,
            CachedSearchEntry {
                items,
                total_available,
                inserted_at: now,
                last_accessed: now,
                access_seq: seq,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Scrub all upstream-supplied category and supported-parameter fields on [`IndexerCaps`]
/// against known indexer secrets before caching or returning in API responses.
pub fn scrub_indexer_caps(mut caps: IndexerCaps, secrets: &[String]) -> IndexerCaps {
    let scrub_list = |items: Vec<String>| -> Vec<String> {
        items
            .into_iter()
            .map(|p| sanitize_upstream_field(&p, secrets))
            .filter(|p| !p.is_empty())
            .collect()
    };
    caps.supported_params = scrub_list(caps.supported_params);
    caps.search_supported_params = scrub_list(caps.search_supported_params);
    caps.tv_supported_params = scrub_list(caps.tv_supported_params);
    caps.movie_supported_params = scrub_list(caps.movie_supported_params);
    caps.music_supported_params = scrub_list(caps.music_supported_params);
    caps.audio_supported_params = scrub_list(caps.audio_supported_params);
    caps.book_supported_params = scrub_list(caps.book_supported_params);
    caps.categories = caps
        .categories
        .into_iter()
        .map(|mut c| {
            c.id = sanitize_upstream_field(&c.id, secrets);
            c.name = sanitize_upstream_field(&c.name, secrets);
            c.parent_id = c
                .parent_id
                .map(|pid| sanitize_upstream_field(&pid, secrets))
                .filter(|pid| !pid.is_empty());
            c
        })
        .filter(|c| !c.id.is_empty() && !c.name.is_empty())
        .collect();
    caps
}

/// Cache key for a single saved indexer's `t=caps` response.
///
/// Keyed by `(indexer_id, revision, credential_version)` so any config edit or credential
/// rotation automatically invalidates cached capabilities. Never stores plaintext API keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IndexerCapsCacheKey {
    pub indexer_id: String,
    pub revision: u64,
    pub credential_version: u64,
}

/// Pre-scrubbed cached capabilities entry for a single saved indexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedIndexerCaps {
    /// `Some(caps)` when the indexer returned `<caps>` XML; `None` when it returned RSS only.
    pub caps: Option<IndexerCaps>,
}

#[derive(Debug, Clone)]
struct CachedIndexerCapsEntry {
    value: CachedIndexerCaps,
    inserted_at: Instant,
    last_accessed: Instant,
    access_seq: u64,
}

/// Bounded, TTL-enforced LRU cache for per-indexer Newznab `t=caps` capabilities.
pub struct IndexerCapsCache {
    entries: HashMap<IndexerCapsCacheKey, CachedIndexerCapsEntry>,
    max_capacity: usize,
    ttl: Duration,
    next_seq: u64,
}

impl std::fmt::Debug for IndexerCapsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexerCapsCache")
            .field("entries_len", &self.entries.len())
            .field("max_capacity", &self.max_capacity)
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl Default for IndexerCapsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl IndexerCapsCache {
    pub fn new() -> Self {
        Self::with_limits(
            INDEXER_CAPS_CACHE_MAX_ENTRIES,
            Duration::from_secs(INDEXER_CAPS_CACHE_TTL_SECS),
        )
    }

    pub fn with_limits(max_capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_capacity: max_capacity.max(1),
            ttl: ttl.max(Duration::from_secs(1)),
            next_seq: 0,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    pub fn prune_expired_at(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.inserted_at) < ttl);
    }

    pub fn get(&mut self, key: &IndexerCapsCacheKey) -> Option<(CachedIndexerCaps, u64)> {
        self.get_at(key, Instant::now())
    }

    pub fn get_at(
        &mut self,
        key: &IndexerCapsCacheKey,
        now: Instant,
    ) -> Option<(CachedIndexerCaps, u64)> {
        let age = {
            let entry = self.entries.get(key)?;
            now.saturating_duration_since(entry.inserted_at)
        };
        if age >= self.ttl {
            self.entries.remove(key);
            return None;
        }
        let seq = self.alloc_seq();
        let entry = self.entries.get_mut(key)?;
        entry.last_accessed = now;
        entry.access_seq = seq;
        Some((entry.value.clone(), age.as_secs()))
    }

    pub fn insert(&mut self, key: IndexerCapsCacheKey, value: CachedIndexerCaps) {
        self.insert_at(key, value, Instant::now());
    }

    pub fn insert_at(&mut self, key: IndexerCapsCacheKey, value: CachedIndexerCaps, now: Instant) {
        if key.indexer_id.is_empty() {
            return;
        }
        self.prune_expired_at(now);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_capacity {
            let target_len = self.max_capacity.saturating_sub(1);
            while self.entries.len() > target_len {
                let oldest_key = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| (e.last_accessed, e.access_seq))
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest_key {
                    self.entries.remove(&k);
                } else {
                    break;
                }
            }
        }
        let seq = self.alloc_seq();
        self.entries.insert(
            key,
            CachedIndexerCapsEntry {
                value,
                inserted_at: now,
                last_accessed: now,
                access_seq: seq,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::config::IndexerConfig;

    fn sample_cfg(indexers: Vec<IndexerConfig>) -> Config {
        Config {
            search_enabled: true,
            indexers,
            ..Default::default()
        }
    }

    fn sample_indexer(id: &str, name: &str, ver: u64, rev: u64) -> IndexerConfig {
        IndexerConfig {
            id: id.into(),
            credential_version: ver,
            revision: rev,
            name: name.into(),
            url: "http://127.0.0.1:8080/api".into(),
            api_key: "SECRET_KEY_MUST_NOT_BE_STORED".into(),
            enabled: true,
            ..Default::default()
        }
    }

    fn sample_item(idx: &IndexerConfig) -> CachedSearchItem {
        let dl = format!(
            "http://127.0.0.1:8080/api?t=get&id=1&apikey={}",
            idx.api_key
        );
        CachedSearchItem {
            indexer_id: idx.id.clone(),
            credential_version: idx.credential_version,
            resource: TokenResourceRef::from_download_url(idx, &dl),
            indexer: idx.name.clone(),
            release_id: None,
            guid: "guid-1".into(),
            title: "Ubuntu.24.04".into(),
            download_url: "http://127.0.0.1:8080/api".into(),
            metadata_key: None,
            metadata: Default::default(),
            details_url: String::new(),
            password: false,
            thumbnail_url: None,
            category: "Apps".into(),
            size_bytes: 1024,
            pub_date: 1_700_000_000,
        }
    }

    #[test]
    fn key_normalizes_query_and_category_and_captures_indexer_fingerprint() {
        let idx = sample_indexer("id-1", "alpha", 1, 1);
        let cfg = sample_cfg(vec![idx.clone()]);
        let k1 = SearchCacheKey::from_request("  Linux ISO ", Some(" 2000 "), 0, 25, &cfg);
        let k2 = SearchCacheKey::from_request("linux iso", Some("2000"), 0, 25, &cfg);
        assert_eq!(k1, k2);

        // Mutating any tracked indexer field or search_enabled produces a distinct key.
        let mut cfg_disabled_search = cfg.clone();
        cfg_disabled_search.search_enabled = false;
        assert_ne!(
            k1,
            SearchCacheKey::from_request("linux iso", Some("2000"), 0, 25, &cfg_disabled_search)
        );

        let mut cfg_ver = cfg.clone();
        cfg_ver.indexers[0].credential_version += 1;
        assert_ne!(
            k1,
            SearchCacheKey::from_request("linux iso", Some("2000"), 0, 25, &cfg_ver)
        );

        let mut cfg_rev = cfg.clone();
        cfg_rev.indexers[0].revision += 1;
        assert_ne!(
            k1,
            SearchCacheKey::from_request("linux iso", Some("2000"), 0, 25, &cfg_rev)
        );

        let mut cfg_proxy = cfg.clone();
        cfg_proxy.indexers[0].use_proxy = false;
        assert_ne!(
            k1,
            SearchCacheKey::from_request("linux iso", Some("2000"), 0, 25, &cfg_proxy)
        );

        let mut cfg_quota = cfg.clone();
        cfg_quota.indexers[0].api_limit_count = Some(50);
        cfg_quota.indexers[0].api_limit_window_hours = Some(24);
        assert_ne!(
            k1,
            SearchCacheKey::from_request("linux iso", Some("2000"), 0, 25, &cfg_quota)
        );
    }

    #[test]
    fn cache_enforces_ttl_and_lru_eviction_and_strips_api_key() {
        let idx = sample_indexer("id-1", "alpha", 1, 1);
        let cfg = sample_cfg(vec![idx.clone()]);
        let item = sample_item(&idx);
        match &item.resource {
            TokenResourceRef::KeylessIndexerResource {
                base_url_without_key,
                key_param,
            } => {
                assert!(!base_url_without_key.contains(&idx.api_key));
                assert_eq!(key_param.as_deref(), Some("apikey"));
            }
            other => panic!("expected KeylessIndexerResource, got {other:?}"),
        }

        let mut cache = SearchResultCache::with_limits(2, Duration::from_secs(300));
        let t0 = nzbrush_test_support::epoch();

        let k1 = SearchCacheKey::from_request("one", None, 0, 25, &cfg);
        let k2 = SearchCacheKey::from_request("two", None, 0, 25, &cfg);
        let k3 = SearchCacheKey::from_request("three", None, 0, 25, &cfg);

        cache.insert_at(k1.clone(), vec![item.clone()], 31, t0);
        cache.insert_at(
            k2.clone(),
            vec![item.clone()],
            31,
            t0 + Duration::from_secs(1),
        );
        // Touch k1 so k2 becomes least recently used.
        let (hit, total, age) = cache
            .get_at(&k1, t0 + Duration::from_secs(5))
            .expect("k1 hit");
        assert_eq!(hit.len(), 1);
        assert_eq!(age, 5);
        assert_eq!(total, 31);

        // Inserting k3 evicts k2 (LRU), keeping k1 and k3.
        cache.insert_at(k3.clone(), vec![item], 31, t0 + Duration::from_secs(6));
        assert_eq!(cache.len(), 2);
        assert!(cache.get_at(&k2, t0 + Duration::from_secs(7)).is_none());
        assert!(cache.get_at(&k1, t0 + Duration::from_secs(7)).is_some());
        assert!(cache.get_at(&k3, t0 + Duration::from_secs(7)).is_some());

        // After TTL elapses (300s), k1 expires.
        assert!(cache.get_at(&k1, t0 + Duration::from_secs(300)).is_none());
    }

    #[test]
    fn debug_impls_redact_urls_and_secrets_on_cached_items_and_cache() {
        let mut idx = sample_indexer("id-1", "alpha", 1, 1);
        idx.url = "https://user:pw@idx.example:8443/api?apikey=URL_SECRET_777".into();
        let cfg = sample_cfg(vec![idx.clone()]);

        let item = CachedSearchItem {
            indexer_id: idx.id.clone(),
            credential_version: idx.credential_version,
            resource: TokenResourceRef::ExternalUrl(
                "https://cdn.example/dl/EXT_SECRET_111/file.nzb?token=SIGNED_222".into(),
            ),
            indexer: idx.name.clone(),
            release_id: None,
            guid: "https://idx.example/details/GUID_SECRET_333".into(),
            title: "Ubuntu.24.04".into(),
            download_url: "https://idx.example/dl/DL_SECRET_444/file.nzb?sig=SIG_555".into(),
            metadata_key: None,
            metadata: Default::default(),
            details_url: String::new(),
            password: false,
            thumbnail_url: Some("https://img.example/cover/THUMB_666.jpg".into()),
            category: "Apps".into(),
            size_bytes: 1024,
            pub_date: 1_700_000_000,
        };

        let item_dbg = format!("{item:?}");
        for forbidden in [
            "EXT_SECRET_111",
            "SIGNED_222",
            "GUID_SECRET_333",
            "DL_SECRET_444",
            "SIG_555",
            "THUMB_666",
            "cdn.example",
            "img.example",
        ] {
            assert!(
                !item_dbg.contains(forbidden),
                "CachedSearchItem Debug leaked `{forbidden}`: {item_dbg}"
            );
        }
        assert!(item_dbg.contains("has_thumbnail_url: true"));

        let key = SearchCacheKey::from_request("ubuntu", None, 0, 25, &cfg);
        let key_dbg = format!("{key:?}");
        assert!(!key_dbg.contains("URL_SECRET_777"));
        assert!(!key_dbg.contains("user"));
        assert!(!key_dbg.contains("pw"));
        assert!(key_dbg.contains("https://idx.example:8443"));

        let mut cache = SearchResultCache::new();
        cache.insert(key, vec![item], 1);
        let cache_dbg = format!("{cache:?}");
        assert!(cache_dbg.contains("entries_len: 1"));
        assert!(!cache_dbg.contains("EXT_SECRET_111"));
        assert!(!cache_dbg.contains("URL_SECRET_777"));
        assert!(!cache_dbg.contains("DL_SECRET_444"));
        assert!(!cache_dbg.contains("Ubuntu.24.04"));
    }

    #[test]
    fn structured_search_cache_key_isolates_modes_and_ids() {
        let idx = sample_indexer("id-1", "alpha", 1, 1);
        let cfg = sample_cfg(vec![idx]);

        let q_general = IndexerSearchQuery::from_raw_params(
            Some("search"),
            Some("Matrix"),
            Some("2000"),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let q_movie = IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some("Matrix"),
            Some("2000"),
            None,
            None,
            Some("tt0133093"),
            None,
            Some("603"),
        )
        .unwrap();
        let q_movie_alt = IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some("  matrix "),
            Some("2000"),
            None,
            None,
            Some("0133093"),
            None,
            Some("603"),
        )
        .unwrap();
        let q_movie_other_imdb = IndexerSearchQuery::from_raw_params(
            Some("movie"),
            Some("Matrix"),
            Some("2000"),
            None,
            None,
            Some("tt0234215"),
            None,
            Some("603"),
        )
        .unwrap();
        let q_tv_s1 = IndexerSearchQuery::from_raw_params(
            Some("tvsearch"),
            Some("Matrix"),
            Some("5000"),
            Some("1"),
            Some("01"),
            None,
            Some("121361"),
            None,
        )
        .unwrap();
        let q_tv_s2 = IndexerSearchQuery::from_raw_params(
            Some("tvsearch"),
            Some("Matrix"),
            Some("5000"),
            Some("2"),
            Some("01"),
            None,
            Some("121361"),
            None,
        )
        .unwrap();

        let k_gen = SearchCacheKey::from_structured_request(&q_general, 0, 25, &cfg);
        let k_mov = SearchCacheKey::from_structured_request(&q_movie, 0, 25, &cfg);
        let k_mov_alt = SearchCacheKey::from_structured_request(&q_movie_alt, 0, 25, &cfg);
        let k_mov_other = SearchCacheKey::from_structured_request(&q_movie_other_imdb, 0, 25, &cfg);
        let k_tv1 = SearchCacheKey::from_structured_request(&q_tv_s1, 0, 25, &cfg);
        let k_tv2 = SearchCacheKey::from_structured_request(&q_tv_s2, 0, 25, &cfg);

        assert_eq!(k_mov, k_mov_alt);
        assert_ne!(k_gen, k_mov);
        assert_ne!(k_mov, k_mov_other);
        assert_ne!(k_mov, k_tv1);
        assert_ne!(k_tv1, k_tv2);
    }

    #[test]
    fn indexer_caps_cache_enforces_ttl_lru_key_versioning_and_scrubs_secrets() {
        let mut cache = IndexerCapsCache::with_limits(2, Duration::from_secs(3600));
        let t0 = nzbrush_test_support::epoch();

        let k1 = IndexerCapsCacheKey {
            indexer_id: "idx-1".into(),
            revision: 1,
            credential_version: 1,
        };
        let k1_rev2 = IndexerCapsCacheKey {
            indexer_id: "idx-1".into(),
            revision: 2,
            credential_version: 1,
        };
        let k2 = IndexerCapsCacheKey {
            indexer_id: "idx-2".into(),
            revision: 1,
            credential_version: 1,
        };
        let k3 = IndexerCapsCacheKey {
            indexer_id: "idx-3".into(),
            revision: 1,
            credential_version: 1,
        };
        let k_empty = IndexerCapsCacheKey {
            indexer_id: String::new(),
            revision: 1,
            credential_version: 1,
        };

        let mut raw_caps = IndexerCaps {
            max_limit: Some(100),
            search_available: true,
            tv_search_available: true,
            supported_params: vec!["q".into(), "SECRET_CAPS_999".into()],
            tv_supported_params: vec!["season".into(), "SECRET_CAPS_999".into()],
            categories: vec![nzbrush_engine::indexer::IndexerCategoryCap {
                id: "5000".into(),
                name: "TV SECRET_CAPS_999".into(),
                parent_id: None,
            }],
            ..Default::default()
        };
        raw_caps = scrub_indexer_caps(raw_caps, &["SECRET_CAPS_999".into()]);
        let caps_json = serde_json::to_string(&raw_caps).unwrap();
        assert!(
            !caps_json.contains("SECRET_CAPS_999"),
            "caps leaked secret: {caps_json}"
        );

        let entry = CachedIndexerCaps {
            caps: Some(raw_caps),
        };
        cache.insert_at(k_empty.clone(), entry.clone(), t0);
        assert!(cache.is_empty(), "empty indexer_id must never be cached");

        cache.insert_at(k1.clone(), entry.clone(), t0);
        cache.insert_at(k2.clone(), entry.clone(), t0 + Duration::from_secs(1));
        assert!(cache
            .get_at(&k1_rev2, t0 + Duration::from_secs(2))
            .is_none());

        // Touch k1 so k2 is evicted on inserting k3
        let (hit, age) = cache
            .get_at(&k1, t0 + Duration::from_secs(10))
            .expect("k1 hit");
        assert_eq!(age, 10);
        assert!(hit.caps.is_some());

        cache.insert_at(k3.clone(), entry, t0 + Duration::from_secs(11));
        assert_eq!(cache.len(), 2);
        assert!(cache.get_at(&k2, t0 + Duration::from_secs(12)).is_none());
        assert!(cache.get_at(&k1, t0 + Duration::from_secs(12)).is_some());
        assert!(cache.get_at(&k3, t0 + Duration::from_secs(12)).is_some());

        // Expires after 1h TTL
        assert!(cache.get_at(&k1, t0 + Duration::from_secs(3600)).is_none());
    }
}
