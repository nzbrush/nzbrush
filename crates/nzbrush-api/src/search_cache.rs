//! Bounded, TTL-enforced in-memory cache for indexer search results.
//!
//! Security invariant: this cache NEVER stores plaintext indexer API keys.
//! Each cached item holds only pre-scrubbed display fields plus a [`TokenResourceRef`]
//! (which strips same-origin indexer API keys from RAM) bound to `(indexer_id, credential_version)`.
//! On a cache hit, callers verify each item against the live enabled indexer configuration and
//! mint fresh single-use download tokens via `SearchTokenStore::mint_from_resource`.

use crate::search_tokens::TokenResourceRef;
use nzbrush_core::config::Config;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Time-to-live for cached search result pages (5 minutes).
pub const SEARCH_CACHE_TTL_SECS: u64 = 300;

/// Maximum number of cached search result pages retained in memory.
pub const SEARCH_CACHE_MAX_ENTRIES: usize = 64;

/// Stable fingerprint of a single enabled indexer's search-relevant configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
    pub query: String,
    pub category: String,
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
        Self {
            query: query.trim().to_ascii_lowercase(),
            category: category.unwrap_or("").trim().to_ascii_lowercase(),
            offset,
            limit,
            fingerprint: EnabledIndexersFingerprint::from_config(cfg),
        }
    }
}

/// Pre-scrubbed search result item stored in the in-memory search cache.
///
/// Never holds plaintext indexer API keys; `resource` uses [`TokenResourceRef`] which strips
/// same-origin API keys from RAM and re-attaches them only upon single-use token redemption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedSearchItem {
    pub indexer_id: String,
    pub credential_version: u64,
    pub resource: TokenResourceRef,
    pub indexer: String,
    pub guid: String,
    pub title: String,
    pub download_url: String,
    pub thumbnail_url: Option<String>,
    pub category: String,
    pub size_bytes: u64,
    pub pub_date: i64,
}

#[derive(Debug, Clone)]
struct CachedSearchEntry {
    items: Vec<CachedSearchItem>,
    inserted_at: Instant,
    last_accessed: Instant,
    access_seq: u64,
}

/// Bounded, TTL-enforced LRU cache for search result pages.
#[derive(Debug)]
pub struct SearchResultCache {
    entries: HashMap<SearchCacheKey, CachedSearchEntry>,
    max_capacity: usize,
    ttl: Duration,
    next_seq: u64,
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

    /// Lookup `key` using the current monotonic clock, returning `(items, age_secs)` on hit.
    pub fn get(&mut self, key: &SearchCacheKey) -> Option<(Vec<CachedSearchItem>, u64)> {
        self.get_at(key, Instant::now())
    }

    /// Lookup `key` at an explicit monotonic timestamp `now`, returning `(items, age_secs)` on hit.
    pub fn get_at(
        &mut self,
        key: &SearchCacheKey,
        now: Instant,
    ) -> Option<(Vec<CachedSearchItem>, u64)> {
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
        Some((entry.items.clone(), age.as_secs()))
    }

    /// Insert or refresh `key` with `items` using the current monotonic clock.
    pub fn insert(&mut self, key: SearchCacheKey, items: Vec<CachedSearchItem>) {
        self.insert_at(key, items, Instant::now());
    }

    /// Insert or refresh `key` at an explicit monotonic timestamp `now`, pruning expired entries
    /// and evicting the least-recently-used entry when at capacity.
    pub fn insert_at(&mut self, key: SearchCacheKey, items: Vec<CachedSearchItem>, now: Instant) {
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
            guid: "guid-1".into(),
            title: "Ubuntu.24.04".into(),
            download_url: "http://127.0.0.1:8080/api".into(),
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
        let t0 = Instant::now();
        let k1 = SearchCacheKey::from_request("one", None, 0, 25, &cfg);
        let k2 = SearchCacheKey::from_request("two", None, 0, 25, &cfg);
        let k3 = SearchCacheKey::from_request("three", None, 0, 25, &cfg);

        cache.insert_at(k1.clone(), vec![item.clone()], t0);
        cache.insert_at(k2.clone(), vec![item.clone()], t0 + Duration::from_secs(1));
        // Touch k1 so k2 becomes least recently used.
        let (hit, age) = cache
            .get_at(&k1, t0 + Duration::from_secs(5))
            .expect("k1 hit");
        assert_eq!(hit.len(), 1);
        assert_eq!(age, 5);

        // Inserting k3 evicts k2 (LRU), keeping k1 and k3.
        cache.insert_at(k3.clone(), vec![item], t0 + Duration::from_secs(6));
        assert_eq!(cache.len(), 2);
        assert!(cache.get_at(&k2, t0 + Duration::from_secs(7)).is_none());
        assert!(cache.get_at(&k1, t0 + Duration::from_secs(7)).is_some());
        assert!(cache.get_at(&k3, t0 + Duration::from_secs(7)).is_some());

        // After TTL elapses (300s), k1 expires.
        assert!(cache.get_at(&k1, t0 + Duration::from_secs(300)).is_none());
    }
}
