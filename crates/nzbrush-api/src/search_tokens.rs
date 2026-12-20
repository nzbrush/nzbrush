//! Version-bound search download tokens and upstream response secret scrubbing.
//!
//! Search results returned to clients never contain plaintext indexer API keys in URLs,
//! GUIDs, titles, or upstream error messages. Download tokens are single-use, TTL-bounded,
//! capacity-bounded, and strictly bound to an indexer's stable `id` and `credential_version`.

use nzbrush_core::config::{
    is_sensitive_or_signed_query_key, redact_external_download_url, Config, IndexerConfig,
    SECRET_MASK,
};
pub use nzbrush_core::config::{sanitize_upstream_field, scrub_secrets_in_text};
use std::collections::HashMap;
use url::Url;
use uuid::Uuid;

/// Maximum lifetime of an issued search download token (1 hour).
pub const SEARCH_TOKEN_TTL_SECS: i64 = 3600;

/// Maximum number of active search download tokens retained in memory.
pub const SEARCH_TOKEN_MAX_ENTRIES: usize = 4096;

/// Unified error returned whenever a search download token is expired, replayed, unknown,
/// or invalidated by an indexer mutation (URL change, key change, disable, delete, recreate).
pub const SEARCH_TOKEN_INVALID_MSG: &str =
    "Expired, used, or unknown search download_token; run search again";

/// Resource reference stored inside a search token entry.
#[derive(Clone, PartialEq, Eq)]
pub enum TokenResourceRef {
    /// Same-origin indexer download URL with the indexer's API key stripped from RAM.
    /// The live verified indexer's API key is re-attached only at redemption time.
    KeylessIndexerResource {
        base_url_without_key: String,
        key_param: Option<String>,
    },
    /// Fallback when the download URL is on a different origin or did not carry the
    /// indexer's API key in a query parameter. Still bound to `indexer_id` + `credential_version`.
    ExternalUrl(String),
}

impl std::fmt::Debug for TokenResourceRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeylessIndexerResource {
                base_url_without_key,
                key_param,
            } => {
                let origin = Url::parse(base_url_without_key)
                    .ok()
                    .and_then(|u| {
                        u.host_str().map(|host| match u.port() {
                            Some(port) => format!("{}://{host}:{port}", u.scheme()),
                            None => format!("{}://{host}", u.scheme()),
                        })
                    })
                    .unwrap_or_else(|| "<redacted>".to_string());
                f.debug_struct("KeylessIndexerResource")
                    .field("origin", &origin)
                    .field("has_key_param", &key_param.is_some())
                    .finish()
            }
            Self::ExternalUrl(_) => f.debug_tuple("ExternalUrl").field(&"<redacted>").finish(),
        }
    }
}

impl TokenResourceRef {
    /// Derive a resource reference from a search item's `download_url` and its originating indexer.
    ///
    /// Whenever `download_url` shares the indexer's origin and carries `indexer.api_key` in a
    /// query parameter, the key is stripped so the token table does not retain plaintext keys.
    pub fn from_download_url(indexer: &IndexerConfig, download_url: &str) -> Self {
        let Ok(idx_url) = Url::parse(indexer.url.trim()) else {
            return Self::ExternalUrl(download_url.to_string());
        };
        let Ok(dl_url) = Url::parse(download_url.trim()) else {
            return Self::ExternalUrl(download_url.to_string());
        };
        if idx_url.origin() != dl_url.origin() {
            return Self::ExternalUrl(download_url.to_string());
        }

        if indexer.api_key.is_empty() {
            return Self::KeylessIndexerResource {
                base_url_without_key: dl_url.to_string(),
                key_param: None,
            };
        }

        let mut matched_param: Option<String> = None;
        let mut kept_pairs: Vec<(String, String)> = Vec::new();
        for (k, v) in dl_url.query_pairs() {
            if v.as_ref() == indexer.api_key.as_str() {
                if matched_param.is_none() {
                    matched_param = Some(k.into_owned());
                }
            } else {
                kept_pairs.push((k.into_owned(), v.into_owned()));
            }
        }

        let Some(key_param) = matched_param else {
            return Self::ExternalUrl(download_url.to_string());
        };

        let mut base = dl_url;
        let _ = base.set_username("");
        let _ = base.set_password(None);
        base.set_query(None);
        if !kept_pairs.is_empty() {
            let mut qp = base.query_pairs_mut();
            for (k, v) in kept_pairs {
                qp.append_pair(&k, &v);
            }
        }

        Self::KeylessIndexerResource {
            base_url_without_key: base.to_string(),
            key_param: Some(key_param),
        }
    }

    /// Materialize the final fetch URL using a live, version-verified indexer record.
    pub fn materialize(&self, live_indexer: &IndexerConfig) -> Result<String, &'static str> {
        match self {
            Self::KeylessIndexerResource {
                base_url_without_key,
                key_param,
            } => {
                let mut url =
                    Url::parse(base_url_without_key).map_err(|_| SEARCH_TOKEN_INVALID_MSG)?;
                if let Some(param_name) = key_param {
                    if live_indexer.api_key.is_empty() {
                        return Err(SEARCH_TOKEN_INVALID_MSG);
                    }
                    url.query_pairs_mut()
                        .append_pair(param_name, &live_indexer.api_key);
                }
                Ok(url.to_string())
            }
            Self::ExternalUrl(u) => Ok(u.clone()),
        }
    }

    /// Returns `true` only when this resource reference is safe to store in a reusable
    /// in-memory search result cache.
    ///
    /// Rejects `ExternalUrl` (cross-origin or unstripped URLs may carry embedded credentials
    /// or third-party signed download tokens), invalid/non-HTTP(S) URLs, embedded userinfo,
    /// sensitive or signed query parameter keys, and any URL containing a known secret
    /// (raw, percent-encoded, or form-encoded).
    pub fn is_cache_safe(&self, known_secrets: &[String]) -> bool {
        let Self::KeylessIndexerResource {
            base_url_without_key,
            ..
        } = self
        else {
            return false;
        };

        let Ok(parsed) = Url::parse(base_url_without_key) else {
            return false;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return false;
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return false;
        }
        for (k, _) in parsed.query_pairs() {
            if is_sensitive_or_signed_query_key(&k) {
                return false;
            }
        }
        if let Some(raw_q) = parsed.query() {
            for pair in raw_q.split('&') {
                let raw_k = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
                if !raw_k.is_empty() && is_sensitive_or_signed_query_key(raw_k) {
                    return false;
                }
            }
        }

        let normalized = parsed.as_str();
        let pct_decoded = percent_decode_lossy(base_url_without_key);
        let norm_pct_decoded = percent_decode_lossy(normalized);
        let form_decoded = percent_decode_lossy(&base_url_without_key.replace('+', " "));
        let norm_form_decoded = percent_decode_lossy(&normalized.replace('+', " "));

        for secret in known_secrets {
            if secret.is_empty() || secret == SECRET_MASK {
                continue;
            }
            let s = secret.as_str();
            if base_url_without_key.contains(s)
                || normalized.contains(s)
                || pct_decoded.contains(s)
                || norm_pct_decoded.contains(s)
                || form_decoded.contains(s)
                || norm_form_decoded.contains(s)
            {
                return false;
            }
        }

        true
    }
}

/// Version-bound, single-use search download token entry.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchTokenEntry {
    pub indexer_id: String,
    pub credential_version: u64,
    pub resource: TokenResourceRef,
    pub release_id: Option<String>,
    pub created_at: i64,
}

impl std::fmt::Debug for SearchTokenEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchTokenEntry")
            .field("resource", &self.resource)
            .field("has_release_id", &self.release_id.is_some())
            .finish_non_exhaustive()
    }
}

/// Bounded, TTL-enforced, single-use store for search download tokens.
#[derive(Debug)]
pub struct SearchTokenStore {
    entries: HashMap<String, SearchTokenEntry>,
    max_capacity: usize,
    ttl_secs: i64,
}

impl Default for SearchTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

// Extract before display redaction, which also masks opaque public GUIDs.
// Never dereference a GUID or treat arbitrary last path components as IDs.
pub(crate) fn release_id(
    indexer: &IndexerConfig,
    resource: &TokenResourceRef,
    guid: &str,
    secrets: &[String],
) -> Option<String> {
    let valid = |id: &str| {
        (!id.is_empty()
            && !matches!(id, "." | "..")
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && !secrets.iter().any(|s| !s.is_empty() && id.contains(s))
            && (indexer.api_key.is_empty() || !id.contains(&indexer.api_key)))
        .then(|| id.to_owned())
    };
    let origin = Url::parse(indexer.url.trim()).ok()?.origin();
    let path_id = |url: &Url| {
        if !matches!(url.scheme(), "http" | "https")
            || url.origin() != origin
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url
                .query_pairs()
                .any(|(k, _)| is_sensitive_or_signed_query_key(&k))
        {
            return None;
        }
        let path = url.path().strip_suffix('/').unwrap_or(url.path());
        if let Some(id) = path.strip_prefix("/details/") {
            return valid(id);
        }
        valid(path.strip_prefix("/getnzb/")?.strip_suffix(".nzb")?)
    };
    let source = match resource {
        TokenResourceRef::KeylessIndexerResource {
            base_url_without_key,
            ..
        } => base_url_without_key,
        TokenResourceRef::ExternalUrl(raw) => raw,
    };
    Url::parse(source)
        .ok()
        .and_then(|url| {
            if matches!(resource, TokenResourceRef::KeylessIndexerResource { .. })
                && url.origin() == origin
            {
                if let Some(id) = url
                    .query_pairs()
                    .find(|(k, _)| k.eq_ignore_ascii_case("id"))
                    .and_then(|(_, id)| valid(&id))
                {
                    return Some(id);
                }
            }
            path_id(&url)
        })
        .or_else(|| valid(guid.trim()))
        .or_else(|| path_id(&Url::parse(guid.trim()).ok()?))
}

impl SearchTokenStore {
    pub(crate) fn lookup_valid(&self, token: &str, now: i64) -> Option<SearchTokenEntry> {
        self.entries
            .get(token)
            .filter(|v| now.saturating_sub(v.created_at) < self.ttl_secs)
            .cloned()
    }

    pub fn new() -> Self {
        Self::with_limits(SEARCH_TOKEN_MAX_ENTRIES, SEARCH_TOKEN_TTL_SECS)
    }

    pub fn with_limits(max_capacity: usize, ttl_secs: i64) -> Self {
        Self {
            entries: HashMap::new(),
            max_capacity: max_capacity.max(1),
            ttl_secs: ttl_secs.max(1),
        }
    }

    /// Remove all entries whose age is at least `ttl_secs`.
    pub fn prune_expired(&mut self, now_ts: i64) {
        self.entries
            .retain(|_, entry| now_ts.saturating_sub(entry.created_at) < self.ttl_secs);
    }

    /// Insert an explicit token entry, pruning expired items and evicting oldest entries if full.
    pub fn insert_entry(&mut self, token: String, entry: SearchTokenEntry, now_ts: i64) {
        self.prune_expired(now_ts);
        if !self.entries.contains_key(&token) && self.entries.len() >= self.max_capacity {
            let target_len = self.max_capacity.saturating_sub(1);
            let mut by_age: Vec<(String, i64)> = self
                .entries
                .iter()
                .map(|(k, e)| (k.clone(), e.created_at))
                .collect();
            by_age.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let to_evict = self.entries.len().saturating_sub(target_len);
            for (k, _) in by_age.into_iter().take(to_evict) {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(token, entry);
    }

    /// Mint a fresh random token from a pre-stripped [`TokenResourceRef`] bound to
    /// `indexer_id` and `credential_version`.
    pub fn mint_from_resource(
        &mut self,
        indexer_id: &str,
        credential_version: u64,
        resource: TokenResourceRef,
        release_id: Option<String>,
        now_ts: i64,
    ) -> String {
        let token = format!("st_{}", Uuid::new_v4().simple());
        let entry = SearchTokenEntry {
            indexer_id: indexer_id.to_string(),
            credential_version,
            release_id,
            resource,
            created_at: now_ts,
        };
        self.insert_entry(token.clone(), entry, now_ts);
        token
    }

    /// Mint a fresh random token bound to `indexer.id` and `indexer.credential_version`.
    pub fn mint(&mut self, indexer: &IndexerConfig, download_url: &str, now_ts: i64) -> String {
        let resource = TokenResourceRef::from_download_url(indexer, download_url);
        let id = release_id(
            indexer,
            &resource,
            "",
            &nzbrush_core::config::collect_url_secret_values(download_url),
        );
        self.mint_from_resource(
            &indexer.id,
            indexer.credential_version,
            resource,
            id,
            now_ts,
        )
    }

    /// Consume `token` once and return its entry if it has not expired.
    pub fn take_valid(&mut self, token: &str, now_ts: i64) -> Option<SearchTokenEntry> {
        let entry = self.entries.remove(token)?;
        if now_ts.saturating_sub(entry.created_at) < self.ttl_secs {
            Some(entry)
        } else {
            None
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub fn peek(&self, token: &str) -> Option<&SearchTokenEntry> {
        self.entries.get(token)
    }
}

/// Find the live, enabled indexer that still matches `entry.indexer_id` and
/// `entry.credential_version`.
pub fn find_valid_indexer_for_entry<'a>(
    entry: &SearchTokenEntry,
    cfg: &'a Config,
) -> Option<&'a IndexerConfig> {
    if entry.indexer_id.is_empty() {
        return None;
    }
    cfg.indexers.iter().find(|idx| {
        idx.enabled
            && !idx.id.is_empty()
            && idx.id == entry.indexer_id
            && idx.credential_version == entry.credential_version
    })
}

/// Validate `entry` against the live configuration and materialize its download URL.
pub fn resolve_token_against_config(entry: &SearchTokenEntry, cfg: &Config) -> Option<String> {
    let live = find_valid_indexer_for_entry(entry, cfg)?;
    entry.resource.materialize(live).ok()
}

/// Return true if `entry`'s bound indexer is still present, enabled, and at the exact same version.
pub fn is_token_still_valid_in_config(entry: &SearchTokenEntry, cfg: &Config) -> bool {
    find_valid_indexer_for_entry(entry, cfg).is_some()
}

/// Collect all non-empty indexer API keys from `indexers` for secret scrubbing.
pub fn collect_indexer_secrets(indexers: &[IndexerConfig]) -> Vec<String> {
    let mut secrets: Vec<String> = indexers
        .iter()
        .filter_map(|idx| {
            let trimmed = idx.api_key.as_str();
            if trimmed.is_empty() || trimmed == SECRET_MASK {
                None
            } else {
                Some(idx.api_key.clone())
            }
        })
        .collect();
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    secrets
}

/// Produce a non-secret display string for a search item's `download_url`:
/// keeps only `scheme://host[:port]/redacted-path` with NO userinfo, NO query string,
/// and NO fragment, then scrubs any remaining configured secrets.
pub fn sanitize_search_display_url(
    indexer_name: &str,
    raw_url: &str,
    secrets: &[String],
) -> String {
    if let Ok(parsed) = Url::parse(raw_url.trim()) {
        if matches!(parsed.scheme(), "http" | "https") {
            if let Some(host) = parsed.host_str() {
                let host_port = match parsed.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host.to_string(),
                };
                let stripped = format!("{}://{}{}", parsed.scheme(), host_port, parsed.path());
                let redacted = redact_external_download_url(&stripped);
                return scrub_secrets_in_text(&redacted, secrets);
            }
        }
    }
    let safe_name = scrub_secrets_in_text(indexer_name.trim(), secrets);
    if safe_name.is_empty() {
        SECRET_MASK.to_string()
    } else {
        format!("{safe_name} /redacted")
    }
}

/// Sanitize a search item's `guid`: when it is an HTTP(S) URL, apply strict external download
/// URL redaction (masking independent signatures, custom query values, fragments, and opaque
/// path tokens) in addition to configured secret scrubbing.
pub fn sanitize_search_guid(raw: &str, secrets: &[String]) -> String {
    let trimmed = raw.trim();
    if let Ok(parsed) = Url::parse(trimmed) {
        if matches!(parsed.scheme(), "http" | "https") {
            let redacted = redact_external_download_url(trimmed);
            return scrub_secrets_in_text(&redacted, secrets);
        }
    }
    sanitize_upstream_field(raw, secrets)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Sanitize a direct search-result thumbnail URL for safe browser rendering.
///
/// Direct thumbnail URLs must never carry credentials, signed query parameters, userinfo,
/// non-HTTP(S) schemes, or any configured indexer secret (raw or percent/form-encoded).
/// Strips any URL fragment before returning.
pub fn sanitize_thumbnail_url(raw: Option<&str>, secrets: &[String]) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parsed = Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    for (k, v) in parsed.query_pairs() {
        if !v.is_empty() && is_sensitive_or_signed_query_key(&k) {
            return None;
        }
    }
    parsed.set_fragment(None);
    let normalized = parsed.to_string();

    if !secrets.is_empty() {
        let pct_decoded = percent_decode_lossy(trimmed);
        let form_decoded = percent_decode_lossy(&trimmed.replace('+', " "));
        for secret in secrets {
            if secret.len() < 4 || secret == SECRET_MASK {
                continue;
            }
            if trimmed.contains(secret.as_str())
                || normalized.contains(secret.as_str())
                || pct_decoded.contains(secret.as_str())
                || form_decoded.contains(secret.as_str())
            {
                return None;
            }
        }
    }

    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_indexer(url: &str, key: &str, ver: u64) -> IndexerConfig {
        IndexerConfig {
            id: "idx-uuid-1".into(),
            credential_version: ver,
            revision: 1,
            name: "sample-idx".into(),
            url: url.into(),
            api_key: key.into(),
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn release_id_accepts_only_clean_same_origin_newznab_paths() {
        let idx = sample_indexer("https://news.example/api", "SecretAPI", 3);
        let extract = |download: &str, guid: &str| {
            let resource = TokenResourceRef::from_download_url(&idx, download);
            release_id(&idx, &resource, guid, &["signedSecret".into()])
        };
        let generic = "https://cdn.example/other.nzb";
        let id = "9ca52909ba9b9e5e6758d815fef4ecda";
        assert_eq!(
            extract(generic, &format!("https://news.example/details/{id}")).as_deref(),
            Some(id)
        );
        assert_eq!(
            extract("https://news.example/getnzb/abc-42.nzb", "").as_deref(),
            Some("abc-42")
        );
        assert_eq!(
            extract(
                "https://news.example/getnzb/abc-42.nzb?apikey=SecretAPI",
                ""
            )
            .as_deref(),
            Some("abc-42")
        );
        for invalid in [
            "https://other.example/details/42",
            "http://news.example/details/42",
            "https://news.example:8443/details/42",
            "https://user@news.example/details/42",
            "https://news.example/details/42?%73ign=s",
            "https://news.example/details/signedSecret",
            "https://news.example/details/SecretAPI",
            "https://news.example/details/42/more",
            "https://news.example/getnzb/42",
            "https://news.example/files/42.nzb",
        ] {
            assert_eq!(extract(generic, invalid), None);
            assert_eq!(extract(invalid, ""), None);
        }
    }

    #[test]
    fn keyless_resource_strips_api_key_from_ram_and_materializes_with_live_key() {
        let secret = "SENTINEL/KEY+a b=1";
        let idx = sample_indexer("http://127.0.0.1:8080/api", secret, 3);
        let dl = "http://127.0.0.1:8080/api?t=get&id=42&apikey=SENTINEL%2FKEY%2Ba+b%3D1&cat=2000";

        let res = TokenResourceRef::from_download_url(&idx, dl);
        match &res {
            TokenResourceRef::KeylessIndexerResource {
                base_url_without_key,
                key_param,
            } => {
                assert_eq!(key_param.as_deref(), Some("apikey"));
                assert!(!base_url_without_key.contains("SENTINEL"));
                assert!(base_url_without_key.contains("t=get"));
                assert!(base_url_without_key.contains("id=42"));
                assert!(base_url_without_key.contains("cat=2000"));
            }
            other => panic!("expected KeylessIndexerResource, got {other:?}"),
        }

        let materialized = res.materialize(&idx).unwrap();
        let parsed = Url::parse(&materialized).unwrap();
        let pairs: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("apikey").map(String::as_str), Some(secret));
        assert_eq!(pairs.get("id").map(String::as_str), Some("42"));
    }

    #[test]
    fn cross_origin_download_url_falls_back_to_external_url() {
        let idx = sample_indexer("http://127.0.0.1:8080/api", "KEY-A", 1);
        let dl = "http://127.0.0.1:9090/dl/file.nzb?token=other";
        let res = TokenResourceRef::from_download_url(&idx, dl);
        assert_eq!(res, TokenResourceRef::ExternalUrl(dl.to_string()));
    }

    #[test]
    fn store_enforces_ttl_single_use_and_capacity_eviction() {
        let idx = sample_indexer("http://127.0.0.1:8080/api", "KEY-A", 1);
        let mut store = SearchTokenStore::with_limits(2, 60);
        let t1 = store.mint(
            &idx,
            "http://127.0.0.1:8080/api?t=get&id=1&apikey=KEY-A",
            100,
        );
        let t2 = store.mint(
            &idx,
            "http://127.0.0.1:8080/api?t=get&id=2&apikey=KEY-A",
            110,
        );
        let t3 = store.mint(
            &idx,
            "http://127.0.0.1:8080/api?t=get&id=3&apikey=KEY-A",
            120,
        );

        assert_eq!(store.len(), 2);
        assert!(store.take_valid(&t1, 125).is_none(), "oldest evicted");
        assert!(store.take_valid(&t2, 125).is_some(), "valid once");
        assert!(store.take_valid(&t2, 125).is_none(), "single-use");
        assert!(store.take_valid(&t3, 180).is_none(), "expired after ttl");
    }

    #[test]
    fn scrub_and_sanitize_remove_raw_percent_and_form_encoded_secrets() {
        let secret = "S3nt/nel+Key 99";
        let secrets = vec![secret.to_string()];

        let raw_text = format!(
            "err raw={secret} pct_up=S3nt%2Fnel%2BKey%2099 pct_lo=S3nt%2fnel%2bKey%2099 form=S3nt%2Fnel%2BKey+99"
        );
        let scrubbed = scrub_secrets_in_text(&raw_text, &secrets);
        assert!(!scrubbed.contains("S3nt"), "scrubbed leaked: {scrubbed}");
        assert!(!scrubbed.contains("99"), "scrubbed leaked: {scrubbed}");
        assert!(scrubbed.contains(SECRET_MASK));

        let disp = sanitize_search_display_url(
            "idx-1",
            "https://user:pw@idx.example:8443/get/S3nt%2Fnel%2BKey%2099/item.nzb?apikey=S3nt%2Fnel%2BKey+99&id=7",
            &secrets,
        );
        assert!(!disp.contains('?'), "display URL must omit query: {disp}");
        assert!(
            !disp.contains("user"),
            "display URL must omit userinfo: {disp}"
        );
        assert!(!disp.contains("S3nt"), "display URL leaked secret: {disp}");
        assert!(disp.starts_with("https://idx.example:8443/get/"));

        let guid = sanitize_upstream_field(
            "https://idx.example/details?id=1&x=S3nt%2fnel%2bKey+99&apikey=OTHER",
            &secrets,
        );
        assert!(!guid.contains("S3nt"), "guid leaked secret: {guid}");
        assert!(!guid.contains("OTHER"), "guid leaked apikey: {guid}");

        // sanitize_search_display_url and sanitize_search_guid also mask independent signatures
        // and opaque path tokens even when they are NOT in configured indexer secrets.
        let disp_opaque = sanitize_search_display_url(
            "idx-1",
            "https://cdn.example/dl/abcdef0123456789abcdef0123456789/release.nzb?sig=SIG_999&h=H_888",
            &[],
        );
        assert!(!disp_opaque.contains("abcdef0123456789"));
        assert!(!disp_opaque.contains("SIG_999"));
        assert!(!disp_opaque.contains("H_888"));
        assert!(disp_opaque.ends_with("/release.nzb"));

        let signed_guid = sanitize_search_guid(
            "https://idx.example/details/abcdef0123456789abcdef0123456789?sig=SIG_999&h=H_888&custom=OPAQUE_VAL",
            &[],
        );
        assert!(!signed_guid.contains("abcdef0123456789"));
        assert!(!signed_guid.contains("SIG_999"));
        assert!(!signed_guid.contains("H_888"));
        assert!(!signed_guid.contains("OPAQUE_VAL"));
        assert_eq!(
            sanitize_search_guid("guid-plain-12345", &[]),
            "guid-plain-12345"
        );
    }

    #[test]
    fn sanitize_thumbnail_url_allows_clean_http_urls_and_rejects_unsafe_or_secret_urls() {
        let secrets = vec![
            "MY_INDEXER_KEY_999".to_string(),
            "S3nt/nel+Key 99".to_string(),
        ];

        assert_eq!(
            sanitize_thumbnail_url(Some("https://cdn.example/covers/123.jpg"), &secrets).as_deref(),
            Some("https://cdn.example/covers/123.jpg")
        );
        assert_eq!(
            sanitize_thumbnail_url(
                Some("  http://images.example/thumb.png?w=200#frag "),
                &secrets
            )
            .as_deref(),
            Some("http://images.example/thumb.png?w=200")
        );

        assert_eq!(sanitize_thumbnail_url(None, &secrets), None);
        assert_eq!(sanitize_thumbnail_url(Some("   "), &secrets), None);

        // Non-http(s) schemes rejected.
        assert_eq!(
            sanitize_thumbnail_url(Some("javascript:alert(1)"), &secrets),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(Some("data:image/png;base64,iVBORw0KGgo="), &secrets),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(Some("ftp://cdn.example/cover.jpg"), &secrets),
            None
        );

        // Userinfo rejected.
        assert_eq!(
            sanitize_thumbnail_url(Some("https://user:pass@cdn.example/a.jpg"), &secrets),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(Some("https://user@cdn.example/a.jpg"), &secrets),
            None
        );

        // Credential-bearing or signed query parameters rejected.
        assert_eq!(
            sanitize_thumbnail_url(Some("https://cdn.example/a.jpg?apikey=abc"), &secrets),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(Some("https://cdn.example/a.jpg?token=xyz"), &secrets),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(Some("https://cdn.example/a.jpg?sig=deadbeef"), &secrets),
            None
        );

        // Configured indexer secret anywhere in path or query (raw or percent/form-encoded) rejected.
        assert_eq!(
            sanitize_thumbnail_url(
                Some("https://cdn.example/covers/MY_INDEXER_KEY_999/poster.jpg"),
                &secrets
            ),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(
                Some("https://cdn.example/covers/poster.jpg?ref=MY_INDEXER_KEY_999"),
                &secrets
            ),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(
                Some("https://cdn.example/covers/S3nt%2Fnel%2BKey%2099.jpg"),
                &secrets
            ),
            None
        );
        assert_eq!(
            sanitize_thumbnail_url(
                Some("https://cdn.example/covers/a.jpg?x=S3nt%2Fnel%2BKey+99"),
                &secrets
            ),
            None
        );
    }

    #[test]
    fn token_resource_ref_debug_redacts_urls_queries_and_secrets() {
        let ext = TokenResourceRef::ExternalUrl(
            "https://user:pass@cdn.example:9443/dl/SUPER_SECRET_999/file.nzb?token=SIGNED_TOK"
                .to_string(),
        );
        let ext_dbg = format!("{ext:?}");
        assert_eq!(ext_dbg, "ExternalUrl(\"<redacted>\")");
        assert!(!ext_dbg.contains("SUPER_SECRET_999"));
        assert!(!ext_dbg.contains("SIGNED_TOK"));
        assert!(!ext_dbg.contains("user"));
        assert!(!ext_dbg.contains("cdn.example"));

        let keyless = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key:
                "https://user:pass@idx.example:8443/dl/PATH_SECRET_888/file.nzb?t=get&id=42&sig=SIG_VAL"
                    .to_string(),
            key_param: Some("apikey".to_string()),
        };
        let keyless_dbg = format!("{keyless:?}");
        assert!(
            keyless_dbg.contains("https://idx.example:8443"),
            "expected origin in debug output: {keyless_dbg}"
        );
        assert!(keyless_dbg.contains("has_key_param: true"));
        assert!(!keyless_dbg.contains("PATH_SECRET_888"));
        assert!(!keyless_dbg.contains("SIG_VAL"));
        assert!(!keyless_dbg.contains("user"));
        assert!(!keyless_dbg.contains("pass"));
        assert!(!keyless_dbg.contains("t=get"));
        assert!(!keyless_dbg.contains("apikey"));

        let invalid = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key: "not a valid url with SECRET_BAD".to_string(),
            key_param: None,
        };
        let invalid_dbg = format!("{invalid:?}");
        assert!(invalid_dbg.contains("<redacted>"));
        assert!(invalid_dbg.contains("has_key_param: false"));
        assert!(!invalid_dbg.contains("SECRET_BAD"));
    }

    #[test]
    fn is_cache_safe_accepts_clean_keyless_and_rejects_sensitive_or_external_resources() {
        let secret = "IDX_SECRET/Key+99";
        let secrets = vec![secret.to_string()];
        let idx = sample_indexer("https://idx.example:8443/api", secret, 1);

        // Standard same-origin KeylessIndexerResource with stripped API key -> safe.
        let clean = TokenResourceRef::from_download_url(
            &idx,
            "https://idx.example:8443/api?t=get&id=42&apikey=IDX_SECRET%2FKey%2B99&cat=2000",
        );
        assert!(clean.is_cache_safe(&secrets));

        // ExternalUrl (cross-origin or unstripped) -> always false.
        let cross_origin = TokenResourceRef::from_download_url(
            &idx,
            "https://cdn.other:9090/api?t=get&id=42&apikey=IDX_SECRET%2FKey%2B99",
        );
        assert!(matches!(cross_origin, TokenResourceRef::ExternalUrl(_)));
        assert!(!cross_origin.is_cache_safe(&secrets));
        assert!(!cross_origin.is_cache_safe(&[]));

        // Path-embedded API key (raw, percent-encoded, and form-encoded) -> false.
        let path_raw = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key: format!(
                "https://idx.example:8443/dl/{secret}/42.nzb?t=get&id=42"
            ),
            key_param: Some("apikey".into()),
        };
        assert!(!path_raw.is_cache_safe(&secrets));

        let path_pct = TokenResourceRef::from_download_url(
            &idx,
            "https://idx.example:8443/dl/IDX_SECRET%2FKey%2B99/42.nzb?t=get&id=42&apikey=IDX_SECRET%2FKey%2B99",
        );
        assert!(matches!(
            path_pct,
            TokenResourceRef::KeylessIndexerResource { .. }
        ));
        assert!(!path_pct.is_cache_safe(&secrets));

        let space_secret = "KEY WITH SPACE+1";
        let form_encoded = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key: "https://idx.example:8443/api?t=get&id=42&x=KEY+WITH+SPACE%2B1"
                .into(),
            key_param: Some("apikey".into()),
        };
        assert!(!form_encoded.is_cache_safe(&[space_secret.to_string()]));

        // Signed / credential query params (`sig`, `token`, `hash`, `x-amz-signature`, etc.) -> false.
        for param in [
            "sig=deadbeef",
            "token=signed123",
            "hash=abcdef123456",
            "x-amz-signature=abc",
            "%73ig=encodedkey",
        ] {
            let signed = TokenResourceRef::from_download_url(
                &idx,
                &format!(
                    "https://idx.example:8443/api?t=get&id=42&apikey=IDX_SECRET%2FKey%2B99&{param}"
                ),
            );
            assert!(
                !signed.is_cache_safe(&secrets),
                "expected signed param `{param}` to be rejected"
            );
        }

        // Embedded userinfo -> false.
        let with_userinfo = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key: "https://user:pass@idx.example:8443/api?t=get&id=42".into(),
            key_param: None,
        };
        assert!(!with_userinfo.is_cache_safe(&secrets));

        let with_user_only = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key: "https://user@idx.example:8443/api?t=get&id=42".into(),
            key_param: None,
        };
        assert!(!with_user_only.is_cache_safe(&secrets));

        // Invalid or non-HTTP(S) URL -> false.
        let invalid = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key: "not-a-url".into(),
            key_param: None,
        };
        assert!(!invalid.is_cache_safe(&secrets));

        let ftp_url = TokenResourceRef::KeylessIndexerResource {
            base_url_without_key: "ftp://idx.example/file.nzb".into(),
            key_param: None,
        };
        assert!(!ftp_url.is_cache_safe(&secrets));
    }
}
