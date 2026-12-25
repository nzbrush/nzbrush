//! Unified Newznab indexer URL validation, key-binding policy, and legacy migration.
//!
//! All writable and draft-test entrypoints share this module so credential binding,
//! URL comparison, mask handling, and monotonic version allocation stay consistent.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use url::Url;
use uuid::Uuid;

fn default_true() -> bool {
    true
}

/// Mask placeholder returned by API endpoints instead of plaintext secrets.
pub const SECRET_MASK: &str = "**********";

/// Default rolling window in hours when a per-indexer API call quota is enabled.
pub const DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS: u32 = 24;

/// Maximum supported rolling window in hours for per-indexer API call quotas (30 days).
pub const MAX_INDEXER_API_LIMIT_WINDOW_HOURS: u32 = 720;

/// Built-in indexer configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub credential_version: u64,
    #[serde(default)]
    pub revision: u64,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default = "default_true")]
    pub use_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_limit_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_limit_window_hours: Option<u32>,
}

impl Default for IndexerConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            credential_version: 0,
            revision: 0,
            name: String::new(),
            url: String::new(),
            api_key: String::new(),
            enabled: true,
            categories: Vec::new(),
            use_proxy: true,
            api_limit_count: None,
            api_limit_window_hours: None,
        }
    }
}

/// Allocate the next monotonic indexer credential version (never reused even across deletes).
pub(super) fn next_credential_version(indexers: &[IndexerConfig], counter: &mut u64) -> u64 {
    let max_existing = indexers
        .iter()
        .map(|i| i.credential_version)
        .max()
        .unwrap_or(0);
    let next = (*counter).max(max_existing).saturating_add(1).max(1);
    *counter = next;
    next
}

/// Parsed intent for the `api_key` / `key` / `clear_api_key` fields of an indexer request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexerKeyIntent {
    /// Leave the stored key alone when the URL is unchanged (or test public access on URL change).
    Keep,
    /// Bind a newly provided non-empty, non-mask API key.
    Replace(String),
    /// Explicitly clear any stored API key (even when the URL is unchanged).
    Clear,
}

/// Normalized form/API input for creating, updating, or draft-testing an indexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerFormInput {
    pub name: String,
    /// `None` means the `url` field was omitted (keep existing URL on update).
    /// `Some(raw)` means `url` was explicitly provided (an empty string is rejected).
    pub url: Option<String>,
    pub key_intent: IndexerKeyIntent,
    pub enabled: Option<bool>,
    pub categories: Option<Vec<String>>,
    /// Optimistic concurrency guard checked against `existing.credential_version`.
    pub expected_version: Option<u64>,
    /// Optimistic concurrency guard checked against `existing.revision` across all fields.
    pub expected_revision: Option<u64>,
    /// True when the caller submitted `SECRET_MASK` as the API key value.
    pub submitted_masked_key: bool,
    /// `None` = preserve existing on update (or default `true` on create / draft test).
    pub use_proxy: Option<bool>,
    /// `None` = omitted (preserve existing on update); `Some(None)` = disabled/cleared;
    /// `Some(Some(n))` = enable/set max API calls in the rolling window (`n >= 1`).
    pub api_limit_count: Option<Option<u32>>,
    /// `None` = omitted (preserve existing on update, or default to 24h when enabling limit);
    /// `Some(None)` = clear; `Some(Some(h))` = rolling window in hours (`1..=720`).
    pub api_limit_window_hours: Option<Option<u32>>,
}

/// Result of resolving an indexer save against the current config record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexerSaveResolution {
    pub indexer: IndexerConfig,
    pub url_changed: bool,
    pub key_changed: bool,
    pub key_cleared: bool,
    pub created: bool,
}

/// Domain error returned by indexer policy resolution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexerPolicyError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Conflict(String),
}

impl IndexerFormInput {
    /// An edit targets an immutable identity even if its proposed name changes.
    /// Legacy callers without an ID retain name-based upsert semantics.
    pub fn target_position(
        &self,
        indexers: &[IndexerConfig],
        expected_id: Option<&str>,
    ) -> Result<Option<usize>, IndexerPolicyError> {
        let matches_name = |idx: &IndexerConfig| idx.name.eq_ignore_ascii_case(self.name.trim());
        let Some(id) = expected_id else {
            return Ok(indexers.iter().position(matches_name));
        };
        if id.trim().is_empty() || self.expected_revision.is_none() {
            return Err(IndexerPolicyError::Validation(
                "Editing by ID requires an indexer ID and expected revision".into(),
            ));
        }
        let pos = indexers
            .iter()
            .position(|idx| idx.id == id)
            .ok_or_else(|| IndexerPolicyError::Conflict("Indexer no longer exists".into()))?;
        if indexers
            .iter()
            .enumerate()
            .any(|(i, idx)| i != pos && matches_name(idx))
        {
            return Err(IndexerPolicyError::Validation(
                "Indexer name already in use.".into(),
            ));
        }
        Ok(Some(pos))
    }
}

/// Returns true when a query parameter name is treated as credential-bearing in an indexer URL.
pub(crate) fn is_sensitive_indexer_query_param(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "api"
        || lower.contains("key")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("pass")
        || lower.contains("auth")
}

/// Parse `api_key`, legacy alias `key`, and `clear_api_key` into `(IndexerKeyIntent, submitted_masked_key)`.
///
/// Rejects conflicting inputs and ensures `SECRET_MASK` can never become `Replace(SECRET_MASK)`.
pub fn parse_indexer_key_intent(
    api_key: Option<&str>,
    key_alias: Option<&str>,
    clear_api_key: Option<bool>,
) -> std::result::Result<(IndexerKeyIntent, bool), String> {
    let api_key_trimmed = api_key.map(str::trim).filter(|s| !s.is_empty());
    let key_alias_trimmed = key_alias.map(str::trim).filter(|s| !s.is_empty());

    if clear_api_key == Some(true) {
        if api_key_trimmed.is_some() || key_alias_trimmed.is_some() {
            return Err(
                "Conflicting API key parameters: cannot combine 'clear_api_key' with 'api_key' or 'key'"
                    .into(),
            );
        }
        return Ok((IndexerKeyIntent::Clear, false));
    }

    let effective = match (api_key_trimmed, key_alias_trimmed) {
        (Some(a), Some(b)) if a != b => {
            return Err(
                "Conflicting API key parameters: 'api_key' and 'key' have different values".into(),
            );
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    match effective {
        None => Ok((IndexerKeyIntent::Keep, false)),
        Some(v) if v == SECRET_MASK => Ok((IndexerKeyIntent::Keep, true)),
        Some(v) if v.contains(SECRET_MASK) => Err(
            "API key must not contain the masked secret placeholder; enter the real key or leave blank"
                .into(),
        ),
        Some(v) if crate::secret_store::is_secret_ref(v) => Err(
            "API key must not be an internal secret reference; enter the real key or leave blank"
                .into(),
        ),
        Some(v) => Ok((IndexerKeyIntent::Replace(v.to_string()), false)),
    }
}

fn raw_authority(raw: &str) -> Option<&str> {
    let (_, after_scheme) = raw.split_once("://")?;
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    Some(&after_scheme[..end])
}

fn raw_authority_has_port_zero(authority: &str) -> bool {
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let port_part = if let Some(after_bracket) = host_port.strip_prefix('[') {
        after_bracket.split_once("]:").map(|(_, p)| p)
    } else {
        host_port.rsplit_once(':').map(|(_, p)| p)
    };
    port_part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b == b'0'))
}

/// Validate a Newznab indexer base URL and return the trimmed original string verbatim.
///
/// Enforces `http`/`https`, non-empty host, no userinfo, no fragment, no port `0`,
/// no `SECRET_MASK`, and no embedded credential query parameters while preserving
/// exact non-sensitive query parameter order and trailing-slash formatting.
pub fn validate_indexer_url(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Indexer URL cannot be empty".into());
    }
    if trimmed.contains(SECRET_MASK) {
        return Err(
            "Indexer URL cannot contain a masked secret placeholder; enter the full URL".into(),
        );
    }
    if crate::secret_store::is_secret_ref(trimmed) {
        return Err(
            "Indexer URL cannot be an internal secret reference; enter the full URL".into(),
        );
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Indexer URL must not contain whitespace or control characters".into());
    }
    if trimmed.contains('#') {
        return Err("Indexer URL must not contain a fragment ('#')".into());
    }

    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid indexer URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Indexer URL must use http:// or https://".into());
    }
    if parsed.host_str().is_none_or(|h| h.is_empty()) {
        return Err("Indexer URL must include a valid host".into());
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || raw_authority(trimmed).is_some_and(|a| a.contains('@'))
    {
        return Err(
            "Indexer URL must not contain embedded username or password credentials".into(),
        );
    }
    if parsed.fragment().is_some() {
        return Err("Indexer URL must not contain a fragment ('#')".into());
    }
    if parsed.port() == Some(0) || raw_authority(trimmed).is_some_and(raw_authority_has_port_zero) {
        return Err("Indexer URL must not use port 0".into());
    }

    for (k, _) in parsed.query_pairs() {
        if is_sensitive_indexer_query_param(&k) {
            return Err(format!(
                "Indexer base URL must not contain embedded credential query parameter '{k}'; use the API key field instead"
            ));
        }
    }
    if let Some((_, raw_query)) = trimmed.split_once('?') {
        for pair in raw_query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let raw_key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
            if is_sensitive_indexer_query_param(raw_key) {
                return Err(format!(
                    "Indexer base URL must not contain embedded credential query parameter '{raw_key}'; use the API key field instead"
                ));
            }
        }
    }

    Ok(trimmed.to_string())
}

fn urls_differ(old_url: &str, new_url: &str) -> bool {
    old_url.trim() != new_url.trim()
}

fn check_expected_version(
    name: &str,
    existing: Option<&IndexerConfig>,
    expected_version: Option<u64>,
) -> std::result::Result<(), IndexerPolicyError> {
    if let Some(expected) = expected_version {
        let actual = existing.map(|e| e.credential_version);
        if actual != Some(expected) {
            return Err(IndexerPolicyError::Conflict(match actual {
                Some(cur) => format!(
                    "Indexer '{name}' was modified concurrently (expected credential_version {expected}, current {cur})"
                ),
                None => format!(
                    "Indexer '{name}' no longer exists (expected credential_version {expected})"
                ),
            }));
        }
    }
    Ok(())
}

fn check_expected_revision(
    name: &str,
    existing: Option<&IndexerConfig>,
    expected_revision: Option<u64>,
) -> std::result::Result<(), IndexerPolicyError> {
    if let Some(expected) = expected_revision {
        let actual = existing.map(|e| e.revision);
        if actual != Some(expected) {
            return Err(IndexerPolicyError::Conflict(match actual {
                Some(cur) => format!(
                    "Indexer '{name}' was modified concurrently (expected revision {expected}, current {cur})"
                ),
                None => format!(
                    "Indexer '{name}' no longer exists (expected revision {expected})"
                ),
            }));
        }
    }
    Ok(())
}

fn resolve_indexer_api_limit(
    existing: Option<&IndexerConfig>,
    input: &IndexerFormInput,
) -> std::result::Result<(Option<u32>, Option<u32>), IndexerPolicyError> {
    let resolved_count = match input.api_limit_count {
        Some(opt) => opt,
        None => existing.and_then(|e| e.api_limit_count),
    };
    match resolved_count {
        Some(0) => Err(IndexerPolicyError::Validation(
            "API call limit must be at least 1".into(),
        )),
        Some(count) => {
            let resolved_window = match input.api_limit_window_hours {
                Some(Some(h)) => h,
                Some(None) => DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS,
                None => existing
                    .and_then(|e| e.api_limit_window_hours)
                    .unwrap_or(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS),
            };
            if !(1..=MAX_INDEXER_API_LIMIT_WINDOW_HOURS).contains(&resolved_window) {
                return Err(IndexerPolicyError::Validation(format!(
                    "API limit window must be between 1 and {MAX_INDEXER_API_LIMIT_WINDOW_HOURS} hours"
                )));
            }
            Ok((Some(count), Some(resolved_window)))
        }
        None => Ok((None, None)),
    }
}

/// Resolve an indexer save mutation according to the unified 5-row credential binding table.
pub fn resolve_indexer_save(
    existing: Option<&IndexerConfig>,
    input: &IndexerFormInput,
    next_version: impl FnOnce() -> u64,
) -> std::result::Result<IndexerSaveResolution, IndexerPolicyError> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err(IndexerPolicyError::Validation(
            "Missing indexer 'name'".into(),
        ));
    }

    check_expected_version(name, existing, input.expected_version)?;
    check_expected_revision(name, existing, input.expected_revision)?;

    let (api_limit_count, api_limit_window_hours) = resolve_indexer_api_limit(existing, input)?;
    let use_proxy = input
        .use_proxy
        .or_else(|| existing.map(|e| e.use_proxy))
        .unwrap_or(true);

    let Some(ex) = existing else {
        if input.submitted_masked_key {
            return Err(IndexerPolicyError::Validation(
                "Masked API key placeholder cannot be used when creating a new indexer".into(),
            ));
        }
        let raw_url = input
            .url
            .as_deref()
            .ok_or_else(|| IndexerPolicyError::Validation("Indexer URL is required".into()))?;
        let url = validate_indexer_url(raw_url).map_err(IndexerPolicyError::Validation)?;
        let api_key = match &input.key_intent {
            IndexerKeyIntent::Replace(k) => k.clone(),
            IndexerKeyIntent::Keep | IndexerKeyIntent::Clear => String::new(),
        };
        let key_changed = !api_key.is_empty();
        let indexer = IndexerConfig {
            id: Uuid::new_v4().to_string(),
            credential_version: next_version(),
            revision: 1,
            name: name.to_string(),
            url,
            api_key,
            enabled: input.enabled.unwrap_or(true),
            categories: input.categories.clone().unwrap_or_default(),
            use_proxy,
            api_limit_count,
            api_limit_window_hours,
        };
        return Ok(IndexerSaveResolution {
            indexer,
            url_changed: false,
            key_changed,
            key_cleared: false,
            created: true,
        });
    };

    let new_url = match input.url.as_deref() {
        Some(raw) => validate_indexer_url(raw).map_err(IndexerPolicyError::Validation)?,
        None => {
            let trimmed = ex.url.trim();
            if trimmed.is_empty() {
                return Err(IndexerPolicyError::Validation(
                    "Indexer URL is required".into(),
                ));
            }
            trimmed.to_string()
        }
    };
    let url_changed = urls_differ(&ex.url, &new_url);
    let was_non_empty = !ex.api_key.is_empty();

    let (api_key, key_changed, key_cleared) = match (&input.key_intent, url_changed) {
        // Row 5: explicit clear clears key even on same URL.
        (IndexerKeyIntent::Clear, _) => (String::new(), was_non_empty, was_non_empty),
        // Row 1: same URL + omitted/empty/mask keeps current bound key.
        (IndexerKeyIntent::Keep, false) => (ex.api_key.clone(), false, false),
        // Row 2 & Row 3: URL changed + omitted/empty/mask always clears old key.
        (IndexerKeyIntent::Keep, true) => (String::new(), was_non_empty, was_non_empty),
        // Row 4: URL changed + explicit new key clears old binding and binds only new key.
        (IndexerKeyIntent::Replace(k), true) => (k.clone(), true, false),
        // Same URL + explicit new key replaces stored key.
        (IndexerKeyIntent::Replace(k), false) => {
            let changed = k.as_str() != ex.api_key.as_str();
            (k.clone(), changed, false)
        }
    };

    let id = if ex.id.trim().is_empty() {
        Uuid::new_v4().to_string()
    } else {
        ex.id.clone()
    };
    let bump_version = url_changed || key_changed || ex.credential_version == 0;
    let credential_version = if bump_version {
        next_version()
    } else {
        ex.credential_version
    };
    let revision = ex.revision.saturating_add(1).max(1);

    Ok(IndexerSaveResolution {
        indexer: IndexerConfig {
            id,
            credential_version,
            revision,
            name: name.to_string(),
            url: new_url,
            api_key,
            enabled: input.enabled.unwrap_or(ex.enabled),
            categories: input
                .categories
                .clone()
                .unwrap_or_else(|| ex.categories.clone()),
            use_proxy,
            api_limit_count,
            api_limit_window_hours,
        },
        url_changed,
        key_changed,
        key_cleared,
        created: false,
    })
}

/// Resolve a transient indexer draft for `test_indexer` without mutating saved configuration.
pub fn resolve_indexer_test_draft(
    existing: Option<&IndexerConfig>,
    input: &IndexerFormInput,
) -> std::result::Result<IndexerConfig, IndexerPolicyError> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err(IndexerPolicyError::Validation(
            "Missing indexer 'name'".into(),
        ));
    }

    check_expected_version(name, existing, input.expected_version)?;
    check_expected_revision(name, existing, input.expected_revision)?;

    let (api_limit_count, api_limit_window_hours) = resolve_indexer_api_limit(existing, input)?;
    let use_proxy = input
        .use_proxy
        .or_else(|| existing.map(|e| e.use_proxy))
        .unwrap_or(true);

    let Some(ex) = existing else {
        if input.submitted_masked_key {
            return Err(IndexerPolicyError::Validation(
                "Masked API key placeholder cannot be used without an existing saved indexer"
                    .into(),
            ));
        }
        let raw_url = input
            .url
            .as_deref()
            .ok_or_else(|| IndexerPolicyError::Validation("Indexer URL is required".into()))?;
        let url = validate_indexer_url(raw_url).map_err(IndexerPolicyError::Validation)?;
        let api_key = match &input.key_intent {
            IndexerKeyIntent::Replace(k) => k.clone(),
            IndexerKeyIntent::Keep | IndexerKeyIntent::Clear => String::new(),
        };
        return Ok(IndexerConfig {
            id: String::new(),
            credential_version: 0,
            revision: 0,
            name: name.to_string(),
            url,
            api_key,
            enabled: input.enabled.unwrap_or(true),
            categories: input.categories.clone().unwrap_or_default(),
            use_proxy,
            api_limit_count,
            api_limit_window_hours,
        });
    };

    let raw_url = input.url.as_deref().unwrap_or(ex.url.as_str());
    let effective_url = validate_indexer_url(raw_url).map_err(IndexerPolicyError::Validation)?;
    let url_changed = urls_differ(&ex.url, &effective_url);

    let api_key = match (&input.key_intent, url_changed) {
        // Row 5: explicit clear tests without credentials without mutating saved state.
        (IndexerKeyIntent::Clear, _) => String::new(),
        // Row 1: same URL + omitted/empty/mask uses current bound key.
        (IndexerKeyIntent::Keep, false) => ex.api_key.clone(),
        // Row 3: URL changed + masked key -> HTTP 400, zero outbound.
        (IndexerKeyIntent::Keep, true) if input.submitted_masked_key => {
            return Err(IndexerPolicyError::Validation(
                "Cannot reuse stored indexer API key when testing a different URL; provide explicit api_key or leave it blank to test public access"
                    .into(),
            ));
        }
        // Row 2: URL changed + omitted/empty -> public access test with empty key.
        (IndexerKeyIntent::Keep, true) => String::new(),
        // Row 4 (and same-URL replace): use newly provided key without mutating saved state.
        (IndexerKeyIntent::Replace(k), _) => k.clone(),
    };

    Ok(IndexerConfig {
        id: ex.id.clone(),
        credential_version: ex.credential_version,
        revision: ex.revision,
        name: name.to_string(),
        url: effective_url,
        api_key,
        enabled: input.enabled.unwrap_or(ex.enabled),
        categories: input
            .categories
            .clone()
            .unwrap_or_else(|| ex.categories.clone()),
        use_proxy,
        api_limit_count,
        api_limit_window_hours,
    })
}

fn strip_url_userinfo(base: &str) -> String {
    let Some(scheme_pos) = base.find("://") else {
        return base.to_string();
    };
    let after_scheme = scheme_pos + 3;
    let rest = &base[after_scheme..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some((_, host_port)) = authority.rsplit_once('@') {
        let mut out = String::with_capacity(base.len());
        out.push_str(&base[..after_scheme]);
        out.push_str(host_port);
        out.push_str(&rest[authority_end..]);
        out
    } else {
        base.to_string()
    }
}

/// Normalize loaded indexers in-place:
/// - Ensure every indexer has a unique non-empty UUID `id`, `credential_version >= 1`,
///   and `revision >= 1`.
/// - Advance `version_counter` to at least the maximum assigned version.
/// - Clear any literal `SECRET_MASK` stored in `api_key`.
/// - Migrate legacy embedded sensitive query params (and strip userinfo/fragments) from `url`,
///   moving a single unambiguous non-mask `apikey`/`key` into `api_key` only when `api_key` is empty.
pub fn normalize_indexer_list(indexers: &mut [IndexerConfig], version_counter: &mut u64) -> bool {
    let mut changed = false;
    let max_existing = indexers
        .iter()
        .map(|i| i.credential_version)
        .max()
        .unwrap_or(0);
    if *version_counter < max_existing {
        *version_counter = max_existing;
        changed = true;
    }

    let mut seen_ids = HashSet::with_capacity(indexers.len());
    for idx in indexers.iter_mut() {
        let trimmed_id = idx.id.trim().to_string();
        if trimmed_id.is_empty() || !seen_ids.insert(trimmed_id.clone()) {
            let fresh = Uuid::new_v4().to_string();
            seen_ids.insert(fresh.clone());
            idx.id = fresh;
            changed = true;
        } else if trimmed_id != idx.id {
            idx.id = trimmed_id;
            changed = true;
        }

        if idx.credential_version == 0 {
            *version_counter = (*version_counter).saturating_add(1).max(1);
            idx.credential_version = *version_counter;
            changed = true;
        }
        if idx.revision == 0 {
            idx.revision = 1;
            changed = true;
        }

        let trimmed_key = idx.api_key.trim().to_string();
        if trimmed_key.contains(SECRET_MASK) {
            if !idx.api_key.is_empty() {
                idx.api_key.clear();
                changed = true;
            }
        } else if trimmed_key != idx.api_key {
            idx.api_key = trimmed_key;
            changed = true;
        }

        // Legacy URL migration: strip fragment, userinfo, and sensitive query params
        // while preserving non-sensitive query params in their exact original order.
        let orig_url = idx.url.clone();
        let trimmed_url = orig_url.trim();
        let without_frag = trimmed_url
            .split_once('#')
            .map(|(before, _)| before)
            .unwrap_or(trimmed_url);
        let (base_raw, query_opt) = match without_frag.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (without_frag, None),
        };
        let cleaned_base = strip_url_userinfo(base_raw);

        let mut kept_pairs: Vec<&str> = Vec::new();
        let mut extracted_sensitive: Vec<(String, String)> = Vec::new();
        if let Some(raw_query) = query_opt {
            for pair in raw_query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let raw_key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
                let decoded = url::form_urlencoded::parse(pair.as_bytes()).next();
                let decoded_key = decoded.as_ref().map(|(k, _)| k.as_ref()).unwrap_or(raw_key);
                if is_sensitive_indexer_query_param(raw_key)
                    || is_sensitive_indexer_query_param(decoded_key)
                {
                    let val = decoded
                        .as_ref()
                        .map(|(_, v)| v.trim().to_string())
                        .unwrap_or_default();
                    extracted_sensitive.push((decoded_key.trim().to_ascii_lowercase(), val));
                } else {
                    kept_pairs.push(pair);
                }
            }
        }

        let rebuilt_url = if kept_pairs.is_empty() {
            cleaned_base
        } else {
            format!("{cleaned_base}?{}", kept_pairs.join("&"))
        };
        if rebuilt_url != idx.url {
            idx.url = rebuilt_url;
            changed = true;
        }

        if idx.api_key.is_empty() && extracted_sensitive.len() == 1 {
            let (ref k, ref v) = extracted_sensitive[0];
            if (k == "apikey" || k == "key") && !v.is_empty() && !v.contains(SECRET_MASK) {
                idx.api_key = v.clone();
                changed = true;
            }
        }

        let (norm_count, norm_window) = match idx.api_limit_count {
            None | Some(0) => (None, None),
            Some(count) => {
                let w = match idx.api_limit_window_hours {
                    None | Some(0) => DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS,
                    Some(h) => h.min(MAX_INDEXER_API_LIMIT_WINDOW_HOURS),
                };
                (Some(count), Some(w))
            }
        };
        if idx.api_limit_count != norm_count || idx.api_limit_window_hours != norm_window {
            idx.api_limit_count = norm_count;
            idx.api_limit_window_hours = norm_window;
            changed = true;
        }
    }

    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_existing(url: &str, api_key: &str, version: u64) -> IndexerConfig {
        IndexerConfig {
            id: "11111111-1111-4111-8111-111111111111".into(),
            credential_version: version,
            revision: 1,
            name: "idx-a".into(),
            url: url.into(),
            api_key: api_key.into(),
            enabled: true,
            categories: vec!["2000".into()],
            use_proxy: true,
            api_limit_count: None,
            api_limit_window_hours: None,
        }
    }

    #[test]
    fn parse_key_intent_rejects_conflicts_and_never_turns_mask_into_replace() {
        // Conflicting clear + api_key (including SECRET_MASK)
        assert!(parse_indexer_key_intent(Some("k1"), None, Some(true)).is_err());
        assert!(parse_indexer_key_intent(None, Some("k1"), Some(true)).is_err());
        assert!(parse_indexer_key_intent(Some(SECRET_MASK), None, Some(true)).is_err());
        assert!(parse_indexer_key_intent(None, Some(SECRET_MASK), Some(true)).is_err());

        // Conflicting api_key vs key alias
        assert!(parse_indexer_key_intent(Some("k1"), Some("k2"), None).is_err());
        // Identical trimmed values are allowed
        assert_eq!(
            parse_indexer_key_intent(Some(" k1 "), Some("k1"), None).unwrap(),
            (IndexerKeyIntent::Replace("k1".into()), false)
        );

        // Mask maps to Keep + submitted_masked_key=true (never Replace)
        assert_eq!(
            parse_indexer_key_intent(Some(SECRET_MASK), None, None).unwrap(),
            (IndexerKeyIntent::Keep, true)
        );
        assert_eq!(
            parse_indexer_key_intent(None, Some(SECRET_MASK), None).unwrap(),
            (IndexerKeyIntent::Keep, true)
        );
        // Partial mask is rejected
        assert!(parse_indexer_key_intent(Some(&format!("pre{SECRET_MASK}")), None, None).is_err());

        // Omitted / blank -> Keep + false
        assert_eq!(
            parse_indexer_key_intent(None, None, None).unwrap(),
            (IndexerKeyIntent::Keep, false)
        );
        assert_eq!(
            parse_indexer_key_intent(Some("   "), None, Some(false)).unwrap(),
            (IndexerKeyIntent::Keep, false)
        );

        // Clear with omitted/empty key -> Clear
        assert_eq!(
            parse_indexer_key_intent(None, None, Some(true)).unwrap(),
            (IndexerKeyIntent::Clear, false)
        );
        assert_eq!(
            parse_indexer_key_intent(Some(""), Some("  "), Some(true)).unwrap(),
            (IndexerKeyIntent::Clear, false)
        );
    }

    #[test]
    fn validate_url_enforces_rules_and_preserves_non_sensitive_query_order() {
        let preserved = "http://127.0.0.1:8080/api/v1/?z=1&a=2&cat=5000";
        assert_eq!(
            validate_indexer_url(&format!("  {preserved}  ")).unwrap(),
            preserved
        );

        let no_slash = "https://indexer.example/api";
        assert_eq!(validate_indexer_url(no_slash).unwrap(), no_slash);

        for bad in [
            "",
            "   ",
            "ftp://127.0.0.1:8080/api",
            "http://",
            "http://user:pass@127.0.0.1:8080/api",
            "http://user@127.0.0.1:8080/api",
            "http://@127.0.0.1:8080/api",
            "http://127.0.0.1:8080/api#frag",
            "http://127.0.0.1:8080/api#",
            "http://127.0.0.1:0/api",
            "http://[::1]:0/api",
            "http://127.0.0.1:8080/api?apikey=secret",
            "http://127.0.0.1:8080/api?API_KEY=secret",
            "http://127.0.0.1:8080/api?token=secret",
            "http://127.0.0.1:8080/api?secret=1",
            "http://127.0.0.1:8080/api?password=1",
            "http://127.0.0.1:8080/api?auth=1",
            "http://127.0.0.1:8080/api?api=1",
            "http://127.0.0.1:8080/api?%61pikey=1",
            &format!("http://127.0.0.1:8080/api?foo={SECRET_MASK}"),
            "http://127.0.0.1:8080/api\n/evil",
        ] {
            assert!(
                validate_indexer_url(bad).is_err(),
                "expected URL to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn save_and_test_matrix_covers_all_five_rows_and_url_variants() {
        let ex = sample_existing("http://127.0.0.1:9001/api?a=1&b=2", "FAKE-KEY-A", 3);

        // Row 1: Same URL + omitted/empty/mask keeps key and version.
        for (url_opt, masked) in [
            (None, false),
            (Some("http://127.0.0.1:9001/api?a=1&b=2".into()), false),
            (Some("http://127.0.0.1:9001/api?a=1&b=2".into()), true),
        ] {
            let input = IndexerFormInput {
                name: "idx-a".into(),
                url: url_opt,
                key_intent: IndexerKeyIntent::Keep,
                enabled: Some(false),
                categories: None,
                expected_version: Some(3),
                expected_revision: Some(1),
                submitted_masked_key: masked,
                use_proxy: None,
                api_limit_count: None,
                api_limit_window_hours: None,
            };
            let saved = resolve_indexer_save(Some(&ex), &input, || 99).unwrap();
            assert_eq!(saved.indexer.api_key, "FAKE-KEY-A");
            assert_eq!(saved.indexer.credential_version, 3);
            assert_eq!(saved.indexer.revision, 2);
            assert!(!saved.key_cleared);
            assert!(!saved.url_changed);

            let draft = resolve_indexer_test_draft(Some(&ex), &input).unwrap();
            assert_eq!(draft.api_key, "FAKE-KEY-A");
        }

        // URL variations that MUST count as changed (path, trailing slash, query order, port, scheme).
        for changed_url in [
            "http://127.0.0.1:9001/api/?a=1&b=2",
            "http://127.0.0.1:9001/api?b=2&a=1",
            "http://127.0.0.1:9001/api2?a=1&b=2",
            "http://127.0.0.1:9002/api?a=1&b=2",
            "https://127.0.0.1:9001/api?a=1&b=2",
        ] {
            // Row 2: URL changed + omitted/empty -> Save clears key & bumps version; Test uses empty key.
            let input_r2 = IndexerFormInput {
                name: "idx-a".into(),
                url: Some(changed_url.into()),
                key_intent: IndexerKeyIntent::Keep,
                enabled: None,
                categories: None,
                expected_version: Some(3),
                expected_revision: Some(1),
                submitted_masked_key: false,
                use_proxy: None,
                api_limit_count: None,
                api_limit_window_hours: None,
            };
            let saved = resolve_indexer_save(Some(&ex), &input_r2, || 4).unwrap();
            assert_eq!(saved.indexer.api_key, "");
            assert_eq!(saved.indexer.url, changed_url);
            assert_eq!(saved.indexer.credential_version, 4);
            assert!(saved.key_cleared);
            assert!(saved.url_changed);

            let draft = resolve_indexer_test_draft(Some(&ex), &input_r2).unwrap();
            assert_eq!(draft.api_key, "");
            assert_eq!(draft.url, changed_url);

            // Row 3: URL changed + mask -> Save clears key & bumps version; Test returns Validation error.
            let input_r3 = IndexerFormInput {
                submitted_masked_key: true,
                ..input_r2.clone()
            };
            let saved_r3 = resolve_indexer_save(Some(&ex), &input_r3, || 5).unwrap();
            assert_eq!(saved_r3.indexer.api_key, "");
            assert_eq!(saved_r3.indexer.credential_version, 5);
            assert!(saved_r3.key_cleared);

            assert!(matches!(
                resolve_indexer_test_draft(Some(&ex), &input_r3),
                Err(IndexerPolicyError::Validation(_))
            ));

            // Row 4: URL changed + Replace -> Save binds only new key & bumps version; Test uses new key.
            let input_r4 = IndexerFormInput {
                key_intent: IndexerKeyIntent::Replace("FAKE-KEY-B".into()),
                ..input_r2
            };
            let saved_r4 = resolve_indexer_save(Some(&ex), &input_r4, || 6).unwrap();
            assert_eq!(saved_r4.indexer.api_key, "FAKE-KEY-B");
            assert_eq!(saved_r4.indexer.credential_version, 6);
            assert!(!saved_r4.key_cleared);
            assert!(saved_r4.url_changed);

            let draft_r4 = resolve_indexer_test_draft(Some(&ex), &input_r4).unwrap();
            assert_eq!(draft_r4.api_key, "FAKE-KEY-B");
        }

        // Row 5: Explicit clear on same URL clears key and bumps version; Test uses empty key.
        let input_r5 = IndexerFormInput {
            name: "idx-a".into(),
            url: None,
            key_intent: IndexerKeyIntent::Clear,
            enabled: None,
            categories: None,
            expected_version: Some(3),
            expected_revision: Some(1),
            submitted_masked_key: false,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        };
        let saved_r5 = resolve_indexer_save(Some(&ex), &input_r5, || 7).unwrap();
        assert_eq!(saved_r5.indexer.api_key, "");
        assert_eq!(saved_r5.indexer.credential_version, 7);
        assert_eq!(saved_r5.indexer.revision, 2);
        assert!(saved_r5.key_cleared);
        let draft_r5 = resolve_indexer_test_draft(Some(&ex), &input_r5).unwrap();
        assert_eq!(draft_r5.api_key, "");

        // Row 5 on already-empty key keeps version unchanged while bumping revision.
        let empty_ex = sample_existing("http://127.0.0.1:9001/api", "", 7);
        let input_r5_empty = IndexerFormInput {
            expected_version: Some(7),
            expected_revision: Some(1),
            ..input_r5
        };
        let saved_empty = resolve_indexer_save(Some(&empty_ex), &input_r5_empty, || 8).unwrap();
        assert!(!saved_empty.key_cleared);
        assert_eq!(saved_empty.indexer.credential_version, 7);
        assert_eq!(saved_empty.indexer.revision, 2);
    }

    #[test]
    fn new_record_rejects_mask_and_stale_version_returns_conflict() {
        let masked_new = IndexerFormInput {
            name: "fresh".into(),
            url: Some("http://127.0.0.1:9001/api".into()),
            key_intent: IndexerKeyIntent::Keep,
            enabled: None,
            categories: None,
            expected_version: None,
            expected_revision: None,
            submitted_masked_key: true,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        };
        assert!(matches!(
            resolve_indexer_save(None, &masked_new, || 1),
            Err(IndexerPolicyError::Validation(_))
        ));
        assert!(matches!(
            resolve_indexer_test_draft(None, &masked_new),
            Err(IndexerPolicyError::Validation(_))
        ));

        let ex = sample_existing("http://127.0.0.1:9001/api", "FAKE-KEY", 4);
        let stale = IndexerFormInput {
            name: "idx-a".into(),
            url: None,
            key_intent: IndexerKeyIntent::Keep,
            enabled: Some(false),
            categories: None,
            expected_version: Some(3),
            expected_revision: None,
            submitted_masked_key: false,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        };
        assert!(matches!(
            resolve_indexer_save(Some(&ex), &stale, || 5),
            Err(IndexerPolicyError::Conflict(_))
        ));

        // Pure non-credential edits bump revision without bumping credential_version,
        // and stale expected_revision is rejected even when credential_version matches.
        let toggle_input = IndexerFormInput {
            name: "idx-a".into(),
            url: None,
            key_intent: IndexerKeyIntent::Keep,
            enabled: Some(false),
            categories: Some(vec!["5000".into()]),
            expected_version: Some(4),
            expected_revision: Some(1),
            submitted_masked_key: false,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        };
        let toggled = resolve_indexer_save(Some(&ex), &toggle_input, || 99).unwrap();
        assert_eq!(toggled.indexer.credential_version, 4);
        assert_eq!(toggled.indexer.revision, 2);
        assert!(!toggled.indexer.enabled);
        assert_eq!(toggled.indexer.categories, vec!["5000".to_string()]);
        assert!(matches!(
            resolve_indexer_save(Some(&toggled.indexer), &toggle_input, || 100),
            Err(IndexerPolicyError::Conflict(_))
        ));
    }

    #[test]
    fn normalize_loaded_indexers_migrates_legacy_embedded_keys_and_assigns_ids() {
        let mut indexers = vec![
            // Single unambiguous apikey moved out, non-sensitive params kept in order
            IndexerConfig {
                id: String::new(),
                credential_version: 0,
                revision: 0,
                name: "legacy1".into(),
                url: "http://127.0.0.1:8080/api?z=1&apikey=LEGACY-1&a=2".into(),
                api_key: String::new(),
                enabled: true,
                categories: vec![],
                use_proxy: true,
                api_limit_count: Some(50),
                api_limit_window_hours: None,
            },
            // Ambiguous multiple sensitive params -> discarded
            IndexerConfig {
                id: String::new(),
                credential_version: 0,
                revision: 0,
                name: "legacy2".into(),
                url: "http://user:pw@127.0.0.1:8080/api?apikey=A&token=B&keep=ok#frag".into(),
                api_key: String::new(),
                enabled: true,
                categories: vec![],
                use_proxy: true,
                api_limit_count: Some(0),
                api_limit_window_hours: Some(12),
            },
            // Literal SECRET_MASK in api_key -> cleared
            IndexerConfig {
                id: String::new(),
                credential_version: 5,
                revision: 0,
                name: "legacy3".into(),
                url: "http://127.0.0.1:8080/api?apikey=**********".into(),
                api_key: SECRET_MASK.into(),
                enabled: true,
                categories: vec![],
                use_proxy: false,
                api_limit_count: Some(100),
                api_limit_window_hours: Some(999),
            },
        ];
        let mut counter = 0u64;

        assert!(normalize_indexer_list(&mut indexers, &mut counter));
        assert_eq!(indexers[0].url, "http://127.0.0.1:8080/api?z=1&a=2");
        assert_eq!(indexers[0].api_key, "LEGACY-1");
        assert!(!indexers[0].id.is_empty());
        assert!(indexers[0].credential_version >= 1);
        assert_eq!(indexers[0].revision, 1);
        assert_eq!(indexers[0].api_limit_count, Some(50));
        assert_eq!(
            indexers[0].api_limit_window_hours,
            Some(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS)
        );

        assert_eq!(indexers[1].url, "http://127.0.0.1:8080/api?keep=ok");
        assert_eq!(indexers[1].api_key, "");
        assert!(!indexers[1].id.is_empty());
        assert_eq!(indexers[1].revision, 1);
        assert_eq!(indexers[1].api_limit_count, None);
        assert_eq!(indexers[1].api_limit_window_hours, None);

        assert_eq!(indexers[2].url, "http://127.0.0.1:8080/api");
        assert_eq!(indexers[2].api_key, "");
        assert_eq!(indexers[2].revision, 1);
        assert!(!indexers[2].use_proxy);
        assert_eq!(indexers[2].api_limit_count, Some(100));
        assert_eq!(
            indexers[2].api_limit_window_hours,
            Some(MAX_INDEXER_API_LIMIT_WINDOW_HOURS)
        );
        assert!(counter >= indexers[0].credential_version);
        assert!(counter >= indexers[1].credential_version);
        assert!(counter >= indexers[2].credential_version);

        // Idempotent on second call
        assert!(!normalize_indexer_list(&mut indexers, &mut counter));
    }

    #[test]
    fn api_limit_and_use_proxy_policy_validation_and_preservation() {
        let ex = sample_existing("http://127.0.0.1:9001/api", "FAKE-KEY", 3);

        // Enable API limit and disable proxy: bumps revision, NOT credential_version.
        let set_quota = IndexerFormInput {
            name: "idx-a".into(),
            url: None,
            key_intent: IndexerKeyIntent::Keep,
            enabled: None,
            categories: None,
            expected_version: Some(3),
            expected_revision: Some(1),
            submitted_masked_key: false,
            use_proxy: Some(false),
            api_limit_count: Some(Some(50)),
            api_limit_window_hours: None,
        };
        let saved = resolve_indexer_save(Some(&ex), &set_quota, || 99).unwrap();
        assert_eq!(saved.indexer.credential_version, 3);
        assert_eq!(saved.indexer.revision, 2);
        assert!(!saved.indexer.use_proxy);
        assert_eq!(saved.indexer.api_limit_count, Some(50));
        assert_eq!(
            saved.indexer.api_limit_window_hours,
            Some(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS)
        );

        // Partial update (omitting use_proxy and api_limit_*) preserves both!
        let partial = IndexerFormInput {
            name: "idx-a".into(),
            url: None,
            key_intent: IndexerKeyIntent::Keep,
            enabled: Some(false),
            categories: None,
            expected_version: None,
            expected_revision: Some(2),
            submitted_masked_key: false,
            use_proxy: None,
            api_limit_count: None,
            api_limit_window_hours: None,
        };
        let saved2 = resolve_indexer_save(Some(&saved.indexer), &partial, || 99).unwrap();
        assert!(!saved2.indexer.enabled);
        assert!(!saved2.indexer.use_proxy);
        assert_eq!(saved2.indexer.api_limit_count, Some(50));
        assert_eq!(saved2.indexer.api_limit_window_hours, Some(24));
        assert_eq!(saved2.indexer.credential_version, 3);
        assert_eq!(saved2.indexer.revision, 3);

        // Draft test respects toggling use_proxy before saving.
        let draft_toggle = IndexerFormInput {
            use_proxy: Some(true),
            expected_revision: None,
            ..partial.clone()
        };
        let draft = resolve_indexer_test_draft(Some(&saved2.indexer), &draft_toggle).unwrap();
        assert!(draft.use_proxy);

        // Clearing api_limit_count normalizes api_limit_window_hours to None.
        let clear = IndexerFormInput {
            api_limit_count: Some(None),
            api_limit_window_hours: Some(Some(48)),
            expected_revision: Some(3),
            ..partial.clone()
        };
        let cleared = resolve_indexer_save(Some(&saved2.indexer), &clear, || 99).unwrap();
        assert_eq!(cleared.indexer.api_limit_count, None);
        assert_eq!(cleared.indexer.api_limit_window_hours, None);

        // Invalid count (0) and out-of-range window (0, 721) return Validation error.
        let zero_count = IndexerFormInput {
            api_limit_count: Some(Some(0)),
            expected_revision: None,
            ..partial.clone()
        };
        assert!(matches!(
            resolve_indexer_save(Some(&ex), &zero_count, || 99),
            Err(IndexerPolicyError::Validation(_))
        ));

        for bad_window in [0, MAX_INDEXER_API_LIMIT_WINDOW_HOURS + 1] {
            let bad = IndexerFormInput {
                api_limit_count: Some(Some(10)),
                api_limit_window_hours: Some(Some(bad_window)),
                expected_revision: None,
                ..partial.clone()
            };
            assert!(matches!(
                resolve_indexer_save(Some(&ex), &bad, || 99),
                Err(IndexerPolicyError::Validation(_))
            ));
        }
    }
}
