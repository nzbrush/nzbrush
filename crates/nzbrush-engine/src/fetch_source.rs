//! Secret-free persistence and outbound materialization for async URL fetches,
//! retry sources, `opts_json`, and `X-DNZB-Failure` URLs.

use nzbrush_core::config::{
    external_url_requires_secret_store, redact_external_download_url, redact_urls_in_text, Config,
    IndexerConfig, SECRET_MASK,
};
use nzbrush_core::error::Result;
use nzbrush_core::{is_secret_ref, SecretStore};
use serde::{Deserialize, Serialize};
use url::Url;

pub(crate) const MANAGED_INDEXER_CHANGED_MSG: &str =
    "Indexer configuration changed; please re-run search and re-submit";
pub(crate) const PROTECTED_FETCH_MISSING_MSG: &str =
    "Saved download credentials are no longer available; please re-submit the URL";

/// Managed Newznab indexer fetch descriptor passed from search-token redemption to the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedIndexerFetch {
    pub indexer_id: String,
    pub credential_version: u64,
    pub resource_url_without_key: String,
    pub key_param: Option<String>,
    pub display_url: String,
}

/// Secret-free fetch descriptor persisted in SQLite `pending_fetches.raw_url` and
/// `retry_sources.raw_url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum PersistedFetchSource {
    ManagedIndexer {
        indexer_id: String,
        credential_version: u64,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        resource_url_without_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_secret_ref: Option<String>,
        key_param: Option<String>,
        display_url: String,
    },
    ProtectedExternal {
        display_url: String,
        secret_ref: String,
    },
    PlainUrl {
        url: String,
    },
}

fn find_live_managed_indexer<'a>(
    cfg: &'a Config,
    indexer_id: &str,
    credential_version: u64,
) -> Option<&'a IndexerConfig> {
    if indexer_id.trim().is_empty() {
        return None;
    }
    cfg.indexers.iter().find(|idx| {
        idx.enabled
            && !idx.id.is_empty()
            && idx.id == indexer_id
            && idx.credential_version == credential_version
    })
}

fn materialize_managed_url(
    live_idx: &IndexerConfig,
    resource_url_without_key: &str,
    key_param: Option<&str>,
) -> std::result::Result<String, String> {
    let mut dl_url = Url::parse(resource_url_without_key.trim())
        .map_err(|_| MANAGED_INDEXER_CHANGED_MSG.to_string())?;
    if !matches!(dl_url.scheme(), "http" | "https") {
        return Err(MANAGED_INDEXER_CHANGED_MSG.to_string());
    }
    if let Some(param_name) = key_param {
        let idx_url =
            Url::parse(live_idx.url.trim()).map_err(|_| MANAGED_INDEXER_CHANGED_MSG.to_string())?;
        if idx_url.origin() != dl_url.origin() {
            return Err(MANAGED_INDEXER_CHANGED_MSG.to_string());
        }
        if live_idx.api_key.is_empty() || is_secret_ref(&live_idx.api_key) {
            return Err(MANAGED_INDEXER_CHANGED_MSG.to_string());
        }
        dl_url
            .query_pairs_mut()
            .append_pair(param_name, &live_idx.api_key);
    }
    Ok(dl_url.to_string())
}

fn resolve_plain_url(url: &str) -> std::result::Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.contains(SECRET_MASK) || is_secret_ref(trimmed) {
        return Err(PROTECTED_FETCH_MISSING_MSG.to_string());
    }
    Ok(trimmed.to_string())
}

fn protect_opt_secret_field(
    val: &Option<String>,
    secret_store: &SecretStore,
) -> Result<Option<String>> {
    match val {
        Some(s) if !s.is_empty() && !is_secret_ref(s) => Ok(Some(secret_store.put_secret(s)?)),
        other => Ok(other.clone()),
    }
}

fn resolve_opt_secret_field(slot: &mut Option<String>, secret_store: &SecretStore) {
    if let Some(ref val) = slot {
        if is_secret_ref(val) {
            *slot = secret_store.get_secret(val).ok().flatten();
        }
    }
}

fn sanitize_managed_display_url(display_url: &str, fallback_resource: &str) -> String {
    let trimmed = display_url.trim();
    if trimmed.is_empty() {
        return redact_external_download_url(fallback_resource);
    }
    if trimmed.contains("://") {
        redact_external_download_url(trimmed)
    } else {
        redact_urls_in_text(trimmed)
    }
}

impl PersistedFetchSource {
    pub(crate) fn from_managed_indexer(
        fetch: ManagedIndexerFetch,
        secret_store: &SecretStore,
    ) -> Result<Self> {
        let trimmed_resource = fetch.resource_url_without_key.trim();
        let (resource_url_without_key, resource_secret_ref) =
            if external_url_requires_secret_store(trimmed_resource) {
                let sec_ref = secret_store.put_secret(trimmed_resource)?;
                (String::new(), Some(sec_ref))
            } else {
                (trimmed_resource.to_string(), None)
            };
        let display_url = sanitize_managed_display_url(&fetch.display_url, trimmed_resource);
        Ok(Self::ManagedIndexer {
            indexer_id: fetch.indexer_id,
            credential_version: fetch.credential_version,
            resource_url_without_key,
            resource_secret_ref,
            key_param: fetch.key_param,
            display_url,
        })
    }

    pub(crate) fn from_external_url(raw_url: &str, secret_store: &SecretStore) -> Result<Self> {
        let trimmed = raw_url.trim();
        if external_url_requires_secret_store(trimmed) {
            let secret_ref = secret_store.put_secret(trimmed)?;
            Ok(Self::ProtectedExternal {
                display_url: redact_external_download_url(trimmed),
                secret_ref,
            })
        } else {
            Ok(Self::PlainUrl {
                url: trimmed.to_string(),
            })
        }
    }

    pub(crate) fn to_db_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| self.display_url())
    }

    pub(crate) fn from_db_string(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            if let Ok(parsed) = serde_json::from_str::<Self>(trimmed) {
                return parsed;
            }
        }
        Self::PlainUrl {
            url: trimmed.to_string(),
        }
    }

    pub(crate) fn display_url(&self) -> String {
        match self {
            Self::ManagedIndexer { display_url, .. } => {
                sanitize_managed_display_url(display_url, "")
            }
            Self::ProtectedExternal { display_url, .. } => display_url.clone(),
            Self::PlainUrl { url } => redact_external_download_url(url),
        }
    }

    pub(crate) fn secret_ref(&self) -> Option<&str> {
        match self {
            Self::ManagedIndexer {
                resource_secret_ref,
                ..
            } => resource_secret_ref.as_deref(),
            Self::ProtectedExternal { secret_ref, .. } => Some(secret_ref.as_str()),
            Self::PlainUrl { .. } => None,
        }
    }

    pub(crate) fn resolve_for_outbound(
        &self,
        cfg: &Config,
        secret_store: &SecretStore,
    ) -> std::result::Result<String, String> {
        match self {
            Self::ManagedIndexer {
                indexer_id,
                credential_version,
                resource_url_without_key,
                resource_secret_ref,
                key_param,
                ..
            } => {
                let live_idx = find_live_managed_indexer(cfg, indexer_id, *credential_version)
                    .ok_or_else(|| MANAGED_INDEXER_CHANGED_MSG.to_string())?;
                let base_url = if let Some(sec_ref) = resource_secret_ref.as_deref() {
                    match secret_store.get_secret(sec_ref) {
                        Ok(Some(raw)) if !raw.trim().is_empty() => raw,
                        _ => return Err(PROTECTED_FETCH_MISSING_MSG.to_string()),
                    }
                } else {
                    resolve_plain_url(resource_url_without_key)?
                };
                materialize_managed_url(live_idx, &base_url, key_param.as_deref())
            }
            Self::ProtectedExternal { secret_ref, .. } => {
                match secret_store.get_secret(secret_ref) {
                    Ok(Some(raw)) if !raw.trim().is_empty() => Ok(raw),
                    _ => Err(PROTECTED_FETCH_MISSING_MSG.to_string()),
                }
            }
            Self::PlainUrl { url } => resolve_plain_url(url),
        }
    }
}

pub(crate) fn protect_failure_url(
    raw: Option<&str>,
    secret_store: &SecretStore,
) -> Result<Option<String>> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if is_secret_ref(val) {
        return Ok(Some(val.to_string()));
    }
    if external_url_requires_secret_store(val) {
        let sec_ref = secret_store.put_secret(val)?;
        return Ok(Some(sec_ref));
    }
    Ok(Some(val.to_string()))
}

pub(crate) fn resolve_failure_url(
    stored: Option<&str>,
    secret_store: &SecretStore,
) -> std::result::Result<Option<String>, &'static str> {
    let Some(val) = stored.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if is_secret_ref(val) {
        return match secret_store.get_secret(val) {
            Ok(Some(raw)) if !raw.trim().is_empty() => Ok(Some(raw)),
            _ => Err("Failure replacement URL credentials are no longer available; skipping automatic replacement"),
        };
    }
    if val.contains(SECRET_MASK) {
        return Err("Failure replacement URL is redacted; skipping automatic replacement");
    }
    Ok(Some(val.to_string()))
}

pub(crate) fn protect_fetch_opts_fields(
    failure_url: &mut Option<String>,
    password: &mut Option<String>,
    indexer_header_pw: &mut Option<String>,
    source_origin: &mut String,
    secret_store: &SecretStore,
) -> Result<()> {
    *failure_url = protect_failure_url(failure_url.as_deref(), secret_store)?;
    *password = protect_opt_secret_field(password, secret_store)?;
    *indexer_header_pw = protect_opt_secret_field(indexer_header_pw, secret_store)?;
    if !source_origin.is_empty() {
        *source_origin = if source_origin.contains("://") {
            redact_external_download_url(source_origin)
        } else {
            redact_urls_in_text(source_origin)
        };
    }
    Ok(())
}

pub(crate) fn resolve_fetch_opts_fields(
    password: &mut Option<String>,
    indexer_header_pw: &mut Option<String>,
    secret_store: &SecretStore,
) {
    resolve_opt_secret_field(password, secret_store);
    resolve_opt_secret_field(indexer_header_pw, secret_store);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::TempDir;

    fn test_config_with_indexer(url: &str, api_key: &str, ver: u64, enabled: bool) -> Config {
        let mut cfg = Config::default();
        cfg.indexers.push(IndexerConfig {
            id: "idx-id-1".into(),
            credential_version: ver,
            revision: 1,
            name: "test-idx".into(),
            url: url.into(),
            api_key: api_key.into(),
            enabled,
            categories: Vec::new(),
            ..Default::default()
        });
        cfg
    }

    #[test]
    fn managed_indexer_mixed_signed_url_uses_secret_store_and_preserves_all_params() {
        let dir = TempDir::new().unwrap();
        let ss = SecretStore::open(dir.path()).unwrap();
        let cfg = test_config_with_indexer("http://127.0.0.1:8080/api", "IDX_KEY_777", 4, true);

        let fetch = ManagedIndexerFetch {
            indexer_id: "idx-id-1".into(),
            credential_version: 4,
            resource_url_without_key:
                "http://127.0.0.1:8080/api?t=get&id=99&sig=MIXED_SIG_9988&h=MIXED_H_6655".into(),
            key_param: Some("apikey".into()),
            display_url: "http://127.0.0.1:8080/api?t=get&id=99&sig=MIXED_SIG_9988".into(),
        };
        let persisted = PersistedFetchSource::from_managed_indexer(fetch, &ss).unwrap();
        let db_json = persisted.to_db_string();

        assert!(persisted.secret_ref().is_some());
        assert!(
            !db_json.contains("MIXED_SIG_9988"),
            "db_json leaked sig: {db_json}"
        );
        assert!(
            !db_json.contains("MIXED_H_6655"),
            "db_json leaked h: {db_json}"
        );
        assert!(
            !db_json.contains("IDX_KEY_777"),
            "db_json leaked key: {db_json}"
        );
        assert!(
            !persisted.display_url().contains("MIXED_SIG_9988"),
            "display_url leaked sig: {}",
            persisted.display_url()
        );

        let reloaded = PersistedFetchSource::from_db_string(&db_json);
        assert_eq!(reloaded, persisted);

        let outbound = reloaded.resolve_for_outbound(&cfg, &ss).unwrap();
        let parsed = Url::parse(&outbound).unwrap();
        let pairs: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("t").map(String::as_str), Some("get"));
        assert_eq!(pairs.get("id").map(String::as_str), Some("99"));
        assert_eq!(pairs.get("sig").map(String::as_str), Some("MIXED_SIG_9988"));
        assert_eq!(pairs.get("h").map(String::as_str), Some("MIXED_H_6655"));
        assert_eq!(pairs.get("apikey").map(String::as_str), Some("IDX_KEY_777"));

        // Version mismatch aborts BEFORE touching outbound URL.
        let mutated_cfg =
            test_config_with_indexer("http://127.0.0.1:8080/api", "IDX_KEY_777", 5, true);
        assert_eq!(
            reloaded
                .resolve_for_outbound(&mutated_cfg, &ss)
                .unwrap_err(),
            MANAGED_INDEXER_CHANGED_MSG
        );

        // Missing SecretStore entry returns PROTECTED_FETCH_MISSING_MSG when indexer still matches.
        let empty_dir = TempDir::new().unwrap();
        let empty_ss = SecretStore::open(empty_dir.path()).unwrap();
        assert_eq!(
            reloaded.resolve_for_outbound(&cfg, &empty_ss).unwrap_err(),
            PROTECTED_FETCH_MISSING_MSG
        );
    }

    #[test]
    fn managed_indexer_signed_off_origin_url_binds_to_originating_indexer_version() {
        let dir = TempDir::new().unwrap();
        let ss = SecretStore::open(dir.path()).unwrap();
        let cfg = test_config_with_indexer("http://127.0.0.1:8080/api", "IDX_KEY_777", 2, true);

        let fetch = ManagedIndexerFetch {
            indexer_id: "idx-id-1".into(),
            credential_version: 2,
            resource_url_without_key: "http://127.0.0.1:9090/dl?sig=CDN_SIG_12345".into(),
            key_param: None,
            display_url: "http://127.0.0.1:9090/dl".into(),
        };
        let persisted = PersistedFetchSource::from_managed_indexer(fetch, &ss).unwrap();
        let db_json = persisted.to_db_string();
        assert!(!db_json.contains("CDN_SIG_12345"));
        assert!(persisted.secret_ref().is_some());

        // Unchanged originating indexer -> off-origin signed CDN URL resolves cleanly.
        let outbound = persisted.resolve_for_outbound(&cfg, &ss).unwrap();
        assert_eq!(outbound, "http://127.0.0.1:9090/dl?sig=CDN_SIG_12345");

        // Disabled or mutated originating indexer -> strictly rejected.
        let disabled_cfg =
            test_config_with_indexer("http://127.0.0.1:8080/api", "IDX_KEY_777", 2, false);
        assert_eq!(
            persisted
                .resolve_for_outbound(&disabled_cfg, &ss)
                .unwrap_err(),
            MANAGED_INDEXER_CHANGED_MSG
        );

        // Same-origin check is still enforced when key_param is Some(_).
        let bad_key_fetch = ManagedIndexerFetch {
            indexer_id: "idx-id-1".into(),
            credential_version: 2,
            resource_url_without_key: "http://127.0.0.1:9090/dl?id=1".into(),
            key_param: Some("apikey".into()),
            display_url: "http://127.0.0.1:9090/dl".into(),
        };
        let bad_persisted = PersistedFetchSource::from_managed_indexer(bad_key_fetch, &ss).unwrap();
        assert_eq!(
            bad_persisted.resolve_for_outbound(&cfg, &ss).unwrap_err(),
            MANAGED_INDEXER_CHANGED_MSG
        );
    }

    #[test]
    fn managed_indexer_plain_keyless_url_and_legacy_json_remain_compatible() {
        let dir = TempDir::new().unwrap();
        let ss = SecretStore::open(dir.path()).unwrap();
        let cfg = test_config_with_indexer("http://127.0.0.1:8080/api", "IDX_KEY_777", 3, true);

        // Plain keyless URL without query/userinfo/opaque token stays inline (no SecretStore needed).
        let plain_fetch = ManagedIndexerFetch {
            indexer_id: "idx-id-1".into(),
            credential_version: 3,
            resource_url_without_key: "http://127.0.0.1:8080/downloads/release.nzb".into(),
            key_param: None,
            display_url: "http://127.0.0.1:8080/downloads/release.nzb".into(),
        };
        let persisted = PersistedFetchSource::from_managed_indexer(plain_fetch, &ss).unwrap();
        assert!(persisted.secret_ref().is_none());
        assert_eq!(
            persisted.resolve_for_outbound(&cfg, &ss).unwrap(),
            "http://127.0.0.1:8080/downloads/release.nzb"
        );

        // Legacy persisted JSON (without resource_secret_ref) still deserializes and resolves.
        let legacy_json = r#"{"kind":"managed_indexer","indexer_id":"idx-id-1","credential_version":3,"resource_url_without_key":"http://127.0.0.1:8080/api?t=get&id=7","key_param":"apikey","display_url":"http://127.0.0.1:8080/api"}"#;
        let legacy = PersistedFetchSource::from_db_string(legacy_json);
        let outbound = legacy.resolve_for_outbound(&cfg, &ss).unwrap();
        assert!(outbound.contains("apikey=IDX_KEY_777"));
        assert!(outbound.contains("id=7"));
    }
}
