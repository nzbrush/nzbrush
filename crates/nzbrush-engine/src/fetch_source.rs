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
        resource_url_without_key: String,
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
    let idx_url =
        Url::parse(live_idx.url.trim()).map_err(|_| MANAGED_INDEXER_CHANGED_MSG.to_string())?;
    let mut dl_url = Url::parse(resource_url_without_key.trim())
        .map_err(|_| MANAGED_INDEXER_CHANGED_MSG.to_string())?;
    if !matches!(dl_url.scheme(), "http" | "https") || idx_url.origin() != dl_url.origin() {
        return Err(MANAGED_INDEXER_CHANGED_MSG.to_string());
    }
    if let Some(param_name) = key_param {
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

impl PersistedFetchSource {
    pub(crate) fn from_managed_indexer(fetch: ManagedIndexerFetch) -> Self {
        Self::ManagedIndexer {
            indexer_id: fetch.indexer_id,
            credential_version: fetch.credential_version,
            resource_url_without_key: fetch.resource_url_without_key,
            key_param: fetch.key_param,
            display_url: fetch.display_url,
        }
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
            Self::ManagedIndexer { display_url, .. } => display_url.clone(),
            Self::ProtectedExternal { display_url, .. } => display_url.clone(),
            Self::PlainUrl { url } => redact_external_download_url(url),
        }
    }

    pub(crate) fn secret_ref(&self) -> Option<&str> {
        match self {
            Self::ProtectedExternal { secret_ref, .. } => Some(secret_ref.as_str()),
            Self::ManagedIndexer { .. } | Self::PlainUrl { .. } => None,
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
                key_param,
                ..
            } => {
                let live_idx = find_live_managed_indexer(cfg, indexer_id, *credential_version)
                    .ok_or_else(|| MANAGED_INDEXER_CHANGED_MSG.to_string())?;
                materialize_managed_url(live_idx, resource_url_without_key, key_param.as_deref())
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
