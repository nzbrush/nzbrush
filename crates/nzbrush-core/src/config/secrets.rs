//! Secret extraction, scrubbing, backup redaction, safe restore sanitization,
//! and idempotent `nzbrush.toml` <-> `SecretStore` secret migration helpers.

use super::secret_store::{
    extract_secret_refs_from_text, is_secret_ref, IndexerSecretBinding, SecretStore,
};
use super::{
    redact_url_secrets, redact_urls_in_text, Config, NotificationChannelKind, SECRET_MASK,
};
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use url::Url;

/// Returns true when `raw` is a non-empty URL containing embedded credentials or sensitive
/// query parameters/path tokens (excluding already-protected `sec:<id>` references).
pub fn url_contains_secrets(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_secret_ref(trimmed) {
        return false;
    }
    redact_url_secrets(trimmed) != trimmed
}

/// Returns true when an HTTP header name is treated as secret-bearing.
pub fn is_sensitive_header_name(key: &str) -> bool {
    let kl = key.to_ascii_lowercase();
    kl.contains("auth")
        || kl.contains("token")
        || kl.contains("key")
        || kl.contains("secret")
        || kl.contains("pass")
        || kl.contains("cookie")
        || kl.contains("bearer")
        || kl.contains("sign")
}

fn decode_percent_ascii_lower(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                decoded.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            decoded.push(b' ');
            i += 1;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded)
        .trim()
        .to_ascii_lowercase()
}

fn is_classic_credential_query_key(kl: &str) -> bool {
    kl.contains("token")
        || kl.contains("key")
        || kl.contains("secret")
        || kl.contains("pass")
        || kl.contains("auth")
        || kl == "api"
}

/// Returns true when a URL query parameter name is credential-bearing or signed-URL-related
/// (including percent-encoded key names such as `%61pikey`, `api%5Fkey`, or `x%2Damz%2Dsignature`).
pub fn is_sensitive_or_signed_query_key(raw_key: &str) -> bool {
    let kl = decode_percent_ascii_lower(raw_key);
    if kl.is_empty() {
        return false;
    }
    is_classic_credential_query_key(&kl)
        || kl.contains("signature")
        || kl.contains("hmac")
        || kl.contains("credential")
        || kl.contains("dlhash")
        || kl.starts_with("x-amz-")
        || kl.starts_with("x_amz_")
        || kl.starts_with("x-goog-")
        || kl.starts_with("x_goog_")
        || matches!(
            kl.as_str(),
            "sig"
                | "hash"
                | "h"
                | "r"
                | "i"
                | "digest"
                | "mac"
                | "jwt"
                | "session"
                | "nonce"
                | "sign"
                | "dl"
                | "access"
        )
        || kl.ends_with("-sig")
        || kl.ends_with("_sig")
        || kl.ends_with("-hash")
        || kl.ends_with("_hash")
        || kl.ends_with("-digest")
        || kl.ends_with("_digest")
        || kl.ends_with("-mac")
        || kl.ends_with("_mac")
        || kl.ends_with("-sign")
        || kl.ends_with("_sign")
        || kl.ends_with("-nonce")
        || kl.ends_with("_nonce")
        || kl.ends_with("-session")
        || kl.ends_with("_session")
        || kl.ends_with("-access")
        || kl.ends_with("_access")
}

fn should_collect_query_secret_value(raw_key: &str, value: &str) -> bool {
    if value.is_empty() || value == SECRET_MASK {
        return false;
    }
    let kl = decode_percent_ascii_lower(raw_key);
    if is_classic_credential_query_key(&kl) {
        return true;
    }
    // For signed-URL parameters (e.g. `dl=1`, `i=999`, `h=<hash>`), only extract values
    // long enough to avoid replacing single-digit flags in arbitrary error messages/titles.
    is_sensitive_or_signed_query_key(raw_key) && value.len() >= 6
}

fn is_opaque_download_path_token(seg: &str) -> bool {
    if seg.len() < 20 || seg == SECRET_MASK {
        return false;
    }
    let lower = seg.to_ascii_lowercase();
    if lower.ends_with(".nzb") || lower.ends_with(".nzb.gz") || lower.ends_with(".nzb.bz2") {
        return false;
    }
    let dot_parts: Vec<&str> = seg.split('.').collect();
    if dot_parts.len() == 3
        && seg.len() >= 30
        && dot_parts[0].starts_with("eyJ")
        && dot_parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
        })
    {
        return true;
    }
    seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~' | b'=' | b'+' | b'%'))
}

fn redact_opaque_download_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(path.len());
    for (idx, seg) in path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        if is_opaque_download_path_token(seg) {
            out.push_str(SECRET_MASK);
        } else {
            out.push_str(seg);
        }
    }
    out
}

fn is_benign_external_download_query_param(raw_key: &str, raw_val: &str) -> bool {
    if raw_val.is_empty() || raw_val.len() > 12 {
        return false;
    }
    let kl = decode_percent_ascii_lower(raw_key);
    match kl.as_str() {
        "t" => {
            (raw_val.len() <= 10 && raw_val.bytes().all(|b| b.is_ascii_alphabetic()))
                || (raw_val.len() <= 6 && raw_val.bytes().all(|b| b.is_ascii_digit()))
        }
        "o" => matches!(raw_val.to_ascii_lowercase().as_str(), "xml" | "json"),
        "cat" => raw_val.bytes().all(|b| b.is_ascii_digit() || b == b','),
        "extended" | "num" | "limit" | "offset" | "page" => {
            raw_val.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

/// Strictly redact an external download URL for persistence (`display_url`, `rss_items.url`,
/// `jobs.source_json`, and SQLite backups): masks userinfo, webhook/bot tokens, opaque high-entropy
/// non-`.nzb` path segments (>= 20 hex/base64url chars), fragments, and EVERY non-empty query
/// parameter value outside a tiny benign scalar allowlist, while preserving `.nzb` filenames.
pub fn redact_external_download_url(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let base = redact_url_secrets(raw);
    let Some(scheme_pos) = base.find("://") else {
        return base;
    };
    let after_scheme = scheme_pos + 3;
    let rest = &base[after_scheme..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    let (before_frag, frag) = match tail.find('#') {
        Some(f) => (&tail[..f], &tail[f..]),
        None => (tail, ""),
    };
    let (path, query) = match before_frag.find('?') {
        Some(q) => (&before_frag[..q], Some(&before_frag[q + 1..])),
        None => (before_frag, None),
    };

    let mut out = String::with_capacity(base.len());
    out.push_str(&base[..after_scheme]);
    out.push_str(authority);
    out.push_str(&redact_opaque_download_path(path));

    if let Some(query_str) = query {
        out.push('?');
        for (idx, pair) in query_str.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, v)) = pair.split_once('=') {
                if v.is_empty() || is_benign_external_download_query_param(k, v) {
                    out.push_str(pair);
                } else {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(SECRET_MASK);
                }
            } else if !pair.is_empty() {
                out.push_str(SECRET_MASK);
            }
        }
    }
    if frag.len() > 1 {
        out.push('#');
        out.push_str(SECRET_MASK);
    } else {
        out.push_str(frag);
    }
    out
}

/// Returns true when an external download URL must be persisted in `SecretStore` instead of
/// verbatim in SQLite: any credential/signed URL, any query string (`?`), any authority userinfo
/// (`@`), any fragment (`#`), or any URL altered by [`redact_external_download_url`].
pub fn external_url_requires_secret_store(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_secret_ref(trimmed) {
        return false;
    }
    if url_contains_secrets(trimmed) || redact_external_download_url(trimmed) != trimmed {
        return true;
    }
    if let Some(scheme_pos) = trimmed.find("://") {
        let rest = &trimmed[scheme_pos + 3..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.contains('@') {
            return true;
        }
        let tail = &rest[authority_end..];
        if tail.contains('?') || tail.contains('#') {
            return true;
        }
    }
    false
}

/// Extract raw and percent-decoded secret values embedded in a URL (userinfo password and
/// sensitive query parameters) so they can be scrubbed from arbitrary text and error logs.
pub fn collect_url_secret_values(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_secret_ref(trimmed) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(parsed) = Url::parse(trimmed) {
        if let Some(pw) = parsed.password() {
            if !pw.is_empty() && pw != SECRET_MASK {
                out.push(pw.to_string());
                let decoded: String = url::form_urlencoded::parse(format!("p={pw}").as_bytes())
                    .next()
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                if !decoded.is_empty() && decoded != pw && decoded != SECRET_MASK {
                    out.push(decoded);
                }
            }
        }
        for (k, v) in parsed.query_pairs() {
            if should_collect_query_secret_value(&k, &v) {
                out.push(v.into_owned());
            }
        }
    }
    if let Some((_, raw_q)) = trimmed.split_once('?') {
        let raw_q = raw_q.split_once('#').map(|(q, _)| q).unwrap_or(raw_q);
        for pair in raw_q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if should_collect_query_secret_value(k, v) {
                    out.push(v.to_string());
                }
            }
        }
    }
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

/// Collect all configured indexer API keys and RSS feed URL secrets from `cfg` for scrubbing.
pub fn collect_config_secrets(cfg: &Config) -> Vec<String> {
    let mut secrets = Vec::new();
    for url in cfg.proxy.named_proxies.values() {
        secrets.extend(collect_url_secret_values(url));
    }
    for idx in &cfg.indexers {
        let k = idx.api_key.as_str();
        if !k.is_empty() && k != SECRET_MASK && !is_secret_ref(k) {
            secrets.push(k.to_string());
        }
    }
    for feed in &cfg.rss_feeds {
        for uri in feed.effective_uris() {
            secrets.extend(collect_url_secret_values(&uri));
        }
    }
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    secrets
}

fn percent_encode(raw: &str, space_as_plus: bool, lowercase_hex: bool) -> String {
    let hex: &[u8; 16] = if lowercase_hex {
        b"0123456789abcdef"
    } else {
        b"0123456789ABCDEF"
    };
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if space_as_plus && b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.')
            || (!space_as_plus && b == b'~')
            || (space_as_plus && b == b'*')
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Scrub URL credentials via [`redact_urls_in_text`] and replace every non-empty secret in
/// `secrets` (raw, RFC 3986 percent-encoded upper/lower hex, and form-encoded `+` upper/lower hex)
/// with [`SECRET_MASK`].
pub fn scrub_secrets_in_text(text: &str, secrets: &[String]) -> String {
    let mut out = redact_urls_in_text(text);
    if secrets.is_empty() || out.is_empty() {
        return out;
    }

    let mut patterns: Vec<String> = Vec::with_capacity(secrets.len() * 5);
    for secret in secrets {
        if secret.is_empty() || secret == SECRET_MASK || is_secret_ref(secret) {
            continue;
        }
        patterns.push(secret.clone());
        patterns.push(percent_encode(secret, false, false));
        patterns.push(percent_encode(secret, false, true));
        patterns.push(percent_encode(secret, true, false));
        patterns.push(percent_encode(secret, true, true));
    }
    patterns.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    patterns.dedup();

    for pat in patterns {
        if !pat.is_empty() && pat != SECRET_MASK && out.contains(&pat) {
            out = out.replace(&pat, SECRET_MASK);
        }
    }
    out
}

/// Sanitize upstream-controlled fields (`guid`, `title`, `category`, error messages).
pub fn sanitize_upstream_field(raw: &str, secrets: &[String]) -> String {
    let trimmed = raw.trim();
    if let Ok(parsed) = Url::parse(trimmed) {
        if matches!(parsed.scheme(), "http" | "https") {
            let redacted = redact_url_secrets(trimmed);
            return scrub_secrets_in_text(&redacted, secrets);
        }
    }
    scrub_secrets_in_text(raw, secrets)
}

/// Tracks active `sec:<uuid>` references currently written in `nzbrush.toml` so unchanged
/// secrets reuse stable references (idempotent) and replaced/deleted secrets are pruned only
/// AFTER the new `nzbrush.toml` persists cleanly.
#[derive(Debug, Default, Clone)]
pub struct ConfigSecretRefs {
    indexer_refs: HashMap<String, String>,
    rss_refs: HashMap<(String, String), String>,
    all_refs: HashSet<String>,
}

impl ConfigSecretRefs {
    /// All `sec:<id>` references currently tracked as active in configuration.
    pub fn all_refs(&self) -> &HashSet<String> {
        &self.all_refs
    }
}

/// Extract every `sec:<id>` reference present in raw persisted `nzbrush.toml` text.
pub fn collect_config_secret_refs(cfg_raw_toml: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    extract_secret_refs_from_text(cfg_raw_toml, &mut out);
    out
}

/// Outcome of resolving `sec:<uuid>` references from `SecretStore` into an in-memory `Config`.
#[derive(Debug, Default)]
pub struct ResolvedConfigSecrets {
    pub tracked: ConfigSecretRefs,
    pub warnings: Vec<String>,
    pub had_plaintext_secrets: bool,
    pub config_needs_repersist: bool,
    pub invalidated_secret_refs: Vec<String>,
}

/// Resolve any `sec:<uuid>` references in `cfg` (`indexers[].api_key` and `rss_feeds[].uri`/`uris`)
/// from `secret_store` into live memory. Missing references or bound indexer keys whose TOML
/// `id`, `url`, or `credential_version` no longer match are cleared and reported in `warnings`.
pub fn resolve_config_secret_refs(
    cfg: &mut Config,
    secret_store: &SecretStore,
) -> Result<ResolvedConfigSecrets> {
    let mut out = ResolvedConfigSecrets::default();

    for i in 0..cfg.indexers.len() {
        if is_secret_ref(&cfg.indexers[i].api_key) {
            let sec_ref = cfg.indexers[i].api_key.trim().to_string();
            let idx_id = cfg.indexers[i].id.clone();
            let idx_url = cfg.indexers[i].url.trim().to_string();
            let idx_ver = cfg.indexers[i].credential_version;
            let idx_name = cfg.indexers[i].name.clone();
            match secret_store.get_bound_indexer_secret(&sec_ref)? {
                Some((real_key, Some(binding))) => {
                    let url_changed = binding.bound_url != idx_url;
                    let id_changed = binding.indexer_id != idx_id;
                    let version_changed =
                        binding.credential_version != 0 && binding.credential_version != idx_ver;
                    if url_changed || id_changed || version_changed {
                        cfg.indexers[i].api_key.clear();
                        let next_ver = cfg.next_indexer_credential_version();
                        cfg.indexers[i].credential_version = next_ver;
                        out.invalidated_secret_refs.push(sec_ref);
                        out.config_needs_repersist = true;
                        let reason = if url_changed {
                            "URL changed"
                        } else if id_changed {
                            "indexer ID changed"
                        } else {
                            "credential version mismatched"
                        };
                        out.warnings.push(format!(
                            "Indexer '{idx_name}' {reason} since its API key was saved; bound API key cleared — please re-enter it"
                        ));
                    } else {
                        cfg.indexers[i].api_key = real_key;
                        out.tracked.indexer_refs.insert(idx_id, sec_ref.clone());
                        out.tracked.all_refs.insert(sec_ref);
                    }
                }
                Some((real_key, None)) => {
                    // Legacy plain SecretStore entry: load into memory and re-persist on startup
                    // so it acquires an explicit IndexerSecretBinding.
                    cfg.indexers[i].api_key = real_key;
                    out.tracked.indexer_refs.insert(idx_id, sec_ref.clone());
                    out.tracked.all_refs.insert(sec_ref);
                    out.config_needs_repersist = true;
                }
                None => {
                    cfg.indexers[i].api_key.clear();
                    out.warnings.push(format!(
                        "Missing local secret reference for indexer '{idx_name}'; API key cleared — please re-enter it"
                    ));
                }
            }
        } else if !cfg.indexers[i].api_key.trim().is_empty() {
            out.had_plaintext_secrets = true;
        }
    }

    for feed in &mut cfg.rss_feeds {
        let feed_key = feed.name.to_ascii_lowercase();
        let mut resolved_uris = Vec::new();
        let mut missing_for_feed = false;
        for raw_u in feed.effective_uris() {
            if is_secret_ref(&raw_u) {
                let sec_ref = raw_u.trim().to_string();
                match secret_store.get_secret(&sec_ref)? {
                    Some(real_url) if !real_url.trim().is_empty() => {
                        out.tracked
                            .rss_refs
                            .insert((feed_key.clone(), real_url.clone()), sec_ref.clone());
                        out.tracked.all_refs.insert(sec_ref);
                        resolved_uris.push(real_url);
                    }
                    _ => {
                        missing_for_feed = true;
                    }
                }
            } else {
                if url_contains_secrets(&raw_u) {
                    out.had_plaintext_secrets = true;
                }
                resolved_uris.push(raw_u);
            }
        }
        if missing_for_feed {
            out.warnings.push(format!(
                "Missing local secret reference for RSS feed '{}'; affected URL cleared — please re-enter it",
                feed.name
            ));
        }
        if resolved_uris.is_empty() {
            feed.uri.clear();
            feed.uris.clear();
            if missing_for_feed {
                feed.enabled = false;
            }
        } else {
            feed.uri = resolved_uris.remove(0);
            feed.uris = resolved_uris;
        }
    }

    out.invalidated_secret_refs
        .retain(|r| !out.tracked.all_refs.contains(r));

    Ok(out)
}

/// Prepared on-disk copy of `Config` with all indexer API keys and secret-bearing RSS URLs
/// replaced by verified `sec:<uuid>` references in `SecretStore`.
struct PreparedConfigPersistence {
    persisted_config: Config,
    next_refs: ConfigSecretRefs,
    newly_created_refs: Vec<String>,
}

/// Atomically persist `cfg` to `path` after writing any new/changed indexer API keys and
/// secret-bearing RSS URLs into `secret_store` (with read-back verification) and replacing
/// them with `sec:<uuid>` references in the serialized TOML copy.
///
/// Prunes orphaned secret references ONLY after `save_toml` succeeds; rolls back newly
/// created references if `save_toml` fails so prior references stay intact.
pub fn persist_config_with_secrets(
    cfg: &Config,
    path: &Path,
    secret_store: &SecretStore,
    tracked_refs: &mut ConfigSecretRefs,
) -> Result<()> {
    let prep = PreparedConfigPersistence::prepare(cfg, secret_store, tracked_refs)?;
    prep.save_and_commit(path, secret_store, tracked_refs)
}

impl PreparedConfigPersistence {
    fn save_and_commit(
        self,
        path: &Path,
        secret_store: &SecretStore,
        tracked_refs: &mut ConfigSecretRefs,
    ) -> Result<()> {
        match self.persisted_config.save_toml(path) {
            Ok(()) => {
                self.commit(secret_store, tracked_refs);
                Ok(())
            }
            Err(e) => {
                self.rollback(secret_store);
                Err(e)
            }
        }
    }

    fn prepare(
        cfg: &Config,
        secret_store: &SecretStore,
        prev_refs: &ConfigSecretRefs,
    ) -> Result<Self> {
        let mut persisted = cfg.clone();
        persisted.speedlimit_percent = None;
        persisted.bandwidth_limit_bps = 0;

        let mut next_refs = ConfigSecretRefs::default();
        let mut newly_created_refs = Vec::new();

        for idx in &mut persisted.indexers {
            let trimmed = idx.api_key.trim().to_string();
            if trimmed.is_empty() {
                idx.api_key.clear();
                continue;
            }
            let binding = IndexerSecretBinding {
                indexer_id: idx.id.clone(),
                bound_url: idx.url.trim().to_string(),
                credential_version: idx.credential_version,
            };
            if is_secret_ref(&trimmed) {
                let sec_ref = match secret_store.get_bound_indexer_secret(&trimmed)? {
                    Some((_, Some(existing_binding))) if existing_binding == binding => trimmed,
                    Some((stored_val, _)) => {
                        let r = secret_store.put_bound_indexer_secret(&stored_val, binding)?;
                        newly_created_refs.push(r.clone());
                        r
                    }
                    None => trimmed,
                };
                idx.api_key = sec_ref.clone();
                next_refs
                    .indexer_refs
                    .insert(idx.id.clone(), sec_ref.clone());
                next_refs.all_refs.insert(sec_ref);
                continue;
            }
            let reused = prev_refs
                .indexer_refs
                .get(&idx.id)
                .and_then(|existing_ref| {
                    let (stored, stored_binding) = secret_store
                        .get_bound_indexer_secret(existing_ref)
                        .ok()
                        .flatten()?;
                    (stored == trimmed && stored_binding.as_ref() == Some(&binding))
                        .then(|| existing_ref.clone())
                });
            let sec_ref = match reused {
                Some(r) => r,
                None => {
                    let r = secret_store.put_bound_indexer_secret(&trimmed, binding)?;
                    newly_created_refs.push(r.clone());
                    r
                }
            };
            idx.api_key = sec_ref.clone();
            next_refs
                .indexer_refs
                .insert(idx.id.clone(), sec_ref.clone());
            next_refs.all_refs.insert(sec_ref);
        }

        for feed in &mut persisted.rss_feeds {
            let feed_key = feed.name.to_ascii_lowercase();
            let raw_list = feed.effective_uris();
            let mut persisted_list = Vec::with_capacity(raw_list.len());
            for u in raw_list {
                if is_secret_ref(&u) {
                    next_refs.all_refs.insert(u.clone());
                    persisted_list.push(u);
                } else if url_contains_secrets(&u) {
                    let map_key = (feed_key.clone(), u.clone());
                    let reused = prev_refs.rss_refs.get(&map_key).and_then(|existing_ref| {
                        let stored = secret_store.get_secret(existing_ref).ok().flatten()?;
                        (stored == u).then(|| existing_ref.clone())
                    });
                    let sec_ref = match reused {
                        Some(r) => r,
                        None => {
                            let r = secret_store.put_secret(&u)?;
                            newly_created_refs.push(r.clone());
                            r
                        }
                    };
                    next_refs.rss_refs.insert(map_key, sec_ref.clone());
                    next_refs.all_refs.insert(sec_ref.clone());
                    persisted_list.push(sec_ref);
                } else {
                    persisted_list.push(u);
                }
            }
            if persisted_list.is_empty() {
                feed.uri.clear();
                feed.uris.clear();
            } else {
                feed.uri = persisted_list.remove(0);
                feed.uris = persisted_list;
            }
        }

        Ok(Self {
            persisted_config: persisted,
            next_refs,
            newly_created_refs,
        })
    }

    fn commit(self, secret_store: &SecretStore, tracked_refs: &mut ConfigSecretRefs) {
        for old_ref in &tracked_refs.all_refs {
            if !self.next_refs.all_refs.contains(old_ref) {
                let _ = secret_store.remove_secret(old_ref);
            }
        }
        *tracked_refs = self.next_refs;
    }

    fn rollback(self, secret_store: &SecretStore) {
        for new_ref in &self.newly_created_refs {
            let _ = secret_store.remove_secret(new_ref);
        }
    }
}

/// Describes a credential stripped or missing after restoring a redacted config backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingCredential {
    pub section: String,
    pub name: String,
    pub field: String,
    pub reason: String,
}

fn strip_proxy_userinfo(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_secret_ref(trimmed) {
        return None;
    }
    if let Ok(mut u) = Url::parse(trimmed) {
        let _ = u.set_username("");
        let _ = u.set_password(None);
        return Some(u.to_string());
    }
    Some(redact_url_secrets(trimmed))
}

fn redact_backup_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_secret_ref(trimmed) {
        return String::new();
    }
    redact_url_secrets(trimmed)
}

impl Config {
    /// Return a backup-safe copy of `Config` with all credentials, secret-bearing URLs, and
    /// local `sec:<uuid>` references stripped or redacted.
    pub fn redacted_for_backup(&self) -> Config {
        let mut out = self.clone();
        out.speedlimit_percent = None;
        out.bandwidth_limit_bps = 0;

        out.extension_options.clear();
        out.api_key.clear();
        out.scoped_api_keys.clear();
        out.nzb_key.clear();
        out.web_password.clear();

        out.proxy.named_proxies.retain(|_, raw| {
            if !super::ProxyConfig::valid_named_endpoint(raw) {
                return false;
            }
            let Some(safe) = strip_proxy_userinfo(raw) else {
                return false;
            };
            *raw = safe;
            true
        });
        out.proxy.socks5_url = out
            .proxy
            .socks5_url
            .as_deref()
            .and_then(strip_proxy_userinfo);
        out.proxy.http_proxy = out
            .proxy
            .http_proxy
            .as_deref()
            .and_then(strip_proxy_userinfo);
        out.proxy.https_proxy = out
            .proxy
            .https_proxy
            .as_deref()
            .and_then(strip_proxy_userinfo);

        for srv in &mut out.servers {
            srv.password.clear();
        }

        for idx in &mut out.indexers {
            idx.api_key.clear();
        }

        for feed in &mut out.rss_feeds {
            feed.uri = redact_backup_url(&feed.uri);
            feed.uris = feed
                .uris
                .iter()
                .map(|u| redact_backup_url(u))
                .filter(|u| !u.is_empty())
                .collect();
        }

        for ch in &mut out.notifications {
            match &mut ch.kind {
                NotificationChannelKind::Smtp {
                    password,
                    custom_ca_pem,
                    ..
                } => {
                    password.clear();
                    *custom_ca_pem = None;
                }
                NotificationChannelKind::Webhook { url, headers } => {
                    *url = redact_backup_url(url);
                    for (k, v) in headers.iter_mut() {
                        if is_sensitive_header_name(k) {
                            v.clear();
                        }
                    }
                }
                NotificationChannelKind::Apprise { urls } => {
                    for u in urls.iter_mut() {
                        *u = redact_backup_url(u);
                    }
                    urls.retain(|u| !u.is_empty());
                }
                NotificationChannelKind::Script { .. } | NotificationChannelKind::Desktop => {}
            }
        }

        out
    }

    /// Sanitize a restored configuration backup so `SECRET_MASK` and `sec:<uuid>` placeholders
    /// are NEVER accepted as real credentials and NEVER auto-filled from existing local keys.
    ///
    /// Returns an explicit list of all items that need credentials re-entered.
    pub fn sanitize_restored_credentials(&mut self, preserve_keys: bool) -> Vec<MissingCredential> {
        let mut missing = Vec::new();
        let is_placeholder = |v: &str| v.contains(SECRET_MASK) || is_secret_ref(v);

        if is_placeholder(&self.api_key) {
            self.api_key.clear();
        }
        if is_placeholder(&self.nzb_key) {
            self.nzb_key.clear();
        }
        if is_placeholder(&self.web_password) {
            self.web_password.clear();
        }
        if !preserve_keys {
            if self.api_key.trim().is_empty() {
                missing.push(MissingCredential {
                    section: "misc".into(),
                    name: "api".into(),
                    field: "api_key".into(),
                    reason: "API key was cleared or stripped from backup; configure a new API key"
                        .into(),
                });
            }
            if self.nzb_key.trim().is_empty() {
                missing.push(MissingCredential {
                    section: "misc".into(),
                    name: "api".into(),
                    field: "nzb_key".into(),
                    reason: "NZB key was cleared or stripped from backup; configure a new NZB key"
                        .into(),
                });
            }
            if !self.web_username.trim().is_empty() && self.web_password.trim().is_empty() {
                missing.push(MissingCredential {
                    section: "misc".into(),
                    name: self.web_username.clone(),
                    field: "web_password".into(),
                    reason:
                        "Web login password was cleared or stripped from backup; re-enter password"
                            .into(),
                });
            }
        }

        self.proxy.named_proxies.retain(|name, url| {
            if !is_placeholder(url) {
                return true;
            }
            missing.push(MissingCredential {
                section: "proxy".into(),
                name: name.clone(),
                field: "named_proxies".into(),
                reason: "Re-enter named NNTP proxy URL".into(),
            });
            false
        });
        for (field, slot) in [
            ("socks5_url", &mut self.proxy.socks5_url),
            ("http_proxy", &mut self.proxy.http_proxy),
            ("https_proxy", &mut self.proxy.https_proxy),
        ] {
            if let Some(ref u) = slot {
                if is_placeholder(u) {
                    *slot = None;
                    missing.push(MissingCredential {
                        section: "proxy".into(),
                        name: field.into(),
                        field: field.into(),
                        reason: "Proxy URL contained a masked or secret-ref placeholder; re-enter full URL"
                            .into(),
                    });
                }
            }
        }

        for srv in &mut self.servers {
            if is_placeholder(&srv.password) {
                srv.password.clear();
                missing.push(MissingCredential {
                    section: "servers".into(),
                    name: srv.name.clone(),
                    field: "password".into(),
                    reason: "Server password placeholder stripped; re-enter password".into(),
                });
            } else if !srv.username.trim().is_empty() && srv.password.trim().is_empty() {
                missing.push(MissingCredential {
                    section: "servers".into(),
                    name: srv.name.clone(),
                    field: "password".into(),
                    reason: "Server password is empty in backup; re-enter password if required"
                        .into(),
                });
            }
        }

        for idx in &mut self.indexers {
            if is_placeholder(&idx.api_key) {
                idx.api_key.clear();
                missing.push(MissingCredential {
                    section: "indexers".into(),
                    name: idx.name.clone(),
                    field: "api_key".into(),
                    reason: "Indexer API key placeholder stripped; re-enter API key".into(),
                });
            } else if idx.api_key.trim().is_empty() {
                missing.push(MissingCredential {
                    section: "indexers".into(),
                    name: idx.name.clone(),
                    field: "api_key".into(),
                    reason: "Indexer API key is empty in backup; re-enter API key if required"
                        .into(),
                });
            }
        }

        for feed in &mut self.rss_feeds {
            let mut stripped_any = false;
            let mut kept = Vec::new();
            for u in feed.effective_uris() {
                if is_placeholder(&u) {
                    stripped_any = true;
                } else {
                    kept.push(u);
                }
            }
            if kept.is_empty() {
                feed.uri.clear();
                feed.uris.clear();
                feed.enabled = false;
                missing.push(MissingCredential {
                    section: "rss_feeds".into(),
                    name: feed.name.clone(),
                    field: "uri".into(),
                    reason: "RSS feed URL contained redacted credentials or secret reference; feed disabled until full URL is re-entered"
                        .into(),
                });
            } else {
                feed.uri = kept.remove(0);
                feed.uris = kept;
                if stripped_any {
                    missing.push(MissingCredential {
                        section: "rss_feeds".into(),
                        name: feed.name.clone(),
                        field: "uris".into(),
                        reason:
                            "One or more redacted RSS feed URLs were stripped; re-enter full URLs"
                                .into(),
                    });
                }
            }
        }

        for ch in &mut self.notifications {
            match &mut ch.kind {
                NotificationChannelKind::Smtp {
                    username,
                    password,
                    custom_ca_pem,
                    ..
                } => {
                    if is_placeholder(password) {
                        password.clear();
                        missing.push(MissingCredential {
                            section: "notifications".into(),
                            name: ch.name.clone(),
                            field: "password".into(),
                            reason: "SMTP password placeholder stripped; re-enter password".into(),
                        });
                    } else if !username.trim().is_empty() && password.trim().is_empty() {
                        missing.push(MissingCredential {
                            section: "notifications".into(),
                            name: ch.name.clone(),
                            field: "password".into(),
                            reason:
                                "SMTP password is empty in backup; re-enter password if required"
                                    .into(),
                        });
                    }
                    if custom_ca_pem.as_deref().is_some_and(is_placeholder) {
                        *custom_ca_pem = None;
                        missing.push(MissingCredential {
                            section: "notifications".into(),
                            name: ch.name.clone(),
                            field: "custom_ca_pem".into(),
                            reason: "SMTP custom CA PEM placeholder stripped; re-enter certificate"
                                .into(),
                        });
                    }
                }
                NotificationChannelKind::Webhook { url, headers } => {
                    if url.trim().is_empty() || is_placeholder(url) {
                        url.clear();
                        ch.enabled = false;
                        missing.push(MissingCredential {
                            section: "notifications".into(),
                            name: ch.name.clone(),
                            field: "url".into(),
                            reason: "Webhook URL was redacted or stripped; channel disabled until full URL is re-entered"
                                .into(),
                        });
                    }
                    for (k, v) in headers.iter_mut() {
                        if is_placeholder(v) || (is_sensitive_header_name(k) && v.trim().is_empty())
                        {
                            v.clear();
                            missing.push(MissingCredential {
                                section: "notifications".into(),
                                name: ch.name.clone(),
                                field: format!("headers.{k}"),
                                reason: "Sensitive webhook header was redacted or stripped; re-enter value"
                                    .into(),
                            });
                        }
                    }
                }
                NotificationChannelKind::Apprise { urls } => {
                    let before = urls.len();
                    urls.retain(|u| !u.trim().is_empty() && !is_placeholder(u));
                    if urls.len() != before || urls.is_empty() {
                        if urls.is_empty() {
                            ch.enabled = false;
                        }
                        missing.push(MissingCredential {
                            section: "notifications".into(),
                            name: ch.name.clone(),
                            field: "urls".into(),
                            reason:
                                "Apprise URLs contained redacted credentials; re-enter full URLs"
                                    .into(),
                        });
                    }
                }
                NotificationChannelKind::Script { .. } | NotificationChannelKind::Desktop => {}
            }
        }

        missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{IndexerConfig, RssFeedConfig, ServerConfig};

    #[test]
    fn idempotent_config_secret_migration_round_trips_and_cleans_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::open(dir.path()).unwrap();
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.indexers.push(IndexerConfig {
            id: "idx-1".into(),
            credential_version: 1,
            revision: 1,
            name: "main".into(),
            url: "https://idx.example/api".into(),
            api_key: "SentinelKey_9481!+Spec".into(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        });
        cfg.rss_feeds.push(RssFeedConfig {
            name: "feed-1".into(),
            uri: "https://rss.example/feed?apikey=RssSecret!+1".into(),
            uris: vec!["https://rss.example/public".into()],
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: Vec::new(),
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: false,
            cert_verification: true,
            feed_script: None,
            allow_duplicates: false,
        });

        let mut tracked = ConfigSecretRefs::default();
        let prep1 = PreparedConfigPersistence::prepare(&cfg, &store, &tracked).unwrap();
        let idx_ref1 = prep1.persisted_config.indexers[0].api_key.clone();
        let rss_ref1 = prep1.persisted_config.rss_feeds[0].uri.clone();
        assert!(is_secret_ref(&idx_ref1));
        assert!(is_secret_ref(&rss_ref1));
        assert_eq!(
            prep1.persisted_config.rss_feeds[0].uris,
            vec!["https://rss.example/public".to_string()]
        );
        let mut loaded = prep1.persisted_config.clone();
        prep1.commit(&store, &mut tracked);

        // Second migration pass reuses the exact same sec: references (idempotent).
        let prep2 = PreparedConfigPersistence::prepare(&cfg, &store, &tracked).unwrap();
        assert_eq!(prep2.persisted_config.indexers[0].api_key, idx_ref1);
        assert_eq!(prep2.persisted_config.rss_feeds[0].uri, rss_ref1);
        prep2.commit(&store, &mut tracked);

        // Resolving from persisted copy restores full secrets in memory.
        let res = resolve_config_secret_refs(&mut loaded, &store).unwrap();
        assert!(res.warnings.is_empty());
        assert!(!res.had_plaintext_secrets);
        assert_eq!(loaded.indexers[0].api_key, "SentinelKey_9481!+Spec");
        assert_eq!(
            loaded.rss_feeds[0].uri,
            "https://rss.example/feed?apikey=RssSecret!+1"
        );

        // Clearing indexer key and committing removes the orphaned secret from SecretStore.
        cfg.indexers[0].api_key.clear();
        let prep3 = PreparedConfigPersistence::prepare(&cfg, &store, &tracked).unwrap();
        prep3.commit(&store, &mut tracked);
        assert_eq!(store.get_secret(&idx_ref1).unwrap(), None);
        assert!(store.get_secret(&rss_ref1).unwrap().is_some());
    }

    #[test]
    fn redacted_backup_and_safe_restore_report_missing_credentials() {
        let mut cfg = Config {
            api_key: "AdminApiKey".into(),
            nzb_key: "AdminNzbKey".into(),
            web_username: "admin".into(),
            web_password: "AdminWebPassword".into(),
            ..Config::default()
        };
        cfg.proxy.http_proxy = Some("http://user:ProxyPass@127.0.0.1:8080".into());
        cfg.servers.push(ServerConfig {
            name: "srv1".into(),
            host: "news.example".into(),
            username: "u1".into(),
            password: "ServerPassword!".into(),
            ..Default::default()
        });
        cfg.indexers.push(IndexerConfig {
            id: "idx-1".into(),
            credential_version: 2,
            revision: 1,
            name: "idx1".into(),
            url: "https://idx.example/api".into(),
            api_key: "IdxSecretKey!".into(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        });
        cfg.rss_feeds.push(RssFeedConfig {
            name: "rss1".into(),
            uri: "https://rss.example/feed?apikey=RssSecretKey!".into(),
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: Vec::new(),
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: false,
            cert_verification: true,
            feed_script: None,
            allow_duplicates: false,
        });

        let mut redacted = cfg.redacted_for_backup();
        let toml_text = toml::to_string_pretty(&redacted).unwrap();
        for secret in [
            "AdminApiKey",
            "AdminNzbKey",
            "AdminWebPassword",
            "ProxyPass",
            "ServerPassword!",
            "IdxSecretKey!",
            "RssSecretKey!",
        ] {
            assert!(!toml_text.contains(secret), "backup leaked {secret}");
        }
        assert_eq!(
            redacted.proxy.http_proxy.as_deref(),
            Some("http://127.0.0.1:8080/")
        );

        let missing = redacted.sanitize_restored_credentials(true);
        assert!(missing
            .iter()
            .any(|m| m.section == "servers" && m.name == "srv1"));
        assert!(missing
            .iter()
            .any(|m| m.section == "indexers" && m.name == "idx1"));
        assert!(missing
            .iter()
            .any(|m| m.section == "rss_feeds" && m.name == "rss1"));
        assert!(!redacted.rss_feeds[0].enabled);
        assert!(redacted.rss_feeds[0].uri.is_empty());
    }

    #[test]
    fn resolve_config_secret_refs_invalidates_indexer_key_on_manual_url_or_id_change() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::open(dir.path()).unwrap();
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.indexers.push(IndexerConfig {
            id: "idx-a".into(),
            credential_version: 2,
            revision: 1,
            name: "alpha".into(),
            url: "https://alpha.example/api".into(),
            api_key: "FakeKeyA_9001!".into(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        });
        cfg.indexer_version_counter = 2;

        let mut tracked = ConfigSecretRefs::default();
        let prep = PreparedConfigPersistence::prepare(&cfg, &store, &tracked).unwrap();
        let sec_ref = prep.persisted_config.indexers[0].api_key.clone();
        assert!(is_secret_ref(&sec_ref));
        let mut edited_url = prep.persisted_config.clone();
        let mut edited_id = prep.persisted_config.clone();
        let mut copied_ref = prep.persisted_config.clone();
        prep.commit(&store, &mut tracked);

        // Manual URL edit invalidates key, bumps version, and schedules old ref for removal.
        edited_url.indexers[0].url = "https://beta.example/api".into();
        let res_url = resolve_config_secret_refs(&mut edited_url, &store).unwrap();
        assert!(edited_url.indexers[0].api_key.is_empty());
        assert_eq!(edited_url.indexers[0].credential_version, 3);
        assert!(res_url.config_needs_repersist);
        assert_eq!(res_url.invalidated_secret_refs, vec![sec_ref.clone()]);
        assert!(!res_url.warnings.is_empty());

        // Manual indexer ID edit also invalidates key.
        edited_id.indexers[0].id = "idx-other".into();
        let res_id = resolve_config_secret_refs(&mut edited_id, &store).unwrap();
        assert!(edited_id.indexers[0].api_key.is_empty());
        assert_eq!(edited_id.indexers[0].credential_version, 3);
        assert!(res_id.config_needs_repersist);
        assert_eq!(res_id.invalidated_secret_refs, vec![sec_ref.clone()]);

        // Copying sec_ref to a second indexer clears the copier but does NOT invalidate owner's ref.
        copied_ref.indexers.push(IndexerConfig {
            id: "idx-b".into(),
            credential_version: 2,
            revision: 1,
            name: "beta".into(),
            url: "https://beta.example/api".into(),
            api_key: sec_ref.clone(),
            enabled: true,
            categories: Vec::new(),
            ..Default::default()
        });
        let res_copy = resolve_config_secret_refs(&mut copied_ref, &store).unwrap();
        assert_eq!(copied_ref.indexers[0].api_key, "FakeKeyA_9001!");
        assert!(copied_ref.indexers[1].api_key.is_empty());
        assert!(res_copy.config_needs_repersist);
        assert!(
            res_copy.invalidated_secret_refs.is_empty(),
            "owner still legitimately references sec_ref"
        );
    }

    #[test]
    fn signed_query_keys_and_external_download_url_redaction_matrix() {
        // Sensitive and signed keys (including percent-encoded variants) must match.
        for key in [
            "apikey",
            "%61pikey",
            "api%5Fkey",
            "sig",
            "signature",
            "X-Amz-Signature",
            "x%2Damz%2Dsignature",
            "X-Amz-Credential",
            "X-Amz-Security-Token",
            "X-Goog-Signature",
            "X-Goog-Credential",
            "hmac",
            "hash",
            "h",
            "r",
            "i",
            "credential",
            "credentials",
            "digest",
            "mac",
            "jwt",
            "session",
            "nonce",
            "sign",
            "dl",
            "dlhash",
            "access",
        ] {
            assert!(
                is_sensitive_or_signed_query_key(key),
                "expected '{key}' to be classified as sensitive/signed"
            );
        }

        // Benign Newznab/API pagination/query keys must NOT match redact_url_secrets.
        for benign in [
            "t", "id", "guid", "cat", "q", "offset", "limit", "num", "o", "extended", "page",
            "capital", "rapid", "wait", "format",
        ] {
            assert!(
                !is_sensitive_or_signed_query_key(benign),
                "benign key '{benign}' must not be classified as sensitive/signed"
            );
        }

        // External download URL redaction masks unknown query keys, opaque path tokens, and fragments
        // while preserving `.nzb` filenames and tiny benign scalar params.
        let path_tok_url =
            "https://cdn.example/dl/SENTINEL_PATH_TOKEN_AABBCCDDEEFF00112233/My.Release.nzb?t=get&custom=SENTINEL_CUSTOM%2BVAL#fragSecret";
        let redacted = redact_external_download_url(path_tok_url);
        assert!(
            redacted.ends_with(&format!(
                "/dl/{SECRET_MASK}/My.Release.nzb?t=get&custom={SECRET_MASK}#{SECRET_MASK}"
            )),
            "unexpected external redaction: {redacted}"
        );
        assert!(!redacted.contains("SENTINEL_PATH_TOKEN"));
        assert!(!redacted.contains("SENTINEL_CUSTOM"));
        assert!(!redacted.contains("fragSecret"));
        assert!(external_url_requires_secret_store(path_tok_url));

        // Plain queryless, credential-less URL stays PlainUrl.
        assert!(!external_url_requires_secret_store(
            "http://127.0.0.1:8080/test.nzb"
        ));
        assert_eq!(
            redact_external_download_url("http://127.0.0.1:8080/test.nzb"),
            "http://127.0.0.1:8080/test.nzb"
        );

        // Any query string, fragment, or userinfo forces SecretStore persistence.
        assert!(external_url_requires_secret_store(
            "http://127.0.0.1:8080/get?t=get"
        ));
        assert!(external_url_requires_secret_store(
            "http://user@127.0.0.1:8080/test.nzb"
        ));
        assert!(external_url_requires_secret_store(
            "http://127.0.0.1:8080/test.nzb#frag"
        ));
    }
}
