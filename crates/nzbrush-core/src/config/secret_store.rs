//! Protected local secret store (`<admin_dir>/secrets/credentials.json`).
//!
//! Keeps plaintext secrets (Newznab indexer API keys, secret-bearing RSS URLs,
//! external signed download URLs, `X-DNZB-Failure` URLs, and pending-fetch
//! secrets) outside ordinary `nzbrush.toml` and SQLite state tables. Ordinary
//! config and state files store only opaque `sec:<uuid>` references.

use crate::error::{NzbError, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Prefix identifying an opaque local secret reference persisted in config or SQLite.
pub const SECRET_REF_PREFIX: &str = "sec:";

/// Returns true when `value` is a syntactically valid opaque local secret reference (`sec:<id>`).
pub fn is_secret_ref(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed
        .strip_prefix(SECRET_REF_PREFIX)
        .is_some_and(|rest| !rest.is_empty() && !rest.chars().any(char::is_whitespace))
}

/// Extract all `sec:<id>` references embedded anywhere in `s` (plain columns, TOML, JSON, or XML)
/// into `out`.
pub fn extract_secret_refs_from_text(s: &str, out: &mut HashSet<String>) {
    let bytes = s.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = s[search_from..].find(SECRET_REF_PREFIX) {
        let start = search_from + rel;
        let preceded_by_ident = start > 0 && {
            let b = bytes[start - 1];
            b.is_ascii_alphanumeric() || b == b'_'
        };
        let mut end = start + SECRET_REF_PREFIX.len();
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-' || bytes[end] == b'_')
        {
            end += 1;
        }
        if !preceded_by_ident && end > start + SECRET_REF_PREFIX.len() {
            out.insert(s[start..end].to_string());
        }
        search_from = end;
    }
}

/// Binding metadata tying a stored indexer API key secret to a specific indexer ID,
/// canonical base URL, and credential version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerSecretBinding {
    pub indexer_id: String,
    pub bound_url: String,
    pub credential_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum SecretEntry {
    Plain(String),
    Bound {
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        indexer_binding: Option<IndexerSecretBinding>,
    },
}

impl SecretEntry {
    fn value(&self) -> &str {
        match self {
            Self::Plain(v) => v.as_str(),
            Self::Bound { value, .. } => value.as_str(),
        }
    }

    fn indexer_binding(&self) -> Option<&IndexerSecretBinding> {
        match self {
            Self::Plain(_) => None,
            Self::Bound {
                indexer_binding, ..
            } => indexer_binding.as_ref(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CredentialsFile {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    secrets: BTreeMap<String, SecretEntry>,
}

fn default_version() -> u32 {
    1
}

impl Default for CredentialsFile {
    fn default() -> Self {
        Self {
            version: default_version(),
            secrets: BTreeMap::new(),
        }
    }
}

/// Thread-safe, atomic local secret store persisted at `<admin_dir>/secrets/credentials.json`.
#[derive(Debug)]
pub struct SecretStore {
    secrets_dir: PathBuf,
    file_path: PathBuf,
    cache: Mutex<BTreeMap<String, SecretEntry>>,
}

impl SecretStore {
    /// Open (or initialize) the protected local secret store under `<admin_dir>/secrets`.
    pub fn open(admin_dir: &Path) -> Result<Self> {
        let secrets_dir = admin_dir.join("secrets");
        let file_path = secrets_dir.join("credentials.json");
        ensure_secrets_dir(&secrets_dir)?;

        let initial = if file_path.exists() {
            tighten_file_permissions(&file_path)?;
            load_credentials_file(&file_path)?
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            secrets_dir,
            file_path,
            cache: Mutex::new(initial),
        })
    }

    /// Directory containing `credentials.json` (`<admin_dir>/secrets`).
    pub fn secrets_dir(&self) -> &Path {
        &self.secrets_dir
    }

    /// Path to `credentials.json`.
    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    /// Store `value` under a freshly generated `sec:<uuid>` reference, verifying disk read-back
    /// before returning the reference.
    pub fn put_secret(&self, value: &str) -> Result<String> {
        let secret_ref = format!("{SECRET_REF_PREFIX}{}", Uuid::new_v4().simple());
        self.put_secret_at(&secret_ref, value)?;
        Ok(secret_ref)
    }

    /// Reuse `existing_ref` without any disk writes when it is a valid `sec:<id>` whose stored
    /// plaintext already equals `value`. Otherwise persist `value` under a fresh `sec:<uuid>`
    /// reference and return `(new_ref, old_ref_if_sec)` so the caller can reclaim `old_ref`
    /// after its durable metadata update commits.
    pub fn reuse_or_put_secret(
        &self,
        existing_ref: Option<&str>,
        value: &str,
    ) -> Result<(String, Option<String>)> {
        let old_sec = existing_ref
            .map(str::trim)
            .filter(|r| is_secret_ref(r))
            .map(str::to_string);
        let mut guard = self.cache.lock();
        if let Some(ref existing) = old_sec {
            let cached_match = guard.get(existing).map(|entry| entry.value() == value);
            if cached_match == Some(true) {
                return Ok((existing.clone(), None));
            }
            if cached_match.is_none() && self.file_path.exists() {
                let reloaded = load_credentials_file(&self.file_path)?;
                let disk_match = reloaded
                    .get(existing)
                    .is_some_and(|entry| entry.value() == value);
                *guard = reloaded;
                if disk_match {
                    return Ok((existing.clone(), None));
                }
            }
        }
        let new_ref = format!("{SECRET_REF_PREFIX}{}", Uuid::new_v4().simple());
        let entry = SecretEntry::Plain(value.to_string());
        let mut candidate = self.load_latest_locked(&guard)?;
        candidate.insert(new_ref.clone(), entry.clone());
        self.write_and_verify_locked(&candidate, Some((&new_ref, &entry)))?;
        *guard = candidate;
        Ok((new_ref, old_sec))
    }

    /// Store `value` at an explicit `sec:<id>` reference, verifying disk read-back before returning.
    pub fn put_secret_at(&self, secret_ref: &str, value: &str) -> Result<()> {
        self.put_entry_at(secret_ref, SecretEntry::Plain(value.to_string()))
    }

    /// Store an indexer API key `value` bound to `binding` under a freshly generated `sec:<uuid>`
    /// reference, verifying disk read-back before returning the reference.
    pub(super) fn put_bound_indexer_secret(
        &self,
        value: &str,
        binding: IndexerSecretBinding,
    ) -> Result<String> {
        let secret_ref = format!("{SECRET_REF_PREFIX}{}", Uuid::new_v4().simple());
        self.put_bound_indexer_secret_at(&secret_ref, value, binding)?;
        Ok(secret_ref)
    }

    /// Store an indexer API key `value` bound to `binding` at an explicit `sec:<id>` reference,
    /// verifying disk read-back before returning.
    fn put_bound_indexer_secret_at(
        &self,
        secret_ref: &str,
        value: &str,
        binding: IndexerSecretBinding,
    ) -> Result<()> {
        self.put_entry_at(
            secret_ref,
            SecretEntry::Bound {
                value: value.to_string(),
                indexer_binding: Some(binding),
            },
        )
    }

    fn put_entry_at(&self, secret_ref: &str, entry: SecretEntry) -> Result<()> {
        let key = secret_ref.trim();
        if !is_secret_ref(key) {
            return Err(NzbError::Config(format!(
                "Invalid secret reference '{secret_ref}'; expected '{SECRET_REF_PREFIX}<id>'"
            )));
        }
        let mut guard = self.cache.lock();
        let mut candidate = self.load_latest_locked(&guard)?;
        candidate.insert(key.to_string(), entry.clone());
        self.write_and_verify_locked(&candidate, Some((key, &entry)))?;
        *guard = candidate;
        Ok(())
    }

    /// Retrieve the plaintext secret for `secret_ref`, or `Ok(None)` if absent.
    pub fn get_secret(&self, secret_ref: &str) -> Result<Option<String>> {
        Ok(self
            .get_entry(secret_ref)?
            .map(|entry| entry.value().to_string()))
    }

    /// Retrieve the plaintext secret and optional [`IndexerSecretBinding`] for `secret_ref`,
    /// or `Ok(None)` if absent.
    pub(super) fn get_bound_indexer_secret(
        &self,
        secret_ref: &str,
    ) -> Result<Option<(String, Option<IndexerSecretBinding>)>> {
        Ok(self
            .get_entry(secret_ref)?
            .map(|entry| (entry.value().to_string(), entry.indexer_binding().cloned())))
    }

    fn get_entry(&self, secret_ref: &str) -> Result<Option<SecretEntry>> {
        let key = secret_ref.trim();
        if !is_secret_ref(key) {
            return Ok(None);
        }
        let mut guard = self.cache.lock();
        if let Some(val) = guard.get(key) {
            return Ok(Some(val.clone()));
        }
        if self.file_path.exists() {
            let reloaded = load_credentials_file(&self.file_path)?;
            let found = reloaded.get(key).cloned();
            *guard = reloaded;
            return Ok(found);
        }
        Ok(None)
    }

    /// Remove `secret_ref` from disk and memory. Returns `Ok(true)` if an entry was removed.
    pub fn remove_secret(&self, secret_ref: &str) -> Result<bool> {
        let key = secret_ref.trim();
        if !is_secret_ref(key) {
            return Ok(false);
        }
        let mut guard = self.cache.lock();
        let mut candidate = self.load_latest_locked(&guard)?;
        let removed = candidate.remove(key).is_some();
        if removed {
            self.write_and_verify_locked(&candidate, None)?;
            *guard = candidate;
        }
        Ok(removed)
    }

    /// Remove all valid `sec:<id>` references in `secret_refs` in a single atomic disk write.
    /// Performs zero disk writes when none of the candidate keys exist.
    pub fn remove_secrets_batch(&self, secret_refs: &[String]) -> Result<usize> {
        let mut unique: HashSet<&str> = HashSet::new();
        for r in secret_refs {
            let trimmed = r.trim();
            if is_secret_ref(trimmed) {
                unique.insert(trimmed);
            }
        }
        if unique.is_empty() {
            return Ok(0);
        }
        let mut guard = self.cache.lock();
        let mut candidate = self.load_latest_locked(&guard)?;
        let mut removed = 0usize;
        for key in unique {
            if candidate.remove(key).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.write_and_verify_locked(&candidate, None)?;
            *guard = candidate;
        }
        Ok(removed)
    }

    /// Retire superseded DNS credentials on startup, after the old listener has drained.
    /// Account keys, certificate bundles and pending challenge IDs share this store.
    pub fn retire_https_tokens(&self, active_id: &str) -> Result<usize> {
        let keep = format!("sec:token-{active_id}");
        let stale: Vec<_> = self
            .cache
            .lock()
            .keys()
            .filter(|k| k.starts_with("sec:token-") && **k != keep)
            .cloned()
            .collect();
        self.remove_secrets_batch(&stale)
    }

    /// Remove every entry whose key is NOT in `live_refs` in a single atomic disk write.
    /// Performs zero disk writes when no orphaned keys exist.
    pub fn prune_unreferenced_secrets(&self, live_refs: &HashSet<String>) -> Result<usize> {
        let mut guard = self.cache.lock();
        if !self.file_path.exists() && guard.is_empty() {
            return Ok(0);
        }
        let mut candidate = self.load_latest_locked(&guard)?;
        let before = candidate.len();
        candidate.retain(|k, _| live_refs.contains(k));
        let removed = before.saturating_sub(candidate.len());
        if removed > 0 {
            self.write_and_verify_locked(&candidate, None)?;
        }
        *guard = candidate;
        Ok(removed)
    }

    fn load_latest_locked(
        &self,
        fallback: &BTreeMap<String, SecretEntry>,
    ) -> Result<BTreeMap<String, SecretEntry>> {
        if self.file_path.exists() {
            load_credentials_file(&self.file_path)
        } else {
            Ok(fallback.clone())
        }
    }

    fn write_and_verify_locked(
        &self,
        map: &BTreeMap<String, SecretEntry>,
        verify_entry: Option<(&str, &SecretEntry)>,
    ) -> Result<()> {
        ensure_secrets_dir(&self.secrets_dir)?;
        let payload = CredentialsFile {
            version: default_version(),
            secrets: map.clone(),
        };
        let encoded = serde_json::to_string_pretty(&payload)
            .map_err(|e| NzbError::Storage(format!("Failed serializing secret store: {e}")))?;

        let tmp_name = format!(
            ".credentials.json.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4().simple()
        );
        let tmp_path = self.secrets_dir.join(tmp_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let write_res = (|| -> std::io::Result<()> {
            let mut file = opts.open(&tmp_path)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }

        if let Err(e) = std::fs::rename(&tmp_path, &self.file_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }

        tighten_file_permissions(&self.file_path)?;

        if let Some((expected_key, expected_entry)) = verify_entry {
            let verified = load_credentials_file(&self.file_path)?;
            if verified.get(expected_key) != Some(expected_entry) {
                return Err(NzbError::Storage(format!(
                    "Secret store read-back verification failed for '{expected_key}'"
                )));
            }
        }
        Ok(())
    }
}

fn load_credentials_file(path: &Path) -> Result<BTreeMap<String, SecretEntry>> {
    let raw = std::fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed: CredentialsFile = serde_json::from_str(&raw)
        .map_err(|e| NzbError::Storage(format!("Corrupt secret store file: {e}")))?;
    Ok(parsed.secrets)
}

fn ensure_secrets_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        #[cfg(windows)]
        restrict_windows_acl(dir, true);
    }
    Ok(())
}

fn tighten_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        restrict_windows_acl(path, false);
    }
    let _ = path;
    Ok(())
}

/// Best-effort Windows service-account / owner ACL hardening via built-in `icacls`.
///
/// Disables inherited ACLs and restricts access to the current user (or running service
/// account), `SYSTEM`, and `Administrators`. Failures are intentionally non-fatal so
/// restricted environments without `icacls` still operate.
#[cfg(windows)]
fn restrict_windows_acl(path: &Path, is_dir: bool) {
    let user = std::env::var("USERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut cmd = std::process::Command::new("icacls");
    cmd.arg(path).arg("/inheritance:r");
    let perm = if is_dir { "(OI)(CI)F" } else { "F" };
    if let Some(u) = user {
        cmd.arg("/grant:r").arg(format!("{u}:{perm}"));
    }
    cmd.arg("/grant:r")
        .arg(format!("SYSTEM:{perm}"))
        .arg("/grant:r")
        .arg(format!("Administrators:{perm}"));
    let _ = cmd.output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_ref_validation() {
        assert!(is_secret_ref("sec:abc123"));
        assert!(is_secret_ref("  sec:0123456789abcdef  "));
        assert!(!is_secret_ref(""));
        assert!(!is_secret_ref("sec:"));
        assert!(!is_secret_ref("sec:has space"));
        assert!(!is_secret_ref("plain-api-key"));
        assert!(!is_secret_ref("http://example.com"));
    }

    #[test]
    fn secret_store_atomic_put_get_remove_and_unix_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let admin = dir.path().join("admin");
        std::fs::create_dir_all(&admin).unwrap();

        let store = SecretStore::open(&admin).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(store.secrets_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        let sentinel = "SentinelKey_9481!+Spec";
        let sec_ref = store.put_secret(sentinel).unwrap();
        assert!(is_secret_ref(&sec_ref));
        assert_eq!(
            store.get_secret(&sec_ref).unwrap().as_deref(),
            Some(sentinel)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(store.file_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        // Re-opening tightens pre-existing overly permissive modes and preserves data.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(store.secrets_dir(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(store.file_path(), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        let reopened = SecretStore::open(&admin).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(reopened.secrets_dir())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(reopened.file_path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert_eq!(
            reopened.get_secret(&sec_ref).unwrap().as_deref(),
            Some(sentinel)
        );

        // put_secret_at updates an existing ref idempotently.
        reopened.put_secret_at(&sec_ref, "UpdatedSecret!").unwrap();
        assert_eq!(
            reopened.get_secret(&sec_ref).unwrap().as_deref(),
            Some("UpdatedSecret!")
        );

        // remove_secret deletes cleanly and returns false on second call.
        assert!(reopened.remove_secret(&sec_ref).unwrap());
        assert!(!reopened.remove_secret(&sec_ref).unwrap());
        assert_eq!(reopened.get_secret(&sec_ref).unwrap(), None);
    }

    #[test]
    fn bound_indexer_secret_round_trip_and_plain_backwards_compat() {
        let dir = tempfile::tempdir().unwrap();
        let admin = dir.path().join("admin");
        let secrets_dir = admin.join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();

        // Seed legacy plain string format in credentials.json.
        let legacy_json = r#"{
  "version": 1,
  "secrets": {
    "sec:legacyplain1": "LegacyPlainKey!"
  }
}"#;
        std::fs::write(secrets_dir.join("credentials.json"), legacy_json).unwrap();

        let store = SecretStore::open(&admin).unwrap();
        assert_eq!(
            store.get_secret("sec:legacyplain1").unwrap().as_deref(),
            Some("LegacyPlainKey!")
        );
        assert_eq!(
            store.get_bound_indexer_secret("sec:legacyplain1").unwrap(),
            Some(("LegacyPlainKey!".to_string(), None))
        );

        let binding = IndexerSecretBinding {
            indexer_id: "idx-uuid-1".into(),
            bound_url: "https://idx-a.example/api".into(),
            credential_version: 3,
        };
        let bound_ref = store
            .put_bound_indexer_secret("BoundKey_123!", binding.clone())
            .unwrap();
        assert!(is_secret_ref(&bound_ref));
        assert_eq!(
            store.get_secret(&bound_ref).unwrap().as_deref(),
            Some("BoundKey_123!")
        );
        assert_eq!(
            store.get_bound_indexer_secret(&bound_ref).unwrap(),
            Some(("BoundKey_123!".to_string(), Some(binding.clone())))
        );

        let updated_binding = IndexerSecretBinding {
            indexer_id: "idx-uuid-1".into(),
            bound_url: "https://idx-b.example/api".into(),
            credential_version: 4,
        };
        store
            .put_bound_indexer_secret_at(&bound_ref, "BoundKey_456!", updated_binding.clone())
            .unwrap();

        let reopened = SecretStore::open(&admin).unwrap();
        assert_eq!(
            reopened
                .get_bound_indexer_secret("sec:legacyplain1")
                .unwrap(),
            Some(("LegacyPlainKey!".to_string(), None))
        );
        assert_eq!(
            reopened.get_bound_indexer_secret(&bound_ref).unwrap(),
            Some(("BoundKey_456!".to_string(), Some(updated_binding)))
        );
    }
}
