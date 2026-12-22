use super::*;
use nzbrush_core::config::AutoBackupInterval;
pub use nzbrush_core::state::backup_scrub::BackupDbSummary;
pub use nzbrush_core::state::SqliteMaintenanceReport;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const AUTO_CONFIG_PREFIX: &str = "auto_config_";
const AUTO_CONFIG_EXT: &str = ".toml";
const AUTO_STATE_PREFIX: &str = "auto_state_";
const AUTO_STATE_EXT: &str = ".db";
const MAX_SAME_SECOND_SUFFIX: u32 = 999;
const SCHEDULED_FAILURE_BACKOFF_SECS: &[i64] = &[300, 900, 1800, 3600];
const MAX_AUTO_BACKUP_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_UPLOADED_BACKUP_RESTORE_BYTES: usize = 256 * 1024 * 1024;
const RESTORE_ACTIVE_JOBS_MSG: &str =
    "Pause or wait for active downloads and post-processing to finish before restoring a backup";
const VACUUM_ACTIVE_JOBS_MSG: &str =
    "Pause or wait for active downloads and post-processing to finish before compacting the database";
const RESTORED_FETCH_REDACTED_MSG: &str =
    "URL fetch source credentials were removed in backup; please re-submit the NZB source.";

/// In-memory scheduled auto-backup failure backoff state serialized under `auto_backup_lock`.
#[derive(Debug, Default)]
pub(crate) struct AutoBackupRunState {
    pub(crate) consecutive_failures: u32,
    pub(crate) next_retry_at: Option<i64>,
    pub(crate) last_config: Option<nzbrush_core::config::AutoBackupConfig>,
}

impl AutoBackupRunState {
    fn reset_if_config_changed(&mut self, cfg: &nzbrush_core::config::AutoBackupConfig) {
        if self.last_config.as_ref() != Some(cfg) {
            self.consecutive_failures = 0;
            self.next_retry_at = None;
            self.last_config = Some(cfg.clone());
        }
    }

    fn record_success(&mut self, cfg: &nzbrush_core::config::AutoBackupConfig) {
        self.consecutive_failures = 0;
        self.next_retry_at = None;
        self.last_config = Some(cfg.clone());
    }

    fn record_scheduled_failure(
        &mut self,
        cfg: &nzbrush_core::config::AutoBackupConfig,
        now_secs: i64,
    ) -> i64 {
        let idx = (self.consecutive_failures as usize)
            .min(SCHEDULED_FAILURE_BACKOFF_SECS.len().saturating_sub(1));
        let delay = SCHEDULED_FAILURE_BACKOFF_SECS[idx];
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let retry_at = now_secs.saturating_add(delay);
        self.next_retry_at = Some(retry_at);
        self.last_config = Some(cfg.clone());
        delay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoBackupFaultStep {
    Config,
    StateDb,
    StateMeta,
}

/// Kind of automatic backup artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoBackupKind {
    Config,
    StateDb,
}

/// Metadata for a single retained automatic backup file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoBackupFileInfo {
    pub kind: AutoBackupKind,
    pub filename: String,
    pub size_bytes: u64,
    pub modified_at: i64,
}

/// Summary of an automatic backup run (manual or scheduled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoBackupRunReport {
    pub timestamp: i64,
    pub backup_dir: String,
    pub config_backup: Option<AutoBackupFileInfo>,
    pub state_db_backup: Option<AutoBackupFileInfo>,
    pub pruned_config_files: Vec<String>,
    pub pruned_state_db_files: Vec<String>,
}

/// Summary of restoring a retained automatic SQLite state database backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoBackupRestoreReport {
    pub filename: String,
    pub size_bytes: u64,
    pub modified_at: i64,
    pub restored_at: i64,
    pub reset_jobs: usize,
    pub finalized_published_jobs: usize,
    pub restart_required: bool,
}

/// Read-only preview comparing the live state database against a retained or uploaded snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoBackupRestorePreview {
    pub filename: String,
    pub size_bytes: u64,
    pub modified_at: Option<i64>,
    pub schema_migration_needed: bool,
    pub live: BackupDbSummary,
    pub snapshot: BackupDbSummary,
    pub recoverable_fetching_jobs: u64,
    pub redacted_fetching_jobs: u64,
    pub preserved_live_quota_calls: u64,
    pub active_work_conflict: bool,
}

/// Current automatic backup configuration, schedule timestamps, and retained backup list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoBackupStatus {
    pub enabled: bool,
    pub interval: AutoBackupInterval,
    pub retention_count: usize,
    pub include_config: bool,
    pub include_state_db: bool,
    pub backup_dir: String,
    pub last_run_at: Option<i64>,
    pub next_due_at: Option<i64>,
    pub files: Vec<AutoBackupFileInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ParsedBackupKey {
    date: u32,
    time: u32,
    suffix: u32,
}

#[derive(Debug, Clone)]
struct MatchedBackupEntry {
    kind: AutoBackupKind,
    key: ParsedBackupKey,
    filename: String,
    path: PathBuf,
    size_bytes: u64,
    modified_at: i64,
}

/// Override the dedicated backup directory without moving existing snapshots.
pub fn auto_backup_dir(cfg: &Config) -> PathBuf {
    cfg.backup_dir
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.components().collect())
        .unwrap_or_else(|| cfg.admin_dir.join("backups"))
}

/// Custom directories may be shared with other applications. Never tighten
/// their permissions or expose their contents if the directory is not private.
fn check_custom_backup_dir(cfg: &Config, dir: &Path) -> Result<()> {
    if cfg.backup_dir.as_deref() != Some(dir) {
        return Ok(());
    }
    if !dir.is_absolute()
        || dir.parent().is_none()
        || dir
            .components()
            .any(|p| matches!(p, std::path::Component::ParentDir))
    {
        return Err(NzbError::Config(
            "Expected an absolute backup directory".into(),
        ));
    }
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(NzbError::SecurityBoundary(
            "Expected a dedicated backup directory".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(NzbError::SecurityBoundary(
                "Custom backup directory must be private (0700)".into(),
            ));
        }
    }
    Ok(())
}

/// Strictly parse an automatic backup filename (`auto_config_YYYYMMDD_HHMMSS[_NN].toml` or
/// `auto_state_YYYYMMDD_HHMMSS[_NN].db`). Returns `None` for any manual backup or non-matching file.
fn parse_auto_backup_filename(name: &str) -> Option<(AutoBackupKind, ParsedBackupKey)> {
    let (kind, stem) = if let Some(rest) = name.strip_prefix(AUTO_CONFIG_PREFIX) {
        (AutoBackupKind::Config, rest.strip_suffix(AUTO_CONFIG_EXT)?)
    } else {
        let rest = name.strip_prefix(AUTO_STATE_PREFIX)?;
        (AutoBackupKind::StateDb, rest.strip_suffix(AUTO_STATE_EXT)?)
    };

    let mut parts = stem.split('_');
    let date_s = parts.next()?;
    let time_s = parts.next()?;
    let suffix_opt = parts.next();
    if parts.next().is_some() {
        return None;
    }

    if date_s.len() != 8 || !date_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if time_s.len() != 6 || !time_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let month: u32 = date_s[4..6].parse().ok()?;
    let day: u32 = date_s[6..8].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let hour: u32 = time_s[0..2].parse().ok()?;
    let minute: u32 = time_s[2..4].parse().ok()?;
    let second: u32 = time_s[4..6].parse().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let suffix = match suffix_opt {
        None => 0,
        Some(s) => {
            if !(2..=4).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let parsed: u32 = s.parse().ok()?;
            if parsed == 0 {
                return None;
            }
            parsed
        }
    };

    let date: u32 = date_s.parse().ok()?;
    let time: u32 = time_s.parse().ok()?;
    Some((kind, ParsedBackupKey { date, time, suffix }))
}

fn format_utc_stamp(ts: Timestamp) -> String {
    let dt = Offset::UTC.to_datetime(ts);
    format!(
        "{:04}{:02}{:02}_{:02}{:02}{:02}",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn ensure_backup_dir(dir: &Path, _managed: bool) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                tracing::warn!(
                    component = "auto_backup",
                    path = %dir.display(),
                    "Auto-backup directory cannot be a symlink"
                );
                return Err(NzbError::SecurityBoundary(
                    "Auto-backup directory cannot be a symlink".into(),
                ));
            }
            if !meta.file_type().is_dir() {
                tracing::warn!(
                    component = "auto_backup",
                    path = %dir.display(),
                    "Auto-backup path exists and is not a directory"
                );
                return Err(NzbError::Storage(
                    "Auto-backup path exists and is not a directory".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    if !_managed {
                        return Err(NzbError::SecurityBoundary(
                            "Custom backup directory must be private (0700)".into(),
                        ));
                    }
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
                        |e| {
                            tracing::warn!(
                                component = "auto_backup",
                                path = %dir.display(),
                                mode = format!("{mode:04o}"),
                                error = %e,
                                "Auto-backup directory has permissive permissions and could not be tightened to 0700"
                            );
                            NzbError::SecurityBoundary(
                                "Auto-backup directory has permissive permissions and could not be tightened to 0700"
                                    .into(),
                            )
                        },
                    )?;
                    let verified_mode =
                        std::fs::symlink_metadata(dir)?.permissions().mode() & 0o777;
                    if (verified_mode & 0o077) != 0 {
                        tracing::warn!(
                            component = "auto_backup",
                            path = %dir.display(),
                            mode = format!("{verified_mode:04o}"),
                            "Auto-backup directory retains permissive permissions after chmod 0700"
                        );
                        return Err(NzbError::SecurityBoundary(
                            "Auto-backup directory retains permissive permissions after chmod 0700"
                                .into(),
                        ));
                    }
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Only Unix sets a mode on the builder.
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Ensure mode is strictly 0700 even if process umask was permissive.
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn pick_unique_backup_path(
    backup_dir: &Path,
    kind: AutoBackupKind,
    stamp: &str,
) -> Result<(String, PathBuf)> {
    let (prefix, ext) = match kind {
        AutoBackupKind::Config => (AUTO_CONFIG_PREFIX, AUTO_CONFIG_EXT),
        AutoBackupKind::StateDb => (AUTO_STATE_PREFIX, AUTO_STATE_EXT),
    };

    let base_name = format!("{prefix}{stamp}{ext}");
    let base_path = backup_dir.join(&base_name);
    if std::fs::symlink_metadata(&base_path).is_err() {
        return Ok((base_name, base_path));
    }

    for suffix in 1..=MAX_SAME_SECOND_SUFFIX {
        let candidate = format!("{prefix}{stamp}_{suffix:02}{ext}");
        let candidate_path = backup_dir.join(&candidate);
        if std::fs::symlink_metadata(&candidate_path).is_err() {
            return Ok((candidate, candidate_path));
        }
    }

    Err(NzbError::Storage(format!(
        "Could not allocate unique auto-backup filename for {prefix}{stamp}{ext}"
    )))
}

fn scan_matched_backups(backup_dir: &Path) -> Vec<MatchedBackupEntry> {
    let Ok(dir_meta) = std::fs::symlink_metadata(backup_dir) else {
        return Vec::new();
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Vec::new();
    }

    let Ok(entries) = std::fs::read_dir(backup_dir) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        // Strictly regular files only: skip symlinks, directories, FIFOs, etc.
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some((kind, key)) = parse_auto_backup_filename(&name) else {
            continue;
        };
        let modified_at = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push(MatchedBackupEntry {
            kind,
            key,
            filename: name,
            path,
            size_bytes: meta.len(),
            modified_at,
        });
    }

    out.sort_by(|a, b| {
        b.key
            .cmp(&a.key)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| b.filename.cmp(&a.filename))
    });
    out
}

fn list_auto_backup_files(backup_dir: &Path) -> Vec<AutoBackupFileInfo> {
    scan_matched_backups(backup_dir)
        .into_iter()
        .map(|e| AutoBackupFileInfo {
            kind: e.kind,
            filename: e.filename,
            size_bytes: e.size_bytes,
            modified_at: e.modified_at,
        })
        .collect()
}

fn not_found_backup_err(filename: &str) -> NzbError {
    NzbError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("Automatic backup file '{filename}' not found"),
    ))
}

fn resolve_auto_backup_file(backup_dir: &Path, filename: &str) -> Result<MatchedBackupEntry> {
    if filename.is_empty() {
        return Err(NzbError::Config("Backup filename is required".into()));
    }
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename.contains("..")
    {
        return Err(NzbError::SecurityBoundary(
            "Invalid automatic backup filename".into(),
        ));
    }
    let Some((kind, key)) = parse_auto_backup_filename(filename) else {
        return Err(NzbError::Config(
            "Unrecognized automatic backup filename".into(),
        ));
    };

    let dir_meta = match std::fs::symlink_metadata(backup_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(not_found_backup_err(filename));
        }
        Err(e) => {
            tracing::warn!(
                component = "auto_backup",
                path = %backup_dir.display(),
                error = %e,
                "Failed to inspect automatic backup directory"
            );
            return Err(NzbError::Io(std::io::Error::new(
                e.kind(),
                "Failed to inspect automatic backup directory",
            )));
        }
    };
    if dir_meta.file_type().is_symlink() {
        tracing::warn!(
            component = "auto_backup",
            path = %backup_dir.display(),
            "Auto-backup directory cannot be a symlink"
        );
        return Err(NzbError::SecurityBoundary(
            "Auto-backup directory cannot be a symlink".into(),
        ));
    }
    if !dir_meta.file_type().is_dir() {
        tracing::warn!(
            component = "auto_backup",
            path = %backup_dir.display(),
            "Auto-backup path exists and is not a directory"
        );
        return Err(NzbError::Storage(
            "Auto-backup path exists and is not a directory".into(),
        ));
    }

    let candidate = backup_dir.join(filename);
    let meta = match std::fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(not_found_backup_err(filename));
        }
        Err(e) => {
            tracing::warn!(
                component = "auto_backup",
                path = %candidate.display(),
                error = %e,
                "Failed to inspect automatic backup file"
            );
            return Err(NzbError::Io(std::io::Error::new(
                e.kind(),
                "Failed to inspect automatic backup file",
            )));
        }
    };
    if meta.file_type().is_symlink() {
        tracing::warn!(
            component = "auto_backup",
            path = %candidate.display(),
            filename = %filename,
            "Refusing to access symlinked automatic backup"
        );
        return Err(NzbError::SecurityBoundary(
            "Refusing to access symlinked automatic backup".into(),
        ));
    }
    if !meta.file_type().is_file() {
        tracing::warn!(
            component = "auto_backup",
            path = %candidate.display(),
            filename = %filename,
            "Automatic backup is not a regular file"
        );
        return Err(NzbError::SecurityBoundary(
            "Automatic backup is not a regular file".into(),
        ));
    }

    let canon_dir = std::fs::canonicalize(backup_dir).map_err(|e| {
        tracing::warn!(
            component = "auto_backup",
            path = %backup_dir.display(),
            error = %e,
            "Failed to canonicalize automatic backup directory"
        );
        NzbError::Io(std::io::Error::new(
            e.kind(),
            "Failed to resolve automatic backup directory",
        ))
    })?;
    let canon_file = std::fs::canonicalize(&candidate).map_err(|e| {
        tracing::warn!(
            component = "auto_backup",
            path = %candidate.display(),
            error = %e,
            "Failed to canonicalize automatic backup file"
        );
        NzbError::Io(std::io::Error::new(
            e.kind(),
            "Failed to resolve automatic backup file",
        ))
    })?;
    if canon_file.parent() != Some(canon_dir.as_path()) {
        tracing::warn!(
            component = "auto_backup",
            path = %canon_file.display(),
            backup_dir = %canon_dir.display(),
            filename = %filename,
            "Automatic backup resolved outside backup directory"
        );
        return Err(NzbError::SecurityBoundary(
            "Automatic backup resolved outside backup directory".into(),
        ));
    }

    if !list_auto_backup_files(backup_dir)
        .iter()
        .any(|f| f.filename == filename && f.kind == kind)
    {
        return Err(not_found_backup_err(filename));
    }

    let modified_at = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    Ok(MatchedBackupEntry {
        kind,
        key,
        filename: filename.to_string(),
        path: canon_file,
        size_bytes: meta.len(),
        modified_at,
    })
}

fn has_redaction_marker(raw: &str) -> bool {
    raw.contains(SECRET_MASK)
        || raw.contains("[REDACTED]")
        || raw.contains("REDACTED")
        || raw.contains("%5BREDACTED%5D")
        || raw.contains("%2A%2A%2A")
}

fn is_restored_fetch_url_recoverable(
    raw_url: &str,
    cfg: &Config,
    secret_store: &SecretStore,
) -> bool {
    let raw = raw_url.trim();
    if raw.is_empty() || has_redaction_marker(raw) || is_secret_ref(raw) {
        return false;
    }
    let source = crate::fetch_source::PersistedFetchSource::from_db_string(raw);
    let Ok(resolved) = source.resolve_for_outbound(cfg, secret_store) else {
        return false;
    };
    if has_redaction_marker(&resolved) || is_secret_ref(&resolved) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(&resolved) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
}

fn is_restored_fetch_recoverable(
    pending: Option<&nzbrush_core::state::PendingFetch>,
    cfg: &Config,
    secret_store: &SecretStore,
) -> bool {
    pending.is_some_and(|pf| is_restored_fetch_url_recoverable(&pf.raw_url, cfg, secret_store))
}

fn sanitize_restore_error(err: NzbError) -> NzbError {
    match err {
        NzbError::Database(_) => {
            NzbError::Database("Backup file is not a valid NZBrush SQLite state snapshot".into())
        }
        NzbError::Integrity(_) => {
            NzbError::Integrity("Backup snapshot failed integrity validation".into())
        }
        NzbError::Io(io_err) => NzbError::Io(std::io::Error::new(
            io_err.kind(),
            "Failed to access automatic backup file",
        )),
        NzbError::SecurityBoundary(_) => {
            NzbError::SecurityBoundary("Automatic backup failed security validation".into())
        }
        NzbError::Config(_) => NzbError::Config("Automatic backup could not be restored".into()),
        _ => NzbError::Storage("Failed to restore automatic backup snapshot".into()),
    }
}

/// Sanitize an uploaded snapshot filename for display/logging only (never used as a disk path).
/// Extracts basename across `/` and `\`, validates `.db` / `.sqlite` / `.sqlite3` extension,
/// and falls back to `"uploaded_backup.<ext>"` when no ASCII-safe stem remains.
fn sanitize_uploaded_backup_name(original_filename: &str) -> Result<String> {
    let base = original_filename
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();

    if base.is_empty() {
        return Ok("uploaded_backup.db".to_string());
    }

    let Some((raw_stem, raw_ext)) = base.rsplit_once('.') else {
        return Err(NzbError::Config(
            "Uploaded snapshot must be a .db or .sqlite SQLite file".into(),
        ));
    };
    let ext = raw_ext.to_ascii_lowercase();
    if !matches!(ext.as_str(), "db" | "sqlite" | "sqlite3") {
        return Err(NzbError::Config(
            "Uploaded snapshot must be a .db or .sqlite SQLite file".into(),
        ));
    }

    let mut stem = String::with_capacity(raw_stem.len().min(120));
    let mut prev_sep = false;
    for ch in raw_stem.chars() {
        if stem.len() >= 120 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            stem.push(ch);
            prev_sep = false;
        } else if ch == '.' {
            if !stem.is_empty() && !stem.ends_with('.') {
                stem.push('.');
                prev_sep = false;
            }
        } else if !prev_sep && !stem.is_empty() {
            stem.push('_');
            prev_sep = true;
        }
    }
    let stem = stem.trim_matches(['.', '_', '-']);
    if stem.is_empty() {
        Ok(format!("uploaded_backup.{ext}"))
    } else {
        Ok(format!("{stem}.{ext}"))
    }
}

/// Private `0600` temporary file holding uploaded SQLite backup bytes inside `admin_dir`.
/// Always removes the file and any SQLite `-wal`/`-shm` sidecars on drop.
struct UploadedBackupTempFile {
    path: PathBuf,
}

impl UploadedBackupTempFile {
    fn create_with_bytes(dir: &Path, bytes: &[u8]) -> Result<Self> {
        use std::io::Write;

        std::fs::create_dir_all(dir)?;
        let name = format!(
            ".nzbrush-upload-restore-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let path = dir.join(name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        let guard = Self { path };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&guard.path, std::fs::Permissions::from_mode(0o600));
        }
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        Ok(guard)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UploadedBackupTempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        for suffix in ["-wal", "-shm"] {
            let mut os = self.path.as_os_str().to_os_string();
            os.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(os));
        }
    }
}

fn file_info_for_created(
    kind: AutoBackupKind,
    filename: String,
    path: &Path,
) -> AutoBackupFileInfo {
    let meta = std::fs::symlink_metadata(path).ok();
    let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let modified_at = meta
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|| Timestamp::now().as_second());
    AutoBackupFileInfo {
        kind,
        filename,
        size_bytes,
        modified_at,
    }
}

/// Remove only older regular files strictly matching `kind`'s auto-backup naming pattern beyond
/// `retention_count` (clamped to `1..=365`), keeping the newest `keep` files.
fn rotate_auto_backups(
    backup_dir: &Path,
    kind: AutoBackupKind,
    retention_count: usize,
) -> Vec<String> {
    let keep = retention_count.clamp(
        nzbrush_core::config::MIN_AUTO_BACKUP_RETENTION,
        nzbrush_core::config::MAX_AUTO_BACKUP_RETENTION,
    );
    let mut matching: Vec<MatchedBackupEntry> = scan_matched_backups(backup_dir)
        .into_iter()
        .filter(|e| e.kind == kind)
        .collect();

    matching.sort_by(|a, b| b.key.cmp(&a.key).then_with(|| b.filename.cmp(&a.filename)));

    let mut pruned = Vec::new();
    for old in matching.into_iter().skip(keep) {
        let is_regular = std::fs::symlink_metadata(&old.path)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if !is_regular {
            continue;
        }
        match std::fs::remove_file(&old.path) {
            Ok(()) => pruned.push(old.filename),
            Err(e) => {
                tracing::warn!(
                    component = "auto_backup",
                    path = %old.path.display(),
                    error = %e,
                    "Failed to remove rotated automatic backup file"
                );
            }
        }
    }
    pruned
}

impl NzbEngine {
    /// Return current auto-backup configuration, schedule metadata, and retained backup list.
    pub fn auto_backup_status(&self) -> AutoBackupStatus {
        let cfg = self.config_snapshot();
        let backup_dir = auto_backup_dir(&cfg);
        let last_run_at = self.store.get_auto_backup_last_run().ok().flatten();
        let active = cfg.auto_backup.enabled
            && (cfg.auto_backup.include_config || cfg.auto_backup.include_state_db);
        let next_retry_at = {
            let mut run_state = self.auto_backup_lock.lock();
            run_state.reset_if_config_changed(&cfg.auto_backup);
            run_state.next_retry_at
        };
        let next_due_at = if !active {
            None
        } else {
            let base_due = if let Some(last) = last_run_at {
                last.saturating_add(cfg.auto_backup.interval.interval_secs())
            } else {
                Timestamp::now().as_second()
            };
            Some(match next_retry_at {
                Some(retry_at) => base_due.max(retry_at),
                None => base_due,
            })
        };
        let files = if check_custom_backup_dir(&cfg, &backup_dir).is_ok() {
            list_auto_backup_files(&backup_dir)
        } else {
            Vec::new()
        };
        AutoBackupStatus {
            enabled: cfg.auto_backup.enabled,
            interval: cfg.auto_backup.interval,
            retention_count: cfg.auto_backup.effective_retention_count(),
            include_config: cfg.auto_backup.include_config,
            include_state_db: cfg.auto_backup.include_state_db,
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            last_run_at,
            next_due_at,
            files,
        }
    }

    /// Execute an automatic backup immediately (manual trigger), respecting configured targets
    /// (`include_config` / `include_state_db`) and retention count.
    pub fn run_auto_backup_now(&self) -> Result<AutoBackupRunReport> {
        self.run_auto_backup_now_at(Timestamp::now())
    }

    pub(crate) fn run_auto_backup_now_at(&self, now: Timestamp) -> Result<AutoBackupRunReport> {
        let cfg = self.config_snapshot();
        if !cfg.auto_backup.include_config && !cfg.auto_backup.include_state_db {
            return Err(NzbError::Config(
                "At least one automatic backup target (config TOML or state DB) must be enabled"
                    .into(),
            ));
        }
        let mut run_state = self.auto_backup_lock.lock();
        self.execute_auto_backup_locked(&cfg, now, false, &mut run_state)
    }

    /// Execute a scheduled automatic backup if enabled and due at `now`.
    pub async fn run_auto_backup_if_due(
        &self,
        now: Timestamp,
    ) -> Result<Option<AutoBackupRunReport>> {
        self.run_auto_backup_if_due_sync(now)
    }

    pub(crate) fn run_auto_backup_if_due_sync(
        &self,
        now: Timestamp,
    ) -> Result<Option<AutoBackupRunReport>> {
        // Fast path without acquiring the backup lock when disabled.
        let cfg = self.config_snapshot();
        if !cfg.auto_backup.enabled
            || (!cfg.auto_backup.include_config && !cfg.auto_backup.include_state_db)
        {
            return Ok(None);
        }

        let mut run_state = self.auto_backup_lock.lock();
        run_state.reset_if_config_changed(&cfg.auto_backup);
        if run_state
            .next_retry_at
            .is_some_and(|retry_at| now.as_second() < retry_at)
        {
            return Ok(None);
        }

        let interval_secs = cfg.auto_backup.interval.interval_secs();
        if let Some(last_run) = self.store.get_auto_backup_last_run()? {
            if now.as_second().saturating_sub(last_run) < interval_secs {
                return Ok(None);
            }
        }

        self.execute_auto_backup_locked(&cfg, now, true, &mut run_state)
            .map(Some)
    }

    fn execute_auto_backup_locked(
        &self,
        cfg: &Config,
        now: Timestamp,
        is_scheduled: bool,
        run_state: &mut AutoBackupRunState,
    ) -> Result<AutoBackupRunReport> {
        self.execute_auto_backup_impl(cfg, now, is_scheduled, run_state, |_| Ok(()))
    }

    #[cfg(test)]
    fn execute_auto_backup_with_fault(
        &self,
        cfg: &Config,
        now: Timestamp,
        is_scheduled: bool,
        run_state: &mut AutoBackupRunState,
        fault: Option<AutoBackupFaultStep>,
    ) -> Result<AutoBackupRunReport> {
        self.execute_auto_backup_impl(cfg, now, is_scheduled, run_state, |step| {
            if fault == Some(step) {
                Err(NzbError::Storage(format!(
                    "injected auto-backup failure at {step:?}"
                )))
            } else {
                Ok(())
            }
        })
    }

    fn execute_auto_backup_impl<F>(
        &self,
        cfg: &Config,
        now: Timestamp,
        is_scheduled: bool,
        run_state: &mut AutoBackupRunState,
        mut check_fault: F,
    ) -> Result<AutoBackupRunReport>
    where
        F: FnMut(AutoBackupFaultStep) -> Result<()>,
    {
        let fail_run = |run_state: &mut AutoBackupRunState,
                        created_paths: &[PathBuf],
                        err: NzbError|
         -> Result<AutoBackupRunReport> {
            // Roll back ONLY files newly created during this failed run; pre-existing backups
            // are never deleted or rotated when any target or metadata write fails.
            for path in created_paths {
                let _ = std::fs::remove_file(path);
            }
            if is_scheduled {
                let backoff_secs =
                    run_state.record_scheduled_failure(&cfg.auto_backup, now.as_second());
                let _ = self.record_warning(
                    "WARNING",
                    &format!(
                        "Scheduled automatic backup failed (retrying in {backoff_secs}s): {err}"
                    ),
                );
            }
            Err(err)
        };

        let backup_dir = auto_backup_dir(cfg);
        if let Err(e) = check_custom_backup_dir(cfg, &backup_dir).and_then(|_| {
            ensure_backup_dir(
                &backup_dir,
                cfg.backup_dir.as_deref() != Some(backup_dir.as_path()),
            )
        }) {
            return fail_run(run_state, &[], e);
        }

        let stamp = format_utc_stamp(now);
        let retention = cfg.auto_backup.effective_retention_count();
        let mut created_paths: Vec<PathBuf> = Vec::new();
        let mut config_backup: Option<AutoBackupFileInfo> = None;
        let mut state_db_backup: Option<AutoBackupFileInfo> = None;

        if cfg.auto_backup.include_config {
            let (filename, dest_path) =
                match pick_unique_backup_path(&backup_dir, AutoBackupKind::Config, &stamp) {
                    Ok(v) => v,
                    Err(e) => {
                        return fail_run(
                            run_state,
                            &created_paths,
                            NzbError::Storage(format!("Config backup path failed: {e}")),
                        );
                    }
                };
            let cfg_res = check_fault(AutoBackupFaultStep::Config)
                .and_then(|()| cfg.redacted_for_backup().save_toml(&dest_path));
            match cfg_res {
                Ok(()) => {
                    created_paths.push(dest_path.clone());
                    config_backup = Some(file_info_for_created(
                        AutoBackupKind::Config,
                        filename,
                        &dest_path,
                    ));
                }
                Err(e) => {
                    return fail_run(
                        run_state,
                        &created_paths,
                        NzbError::Storage(format!("Config backup failed: {e}")),
                    );
                }
            }
        }

        if cfg.auto_backup.include_state_db {
            let (filename, dest_path) =
                match pick_unique_backup_path(&backup_dir, AutoBackupKind::StateDb, &stamp) {
                    Ok(v) => v,
                    Err(e) => {
                        return fail_run(
                            run_state,
                            &created_paths,
                            NzbError::Storage(format!("State DB backup path failed: {e}")),
                        );
                    }
                };
            let secrets = collect_config_secrets(cfg);
            let db_res = check_fault(AutoBackupFaultStep::StateDb)
                .and_then(|()| self.download_quota.flush(&self.store))
                .and_then(|()| self.store.backup_to_with_secrets(&dest_path, &secrets));
            match db_res {
                Ok(()) => {
                    created_paths.push(dest_path.clone());
                    state_db_backup = Some(file_info_for_created(
                        AutoBackupKind::StateDb,
                        filename,
                        &dest_path,
                    ));
                }
                Err(e) => {
                    return fail_run(
                        run_state,
                        &created_paths,
                        NzbError::Storage(format!("State DB backup failed: {e}")),
                    );
                }
            }
        }

        let succeeded_count =
            usize::from(config_backup.is_some()) + usize::from(state_db_backup.is_some());
        if succeeded_count == 0 {
            return fail_run(
                run_state,
                &created_paths,
                NzbError::Storage("No automatic backup targets were enabled".to_string()),
            );
        }

        // Persist state_meta timestamp BEFORE rotating any older backups so a metadata failure
        // leaves the previous complete backup pair untouched.
        if let Err(e) = check_fault(AutoBackupFaultStep::StateMeta)
            .and_then(|()| self.store.set_auto_backup_last_run(now.as_second()))
        {
            return fail_run(run_state, &created_paths, e);
        }

        run_state.record_success(&cfg.auto_backup);

        // All enabled targets and metadata persistence succeeded; now safely rotate old backups.
        let pruned_config_files = if config_backup.is_some() {
            rotate_auto_backups(&backup_dir, AutoBackupKind::Config, retention)
        } else {
            Vec::new()
        };
        let pruned_state_db_files = if state_db_backup.is_some() {
            rotate_auto_backups(&backup_dir, AutoBackupKind::StateDb, retention)
        } else {
            Vec::new()
        };

        tracing::info!(
            component = "auto_backup",
            backup_dir = %backup_dir.display(),
            config_file = config_backup.as_ref().map(|f| f.filename.as_str()).unwrap_or(""),
            state_db_file = state_db_backup.as_ref().map(|f| f.filename.as_str()).unwrap_or(""),
            pruned_config = pruned_config_files.len(),
            pruned_state_db = pruned_state_db_files.len(),
            scheduled = is_scheduled,
            "Automatic backup completed"
        );

        Ok(AutoBackupRunReport {
            timestamp: now.as_second(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            config_backup,
            state_db_backup,
            pruned_config_files,
            pruned_state_db_files,
        })
    }

    /// Read a retained automatic backup file (`.db` or `.toml`) from the active directory after
    /// strict filename, symlink, canonical-parent, and size checks.
    ///
    /// For `.db` snapshots created before the current scrub version, bytes are served from a
    /// freshly re-scrubbed temporary copy so legacy retained backups never leak braced archive
    /// passwords or secrets.
    pub fn read_auto_backup_file(&self, filename: &str) -> Result<(String, &'static str, Vec<u8>)> {
        use std::io::Read;

        let cfg = self.config_snapshot();
        let backup_dir = auto_backup_dir(&cfg);
        let _guard = self.auto_backup_lock.lock();
        check_custom_backup_dir(&cfg, &backup_dir)?;
        let entry = resolve_auto_backup_file(&backup_dir, filename)?;

        if entry.size_bytes > MAX_AUTO_BACKUP_DOWNLOAD_BYTES {
            return Err(NzbError::Storage(format!(
                "Automatic backup '{}' exceeds maximum download size ({} bytes)",
                entry.filename, MAX_AUTO_BACKUP_DOWNLOAD_BYTES
            )));
        }

        let bytes = match entry.kind {
            AutoBackupKind::StateDb => {
                let secrets = collect_config_secrets(&cfg);
                self.store
                    .read_scrubbed_backup_bytes(
                        &entry.path,
                        &secrets,
                        MAX_AUTO_BACKUP_DOWNLOAD_BYTES,
                    )
                    .map_err(|err| {
                        tracing::warn!(
                            component = "auto_backup",
                            path = %entry.path.display(),
                            filename = %entry.filename,
                            error = %err,
                            "Failed to read or re-scrub automatic state DB backup for download"
                        );
                        match err {
                            NzbError::Storage(ref msg) if msg.contains("maximum download size") => {
                                err
                            }
                            other => sanitize_restore_error(other),
                        }
                    })?
            }
            AutoBackupKind::Config => {
                let file = std::fs::File::open(&entry.path).map_err(|e| {
                    tracing::warn!(
                        component = "auto_backup",
                        path = %entry.path.display(),
                        filename = %entry.filename,
                        error = %e,
                        "Failed to open automatic backup file"
                    );
                    NzbError::Io(std::io::Error::new(
                        e.kind(),
                        "Failed to read automatic backup file",
                    ))
                })?;
                let file_meta = file.metadata().map_err(|e| {
                    tracing::warn!(
                        component = "auto_backup",
                        path = %entry.path.display(),
                        filename = %entry.filename,
                        error = %e,
                        "Failed to stat automatic backup file"
                    );
                    NzbError::Io(std::io::Error::new(
                        e.kind(),
                        "Failed to read automatic backup file",
                    ))
                })?;
                if !file_meta.is_file() {
                    return Err(NzbError::SecurityBoundary(
                        "Automatic backup is not a regular file".into(),
                    ));
                }

                let mut bytes = Vec::with_capacity(entry.size_bytes.min(1024 * 1024) as usize);
                file.take(MAX_AUTO_BACKUP_DOWNLOAD_BYTES.saturating_add(1))
                    .read_to_end(&mut bytes)
                    .map_err(|e| {
                        tracing::warn!(
                            component = "auto_backup",
                            path = %entry.path.display(),
                            filename = %entry.filename,
                            error = %e,
                            "Failed to read automatic backup file bytes"
                        );
                        NzbError::Io(std::io::Error::new(
                            e.kind(),
                            "Failed to read automatic backup file",
                        ))
                    })?;
                if bytes.len() as u64 > MAX_AUTO_BACKUP_DOWNLOAD_BYTES {
                    return Err(NzbError::Storage(format!(
                        "Automatic backup '{}' exceeds maximum download size ({} bytes)",
                        entry.filename, MAX_AUTO_BACKUP_DOWNLOAD_BYTES
                    )));
                }
                bytes
            }
        };

        let content_type = match entry.kind {
            AutoBackupKind::StateDb => "application/vnd.sqlite3",
            AutoBackupKind::Config => "application/toml; charset=utf-8",
        };
        Ok((entry.filename, content_type, bytes))
    }

    fn reconcile_restored_fetching_jobs(&self, cfg: &Config) -> Result<bool> {
        let fetching_jobs = self.store.list_fetching_jobs_with_urls()?;
        let mut has_recoverable = false;
        for (job, pending) in fetching_jobs {
            if is_restored_fetch_recoverable(pending.as_ref(), cfg, &self.secret_store) {
                has_recoverable = true;
                continue;
            }
            let Some(mut placeholder) = self.store.take_fetching_placeholder_job(&job.nzo_id)?
            else {
                continue;
            };
            self.paused_jobs.lock().remove(&placeholder.nzo_id);
            let display_source = pending
                .as_ref()
                .map(|pf| {
                    crate::fetch_source::PersistedFetchSource::from_db_string(&pf.raw_url)
                        .display_url()
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| placeholder.source.origin.clone());
            placeholder.status = JobStatus::Failed;
            placeholder.fail_message = RESTORED_FETCH_REDACTED_MSG.to_string();
            placeholder.completed_at = Some(Timestamp::now().as_second());
            if !display_source.is_empty() {
                placeholder.stage_log.push(StageLogEntry {
                    name: "Source".into(),
                    actions: vec![display_source.clone()],
                });
            }
            placeholder.stage_log.push(StageLogEntry {
                name: "Fetch".into(),
                actions: vec![RESTORED_FETCH_REDACTED_MSG.to_string()],
            });
            let _ = self.record_history_entry(&placeholder, 0, 0);
            tracing::warn!(
                component = "auto_backup",
                nzo_id = %placeholder.nzo_id,
                name = %placeholder.name,
                source = %display_source,
                "Failed restored Fetching placeholder whose URL credentials were removed in backup"
            );
        }
        Ok(has_recoverable)
    }

    fn has_active_maintenance_or_restore_work(&self) -> bool {
        self.nntp_benchmark.running()
            || !self.active_download_ids.lock().is_empty()
            || !self.active_postproc_ids.lock().is_empty()
            || !self.local_unpack_ids.lock().is_empty()
            || !self.active_url_fetch_ids.lock().is_empty()
            || self.active_rpc_edits.load(Ordering::SeqCst) > 0
    }

    /// Run manual SQLite storage maintenance (`checkpoint` or `vacuum`).
    ///
    /// Serialized under `auto_backup_lock`. When `vacuum` is `true`, acquires `restore_gate`
    /// exclusively and rejects while any download, post-processing, local unpack, or URL fetch
    /// worker is active.
    pub fn run_sqlite_maintenance(
        self: &Arc<Self>,
        vacuum: bool,
    ) -> Result<SqliteMaintenanceReport> {
        let _backup_guard = self.auto_backup_lock.lock();
        let _restore_write = if vacuum {
            let guard = self.restore_gate.write();
            if self.has_active_maintenance_or_restore_work() {
                return Err(NzbError::Config(VACUUM_ACTIVE_JOBS_MSG.into()));
            }
            Some(guard)
        } else {
            None
        };

        let report = self.store.run_sqlite_maintenance(vacuum)?;
        tracing::info!(
            component = "sqlite_maintenance",
            action = %report.action,
            before_main_bytes = report.before.main_bytes,
            before_wal_bytes = report.before.wal_bytes,
            before_freelist_bytes = report.before.freelist_bytes(),
            after_main_bytes = report.after.main_bytes,
            after_wal_bytes = report.after.wal_bytes,
            after_freelist_bytes = report.after.freelist_bytes(),
            wal_busy_frames = report.wal_busy_frames,
            wal_log_frames = report.wal_log_frames,
            wal_checkpointed_frames = report.wal_checkpointed_frames,
            checkpoint_busy = report.checkpoint_busy,
            duration_ms = report.duration_ms,
            "Completed SQLite storage maintenance"
        );
        Ok(report)
    }

    fn restore_live_state_db_impl(
        self: &Arc<Self>,
        backup_path: &Path,
        cfg: &Config,
        run_state: &mut AutoBackupRunState,
        sanitize_errors: bool,
        label: &str,
    ) -> Result<QueueRepairReport> {
        let _restore_write = self.restore_gate.write();
        if self.has_active_maintenance_or_restore_work() {
            return Err(NzbError::Config(RESTORE_ACTIVE_JOBS_MSG.into()));
        }

        if let Err(err) = self.restore_state_db_locked(backup_path) {
            tracing::error!(
                component = "auto_backup",
                source = %label,
                path = %backup_path.display(),
                error = %err,
                "Failed to restore SQLite state database"
            );
            return Err(if sanitize_errors {
                sanitize_restore_error(err)
            } else {
                err
            });
        }

        let repair = self.queue_repair().map_err(|err| {
            tracing::error!(
                component = "auto_backup",
                source = %label,
                error = %err,
                "Post-restore queue repair failed"
            );
            NzbError::Storage(
                "State database restored, but post-restore queue reconciliation failed".into(),
            )
        })?;
        if !repair.finalized_published_ids.is_empty() {
            let mut paused = self.paused_jobs.lock();
            for nzo_id in &repair.finalized_published_ids {
                paused.remove(nzo_id);
            }
        }

        let has_recoverable_fetches =
            self.reconcile_restored_fetching_jobs(cfg).map_err(|err| {
                tracing::error!(
                    component = "auto_backup",
                    source = %label,
                    error = %err,
                    "Post-restore Fetching job reconciliation failed"
                );
                NzbError::Storage(
                    "State database restored, but pending URL fetch reconciliation failed".into(),
                )
            })?;

        if has_recoverable_fetches && tokio::runtime::Handle::try_current().is_ok() {
            self.recover_pending_fetches();
        }

        run_state.consecutive_failures = 0;
        run_state.next_retry_at = None;
        run_state.last_config = Some(cfg.auto_backup.clone());

        let _ = self.store.bump_history_update();
        self.notify_queue();

        Ok(repair)
    }

    /// Restore the live SQLite state database from an explicit backup path using the unified
    /// live-restore pipeline (active-job conflict check, staging validation, runtime cache &
    /// pause rebuild, queue repair, and `Fetching` reconciliation).
    pub fn restore_state_db(self: &Arc<Self>, backup_path: &Path) -> Result<QueueRepairReport> {
        let cfg = self.config_snapshot();
        let mut run_state = self.auto_backup_lock.lock();
        let label = backup_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "manual_backup.db".to_string());
        self.restore_live_state_db_impl(backup_path, &cfg, &mut run_state, false, &label)
    }

    /// Restore the live SQLite state database from a retained automatic `.db` backup, reload
    /// quota/caches, reconcile queue and `Fetching` state, and emit UI refresh notifications.
    pub fn restore_auto_backup_db(
        self: &Arc<Self>,
        filename: &str,
    ) -> Result<AutoBackupRestoreReport> {
        let cfg = self.config_snapshot();
        let backup_dir = auto_backup_dir(&cfg);
        let mut run_state = self.auto_backup_lock.lock();
        check_custom_backup_dir(&cfg, &backup_dir)?;
        let entry = resolve_auto_backup_file(&backup_dir, filename)?;

        if entry.kind != AutoBackupKind::StateDb {
            return Err(NzbError::Config(
                "Redacted config TOML snapshots are download-only and cannot be restored directly so live credentials are never overwritten"
                    .into(),
            ));
        }

        let repair = self.restore_live_state_db_impl(
            &entry.path,
            &cfg,
            &mut run_state,
            true,
            &entry.filename,
        )?;

        tracing::info!(
            component = "auto_backup",
            filename = %entry.filename,
            size_bytes = entry.size_bytes,
            reset_jobs = repair.reset_jobs,
            finalized_published_jobs = repair.finalized_published_jobs,
            "Restored SQLite state database from automatic backup"
        );

        Ok(AutoBackupRestoreReport {
            filename: entry.filename,
            size_bytes: entry.size_bytes,
            modified_at: entry.modified_at,
            restored_at: Timestamp::now().as_second(),
            reset_jobs: repair.reset_jobs,
            finalized_published_jobs: repair.finalized_published_jobs,
            restart_required: false,
        })
    }

    fn inspect_backup_for_preview(
        &self,
        backup_path: &Path,
        cfg: &Config,
        filename: String,
        size_bytes: u64,
        modified_at: Option<i64>,
    ) -> Result<AutoBackupRestorePreview> {
        let inspection = self
            .store
            .inspect_restore_from(backup_path)
            .map_err(|err| {
                tracing::warn!(
                    component = "auto_backup",
                    filename = %filename,
                    path = %backup_path.display(),
                    error = %err,
                    "Failed to inspect SQLite backup snapshot for restore preview"
                );
                sanitize_restore_error(err)
            })?;

        let mut recoverable_fetching_jobs = 0u64;
        let mut redacted_fetching_jobs = 0u64;
        for (_nzo_id, raw_url) in &inspection.snapshot_fetching_urls {
            if raw_url
                .as_deref()
                .is_some_and(|raw| is_restored_fetch_url_recoverable(raw, cfg, &self.secret_store))
            {
                recoverable_fetching_jobs += 1;
            } else {
                redacted_fetching_jobs += 1;
            }
        }

        let active_work_conflict = self.has_active_maintenance_or_restore_work();
        Ok(AutoBackupRestorePreview {
            filename,
            size_bytes,
            modified_at,
            schema_migration_needed: inspection.schema_migration_needed,
            live: inspection.live,
            snapshot: inspection.snapshot,
            recoverable_fetching_jobs,
            redacted_fetching_jobs,
            preserved_live_quota_calls: inspection.preserved_live_quota_calls,
            active_work_conflict,
        })
    }

    /// Read-only preview of restoring a retained automatic `.db` snapshot without mutating live
    /// state or acquiring `restore_gate`.
    pub fn preview_auto_backup_db(&self, filename: &str) -> Result<AutoBackupRestorePreview> {
        let cfg = self.config_snapshot();
        let backup_dir = auto_backup_dir(&cfg);
        let _guard = self.auto_backup_lock.lock();
        check_custom_backup_dir(&cfg, &backup_dir)?;
        let entry = resolve_auto_backup_file(&backup_dir, filename)?;

        if entry.kind != AutoBackupKind::StateDb {
            return Err(NzbError::Config(
                "Redacted config TOML snapshots are download-only and cannot be restored directly so live credentials are never overwritten"
                    .into(),
            ));
        }

        self.inspect_backup_for_preview(
            &entry.path,
            &cfg,
            entry.filename,
            entry.size_bytes,
            Some(entry.modified_at),
        )
    }

    /// Read-only preview of restoring an already-staged uploaded `.db`/`.sqlite`/`.sqlite3`
    /// snapshot file without mutating live state or acquiring `restore_gate`.
    pub fn preview_uploaded_backup_file(
        &self,
        original_filename: &str,
        staged_path: &Path,
    ) -> Result<AutoBackupRestorePreview> {
        let display_name = sanitize_uploaded_backup_name(original_filename)?;
        let meta = std::fs::symlink_metadata(staged_path).map_err(|err| {
            tracing::warn!(
                component = "auto_backup",
                filename = %display_name,
                error = %err,
                "Failed to inspect staged uploaded SQLite backup snapshot for preview"
            );
            sanitize_restore_error(err.into())
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NzbError::Database(
                "Uploaded backup path is not a regular file".into(),
            ));
        }
        let size_bytes = meta.len();
        if size_bytes == 0 {
            return Err(NzbError::Database("Uploaded backup file is empty".into()));
        }
        if size_bytes > MAX_UPLOADED_BACKUP_RESTORE_BYTES as u64 {
            return Err(NzbError::Storage(format!(
                "Uploaded backup exceeds maximum restore size ({MAX_UPLOADED_BACKUP_RESTORE_BYTES} bytes)"
            )));
        }

        let cfg = self.config_snapshot();
        self.inspect_backup_for_preview(staged_path, &cfg, display_name, size_bytes, None)
    }

    /// Read-only preview of restoring uploaded `.db`/`.sqlite`/`.sqlite3` snapshot bytes, such
    /// as an embedding host passes in place of a multipart upload. The bytes are staged in a
    /// private temporary file inside `admin_dir`, removed when the preview ends.
    pub fn preview_uploaded_backup_db(
        &self,
        original_filename: &str,
        bytes: &[u8],
    ) -> Result<AutoBackupRestorePreview> {
        if bytes.is_empty() {
            return Err(NzbError::Database("Uploaded backup file is empty".into()));
        }
        if bytes.len() > MAX_UPLOADED_BACKUP_RESTORE_BYTES {
            return Err(NzbError::Storage(format!(
                "Uploaded backup exceeds maximum restore size ({MAX_UPLOADED_BACKUP_RESTORE_BYTES} bytes)"
            )));
        }
        let display_name = sanitize_uploaded_backup_name(original_filename)?;
        let cfg = self.config_snapshot();
        let temp_file =
            UploadedBackupTempFile::create_with_bytes(&cfg.admin_dir, bytes).map_err(|err| {
                tracing::error!(
                    component = "auto_backup",
                    filename = %display_name,
                    error = %err,
                    "Failed to stage uploaded SQLite backup snapshot for preview"
                );
                sanitize_restore_error(err)
            })?;
        self.preview_uploaded_backup_file(original_filename, temp_file.path())
    }

    /// Maximum accepted byte length for an uploaded SQLite state snapshot restore.
    pub const MAX_UPLOADED_BACKUP_RESTORE_BYTES: usize = MAX_UPLOADED_BACKUP_RESTORE_BYTES;

    fn restore_staged_uploaded_backup_locked(
        self: &Arc<Self>,
        staged_path: &Path,
        cfg: &Config,
        run_state: &mut AutoBackupRunState,
        display_name: &str,
        size_bytes: u64,
    ) -> Result<AutoBackupRestoreReport> {
        let repair =
            self.restore_live_state_db_impl(staged_path, cfg, run_state, true, display_name)?;

        let now = Timestamp::now().as_second();
        tracing::info!(
            component = "auto_backup",
            filename = %display_name,
            size_bytes,
            reset_jobs = repair.reset_jobs,
            finalized_published_jobs = repair.finalized_published_jobs,
            "Restored SQLite state database from uploaded snapshot"
        );

        Ok(AutoBackupRestoreReport {
            filename: display_name.to_string(),
            size_bytes,
            modified_at: now,
            restored_at: now,
            reset_jobs: repair.reset_jobs,
            finalized_published_jobs: repair.finalized_published_jobs,
            restart_required: false,
        })
    }

    /// Restore the live SQLite state database directly from an already-staged uploaded snapshot
    /// file without copying the payload again.
    pub fn restore_uploaded_backup_file(
        self: &Arc<Self>,
        original_filename: &str,
        staged_path: &Path,
    ) -> Result<AutoBackupRestoreReport> {
        let display_name = sanitize_uploaded_backup_name(original_filename)?;
        let meta = std::fs::symlink_metadata(staged_path).map_err(|err| {
            tracing::error!(
                component = "auto_backup",
                filename = %display_name,
                error = %err,
                "Failed to inspect staged uploaded SQLite backup snapshot"
            );
            sanitize_restore_error(err.into())
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NzbError::Database(
                "Uploaded backup path is not a regular file".into(),
            ));
        }
        let size_bytes = meta.len();
        if size_bytes == 0 {
            return Err(NzbError::Database("Uploaded backup file is empty".into()));
        }
        if size_bytes > MAX_UPLOADED_BACKUP_RESTORE_BYTES as u64 {
            return Err(NzbError::Storage(format!(
                "Uploaded backup exceeds maximum restore size ({MAX_UPLOADED_BACKUP_RESTORE_BYTES} bytes)"
            )));
        }

        let cfg = self.config_snapshot();
        let mut run_state = self.auto_backup_lock.lock();
        self.restore_staged_uploaded_backup_locked(
            staged_path,
            &cfg,
            &mut run_state,
            &display_name,
            size_bytes,
        )
    }

    /// Restore the live SQLite state database from an uploaded `.db`/`.sqlite` snapshot byte
    /// buffer via a private `0600` temporary file inside `admin_dir` and the unified live-restore
    /// pipeline.
    pub fn restore_uploaded_backup_db(
        self: &Arc<Self>,
        original_filename: &str,
        bytes: &[u8],
    ) -> Result<AutoBackupRestoreReport> {
        if bytes.is_empty() {
            return Err(NzbError::Database("Uploaded backup file is empty".into()));
        }
        if bytes.len() > MAX_UPLOADED_BACKUP_RESTORE_BYTES {
            return Err(NzbError::Storage(format!(
                "Uploaded backup exceeds maximum restore size ({MAX_UPLOADED_BACKUP_RESTORE_BYTES} bytes)"
            )));
        }
        let display_name = sanitize_uploaded_backup_name(original_filename)?;

        let cfg = self.config_snapshot();
        let mut run_state = self.auto_backup_lock.lock();
        if self.has_active_maintenance_or_restore_work() {
            return Err(NzbError::Config(RESTORE_ACTIVE_JOBS_MSG.into()));
        }

        let temp_file =
            UploadedBackupTempFile::create_with_bytes(&cfg.admin_dir, bytes).map_err(|err| {
                tracing::error!(
                    component = "auto_backup",
                    filename = %display_name,
                    error = %err,
                    "Failed to stage uploaded SQLite backup snapshot"
                );
                sanitize_restore_error(err)
            })?;

        let report = self.restore_staged_uploaded_backup_locked(
            temp_file.path(),
            &cfg,
            &mut run_state,
            &display_name,
            bytes.len() as u64,
        )?;
        drop(temp_file);
        Ok(report)
    }
}

#[cfg(test)]
#[path = "auto_backup_tests.rs"]
mod tests;
