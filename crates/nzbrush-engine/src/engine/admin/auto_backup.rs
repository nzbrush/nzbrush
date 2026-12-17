use super::*;
use nzbrush_core::config::AutoBackupInterval;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const AUTO_CONFIG_PREFIX: &str = "auto_config_";
const AUTO_CONFIG_EXT: &str = ".toml";
const AUTO_STATE_PREFIX: &str = "auto_state_";
const AUTO_STATE_EXT: &str = ".db";
const MAX_SAME_SECOND_SUFFIX: u32 = 999;
const SCHEDULED_FAILURE_BACKOFF_SECS: &[i64] = &[300, 900, 1800, 3600];
const MAX_AUTO_BACKUP_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
const RESTORE_ACTIVE_JOBS_MSG: &str =
    "Pause or wait for active downloads and post-processing to finish before restoring a backup";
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

/// Dedicated automatic backup directory inside `admin_dir`.
pub fn auto_backup_dir(cfg: &Config) -> PathBuf {
    cfg.admin_dir.join("backups")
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

fn ensure_backup_dir(dir: &Path) -> Result<()> {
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

fn is_restored_fetch_recoverable(
    pending: Option<&nzbrush_core::state::PendingFetch>,
    cfg: &Config,
    secret_store: &SecretStore,
) -> bool {
    let Some(pf) = pending else {
        return false;
    };
    let raw = pf.raw_url.trim();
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
        let files = list_auto_backup_files(&backup_dir);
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
        if let Err(e) = ensure_backup_dir(&backup_dir) {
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

    /// Read a retained automatic backup file (`.db` or `.toml`) from `admin_dir/backups` after
    /// strict filename, symlink, canonical-parent, and size checks.
    pub fn read_auto_backup_file(&self, filename: &str) -> Result<(String, &'static str, Vec<u8>)> {
        use std::io::Read;

        let cfg = self.config_snapshot();
        let backup_dir = auto_backup_dir(&cfg);
        let _guard = self.auto_backup_lock.lock();
        let entry = resolve_auto_backup_file(&backup_dir, filename)?;

        if entry.size_bytes > MAX_AUTO_BACKUP_DOWNLOAD_BYTES {
            return Err(NzbError::Storage(format!(
                "Automatic backup '{}' exceeds maximum download size ({} bytes)",
                entry.filename, MAX_AUTO_BACKUP_DOWNLOAD_BYTES
            )));
        }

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

    /// Restore the live SQLite state database from a retained automatic `.db` backup, reload
    /// quota/caches, reconcile queue and `Fetching` state, and emit UI refresh notifications.
    pub fn restore_auto_backup_db(
        self: &Arc<Self>,
        filename: &str,
    ) -> Result<AutoBackupRestoreReport> {
        let cfg = self.config_snapshot();
        let backup_dir = auto_backup_dir(&cfg);
        let mut run_state = self.auto_backup_lock.lock();
        let entry = resolve_auto_backup_file(&backup_dir, filename)?;

        if entry.kind != AutoBackupKind::StateDb {
            return Err(NzbError::Config(
                "Redacted config TOML snapshots are download-only and cannot be restored directly so live credentials are never overwritten"
                    .into(),
            ));
        }

        let _restore_write = self.restore_gate.write();
        if !self.active_download_ids.lock().is_empty()
            || !self.active_postproc_ids.lock().is_empty()
            || !self.local_unpack_ids.lock().is_empty()
        {
            return Err(NzbError::Config(RESTORE_ACTIVE_JOBS_MSG.into()));
        }

        if let Err(err) = self.restore_state_db_locked(&entry.path) {
            tracing::error!(
                component = "auto_backup",
                filename = %entry.filename,
                path = %entry.path.display(),
                error = %err,
                "Failed to restore SQLite state database from automatic backup"
            );
            return Err(sanitize_restore_error(err));
        }

        let repair = self.queue_repair().map_err(|err| {
            tracing::error!(
                component = "auto_backup",
                filename = %entry.filename,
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
            self.reconcile_restored_fetching_jobs(&cfg).map_err(|err| {
                tracing::error!(
                    component = "auto_backup",
                    filename = %entry.filename,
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::config::AutoBackupConfig;
    use tempfile::TempDir;

    fn test_engine_with_secrets(tmp: &TempDir) -> (Arc<NzbEngine>, PathBuf) {
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.api_key = "SuperSecretApiKey_918273".into();
        cfg.nzb_key = "SuperSecretNzbKey_645342".into();
        cfg.web_username = "admin".into();
        cfg.web_password = "SuperSecretWebPass_112233".into();
        cfg.servers.push(ServerConfig {
            name: "primary".into(),
            host: "news.example.test".into(),
            username: "user1".into(),
            password: "SuperSecretNntpPass_445566".into(),
            ..ServerConfig::default()
        });
        cfg.indexers.push(IndexerConfig {
            id: "idx-1".into(),
            name: "ExampleIdx".into(),
            url: "https://indexer.example.test/api".into(),
            api_key: "SuperSecretIndexerKey_778899".into(),
            ..IndexerConfig::default()
        });
        cfg.auto_backup = AutoBackupConfig {
            enabled: true,
            interval: AutoBackupInterval::Daily,
            retention_count: 3,
            include_config: true,
            include_state_db: true,
        };
        let cfg_path = tmp.path().join("nzbrush.toml");
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
        (engine, cfg_path)
    }

    #[test]
    fn filename_parser_strictly_matches_auto_backups_only() {
        assert_eq!(
            parse_auto_backup_filename("auto_config_20260401_123045.toml"),
            Some((
                AutoBackupKind::Config,
                ParsedBackupKey {
                    date: 20260401,
                    time: 123045,
                    suffix: 0
                }
            ))
        );
        assert_eq!(
            parse_auto_backup_filename("auto_config_20260401_123045_02.toml"),
            Some((
                AutoBackupKind::Config,
                ParsedBackupKey {
                    date: 20260401,
                    time: 123045,
                    suffix: 2
                }
            ))
        );
        assert_eq!(
            parse_auto_backup_filename("auto_state_20260401_235959_15.db"),
            Some((
                AutoBackupKind::StateDb,
                ParsedBackupKey {
                    date: 20260401,
                    time: 235959,
                    suffix: 15
                }
            ))
        );

        for rejected in [
            "nzbrush_config_backup.toml",
            "manual_backup.db",
            "backup_1700000000.db",
            "auto_config_20260401_123045.db",
            "auto_state_20260401_123045.toml",
            "auto_config_20260401_123045_00.toml",
            "auto_config_20260401_123045_1.toml",
            "auto_config_20261301_123045.toml",
            "auto_config_20260401_240000.toml",
            "auto_config_20260401_123045.toml.bak",
            ".auto_config_20260401_123045.toml.tmp.123",
            "auto_config_latest.toml",
        ] {
            assert_eq!(
                parse_auto_backup_filename(rejected),
                None,
                "must reject non-auto-backup filename {rejected}"
            );
        }
    }

    #[tokio::test]
    async fn daily_and_weekly_due_timing_and_restart_persistence() {
        let tmp = TempDir::new().unwrap();
        let (engine, cfg_path) = test_engine_with_secrets(&tmp);
        let cfg_mtime_before = std::fs::metadata(&cfg_path).unwrap().modified().unwrap();
        let cfg_bytes_before = std::fs::read(&cfg_path).unwrap();

        let t0 = Timestamp::from_second(1_775_000_000).unwrap();
        // First run when never run before -> due immediately.
        let r1 = engine.run_auto_backup_if_due(t0).await.unwrap();
        assert!(r1.is_some());
        assert_eq!(
            engine.auto_backup_status().last_run_at,
            Some(t0.as_second())
        );

        // Automatic backup must NEVER rewrite nzbrush.toml just to record last_run_at!
        assert_eq!(std::fs::read(&cfg_path).unwrap(), cfg_bytes_before);
        assert_eq!(
            std::fs::metadata(&cfg_path).unwrap().modified().unwrap(),
            cfg_mtime_before
        );

        // 23h59m59s later -> NOT due yet for Daily.
        let t_almost_day = Timestamp::from_second(t0.as_second() + 86_399).unwrap();
        assert!(engine
            .run_auto_backup_if_due(t_almost_day)
            .await
            .unwrap()
            .is_none());

        // Simulate daemon restart with a fresh NzbEngine instance on the same admin_dir.
        drop(engine);
        let reloaded_cfg = Config::load_toml(&cfg_path).unwrap();
        let engine2 = NzbEngine::with_config_path(reloaded_cfg, cfg_path.clone()).unwrap();
        assert_eq!(
            engine2.auto_backup_status().last_run_at,
            Some(t0.as_second())
        );
        // Still not due after restart before 86,400s elapsed.
        assert!(engine2
            .run_auto_backup_if_due(t_almost_day)
            .await
            .unwrap()
            .is_none());

        // Exactly 86,400s later -> due!
        let t_day = Timestamp::from_second(t0.as_second() + 86_400).unwrap();
        let r2 = engine2.run_auto_backup_if_due(t_day).await.unwrap();
        assert!(r2.is_some());
        assert_eq!(
            engine2.auto_backup_status().last_run_at,
            Some(t_day.as_second())
        );

        // Switch to Weekly -> not due after 6 days, due at 7 days (604,800s).
        engine2.update_config(|c| c.auto_backup.interval = AutoBackupInterval::Weekly);
        let t_six_days = Timestamp::from_second(t_day.as_second() + 604_799).unwrap();
        assert!(engine2
            .run_auto_backup_if_due(t_six_days)
            .await
            .unwrap()
            .is_none());
        let t_week = Timestamp::from_second(t_day.as_second() + 604_800).unwrap();
        let r3 = engine2.run_auto_backup_if_due(t_week).await.unwrap();
        assert!(r3.is_some());
        assert_eq!(
            engine2.auto_backup_status().last_run_at,
            Some(t_week.as_second())
        );
    }

    #[test]
    fn backups_are_redacted_scrubbed_and_0600_on_unix() {
        let tmp = TempDir::new().unwrap();
        let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
        // Record a warning containing a secret so we verify state DB scrubbing too.
        engine
            .store
            .record_warning(
                "WARNING",
                "Fetch failed with apikey=SuperSecretIndexerKey_778899",
            )
            .unwrap();

        let t0 = Timestamp::from_second(1_775_100_000).unwrap();
        let report = engine.run_auto_backup_now_at(t0).unwrap();
        let bdir = PathBuf::from(&report.backup_dir);
        let cfg_file = bdir.join(&report.config_backup.as_ref().unwrap().filename);
        let db_file = bdir.join(&report.state_db_backup.as_ref().unwrap().filename);

        let cfg_text = std::fs::read_to_string(&cfg_file).unwrap();
        for secret in [
            "SuperSecretApiKey_918273",
            "SuperSecretNzbKey_645342",
            "SuperSecretWebPass_112233",
            "SuperSecretNntpPass_445566",
            "SuperSecretIndexerKey_778899",
            "sec:",
        ] {
            assert!(
                !cfg_text.contains(secret),
                "redacted config backup leaked {secret}"
            );
        }

        let db_bytes = std::fs::read(&db_file).unwrap();
        let db_lossy = String::from_utf8_lossy(&db_bytes);
        assert!(
            !db_lossy.contains("SuperSecretIndexerKey_778899"),
            "scrubbed state DB backup leaked secret"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::symlink_metadata(&bdir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let cfg_mode = std::fs::symlink_metadata(&cfg_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let db_mode = std::fs::symlink_metadata(&db_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "backups dir must be 0700");
            assert_eq!(cfg_mode, 0o600, "config backup must be 0600");
            assert_eq!(db_mode, 0o600, "state DB backup must be 0600");
        }
    }

    #[test]
    fn rotation_keeps_newest_n_handles_collisions_and_never_touches_manual_or_symlinks() {
        let tmp = TempDir::new().unwrap();
        let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
        engine.update_config(|c| c.auto_backup.retention_count = 2);

        let bdir = auto_backup_dir(&engine.config_snapshot());
        ensure_backup_dir(&bdir).unwrap();

        // Plant manual backups, custom files, a subdirectory, and a symlink with a matching name.
        let manual_cfg = bdir.join("nzbrush_config_backup.toml");
        let manual_db = bdir.join("manual_backup.db");
        let legacy_sched_db = bdir.join("backup_1700000000.db");
        let custom_file = bdir.join("keep_me.txt");
        let sub_dir = bdir.join("auto_config_20200101_000000.toml");
        std::fs::write(&manual_cfg, "manual cfg").unwrap();
        std::fs::write(&manual_db, "manual db").unwrap();
        std::fs::write(&legacy_sched_db, "legacy").unwrap();
        std::fs::write(&custom_file, "custom").unwrap();
        std::fs::create_dir(&sub_dir).unwrap();

        #[cfg(unix)]
        let outside_target = {
            let outside = tmp.path().join("outside_secret.toml");
            std::fs::write(&outside, "do not delete").unwrap();
            let link = bdir.join("auto_config_20210101_000000.toml");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            (outside, link)
        };

        // Run 3 backups at the exact same second (tests _01 and _02 collision suffixes + rotation to 2).
        let t_same = Timestamp::from_second(1_775_200_000).unwrap();
        let r1 = engine.run_auto_backup_now_at(t_same).unwrap();
        let r2 = engine.run_auto_backup_now_at(t_same).unwrap();
        let r3 = engine.run_auto_backup_now_at(t_same).unwrap();

        let f1_cfg = r1.config_backup.unwrap().filename;
        let f2_cfg = r2.config_backup.unwrap().filename;
        let f3_cfg = r3.config_backup.unwrap().filename;
        assert!(f1_cfg.ends_with(".toml") && !f1_cfg.contains("_01"));
        assert!(f2_cfg.ends_with("_01.toml"));
        assert!(f3_cfg.ends_with("_02.toml"));
        assert_eq!(r3.pruned_config_files, vec![f1_cfg.clone()]);

        let status = engine.auto_backup_status();
        let cfg_files: Vec<&str> = status
            .files
            .iter()
            .filter(|f| f.kind == AutoBackupKind::Config)
            .map(|f| f.filename.as_str())
            .collect();
        let db_files: Vec<&str> = status
            .files
            .iter()
            .filter(|f| f.kind == AutoBackupKind::StateDb)
            .map(|f| f.filename.as_str())
            .collect();
        assert_eq!(cfg_files, vec![f3_cfg.as_str(), f2_cfg.as_str()]);
        assert_eq!(db_files.len(), 2);

        // All manual files, subdirectory, and symlink/target must be completely untouched.
        assert!(manual_cfg.exists());
        assert!(manual_db.exists());
        assert!(legacy_sched_db.exists());
        assert!(custom_file.exists());
        assert!(sub_dir.is_dir());
        #[cfg(unix)]
        {
            assert!(outside_target.0.exists());
            assert!(std::fs::symlink_metadata(&outside_target.1).is_ok());
        }
    }

    #[tokio::test]
    async fn failure_preserves_existing_backups_does_not_advance_last_run_and_records_warning() {
        let tmp = TempDir::new().unwrap();
        let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
        engine.update_config(|c| c.auto_backup.retention_count = 1);

        let t0 = Timestamp::from_second(1_775_300_000).unwrap();
        let r0 = engine.run_auto_backup_if_due(t0).await.unwrap().unwrap();
        let bdir = PathBuf::from(&r0.backup_dir);
        let initial_cfg = bdir.join(&r0.config_backup.unwrap().filename);
        let initial_db = bdir.join(&r0.state_db_backup.unwrap().filename);
        assert!(initial_cfg.exists());
        assert!(initial_db.exists());

        // Plant a second older matching backup so retention=1 WOULD prune it if rotation ran on failure.
        let older_cfg = bdir.join("auto_config_20250101_000000.toml");
        let older_db = bdir.join("auto_state_20250101_000000.db");
        std::fs::write(&older_cfg, "older cfg").unwrap();
        std::fs::write(&older_db, "older db").unwrap();

        // Simulate failure: make backups/ read-only (Unix) OR point admin_dir at a file if root.
        #[cfg(unix)]
        let restore_perms = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o500)).unwrap();
            true
        };

        let t_next = Timestamp::from_second(t0.as_second() + 86_400).unwrap();
        let err_res = engine.run_auto_backup_if_due(t_next).await;

        #[cfg(unix)]
        if restore_perms {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o700));
        }

        // Note: if running as non-root on Unix, read-only dir causes write failure.
        if err_res.is_err() {
            // Existing backups (including older ones) must NOT have been deleted!
            assert!(initial_cfg.exists());
            assert!(initial_db.exists());
            assert!(older_cfg.exists());
            assert!(older_db.exists());
            // last_run_at must NOT have advanced to t_next!
            assert_eq!(
                engine.auto_backup_status().last_run_at,
                Some(t0.as_second())
            );
            // A warning must have been recorded for Status view.
            let warnings = engine.list_warnings().unwrap();
            assert!(
                warnings
                    .iter()
                    .any(|w| w.text.contains("Scheduled automatic backup failed")),
                "expected scheduled backup failure warning, got: {warnings:?}"
            );
        }

        // Also test symlinked backups directory (fails even as root).
        let tmp2 = TempDir::new().unwrap();
        let (engine2, _) = test_engine_with_secrets(&tmp2);
        let bdir2 = auto_backup_dir(&engine2.config_snapshot());
        let real_target = tmp2.path().join("real_target");
        std::fs::create_dir_all(&real_target).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_target, &bdir2).unwrap();
        #[cfg(unix)]
        {
            let err = engine2.run_auto_backup_if_due(t_next).await.unwrap_err();
            assert!(matches!(err, NzbError::SecurityBoundary(_)));
            assert_eq!(engine2.auto_backup_status().last_run_at, None);
            assert!(engine2
                .list_warnings()
                .unwrap()
                .iter()
                .any(|w| w.text.contains("Scheduled automatic backup failed")));
        }
    }

    #[cfg(unix)]
    #[test]
    fn existing_permissive_backup_directory_is_tightened_to_0700() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
        let bdir = auto_backup_dir(&engine.config_snapshot());
        std::fs::create_dir_all(&bdir).unwrap();
        std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&bdir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        let report = engine
            .run_auto_backup_now_at(Timestamp::from_second(1_775_350_000).unwrap())
            .unwrap();
        assert!(report.config_backup.is_some());
        assert!(report.state_db_backup.is_some());
        assert_eq!(
            std::fs::symlink_metadata(&bdir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "pre-existing 0755 backups dir must be tightened to 0700"
        );
    }

    #[test]
    fn partial_failure_rolls_back_new_files_preserves_old_pair_and_backs_off() {
        let tmp = TempDir::new().unwrap();
        let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
        engine.update_config(|c| {
            c.auto_backup.enabled = true;
            c.auto_backup.retention_count = 1;
            c.auto_backup.include_config = true;
            c.auto_backup.include_state_db = true;
        });

        let t0 = Timestamp::from_second(1_775_400_000).unwrap();
        let initial = engine.run_auto_backup_if_due_sync(t0).unwrap().unwrap();
        let bdir = PathBuf::from(&initial.backup_dir);
        let old_cfg_name = initial.config_backup.unwrap().filename;
        let old_db_name = initial.state_db_backup.unwrap().filename;
        let old_cfg = bdir.join(&old_cfg_name);
        let old_db = bdir.join(&old_db_name);
        assert!(old_cfg.exists());
        assert!(old_db.exists());

        // Case A: Config backup succeeds, State DB backup fails -> new config rolled back,
        // yesterday's config & DB pair both preserved, last_run_at unchanged, backoff armed.
        let t1 = Timestamp::from_second(t0.as_second() + 86_400).unwrap();
        {
            let cfg = engine.config_snapshot();
            let mut run_state = engine.auto_backup_lock.lock();
            let err = engine
                .execute_auto_backup_with_fault(
                    &cfg,
                    t1,
                    true,
                    &mut run_state,
                    Some(AutoBackupFaultStep::StateDb),
                )
                .unwrap_err();
            assert!(err.to_string().contains("State DB backup failed"));
            assert_eq!(run_state.consecutive_failures, 1);
            assert_eq!(run_state.next_retry_at, Some(t1.as_second() + 300));
        }
        assert!(
            old_cfg.exists(),
            "old config must not be pruned on DB failure"
        );
        assert!(old_db.exists(), "old DB must not be pruned on DB failure");
        let files_after_a: Vec<String> = engine
            .auto_backup_status()
            .files
            .into_iter()
            .map(|f| f.filename)
            .collect();
        assert_eq!(
            files_after_a.len(),
            2,
            "partial new config must be rolled back: {files_after_a:?}"
        );
        assert!(files_after_a.contains(&old_cfg_name));
        assert!(files_after_a.contains(&old_db_name));
        assert_eq!(
            engine.auto_backup_status().last_run_at,
            Some(t0.as_second())
        );

        // Backoff skips scheduled retries before +300s.
        let t1_plus_60 = Timestamp::from_second(t1.as_second() + 60).unwrap();
        assert!(
            engine
                .run_auto_backup_if_due_sync(t1_plus_60)
                .unwrap()
                .is_none(),
            "scheduled tick must respect failure backoff"
        );

        // Case B: Config backup fails -> DB skipped, existing pair untouched.
        let t2 = Timestamp::from_second(t1.as_second() + 300).unwrap();
        {
            let cfg = engine.config_snapshot();
            let mut run_state = engine.auto_backup_lock.lock();
            let err = engine
                .execute_auto_backup_with_fault(
                    &cfg,
                    t2,
                    true,
                    &mut run_state,
                    Some(AutoBackupFaultStep::Config),
                )
                .unwrap_err();
            assert!(err.to_string().contains("Config backup failed"));
            assert_eq!(run_state.consecutive_failures, 2);
            assert_eq!(run_state.next_retry_at, Some(t2.as_second() + 900));
        }
        assert!(old_cfg.exists());
        assert!(old_db.exists());
        assert_eq!(engine.auto_backup_status().files.len(), 2);

        // Case C: Both Config & State DB succeed, state_meta write fails -> BOTH new files
        // rolled back and previous pair preserved without rotation!
        let t3 = Timestamp::from_second(t2.as_second() + 900).unwrap();
        {
            let cfg = engine.config_snapshot();
            let mut run_state = engine.auto_backup_lock.lock();
            let err = engine
                .execute_auto_backup_with_fault(
                    &cfg,
                    t3,
                    true,
                    &mut run_state,
                    Some(AutoBackupFaultStep::StateMeta),
                )
                .unwrap_err();
            assert!(err.to_string().contains("StateMeta"));
        }
        assert!(old_cfg.exists());
        assert!(old_db.exists());
        assert_eq!(engine.auto_backup_status().files.len(), 2);
        assert_eq!(
            engine.auto_backup_status().last_run_at,
            Some(t0.as_second())
        );

        // Once backoff elapses and backup succeeds, old pair rotates to new pair and backoff resets.
        let t4 = Timestamp::from_second(t3.as_second() + 1800).unwrap();
        let recovered = engine.run_auto_backup_if_due_sync(t4).unwrap().unwrap();
        assert_eq!(recovered.pruned_config_files, vec![old_cfg_name]);
        assert_eq!(recovered.pruned_state_db_files, vec![old_db_name]);
        assert!(!old_cfg.exists());
        assert!(!old_db.exists());
        assert_eq!(
            engine.auto_backup_status().last_run_at,
            Some(t4.as_second())
        );
        assert_eq!(engine.auto_backup_lock.lock().consecutive_failures, 0);
        assert_eq!(engine.auto_backup_lock.lock().next_retry_at, None);
    }

    #[test]
    fn read_and_restore_auto_backup_enforces_security_boundaries_and_active_worker_guard() {
        let tmp = TempDir::new().unwrap();
        let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
        engine
            .store
            .record_warning("WARNING", "Snapshot marker before mutation")
            .unwrap();

        let report = engine
            .run_auto_backup_now_at(Timestamp::from_second(1_775_500_000).unwrap())
            .unwrap();
        let cfg_name = report.config_backup.unwrap().filename;
        let db_name = report.state_db_backup.unwrap().filename;
        let bdir = PathBuf::from(&report.backup_dir);

        // 1. Reading valid .toml and .db backups returns exact file bytes and content types.
        let (dl_cfg_name, dl_cfg_ct, dl_cfg_bytes) =
            engine.read_auto_backup_file(&cfg_name).unwrap();
        assert_eq!(dl_cfg_name, cfg_name);
        assert_eq!(dl_cfg_ct, "application/toml; charset=utf-8");
        assert_eq!(dl_cfg_bytes, std::fs::read(bdir.join(&cfg_name)).unwrap());

        let (dl_db_name, dl_db_ct, dl_db_bytes) = engine.read_auto_backup_file(&db_name).unwrap();
        assert_eq!(dl_db_name, db_name);
        assert_eq!(dl_db_ct, "application/vnd.sqlite3");
        assert_eq!(dl_db_bytes, std::fs::read(bdir.join(&db_name)).unwrap());

        // 2. Traversal, unrecognized names, and missing files are rejected cleanly.
        for bad in [
            "../nzbrush.toml",
            "sub/auto_state_20260401_120000.db",
            "a\0b",
        ] {
            assert!(matches!(
                engine.read_auto_backup_file(bad),
                Err(NzbError::SecurityBoundary(_))
            ));
            assert!(matches!(
                engine.restore_auto_backup_db(bad),
                Err(NzbError::SecurityBoundary(_))
            ));
        }
        assert!(matches!(
            engine.read_auto_backup_file("manual_backup.db"),
            Err(NzbError::Config(_))
        ));
        assert!(matches!(
            engine.read_auto_backup_file("auto_state_20200101_000000.db"),
            Err(NzbError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound
        ));

        // 3. Symlinked backup files are rejected for both read and restore.
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.db");
            std::fs::write(&outside, b"not-a-backup").unwrap();
            let link_name = "auto_state_20220101_000000.db";
            std::os::unix::fs::symlink(&outside, bdir.join(link_name)).unwrap();
            assert!(matches!(
                engine.read_auto_backup_file(link_name),
                Err(NzbError::SecurityBoundary(_))
            ));
            assert!(matches!(
                engine.restore_auto_backup_db(link_name),
                Err(NzbError::SecurityBoundary(_))
            ));
        }

        // 4. Restoring a redacted config TOML is rejected with a clear Config error.
        let toml_err = engine.restore_auto_backup_db(&cfg_name).unwrap_err();
        assert!(
            matches!(toml_err, NzbError::Config(ref m) if m.contains("download-only")),
            "unexpected error for .toml restore: {toml_err:?}"
        );

        // 5. Active download or postproc worker blocks restore cleanly.
        engine
            .active_download_ids
            .lock()
            .insert("nzo_busy_dl".into());
        let dl_err = engine.restore_auto_backup_db(&db_name).unwrap_err();
        assert!(matches!(dl_err, NzbError::Config(ref m) if m == RESTORE_ACTIVE_JOBS_MSG));
        engine.active_download_ids.lock().remove("nzo_busy_dl");

        engine
            .active_postproc_ids
            .lock()
            .insert("nzo_busy_pp".into());
        let pp_err = engine.restore_auto_backup_db(&db_name).unwrap_err();
        assert!(matches!(pp_err, NzbError::Config(ref m) if m == RESTORE_ACTIVE_JOBS_MSG));
        engine.active_postproc_ids.lock().remove("nzo_busy_pp");

        // 6. Mutate DB after snapshot, restore .db snapshot, and verify pre-mutation state returns.
        engine
            .store
            .record_warning("WARNING", "Post-snapshot warning to discard")
            .unwrap();
        assert!(engine
            .list_warnings()
            .unwrap()
            .iter()
            .any(|w| w.text.contains("Post-snapshot warning to discard")));

        let restored = engine.restore_auto_backup_db(&db_name).unwrap();
        assert_eq!(restored.filename, db_name);
        assert!(!restored.restart_required);
        let warnings_after = engine.list_warnings().unwrap();
        assert!(warnings_after
            .iter()
            .any(|w| w.text.contains("Snapshot marker before mutation")));
        assert!(!warnings_after
            .iter()
            .any(|w| w.text.contains("Post-snapshot warning to discard")));
    }

    #[test]
    fn restore_gate_serializes_worker_admission_resets_retry_and_hides_paths() {
        use std::sync::mpsc;

        let tmp = TempDir::new().unwrap();
        let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
        let report = engine
            .run_auto_backup_now_at(Timestamp::from_second(1_775_600_000).unwrap())
            .unwrap();
        let db_name = report.state_db_backup.unwrap().filename;
        let bdir = PathBuf::from(&report.backup_dir);

        // 1. Holding restore_gate.write() blocks both download and postproc worker admission.
        let write_guard = engine.restore_gate.write();
        let (dl_tx, dl_rx) = mpsc::channel();
        let (pp_tx, pp_rx) = mpsc::channel();
        let eng_dl = Arc::clone(&engine);
        let dl_handle = std::thread::spawn(move || {
            let res = eng_dl.claim_next_downloadable_job().is_ok();
            let _ = dl_tx.send(res);
        });
        let eng_pp = Arc::clone(&engine);
        let pp_handle = std::thread::spawn(move || {
            let res = eng_pp.claim_next_postproc_job(false).is_ok();
            let _ = pp_tx.send(res);
        });
        assert!(dl_rx.recv_timeout(Duration::from_millis(60)).is_err());
        assert!(pp_rx.recv_timeout(Duration::from_millis(60)).is_err());
        drop(write_guard);
        assert!(dl_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(pp_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        dl_handle.join().unwrap();
        pp_handle.join().unwrap();

        // 2. Holding restore_gate.read() (worker mid-selection) blocks restore until claim finishes,
        //    and if the worker registers an active download before dropping read(), restore returns conflict.
        let read_guard = engine.restore_gate.read();
        let (res_tx, res_rx) = mpsc::channel();
        let eng_restore = Arc::clone(&engine);
        let db_name_bg = db_name.clone();
        let restore_handle = std::thread::spawn(move || {
            let _ = res_tx.send(eng_restore.restore_auto_backup_db(&db_name_bg));
        });
        assert!(res_rx.recv_timeout(Duration::from_millis(60)).is_err());
        engine
            .active_download_ids
            .lock()
            .insert("nzo_claimed_mid_window".into());
        drop(read_guard);
        let conflict = res_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap_err();
        assert!(matches!(conflict, NzbError::Config(ref m) if m == RESTORE_ACTIVE_JOBS_MSG));
        restore_handle.join().unwrap();
        engine
            .active_download_ids
            .lock()
            .remove("nzo_claimed_mid_window");

        // 3. Successful restore resets next_retry_at / consecutive_failures (P3-01 engine side).
        {
            let mut run_state = engine.auto_backup_lock.lock();
            run_state.consecutive_failures = 3;
            run_state.next_retry_at = Some(1_999_999_999);
        }
        engine.restore_auto_backup_db(&db_name).unwrap();
        assert_eq!(engine.auto_backup_lock.lock().consecutive_failures, 0);
        assert_eq!(engine.auto_backup_lock.lock().next_retry_at, None);

        // 4. Error messages from backup directory security checks never leak absolute server paths.
        #[cfg(unix)]
        {
            let tmp2 = TempDir::new().unwrap();
            let (engine2, _) = test_engine_with_secrets(&tmp2);
            let bdir2 = auto_backup_dir(&engine2.config_snapshot());
            let target = tmp2.path().join("sym_target");
            std::fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, &bdir2).unwrap();
            let err = engine2
                .read_auto_backup_file("auto_state_20260401_120000.db")
                .unwrap_err();
            let msg = err.to_string();
            assert!(
                !msg.contains(&bdir2.display().to_string()),
                "leaked path: {msg}"
            );
            assert!(
                !msg.contains(&tmp2.path().display().to_string()),
                "leaked temp root: {msg}"
            );
        }
        let _ = bdir;
    }
}
