use super::*;
use nzbrush_core::config::AutoBackupInterval;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const AUTO_CONFIG_PREFIX: &str = "auto_config_";
const AUTO_CONFIG_EXT: &str = ".toml";
const AUTO_STATE_PREFIX: &str = "auto_state_";
const AUTO_STATE_EXT: &str = ".db";
const MAX_SAME_SECOND_SUFFIX: u32 = 999;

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
                return Err(NzbError::SecurityBoundary(format!(
                    "Auto-backup directory cannot be a symlink: {}",
                    dir.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(NzbError::Storage(format!(
                    "Auto-backup path exists and is not a directory: {}",
                    dir.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
                        |e| {
                            NzbError::SecurityBoundary(format!(
                                "Auto-backup directory {} has permissive mode {:04o} and could not be tightened to 0700: {e}",
                                dir.display(),
                                mode
                            ))
                        },
                    )?;
                    let verified_mode =
                        std::fs::symlink_metadata(dir)?.permissions().mode() & 0o777;
                    if (verified_mode & 0o077) != 0 {
                        return Err(NzbError::SecurityBoundary(format!(
                            "Auto-backup directory {} retains permissive mode {:04o} after chmod 0700",
                            dir.display(),
                            verified_mode
                        )));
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
        let next_due_at = if !active {
            None
        } else if let Some(last) = last_run_at {
            Some(last.saturating_add(cfg.auto_backup.interval.interval_secs()))
        } else {
            Some(Timestamp::now().as_second())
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
        let _guard = self.auto_backup_lock.lock();
        let cfg = self.config_snapshot();
        if !cfg.auto_backup.include_config && !cfg.auto_backup.include_state_db {
            return Err(NzbError::Config(
                "At least one automatic backup target (config TOML or state DB) must be enabled"
                    .into(),
            ));
        }
        self.execute_auto_backup_locked(&cfg, now, false)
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
        {
            let cfg = self.config_snapshot();
            if !cfg.auto_backup.enabled
                || (!cfg.auto_backup.include_config && !cfg.auto_backup.include_state_db)
            {
                return Ok(None);
            }
        }

        let _guard = self.auto_backup_lock.lock();
        let cfg = self.config_snapshot();
        if !cfg.auto_backup.enabled
            || (!cfg.auto_backup.include_config && !cfg.auto_backup.include_state_db)
        {
            return Ok(None);
        }

        let interval_secs = cfg.auto_backup.interval.interval_secs();
        if let Some(last_run) = self.store.get_auto_backup_last_run()? {
            if now.as_second().saturating_sub(last_run) < interval_secs {
                return Ok(None);
            }
        }

        self.execute_auto_backup_locked(&cfg, now, true).map(Some)
    }

    fn execute_auto_backup_locked(
        &self,
        cfg: &Config,
        now: Timestamp,
        is_scheduled: bool,
    ) -> Result<AutoBackupRunReport> {
        let backup_dir = auto_backup_dir(cfg);
        if let Err(e) = ensure_backup_dir(&backup_dir) {
            if is_scheduled {
                let _ = self.record_warning(
                    "WARNING",
                    &format!("Scheduled automatic backup failed: {e}"),
                );
            }
            return Err(e);
        }

        let stamp = format_utc_stamp(now);
        let retention = cfg.auto_backup.effective_retention_count();
        let mut config_backup = None;
        let mut state_db_backup = None;
        let mut pruned_config_files = Vec::new();
        let mut pruned_state_db_files = Vec::new();
        let mut errors = Vec::new();

        if cfg.auto_backup.include_config {
            match pick_unique_backup_path(&backup_dir, AutoBackupKind::Config, &stamp) {
                Ok((filename, dest_path)) => {
                    let redacted = cfg.redacted_for_backup();
                    match redacted.save_toml(&dest_path) {
                        Ok(()) => {
                            let info =
                                file_info_for_created(AutoBackupKind::Config, filename, &dest_path);
                            // Rotate config backups ONLY AFTER the new config backup succeeded.
                            pruned_config_files =
                                rotate_auto_backups(&backup_dir, AutoBackupKind::Config, retention);
                            config_backup = Some(info);
                        }
                        Err(e) => errors.push(format!("Config backup failed: {e}")),
                    }
                }
                Err(e) => errors.push(format!("Config backup path failed: {e}")),
            }
        }

        if cfg.auto_backup.include_state_db {
            match pick_unique_backup_path(&backup_dir, AutoBackupKind::StateDb, &stamp) {
                Ok((filename, dest_path)) => {
                    let secrets = collect_config_secrets(cfg);
                    let db_res = self
                        .download_quota
                        .flush(&self.store)
                        .and_then(|()| self.store.backup_to_with_secrets(&dest_path, &secrets));
                    match db_res {
                        Ok(()) => {
                            let info = file_info_for_created(
                                AutoBackupKind::StateDb,
                                filename,
                                &dest_path,
                            );
                            // Rotate state DB backups ONLY AFTER the new state DB backup succeeded.
                            pruned_state_db_files = rotate_auto_backups(
                                &backup_dir,
                                AutoBackupKind::StateDb,
                                retention,
                            );
                            state_db_backup = Some(info);
                        }
                        Err(e) => errors.push(format!("State DB backup failed: {e}")),
                    }
                }
                Err(e) => errors.push(format!("State DB backup path failed: {e}")),
            }
        }

        let succeeded_count =
            usize::from(config_backup.is_some()) + usize::from(state_db_backup.is_some());
        if !errors.is_empty() || succeeded_count == 0 {
            let msg = if errors.is_empty() {
                "No automatic backup targets were enabled".to_string()
            } else {
                errors.join("; ")
            };
            if is_scheduled {
                let _ = self.record_warning(
                    "WARNING",
                    &format!("Scheduled automatic backup failed: {msg}"),
                );
            }
            return Err(NzbError::Storage(msg));
        }

        self.store.set_auto_backup_last_run(now.as_second())?;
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
}
