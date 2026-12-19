use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRetention {
    All,
    Archive,
    Keep(std::num::NonZeroU32),
    Days(std::num::NonZeroU32),
}

impl std::fmt::Display for HistoryRetention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::All => f.write_str("all"),
            Self::Archive => f.write_str("archive"),
            Self::Keep(n) => write!(f, "keep:{n}"),
            Self::Days(n) => write!(f, "days:{n}"),
        }
    }
}

impl HistoryRetention {
    pub fn parse(raw: &str) -> Option<Self> {
        let value = raw.trim().to_ascii_lowercase();
        match value.as_str() {
            "" | "all" => Some(Self::All),
            "archive" => Some(Self::Archive),
            _ => {
                let (unit, amount) = value.split_once(':')?;
                if !amount.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let n = amount.parse().ok()?;
                match unit {
                    "keep" => Some(Self::Keep(n)),
                    "days" => Some(Self::Days(n)),
                    _ => None,
                }
            }
        }
    }
}

pub(super) fn deserialize_history_retention<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<String, D::Error> {
    // Older releases accepted arbitrary strings. Never delete on an invalid legacy value.
    let raw = String::deserialize(d)?;
    Ok(HistoryRetention::parse(&raw)
        .unwrap_or(HistoryRetention::All)
        .to_string())
}

/// Default number of automatic backups retained per backup kind (config TOML and state DB).
pub const DEFAULT_AUTO_BACKUP_RETENTION: usize = 7;
/// Minimum valid retention count for automatic backups.
pub const MIN_AUTO_BACKUP_RETENTION: usize = 1;
/// Maximum valid retention count for automatic backups.
pub const MAX_AUTO_BACKUP_RETENTION: usize = 365;

/// Automatic scheduled backup interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoBackupInterval {
    #[default]
    Daily,
    Weekly,
}

impl AutoBackupInterval {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    pub const fn interval_secs(self) -> i64 {
        match self {
            Self::Daily => 86_400,
            Self::Weekly => 604_800,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "daily" => Some(Self::Daily),
            "weekly" => Some(Self::Weekly),
            _ => None,
        }
    }
}

/// Automatic scheduled backup and retention policy for redacted TOML config and SQLite state DB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoBackupConfig {
    pub enabled: bool,
    pub interval: AutoBackupInterval,
    pub retention_count: usize,
    pub include_config: bool,
    pub include_state_db: bool,
}

impl Default for AutoBackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: AutoBackupInterval::Daily,
            retention_count: DEFAULT_AUTO_BACKUP_RETENTION,
            include_config: true,
            include_state_db: true,
        }
    }
}

impl AutoBackupConfig {
    /// Retention count clamped to the valid range `1..=365`.
    pub fn effective_retention_count(&self) -> usize {
        self.retention_count
            .clamp(MIN_AUTO_BACKUP_RETENTION, MAX_AUTO_BACKUP_RETENTION)
    }
}
