use thiserror::Error;

#[derive(Debug, Error)]
pub enum NzbError {
    #[error("Duplicate ignored: identical release or group already completed")]
    DuplicateCandidate,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Parse error: {0}")]
    Parse(String),
    #[error("Integrity error: {0}")]
    Integrity(String),
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Database error: {0}")]
    Database(String),
    #[error("Archive error: {0}")]
    Archive(String),
    #[error("PAR2 error: {0}")]
    Par2(String),
    #[error("Config error: {0}")]
    Config(String),
    #[error("Security boundary violation: {0}")]
    SecurityBoundary(String),
    #[error("Cancelled")]
    Cancelled,
    #[error("Disk full: {0}")]
    DiskFull(String),
}

pub type Result<T> = std::result::Result<T, NzbError>;
