mod reader;
mod status;
#[cfg(test)]
mod tests;

pub use reader::{dot_stuff_body, NntpStreamReader};
pub use status::StatusLine;

use thiserror::Error;

/// Maximum single NNTP status/body line size (64 KiB) to bound memory against malformed peers.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Maximum single NNTP article body size (64 MiB) to bound memory.
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Default socket read buffer size per plain-TCP NNTP connection (512 KiB) to minimize read syscalls.
pub const DEFAULT_READ_BUF_CAPACITY: usize = 512 * 1024;
/// Read buffer size per TLS NNTP connection (64 KiB), which already sits over a 256 KiB
/// `BufReader<TcpStream>` and decrypts 16 KiB TLS records.
pub const TLS_READ_BUF_CAPACITY: usize = 64 * 1024;
/// Default pre-allocated capacity for multiline article bodies (~780 KiB covers typical binary segments).
pub const DEFAULT_BODY_CAPACITY: usize = 780 * 1024;

#[derive(Debug, Error, Clone)]
pub enum NntpError {
    #[error("Article not found (430)")]
    ArticleNotFound,
    #[error("Corrupt article payload: {0}")]
    CorruptPayload(String),
    #[error("Authentication failed: {0}")]
    AuthFailed(String),
    #[error("Connection/IP limit reached: {0}")]
    ConnectionLimit(String),
    #[error("Authentication service temporarily unavailable: {0}")]
    TemporaryAuthUnavailable(String),
    #[error("{0}")]
    ProviderDeferred(String),
    #[error("Server quota or limit exceeded: {0}")]
    QuotaExceeded(String),
    #[error("Service temporarily unavailable: {0}")]
    ServiceUnavailable(String),
    #[error("TLS/Certificate error: {0}")]
    Tls(String),
    #[error("Proxy error: {0}")]
    Proxy(String),
    #[error("Connection timeout")]
    Timeout,
    #[error("Connection closed or truncated multiline response")]
    ConnectionClosed,
    #[error("Connection refused or unreachable: {0}")]
    ConnectFailed(String),
    #[error("NNTP protocol error: {0}")]
    Protocol(String),
}

impl NntpError {
    pub(crate) fn is_pipeline_refusal(&self) -> bool {
        let (Self::Protocol(msg) | Self::ServiceUnavailable(msg)) = self else {
            return false;
        };
        let Some((code, reason)) = msg.split_once(' ') else {
            return false;
        };
        let reason = reason.to_ascii_lowercase();
        matches!(code, "400" | "500" | "501" | "502" | "503")
            && reason.contains("pipelin")
            && [
                "not support",
                "unsupported",
                "not allowed",
                "not permitted",
                "disabled",
                "reject",
                "denied",
                "forbidden",
                "no pipelin",
                "too many pipelin",
            ]
            .iter()
            .any(|phrase| reason.contains(phrase))
    }

    /// Returns `true` if this error is a transient transport or server condition where
    /// dropping the current connection, reconnecting, and retrying unconfirmed in-flight
    /// articles is appropriate.
    pub fn is_transient_reconnectable(&self) -> bool {
        matches!(
            self,
            Self::ConnectionClosed | Self::Timeout | Self::ServiceUnavailable(_)
        )
    }

    /// Returns `true` if this error indicates a temporary provider-side concurrent IP or
    /// connection limit (e.g., `502 max number of simultaneous IP addresses reached: 2`).
    pub fn is_connection_limit(&self) -> bool {
        matches!(self, Self::ConnectionLimit(_))
    }

    /// Returns `true` if this error requires provider-level coordinated backoff and
    /// recoverable timed pause rather than per-segment retries or terminal failure
    /// (concurrent IP/connection limits and temporary authentication backend outages).
    pub fn is_temporary_provider_backoff(&self) -> bool {
        matches!(
            self,
            Self::ConnectionLimit(_)
                | Self::TemporaryAuthUnavailable(_)
                | Self::ProviderDeferred(_)
        )
    }

    /// Returns `true` if this error invalidates the current connection (it must be dropped
    /// rather than returned to the idle pool, and any remaining in-flight pipeline slots on
    /// that connection cannot be trusted).
    pub fn breaks_connection(&self) -> bool {
        matches!(
            self,
            Self::ConnectionClosed
                | Self::Timeout
                | Self::ServiceUnavailable(_)
                | Self::ConnectionLimit(_)
                | Self::TemporaryAuthUnavailable(_)
                | Self::ProviderDeferred(_)
                | Self::QuotaExceeded(_)
                | Self::AuthFailed(_)
                | Self::Tls(_)
                | Self::Proxy(_)
                | Self::ConnectFailed(_)
                | Self::Protocol(_)
        )
    }

    /// Returns `true` when this error represents a clean single-line `411` ("no such newsgroup")
    /// response to `GROUP`, leaving the NNTP command stream synchronized for subsequent
    /// Message-ID-based `STAT`/`BODY` commands.
    pub(crate) fn is_no_such_group(&self) -> bool {
        matches!(self, Self::Protocol(msg) if msg == "411" || msg.starts_with("411 "))
    }
}

pub(crate) fn map_io_error(err: std::io::Error) -> NntpError {
    if err.kind() == std::io::ErrorKind::TimedOut {
        NntpError::Timeout
    } else {
        NntpError::ConnectionClosed
    }
}

pub type NntpResult<T> = std::result::Result<T, NntpError>;
