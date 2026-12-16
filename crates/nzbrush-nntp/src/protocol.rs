use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum single NNTP status/body line size (64 KiB) to bound memory against malformed peers.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Maximum single NNTP article body size (64 MiB) to bound memory.
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Default socket read buffer size per plain-TCP NNTP connection (512 KiB) to minimize read syscalls.
pub const DEFAULT_READ_BUF_CAPACITY: usize = 512 * 1024;
/// Read buffer size per TLS NNTP connection (64 KiB), which already sits over a 256 KiB
/// `BufReader<TcpStream>` and decrypts 16 KiB TLS records.
pub const TLS_READ_BUF_CAPACITY: usize = 64 * 1024;
/// Minimum consumed offset and remaining-space watermark (64 KiB) before `fill_more` memmoves unread bytes.
const READ_BUF_COMPACT_THRESHOLD: usize = 64 * 1024;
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

#[derive(Debug, Clone)]
pub struct StatusLine {
    pub code: u16,
    pub message: String,
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let h = haystack.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || w.len() > h.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !h[abs - 1].is_ascii_alphanumeric();
        let end = abs + w.len();
        let right_ok = end == h.len() || !h[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn has_connection_limit_global_exclusion(lower: &str) -> bool {
    lower.contains("suspend")
        || lower.contains("banned")
        || lower.contains("disabled")
        || lower.contains("terminated")
        || lower.contains("expired")
        || lower.contains("failed login")
        || lower.contains("login attempt")
        || lower.contains("invalid password")
        || lower.contains("wrong password")
        || lower.contains("bad password")
        || lower.contains("password incorrect")
        || lower.contains("password failed")
        || lower.contains("password rejected")
        || lower.contains("password required")
        || lower.contains("credential")
        || lower.contains("quota")
        || lower.contains("bandwidth")
        || lower.contains("download limit")
        || lower.contains("transfer limit")
        || lower.contains("data limit")
        || lower.contains("traffic limit")
        || lower.contains("byte limit")
        || lower.contains("daily limit")
        || lower.contains("monthly limit")
}

fn clause_has_connection_limit(clause: &str) -> bool {
    if clause.contains("idle")
        || clause.contains("quota")
        || clause.contains("bandwidth")
        || clause.contains("download")
        || clause.contains("transfer")
        || clause.contains("traffic")
        || clause.contains("byte")
    {
        return false;
    }
    let explicit_phrase = clause.contains("too many connection")
        || clause.contains("too many conn")
        || clause.contains("connection limit")
        || clause.contains("connections limit")
        || clause.contains("max connection")
        || clause.contains("max connections")
        || clause.contains("maximum connection")
        || clause.contains("maximum connections")
        || clause.contains("simultaneous connection")
        || clause.contains("concurrent connection")
        || clause.contains("simultaneous ip")
        || clause.contains("concurrent ip")
        || clause.contains("multiple ip")
        || clause.contains("too many ip")
        || clause.contains("ip limit")
        || clause.contains("max ip")
        || clause.contains("maximum ip")
        || clause.contains("too many users")
        || clause.contains("too many sessions")
        || clause.contains("concurrent session")
        || clause.contains("simultaneous session")
        || clause.contains("session limit");
    if explicit_phrase {
        return true;
    }
    let mentions_conn_or_ip = clause.contains("connection")
        || clause.contains("ip address")
        || clause.contains("ip addresses")
        || clause.contains("ip's")
        || contains_ascii_word(clause, "ips")
        || clause.contains("from this ip")
        || clause.contains("from your ip")
        || clause.contains("per ip")
        || clause.contains("session")
        || clause.contains("users logged in");
    let mentions_cap = clause.contains("too many")
        || clause.contains("max number")
        || clause.contains("maximum")
        || clause.contains("limit reached")
        || clause.contains("limit exceeded")
        || clause.contains("simultaneous")
        || clause.contains("concurrent");
    mentions_conn_or_ip && mentions_cap
}

fn has_connection_limit_keyword(lower: &str) -> bool {
    if has_connection_limit_global_exclusion(lower) {
        return false;
    }
    lower
        .split([';', '(', ')'])
        .any(clause_has_connection_limit)
}

fn has_quota_keyword(lower: &str) -> bool {
    if lower.contains("idle") {
        return false;
    }
    let has_volume_noun = lower.contains("quota")
        || lower.contains("bandwidth")
        || lower.contains("transfer")
        || lower.contains("allotment")
        || lower.contains("allowance")
        || lower.contains("download")
        || lower.contains("traffic")
        || lower.contains("byte")
        || lower.contains("data ")
        || lower.contains("daily ")
        || lower.contains("monthly ");
    if !has_volume_noun {
        return false;
    }
    lower.contains("quota")
        || lower.contains("bandwidth")
        || lower.contains("limit")
        || lower.contains("exceed")
        || lower.contains("exhaust")
        || lower.contains("deplet")
        || lower.contains("reach")
        || lower.contains("cap")
}

fn is_temporary_auth_unavailable(lower: &str) -> bool {
    // Reject any line expressing credential failure, rejection, or account lockout so
    // bad passwords like "481 Authentication failed, please try again" NEVER trigger retries.
    let permanent_reject = lower.contains("fail")
        || lower.contains("incorrect")
        || lower.contains("invalid")
        || lower.contains("wrong")
        || lower.contains("locked")
        || lower.contains("lockout")
        || lower.contains("unknown user")
        || lower.contains("no such user")
        || lower.contains("bad user")
        || lower.contains("bad password")
        || lower.contains("not authorized")
        || lower.contains("unauthorized")
        || lower.contains("suspend")
        || lower.contains("banned")
        || lower.contains("disabled")
        || lower.contains("terminated")
        || lower.contains("expired")
        || lower.contains("denied")
        || lower.contains("rejected");
    if permanent_reject {
        return false;
    }
    // Require an explicit backend/service unavailability phrase (never bare "try again" / "retry").
    lower.contains("temporarily unavailable")
        || lower.contains("temp unavailable")
        || lower.contains("server unavailable")
        || lower.contains("service unavailable")
        || lower.contains("backend unavailable")
        || lower.contains("system unavailable")
        || lower.contains("temporarily down")
        || lower.contains("temporarily overloaded")
}

fn has_auth_keyword(lower: &str) -> bool {
    lower.contains("auth")
        || lower.contains("login")
        || lower.contains("password")
        || lower.contains("user")
        || lower.contains("access")
        || lower.contains("denied")
        || lower.contains("permission")
        || lower.contains("credential")
        || lower.contains("rejected")
        || lower.contains("account")
        || lower.contains("invalid")
}

impl StatusLine {
    #[inline]
    pub(crate) fn trim_crlf(line: &[u8]) -> &[u8] {
        let mut end = line.len();
        while end > 0 && matches!(line[end - 1], b'\r' | b'\n') {
            end -= 1;
        }
        &line[..end]
    }

    #[inline]
    pub(crate) fn parse_code(trimmed: &[u8]) -> NntpResult<u16> {
        if trimmed.len() < 3 {
            return Err(NntpError::Protocol(format!(
                "Status line too short: '{}'",
                String::from_utf8_lossy(trimmed)
            )));
        }
        if !trimmed[..3].iter().all(u8::is_ascii_digit)
            || (trimmed.len() > 3 && !matches!(trimmed[3], b' ' | b'\t'))
        {
            return Err(NntpError::Protocol(format!(
                "Invalid NNTP status code: '{}'",
                String::from_utf8_lossy(trimmed)
            )));
        }
        Ok(u16::from(trimmed[0] - b'0') * 100
            + u16::from(trimmed[1] - b'0') * 10
            + u16::from(trimmed[2] - b'0'))
    }

    pub fn parse(line: &[u8]) -> NntpResult<Self> {
        let trimmed = Self::trim_crlf(line);
        let code = Self::parse_code(trimmed)?;
        let message = String::from_utf8_lossy(&trimmed[3..]).trim().to_string();
        Ok(Self { code, message })
    }

    /// Classify a non-success NNTP status line returned during general commands (greeting,
    /// `BODY`, `GROUP`, `STAT`, etc.).
    pub fn classify_error(&self) -> NntpError {
        let lower = self.message.to_ascii_lowercase();
        match self.code {
            430 => NntpError::ArticleNotFound,
            480..=482 => {
                if has_connection_limit_keyword(&lower) {
                    NntpError::ConnectionLimit(format!("{} {}", self.code, self.message))
                } else if is_temporary_auth_unavailable(&lower) {
                    NntpError::TemporaryAuthUnavailable(format!("{} {}", self.code, self.message))
                } else {
                    NntpError::AuthFailed(format!("{} {}", self.code, self.message))
                }
            }
            503 => NntpError::ServiceUnavailable(format!("{} {}", self.code, self.message)),
            502 => {
                if has_connection_limit_keyword(&lower) {
                    NntpError::ConnectionLimit(format!("{} {}", self.code, self.message))
                } else if has_quota_keyword(&lower) {
                    NntpError::QuotaExceeded(format!("{} {}", self.code, self.message))
                } else if has_auth_keyword(&lower) && is_temporary_auth_unavailable(&lower) {
                    NntpError::TemporaryAuthUnavailable(format!("{} {}", self.code, self.message))
                } else if has_auth_keyword(&lower) {
                    NntpError::AuthFailed(format!("{} {}", self.code, self.message))
                } else {
                    NntpError::ServiceUnavailable(format!("{} {}", self.code, self.message))
                }
            }
            400 => {
                if has_connection_limit_keyword(&lower) {
                    NntpError::ConnectionLimit(format!("{} {}", self.code, self.message))
                } else if lower.contains("idle") {
                    NntpError::ConnectionClosed
                } else if has_quota_keyword(&lower) {
                    NntpError::QuotaExceeded(format!("{} {}", self.code, self.message))
                } else {
                    NntpError::ConnectionClosed
                }
            }
            _ => NntpError::Protocol(format!("{} {}", self.code, self.message)),
        }
    }

    /// Classify a non-success NNTP status line returned specifically during `AUTHINFO`
    /// authentication, preserving temporary concurrent IP/connection limits, temporary
    /// auth backend unavailability, and quota errors separately from ordinary credential failures.
    pub fn classify_auth_error(&self) -> NntpError {
        if self.code == 502 {
            let lower = self.message.to_ascii_lowercase();
            if has_connection_limit_keyword(&lower) {
                NntpError::ConnectionLimit(format!("{} {}", self.code, self.message))
            } else if has_quota_keyword(&lower) {
                NntpError::QuotaExceeded(format!("{} {}", self.code, self.message))
            } else if is_temporary_auth_unavailable(&lower) {
                NntpError::TemporaryAuthUnavailable(format!("{} {}", self.code, self.message))
            } else {
                NntpError::AuthFailed(format!("{} {}", self.code, self.message))
            }
        } else {
            self.classify_error()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyScanState {
    /// At byte 0 of the body or immediately after `\n`.
    LineStart,
    /// Just consumed a leading `.` at `LineStart`.
    AfterDot,
    /// Just consumed `.\r` at `LineStart`.
    AfterDotCr,
    /// Inside a line (preceding byte was NOT `\n`).
    InLine,
}

/// High-throughput buffered NNTP line & RFC 3977 multiline reader resilient to arbitrary TCP chunking.
/// Uses a reusable 256 KiB read buffer and bulk-copy dot-unstuffing across chunk boundaries.
pub struct NntpStreamReader {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    bytes_consumed: u64,
}

impl Default for NntpStreamReader {
    fn default() -> Self {
        Self::new()
    }
}

impl NntpStreamReader {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_READ_BUF_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity.max(64)],
            pos: 0,
            filled: 0,
            bytes_consumed: 0,
        }
    }

    pub(crate) fn bytes_received(&self) -> u64 {
        self.bytes_consumed
            .saturating_add((self.filled - self.pos) as u64)
    }

    /// Total wire bytes consumed from the underlying reader so far.
    #[inline]
    pub fn bytes_consumed(&self) -> u64 {
        self.bytes_consumed
    }

    #[cfg(test)]
    pub(crate) fn buffer_capacity(&self) -> usize {
        self.buf.len()
    }

    #[cfg(test)]
    pub(crate) fn buffer_pos(&self) -> usize {
        self.pos
    }

    #[inline]
    fn consume(&mut self, amt: usize) {
        debug_assert!(self.pos + amt <= self.filled);
        self.pos += amt;
        self.bytes_consumed = self.bytes_consumed.saturating_add(amt as u64);
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        }
    }

    async fn fill_more<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> NntpResult<usize> {
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos > 0
            && (self.filled == self.buf.len()
                || (self.pos >= READ_BUF_COMPACT_THRESHOLD
                    && self.buf.len() - self.filled < READ_BUF_COMPACT_THRESHOLD))
        {
            self.buf.copy_within(self.pos..self.filled, 0);
            self.filled -= self.pos;
            self.pos = 0;
        } else if self.pos == 0 && self.filled == self.buf.len() {
            let max_grow = MAX_LINE_BYTES + 2;
            if self.buf.len() < max_grow {
                let new_len = (self.buf.len() * 2).min(max_grow);
                self.buf.resize(new_len, 0);
            } else {
                return Err(NntpError::Protocol(format!(
                    "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                )));
            }
        }

        let n = reader
            .read(&mut self.buf[self.filled..])
            .await
            .map_err(map_io_error)?;
        if n == 0 {
            return Err(NntpError::ConnectionClosed);
        }
        self.filled += n;
        Ok(n)
    }

    /// Read a single CRLF-terminated (or bare-LF fallback) line without trailing line ending.
    pub async fn read_line<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> NntpResult<Vec<u8>> {
        let mut searched = 0usize;
        loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(rel_lf) = memchr::memchr(b'\n', &avail[searched..]) {
                let lf_pos = searched + rel_lf;
                let line_end = if lf_pos > 0 && avail[lf_pos - 1] == b'\r' {
                    lf_pos - 1
                } else {
                    lf_pos
                };
                if line_end > MAX_LINE_BYTES {
                    return Err(NntpError::Protocol(format!(
                        "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                    )));
                }
                let line = avail[..line_end].to_vec();
                self.consume(lf_pos + 1);
                return Ok(line);
            }
            searched = avail.len();
            if searched > MAX_LINE_BYTES {
                return Err(NntpError::Protocol(format!(
                    "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                )));
            }
            self.fill_more(reader).await?;
        }
    }

    async fn with_next_status_line<R, T, F>(
        &mut self,
        reader: &mut R,
        map_status: F,
    ) -> NntpResult<T>
    where
        R: AsyncRead + Unpin,
        F: FnOnce(u16, &[u8]) -> T,
    {
        let mut searched = 0usize;
        loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(rel_lf) = memchr::memchr(b'\n', &avail[searched..]) {
                let lf_pos = searched + rel_lf;
                let line_end = if lf_pos > 0 && avail[lf_pos - 1] == b'\r' {
                    lf_pos - 1
                } else {
                    lf_pos
                };
                if line_end > MAX_LINE_BYTES {
                    return Err(NntpError::Protocol(format!(
                        "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                    )));
                }
                let trimmed = StatusLine::trim_crlf(&avail[..line_end]);
                let code = StatusLine::parse_code(trimmed)?;
                let out = map_status(code, &trimmed[3..]);
                self.consume(lf_pos + 1);
                return Ok(out);
            }
            searched = avail.len();
            if searched > MAX_LINE_BYTES {
                return Err(NntpError::Protocol(format!(
                    "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                )));
            }
            self.fill_more(reader).await?;
        }
    }

    /// Read a single NNTP status line (`NNN message\r\n`) without intermediate byte-vec allocation.
    pub async fn read_status<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<StatusLine> {
        self.with_next_status_line(reader, |code, rest| StatusLine {
            code,
            message: String::from_utf8_lossy(rest).trim().to_string(),
        })
        .await
    }

    /// Read a single NNTP status line and return only its 3-digit status code with zero heap
    /// allocation on valid status lines.
    pub async fn read_status_code<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<u16> {
        self.with_next_status_line(reader, |code, _rest| code).await
    }

    /// Zero-allocation fast path for expected status codes (e.g. `222`/`430`), allocating
    /// [`StatusLine::message`] only when the server returns an unexpected status code so error
    /// keyword classification remains intact.
    pub(crate) async fn read_fast_status<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        fast_codes: &[u16],
    ) -> NntpResult<Result<u16, StatusLine>> {
        self.with_next_status_line(reader, |code, rest| {
            if fast_codes.contains(&code) {
                Ok(code)
            } else {
                Err(StatusLine {
                    code,
                    message: String::from_utf8_lossy(rest).trim().to_string(),
                })
            }
        })
        .await
    }

    /// Non-consumingly peek the upcoming RFC 3977 multiline body's `=ybegin` (and optional
    /// `=ypart`) header lines — skipping bounded leading preamble lines (blank lines or comments)
    /// just like `YencStreamDecoder` — to determine the exact decoded payload byte length before
    /// allocating a payload buffer or reserving a [`nzbrush_core::storage::DecodeMemoryPermit`].
    ///
    /// Protocol-safe on pipelined NNTP sockets: never modifies `bytes_consumed` or consumes any
    /// unread body bytes, always stops immediately at the RFC 3977 `.\r\n` / `.\n` terminator,
    /// and never reads into a subsequent pipelined response.
    pub async fn peek_yenc_payload_len_hint<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<Option<usize>> {
        const MAX_PREAMBLE_LINES: usize = 32;
        const MAX_PREAMBLE_BYTES: usize = 8 * 1024;
        const MAX_YPART_SCAN_BYTES: usize = 1024;

        if self.pos == self.filled {
            self.fill_more(reader).await?;
        }

        let mut scan_rel = 0usize;
        let mut lines_scanned = 0usize;
        let (ybegin_size, has_part, after_ybegin_rel) = loop {
            let lf_rel = loop {
                let avail = &self.buf[self.pos..self.filled];
                if let Some(rel) = memchr::memchr(b'\n', &avail[scan_rel..]) {
                    break scan_rel + rel;
                }
                if avail.len() >= MAX_PREAMBLE_BYTES {
                    return Ok(None);
                }
                self.fill_more(reader).await?;
            };

            let Some(line) =
                trim_cr_and_unstuff_body_line(&self.buf[self.pos + scan_rel..self.pos + lf_rel])
            else {
                return Ok(None);
            };
            scan_rel = lf_rel + 1;
            lines_scanned += 1;

            if let Some(ybegin_rest) = line.strip_prefix(b"=ybegin ") {
                let kv_part = split_ybegin_kv_before_name(ybegin_rest);
                let mut ybegin_size: Option<u64> = None;
                let mut has_part = false;
                for tok in kv_part.split(|&b| b == b' ' || b == b'\t') {
                    if tok.is_empty() {
                        continue;
                    }
                    if let Some(v) = tok.strip_prefix(b"size=") {
                        ybegin_size = parse_ascii_u64_hint(v);
                    } else if tok.starts_with(b"part=") {
                        has_part = true;
                    }
                }
                break (ybegin_size, has_part, scan_rel);
            }

            if lines_scanned >= MAX_PREAMBLE_LINES || scan_rel >= MAX_PREAMBLE_BYTES {
                return Ok(None);
            }
        };

        if !has_part {
            return Ok(ybegin_size.map(|sz| sz.min(MAX_BODY_BYTES as u64) as usize));
        }

        let lf2_rel = loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(rel) = memchr::memchr(b'\n', &avail[after_ybegin_rel..]) {
                break after_ybegin_rel + rel;
            }
            if avail.len() >= after_ybegin_rel.saturating_add(MAX_YPART_SCAN_BYTES) {
                return Ok(ybegin_size
                    .filter(|&sz| sz > 0)
                    .map(|sz| sz.min(MAX_BODY_BYTES as u64) as usize));
            }
            self.fill_more(reader).await?;
        };

        if let Some(line2) = trim_cr_and_unstuff_body_line(
            &self.buf[self.pos + after_ybegin_rel..self.pos + lf2_rel],
        ) {
            if let Some(ypart_rest) = line2.strip_prefix(b"=ypart ") {
                let mut begin: Option<u64> = None;
                let mut end: Option<u64> = None;
                for tok in ypart_rest.split(|&b| b == b' ' || b == b'\t') {
                    if let Some(v) = tok.strip_prefix(b"begin=") {
                        begin = parse_ascii_u64_hint(v);
                    } else if let Some(v) = tok.strip_prefix(b"end=") {
                        end = parse_ascii_u64_hint(v);
                    }
                }
                if let (Some(b), Some(e)) = (begin, end) {
                    if b >= 1 && e >= b {
                        let part_len =
                            (e - b).saturating_add(1).min(MAX_BODY_BYTES as u64) as usize;
                        return Ok(Some(part_len));
                    }
                }
            }
        }

        Ok(ybegin_size
            .filter(|&sz| sz > 0)
            .map(|sz| sz.min(MAX_BODY_BYTES as u64) as usize))
    }

    /// Read an RFC 3977 dot-stuffed multiline response body until the terminating `.\r\n` (or `.\n` fallback).
    /// Returns the complete unstuffed body (with original line endings preserved).
    /// If EOF occurs before the terminator, returns `Err(NntpError::ConnectionClosed)` and discards partial data.
    pub async fn read_multiline_body<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<Vec<u8>> {
        self.read_multiline_body_with_hint(reader, 0).await
    }

    /// Same as `read_multiline_body`, pre-sizing the output buffer using `expected_bytes` when non-zero.
    pub async fn read_multiline_body_with_hint<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        expected_bytes: usize,
    ) -> NntpResult<Vec<u8>> {
        let initial_cap = if expected_bytes > 0 {
            expected_bytes
                .saturating_add(expected_bytes / 16)
                .saturating_add(4096)
                .min(MAX_BODY_BYTES)
        } else {
            DEFAULT_BODY_CAPACITY
        };
        let mut out = nzbrush_core::storage::acquire_article_buf(initial_cap);
        self.read_multiline_body_into(reader, |chunk| out.extend_from_slice(chunk))
            .await?;
        Ok(out)
    }

    /// Read an RFC 3977 dot-stuffed multiline response and incrementally yEnc-decode directly
    /// from the socket read buffer without allocating or copying an intermediate body buffer.
    /// Returns `(unstuffed_body_bytes, yenc_decode_result)`. Always drains to the `.\r\n`
    /// terminator so the NNTP connection remains synchronized even on yEnc integrity errors.
    pub async fn read_multiline_yenc_with_hint<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        expected_bytes: usize,
    ) -> NntpResult<(
        usize,
        nzbrush_core::error::Result<nzbrush_core::yenc::YencFrame>,
    )> {
        let mut dec = nzbrush_core::yenc::YencStreamDecoder::new(expected_bytes);
        let unstuffed_len = self
            .read_multiline_body_into(reader, |chunk| dec.feed(chunk))
            .await?;
        Ok((unstuffed_len, dec.finish()))
    }

    async fn read_multiline_body_into<R, F>(
        &mut self,
        reader: &mut R,
        mut on_chunk: F,
    ) -> NntpResult<usize>
    where
        R: AsyncRead + Unpin,
        F: FnMut(&[u8]),
    {
        let mut total_len = 0usize;
        let mut state = BodyScanState::LineStart;

        loop {
            if self.pos == self.filled {
                self.fill_more(reader).await?;
            }

            let avail = &self.buf[self.pos..self.filled];
            debug_assert!(!avail.is_empty());

            match state {
                BodyScanState::LineStart => {
                    if avail[0] == b'.' {
                        self.consume(1);
                        state = BodyScanState::AfterDot;
                    } else {
                        state = BodyScanState::InLine;
                    }
                }
                BodyScanState::AfterDot => match avail[0] {
                    b'\r' => {
                        self.consume(1);
                        state = BodyScanState::AfterDotCr;
                    }
                    b'\n' => {
                        // Bare-LF terminator (`.\n`)
                        self.consume(1);
                        return Ok(total_len);
                    }
                    b'.' => {
                        // RFC 3977 §3.1.1: leading `..` is unstuffed to single `.`
                        if total_len + 1 > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(b".");
                        total_len += 1;
                        self.consume(1);
                        state = BodyScanState::InLine;
                    }
                    _ => {
                        // Single dot followed by non-CRLF/non-dot (tolerant handling)
                        if total_len + 1 > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(b".");
                        total_len += 1;
                        state = BodyScanState::InLine;
                    }
                },
                BodyScanState::AfterDotCr => {
                    if avail[0] == b'\n' {
                        // Standard RFC 3977 terminator (`.\r\n`)
                        self.consume(1);
                        return Ok(total_len);
                    } else {
                        if total_len + 2 > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(b".\r");
                        total_len += 2;
                        state = BodyScanState::InLine;
                    }
                }
                BodyScanState::InLine => {
                    // Scan directly for `\n.` (SIMD-accelerated on aarch64) to avoid restarting on
                    // every interior `.` byte in binary yEnc payloads.
                    // Because `state == InLine`, the byte before `avail[0]` was not `\n`.
                    if let Some(dot_idx) = find_lf_dot(avail) {
                        if total_len + dot_idx > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        on_chunk(&avail[..dot_idx]);
                        total_len += dot_idx;
                        self.consume(dot_idx + 1);
                        state = BodyScanState::AfterDot;
                    } else {
                        let len = avail.len();
                        if total_len + len > MAX_BODY_BYTES {
                            return Err(NntpError::Protocol(format!(
                                "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                            )));
                        }
                        let ends_with_lf = avail[len - 1] == b'\n';
                        on_chunk(avail);
                        total_len += len;
                        self.consume(len);
                        if ends_with_lf {
                            state = BodyScanState::LineStart;
                        }
                    }
                }
            }
        }
    }
}

#[inline]
fn trim_cr_and_unstuff_body_line(raw_no_lf: &[u8]) -> Option<&[u8]> {
    let trimmed = raw_no_lf.strip_suffix(b"\r").unwrap_or(raw_no_lf);
    if trimmed == b"." {
        return None;
    }
    if trimmed.starts_with(b"..") {
        Some(&trimmed[1..])
    } else {
        Some(trimmed)
    }
}

#[inline]
fn split_ybegin_kv_before_name(rest: &[u8]) -> &[u8] {
    if rest.starts_with(b"name=") {
        return &[];
    }
    if rest.len() >= 6 {
        for i in 0..=rest.len() - 6 {
            if (rest[i] == b' ' || rest[i] == b'\t') && &rest[i + 1..i + 6] == b"name=" {
                return &rest[..i];
            }
        }
    }
    rest
}

#[inline]
fn parse_ascii_u64_hint(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

/// Apply RFC 3977 dot-stuffing and terminating `.\r\n` to raw article bytes (used by mock servers & tests).
pub fn dot_stuff_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    for line in raw.split(|&b| b == b'\n') {
        let clean = line.strip_suffix(b"\r").unwrap_or(line);
        if clean.starts_with(b".") {
            out.push(b'.');
        }
        out.extend_from_slice(clean);
        out.extend_from_slice(b"\r\n");
    }
    // Remove extra blank line if input ended with \r\n or \n
    if raw.ends_with(b"\n") && out.ends_with(b"\r\n\r\n") {
        out.truncate(out.len() - 2);
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Find the earliest `dot_idx >= 1` such that `avail[dot_idx - 1] == b'\n'` and
/// `avail[dot_idx] == b'.'`.
#[inline]
fn find_lf_dot(avail: &[u8]) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if nzbrush_core::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch.
        return unsafe { find_lf_dot_neon(avail) };
    }
    // memmem dispatches to the platform vector backend (including SSE2/AVX2).
    static NEEDLE: std::sync::OnceLock<memchr::memmem::Finder<'static>> =
        std::sync::OnceLock::new();
    NEEDLE
        .get_or_init(|| memchr::memmem::Finder::new(b"\n."))
        .find(avail)
        .map(|i| i + 1)
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn find_lf_dot_neon(avail: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;

    let len = avail.len();
    if len < 2 {
        return None;
    }

    let ptr = avail.as_ptr();
    let v_lf = vdupq_n_u8(b'\n');
    let v_dot = vdupq_n_u8(b'.');

    // SAFETY: len >= 2 so ptr[0] is valid; all SIMD loads below stay within `len`.
    unsafe {
        // Keep `last_cur` so `last_cur[15] == avail[i - 1]` across vector iterations.
        let mut last_cur = vdupq_n_u8(*ptr);
        let mut i = 1usize;

        // 32-byte (2x NEON) unrolled scan.
        while i + 32 <= len {
            let cur0 = vld1q_u8(ptr.add(i));
            let prev0 = vextq_u8::<15>(last_cur, cur0);
            let cur1 = vld1q_u8(ptr.add(i + 16));
            let prev1 = vextq_u8::<15>(cur0, cur1);

            let hit0 = vandq_u8(vceqq_u8(cur0, v_dot), vceqq_u8(prev0, v_lf));
            let hit1 = vandq_u8(vceqq_u8(cur1, v_dot), vceqq_u8(prev1, v_lf));

            if vmaxvq_u8(vorrq_u8(hit0, hit1)) != 0 {
                let mask0: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit0), 4)),
                    0,
                );
                if mask0 != 0 {
                    return Some(i + (mask0.trailing_zeros() / 4) as usize);
                }
                let mask1: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit1), 4)),
                    0,
                );
                return Some(i + 16 + (mask1.trailing_zeros() / 4) as usize);
            }

            last_cur = cur1;
            i += 32;
        }

        // 16-byte NEON tail.
        if i + 16 <= len {
            let cur0 = vld1q_u8(ptr.add(i));
            let prev0 = vextq_u8::<15>(last_cur, cur0);
            let hit0 = vandq_u8(vceqq_u8(cur0, v_dot), vceqq_u8(prev0, v_lf));
            if vmaxvq_u8(hit0) != 0 {
                let mask0: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit0), 4)),
                    0,
                );
                return Some(i + (mask0.trailing_zeros() / 4) as usize);
            }
            i += 16;
        }

        // Scalar tail.
        while i < len {
            if *ptr.add(i) == b'.' && *ptr.add(i - 1) == b'\n' {
                return Some(i);
            }
            i += 1;
        }
    }

    None
}

#[cfg(test)]
fn find_lf_dot_scalar(avail: &[u8]) -> Option<usize> {
    avail.windows(2).position(|s| s == b"\n.").map(|i| i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Reader that yields at most `chunk_size` bytes per poll to test arbitrary TCP framing.
    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_size: usize,
    }

    impl<'a> AsyncRead for ChunkedReader<'a> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.pos >= self.data.len() {
                return Poll::Ready(Ok(()));
            }
            let take = (self.data.len() - self.pos)
                .min(self.chunk_size)
                .min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn test_dot_unstuffing_and_1byte_chunking() {
        let raw_payload =
            b"=ybegin line=128 size=5 name=a.bin\r\n.leadingdot\r\n..twodots\r\n=yend size=5\r\n";
        let stuffed = dot_stuff_body(raw_payload);
        let mut wire = b"222 0 <id@test>\r\n".to_vec();
        wire.extend_from_slice(&stuffed);

        for chunk_sz in [1, 2, 3, 5, 17, 1024] {
            let mut r = ChunkedReader {
                data: &wire,
                pos: 0,
                chunk_size: chunk_sz,
            };
            let mut sr = NntpStreamReader::new();
            let st = sr.read_status(&mut r).await.unwrap();
            assert_eq!(st.code, 222);
            let body = sr.read_multiline_body(&mut r).await.unwrap();
            assert_eq!(body, raw_payload);
        }
    }

    #[tokio::test]
    async fn test_truncated_body_fails_cleanly() {
        let wire = b"222 0 <id@test>\r\nline1\r\npartial_without_terminator";
        let mut r = ChunkedReader {
            data: wire,
            pos: 0,
            chunk_size: 3,
        };
        let mut sr = NntpStreamReader::new();
        let st = sr.read_status(&mut r).await.unwrap();
        assert_eq!(st.code, 222);
        let err = sr.read_multiline_body(&mut r).await.unwrap_err();
        assert!(matches!(err, NntpError::ConnectionClosed));
    }

    #[test]
    fn test_status_classification_503_502_451_482() {
        let s503 = StatusLine::parse(b"503 Server busy")
            .unwrap()
            .classify_error();
        assert!(matches!(s503, NntpError::ServiceUnavailable(_)));
        assert!(s503.is_transient_reconnectable());
        assert!(s503.breaks_connection());

        for msg in [
            b"502 Service temporarily unavailable".as_slice(),
            b"502 Server busy".as_slice(),
            b"502".as_slice(),
        ] {
            let err = StatusLine::parse(msg).unwrap().classify_error();
            assert!(
                matches!(err, NntpError::ServiceUnavailable(_)),
                "expected ServiceUnavailable for {:?}, got {:?}",
                String::from_utf8_lossy(msg),
                err
            );
            assert!(err.is_transient_reconnectable());
            assert!(err.breaks_connection());
        }

        for msg in [
            b"502 max number of simultaneous IP addresses reached: 2".as_slice(),
            b"502 Too many connections".as_slice(),
            b"502 Connection limit reached".as_slice(),
            b"502 Maximum simultaneous connections exceeded".as_slice(),
            b"400 Too many connections".as_slice(),
            b"481 Too many connections".as_slice(),
            b"482 Too many connections from your IP".as_slice(),
            b"502 You have reached the max number of IP's allowed".as_slice(),
            b"502 Too many users logged in".as_slice(),
            b"502 Too many sessions for this account".as_slice(),
            b"502 Too many connections from this IP; idle connections are closed after 60s"
                .as_slice(),
            b"502 Connection limit reached (idle timeout 300s)".as_slice(),
            b"502 Concurrent session limit reached".as_slice(),
            b"502 Max connections reached".as_slice(),
            b"481 Connection limit exceeded".as_slice(),
            b"482 Too many connections for your account".as_slice(),
            b"502 Too many IPs in use".as_slice(),
            b"502 IP address limit exceeded".as_slice(),
            b"400 Too many connections".as_slice(),
            b"502 Maximum number of connections exceeded for user, password ok".as_slice(),
        ] {
            let sl = StatusLine::parse(msg).unwrap();
            let err = sl.classify_error();
            assert!(
                matches!(err, NntpError::ConnectionLimit(_)),
                "expected ConnectionLimit for {:?}, got {:?}",
                String::from_utf8_lossy(msg),
                err
            );
            assert!(err.is_connection_limit());
            assert!(err.breaks_connection());
            assert!(!err.is_transient_reconnectable());

            let auth_err = sl.classify_auth_error();
            assert!(
                matches!(auth_err, NntpError::ConnectionLimit(_)),
                "expected ConnectionLimit during AUTHINFO for {:?}, got {:?}",
                String::from_utf8_lossy(msg),
                auth_err
            );
        }

        // Temporary auth-backend outages must classify as provider-level TemporaryAuthUnavailable
        // (coordinated backoff + recoverable timed pause, never per-segment ServiceUnavailable retry).
        for msg in [
            b"481 Authentication temporarily unavailable, try again later".as_slice(),
            b"502 Authentication server unavailable, please retry".as_slice(),
        ] {
            let sl = StatusLine::parse(msg).unwrap();
            let err = sl.classify_error();
            assert!(
                matches!(err, NntpError::TemporaryAuthUnavailable(_)),
                "expected TemporaryAuthUnavailable for {:?}, got {:?}",
                String::from_utf8_lossy(msg),
                err
            );
            assert!(err.is_temporary_provider_backoff());
            assert!(!err.is_connection_limit());
            assert!(!err.is_transient_reconnectable());
            assert!(err.breaks_connection());
            let auth_err = sl.classify_auth_error();
            assert!(
                matches!(auth_err, NntpError::TemporaryAuthUnavailable(_)),
                "expected TemporaryAuthUnavailable during AUTHINFO for {:?}, got {:?}",
                String::from_utf8_lossy(msg),
                auth_err
            );
        }

        // Permanent suspension, login lockout, bad passwords with "try again", session quotas,
        // and idle disconnects must NOT be misclassified as ConnectionLimit or TemporaryAuthUnavailable.
        for msg in [
            b"502 Account suspended for account sharing".as_slice(),
            b"502 Too many failed login attempts from this connection".as_slice(),
            b"481 Authentication failed, please try again".as_slice(),
            b"481 Invalid username or password, please try again".as_slice(),
            b"502 Login incorrect, try again".as_slice(),
            b"502 Account temporarily locked, try again in 30 minutes".as_slice(),
        ] {
            let sl = StatusLine::parse(msg).unwrap();
            assert!(
                matches!(sl.classify_error(), NntpError::AuthFailed(_)),
                "expected AuthFailed for {:?}",
                String::from_utf8_lossy(msg)
            );
            assert!(
                matches!(sl.classify_auth_error(), NntpError::AuthFailed(_)),
                "expected AuthFailed during AUTHINFO for {:?}",
                String::from_utf8_lossy(msg)
            );
        }
        for msg in [
            b"502 Download limit reached for this session".as_slice(),
            b"502 Session data quota exceeded".as_slice(),
        ] {
            let sl = StatusLine::parse(msg).unwrap();
            assert!(
                matches!(sl.classify_error(), NntpError::QuotaExceeded(_)),
                "expected QuotaExceeded for {:?}",
                String::from_utf8_lossy(msg)
            );
            assert!(
                matches!(sl.classify_auth_error(), NntpError::QuotaExceeded(_)),
                "expected QuotaExceeded during AUTHINFO for {:?}",
                String::from_utf8_lossy(msg)
            );
        }
        let idle_400 = StatusLine::parse(b"400 Connection closed: max idle time exceeded")
            .unwrap()
            .classify_error();
        assert!(matches!(idle_400, NntpError::ConnectionClosed));
        assert!(idle_400.is_transient_reconnectable());

        for msg in [
            b"502 Authentication failed".as_slice(),
            b"502 Access denied".as_slice(),
            b"502 Invalid password".as_slice(),
            b"502 User account rejected".as_slice(),
        ] {
            let err = StatusLine::parse(msg).unwrap().classify_error();
            assert!(matches!(err, NntpError::AuthFailed(_)));
            assert!(!err.is_transient_reconnectable());
            assert!(err.breaks_connection());
        }

        for msg in [
            b"502 Download quota limit exceeded".as_slice(),
            b"502 Bandwidth exceeded".as_slice(),
        ] {
            let err = StatusLine::parse(msg).unwrap().classify_error();
            assert!(matches!(err, NntpError::QuotaExceeded(_)));
            assert!(!err.is_transient_reconnectable());
            assert!(err.breaks_connection());
        }

        // During AUTHINFO, generic 502 must still classify as AuthFailed
        let auth_502 = StatusLine::parse(b"502 Generic error")
            .unwrap()
            .classify_auth_error();
        assert!(matches!(auth_502, NntpError::AuthFailed(_)));
        assert!(!auth_502.is_transient_reconnectable());

        // 451 is a non-transient protocol error and breaks the connection so unread wire bytes
        // can never desynchronize subsequent pipelined or idle-pooled commands.
        let s451 = StatusLine::parse(b"451 Internal server error")
            .unwrap()
            .classify_error();
        assert!(matches!(s451, NntpError::Protocol(_)));
        assert!(!s451.is_transient_reconnectable());
        assert!(s451.breaks_connection());
        assert!(!s451.is_no_such_group());

        let s411 = StatusLine::parse(b"411 No such newsgroup")
            .unwrap()
            .classify_error();
        assert!(s411.is_no_such_group());
        assert!(s411.breaks_connection());

        // 481/482 are non-transient auth errors
        let s482 = StatusLine::parse(b"482 Out of sequence")
            .unwrap()
            .classify_error();
        assert!(matches!(s482, NntpError::AuthFailed(_)));
        assert!(!s482.is_transient_reconnectable());

        // CorruptPayload keeps the connection healthy and is non-transient / non-backoff
        let corrupt = NntpError::CorruptPayload("missing =ybegin".into());
        assert!(!corrupt.is_transient_reconnectable());
        assert!(!corrupt.is_connection_limit());
        assert!(!corrupt.is_temporary_provider_backoff());
        assert!(!corrupt.breaks_connection());
    }

    #[tokio::test]
    async fn test_multiline_edge_cases_and_buffer_boundaries() {
        // 1. Empty body with CRLF and bare-LF terminators
        for wire in [b".\r\n".as_slice(), b".\n".as_slice()] {
            for chunk_sz in [1, 2, 3, 16] {
                let mut r = ChunkedReader {
                    data: wire,
                    pos: 0,
                    chunk_size: chunk_sz,
                };
                let mut sr = NntpStreamReader::with_capacity(64);
                let body = sr.read_multiline_body(&mut r).await.unwrap();
                assert!(body.is_empty());
            }
        }

        // 2. Leading dot-stuffing on line 1, single-dot line, multi-dot line, bare LF fallback
        let cases: &[(&[u8], &[u8])] = &[
            (b"..first\r\n.\r\n", b".first\r\n"),
            (b"...twodots\r\n.\r\n", b"..twodots\r\n"),
            (b"..\r\n.\r\n", b".\r\n"),
            (b"line1\n..dot\n.\n", b"line1\n.dot\n"),
            (b"\r\n..afterblank\r\n.\r\n", b"\r\n.afterblank\r\n"),
        ];
        for &(wire, expected) in cases {
            for chunk_sz in [1, 2, 3, 5, 64] {
                let mut r = ChunkedReader {
                    data: wire,
                    pos: 0,
                    chunk_size: chunk_sz,
                };
                let mut sr = NntpStreamReader::with_capacity(64);
                let body = sr.read_multiline_body(&mut r).await.unwrap();
                assert_eq!(body, expected, "chunk_sz={chunk_sz}");
            }
        }

        // 3. Back-to-back pipelined responses + large body crossing 256 KiB buffer boundary with dots
        let mut big_raw = vec![b'A'; DEFAULT_READ_BUF_CAPACITY - 10];
        big_raw.extend_from_slice(b"\r\n.boundary_dot_line\r\n");
        big_raw.extend_from_slice(&vec![b'B'; 4096]);
        big_raw.extend_from_slice(b"\r\n");

        let small_raw = b".line1_second_article\r\nend\r\n";

        let mut wire = b"222 0 <big@test>\r\n".to_vec();
        wire.extend_from_slice(&dot_stuff_body(&big_raw));
        wire.extend_from_slice(b"222 0 <small@test>\r\n");
        wire.extend_from_slice(&dot_stuff_body(small_raw));

        for chunk_sz in [7, 1024, DEFAULT_READ_BUF_CAPACITY] {
            let mut r = ChunkedReader {
                data: &wire,
                pos: 0,
                chunk_size: chunk_sz,
            };
            let mut sr = NntpStreamReader::new();

            let st1 = sr.read_status(&mut r).await.unwrap();
            assert_eq!(st1.code, 222);
            let b1 = sr
                .read_multiline_body_with_hint(&mut r, big_raw.len())
                .await
                .unwrap();
            assert_eq!(b1, big_raw);

            let st2 = sr.read_status(&mut r).await.unwrap();
            assert_eq!(st2.code, 222);
            let b2 = sr.read_multiline_body(&mut r).await.unwrap();
            assert_eq!(b2, small_raw);
            assert_eq!(sr.bytes_consumed() as usize, wire.len());
        }
    }

    #[test]
    fn test_find_lf_dot_matches_scalar_all_offsets_and_patterns() {
        // Empty and 1-byte buffers
        assert_eq!(find_lf_dot(b""), None);
        assert_eq!(find_lf_dot(b"."), None);
        assert_eq!(find_lf_dot(b"\n"), None);
        assert_eq!(find_lf_dot(b"\n."), Some(1));
        assert_eq!(find_lf_dot(b".\n"), None);

        // Single `\n.` placed at every possible index across 0..160 bytes (covers scalar,
        // 16-byte tail, 32-byte unrolled, and every unaligned subslice offset).
        for total_len in 2..=130 {
            let mut base = vec![b'X'; total_len];
            // Sprinkle decoys: dots not preceded by LF and LFs not followed by dot.
            for idx in (0..total_len).step_by(7) {
                base[idx] = b'.';
            }
            for idx in (3..total_len).step_by(11) {
                if idx + 1 < total_len && base[idx + 1] != b'.' {
                    base[idx] = b'\n';
                }
            }
            assert_eq!(
                find_lf_dot(&base),
                find_lf_dot_scalar(&base),
                "decoy mismatch len={total_len}"
            );

            for target in 1..total_len {
                let mut buf = vec![b'A'; total_len];
                // Fill with dense dots before target (no LF before them)
                for b in buf[..target - 1].iter_mut().step_by(3) {
                    *b = b'.';
                }
                buf[target - 1] = b'\n';
                buf[target] = b'.';
                // Also place a second `\n.` later if room, to ensure earliest match wins
                if target + 19 < total_len {
                    buf[target + 18] = b'\n';
                    buf[target + 19] = b'.';
                }
                assert_eq!(
                    find_lf_dot(&buf),
                    Some(target),
                    "len={total_len} target={target}"
                );
                assert_eq!(find_lf_dot(&buf), find_lf_dot_scalar(&buf));
            }
        }

        // Unaligned subslice views into a larger buffer (tests every pointer alignment mod 32)
        let mut big = vec![b'.'; 256];
        big[127] = b'\n';
        big[128] = b'.';
        big[200] = b'\n';
        big[201] = b'.';
        for start in 0..=130 {
            for end in (start..=256).step_by(13) {
                let slice = &big[start..end];
                assert_eq!(
                    find_lf_dot(slice),
                    find_lf_dot_scalar(slice),
                    "subslice [{start}..{end}]"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_read_multiline_yenc_pipelined_1byte_and_corrupt_recovery() {
        let payload1: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 29 + 7) & 0xFF) as u8)
            .collect();
        let raw1 = nzbrush_core::yenc::encode_yenc(
            &payload1,
            "part1.bin",
            128,
            Some((
                1,
                2,
                1,
                payload1.len() as u64,
                payload1.len() as u64 * 2,
                None,
            )),
        );
        let corrupt_raw = b"not a valid yenc article\r\n..leading dot line\r\n";
        let mut overlong_yend =
            b"=ybegin line=128 size=4 name=bad.bin\r\nabcd\r\n=yend size=4 ".to_vec();
        overlong_yend.resize(overlong_yend.len() + 65 * 1024, b' ');
        overlong_yend.extend_from_slice(b"crc32=ffffffff\r\n");
        let payload2: Vec<u8> = (0..512usize).map(|i| (i ^ 0xA5) as u8).collect();
        let raw2 = nzbrush_core::yenc::encode_yenc(&payload2, "part2.bin", 64, None);

        let mut wire = Vec::new();
        wire.extend_from_slice(b"222 0 <p1@test>\r\n");
        wire.extend_from_slice(&dot_stuff_body(&raw1));
        wire.extend_from_slice(b"222 0 <bad@test>\r\n");
        wire.extend_from_slice(&dot_stuff_body(corrupt_raw));
        wire.extend_from_slice(b"222 0 <overlong@test>\r\n");
        wire.extend_from_slice(&dot_stuff_body(&overlong_yend));
        wire.extend_from_slice(b"222 0 <p2@test>\r\n");
        wire.extend_from_slice(&dot_stuff_body(&raw2));

        for chunk_sz in [1, 7, 64, 4096, DEFAULT_READ_BUF_CAPACITY] {
            let mut r = ChunkedReader {
                data: &wire,
                pos: 0,
                chunk_size: chunk_sz,
            };
            let mut sr = NntpStreamReader::new();

            assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
            let (len1, frame1) = sr
                .read_multiline_yenc_with_hint(&mut r, payload1.len())
                .await
                .unwrap();
            assert_eq!(len1, raw1.len());
            let frame1 = frame1.unwrap();
            assert_eq!(frame1.data, payload1);

            assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
            let (len_bad, frame_bad) = sr.read_multiline_yenc_with_hint(&mut r, 0).await.unwrap();
            assert_eq!(len_bad, corrupt_raw.len());
            assert!(frame_bad.is_err());

            // Overlong `=yend ` must fail yEnc without desynchronizing the NNTP connection.
            assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
            let (len_ov, frame_ov) = sr.read_multiline_yenc_with_hint(&mut r, 4).await.unwrap();
            assert_eq!(len_ov, overlong_yend.len());
            assert!(frame_ov.is_err());

            // Connection stream must still be perfectly synchronized for the next pipelined article!
            assert_eq!(sr.read_status(&mut r).await.unwrap().code, 222);
            let (len2, frame2) = sr
                .read_multiline_yenc_with_hint(&mut r, payload2.len())
                .await
                .unwrap();
            assert_eq!(len2, raw2.len());
            assert_eq!(frame2.unwrap().data, payload2);
            assert_eq!(sr.bytes_consumed() as usize, wire.len());
        }
    }

    #[test]
    fn test_status_line_parse_non_utf8_and_separator_validation_never_panics() {
        for bad in [
            b"".as_slice(),
            b"\r\n".as_slice(),
            b"\x80\r\n".as_slice(),
            b"2\x80\r\n".as_slice(),
            b"20\xff\r\n".as_slice(),
            b"2\x80\x80\r\n".as_slice(),
            b"\xff\xfe\xfd\r\n".as_slice(),
            b"\x16\x03\x01\x00\r\n".as_slice(),
            b"200x\r\n".as_slice(),
            b"200-multiline\r\n".as_slice(),
            b"20a Ready\r\n".as_slice(),
        ] {
            let err = StatusLine::parse(bad).expect_err("malformed or non-UTF8 status must error");
            assert!(matches!(err, NntpError::Protocol(_)));
            assert!(err.breaks_connection());
        }

        let tab_sep = StatusLine::parse(b"200\tPosting allowed\r\n").unwrap();
        assert_eq!(tab_sep.code, 200);
        assert_eq!(tab_sep.message, "Posting allowed");

        let bare_code = StatusLine::parse(b"201\r\n").unwrap();
        assert_eq!(bare_code.code, 201);
        assert_eq!(bare_code.message, "");

        let non_utf8_msg = StatusLine::parse(b"200 Welcome \xff\xfe server\r\n").unwrap();
        assert_eq!(non_utf8_msg.code, 200);
        assert!(non_utf8_msg.message.starts_with("Welcome "));
        assert!(non_utf8_msg.message.ends_with(" server"));
    }

    #[tokio::test]
    async fn test_read_status_code_zero_alloc_fast_path_and_fast_status_fallback() {
        let wire = concat!(
            "200 Ready\r\n",
            "222 0 <seg1@example.test>\r\n",
            "430 No such article\n",
            "223\t0 <stat@example.test>\r\n",
            "201\r\n",
            "502 Too many connections from your IP\r\n",
        )
        .as_bytes();

        for chunk_sz in [1, 2, 5, 64] {
            let mut r = ChunkedReader {
                data: wire,
                pos: 0,
                chunk_size: chunk_sz,
            };
            let mut sr = NntpStreamReader::with_capacity(64);
            assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 200);
            assert_eq!(
                sr.read_fast_status(&mut r, &[222, 430])
                    .await
                    .unwrap()
                    .unwrap(),
                222
            );
            assert_eq!(
                sr.read_fast_status(&mut r, &[222, 430])
                    .await
                    .unwrap()
                    .unwrap(),
                430
            );
            assert_eq!(
                sr.read_fast_status(&mut r, &[223, 430])
                    .await
                    .unwrap()
                    .unwrap(),
                223
            );
            assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 201);

            let unexpected = sr
                .read_fast_status(&mut r, &[222, 430])
                .await
                .unwrap()
                .expect_err("502 must fall back to full StatusLine");
            assert_eq!(unexpected.code, 502);
            assert!(matches!(
                unexpected.classify_error(),
                NntpError::ConnectionLimit(_)
            ));
            assert_eq!(sr.bytes_consumed() as usize, wire.len());
        }

        for bad in [
            b"20x Bad\r\n".as_slice(),
            b"22\r\n".as_slice(),
            b"222-cont\r\n".as_slice(),
        ] {
            let mut r = ChunkedReader {
                data: bad,
                pos: 0,
                chunk_size: 2,
            };
            let mut sr = NntpStreamReader::with_capacity(64);
            assert!(matches!(
                sr.read_status_code(&mut r).await,
                Err(NntpError::Protocol(_))
            ));
        }
    }

    #[tokio::test]
    async fn test_fill_more_compaction_threshold_skips_small_prefix_memmove() {
        // Build a stream where the first read fills 480 KiB (`buf.len() - filled = 32 KiB < 64 KiB`):
        // - Reading a 40-byte `222` status line advances `pos = 40 < 64 KiB`.
        // - Triggering `fill_more` to complete a trailing line MUST NOT memmove 480 KiB when `pos < 64 KiB`!
        let status = b"222 0 <compact-check-0001@example>\r\n"; // 36 bytes
        let first_chunk_pad = 480 * 1024 - status.len();
        let mut first_chunk = status.to_vec();
        // Fill with body lines + terminator + partial next status line (without `\n`) so `read_status_code`
        // calls `fill_more` with `pos` small or `pos >= 64 KiB`.
        let small_body = b"short-body-line\r\n.\r\n"; // 20 bytes -> pos becomes 56 (< 64 KiB)
        first_chunk.extend_from_slice(small_body);
        let pad_after_small = first_chunk_pad - small_body.len();
        // No `\n` in `pad_after_small`: simulates a long status message split across two reads.
        first_chunk.extend_from_slice(b"222 ");
        first_chunk.resize(status.len() + small_body.len() + 4 + (32 * 1024), b'X');
        // Make total `first_chunk` 480 KiB? Wait: MAX_LINE_BYTES is 64 KiB, so keep the split line <= 40 KiB
        // while pre-positioning `filled = 480 KiB` via a large body first, OR test both cases cleanly!
        drop(first_chunk);
        let _ = pad_after_small;

        struct ScriptedReads(Vec<Vec<u8>>);
        impl AsyncRead for ScriptedReads {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.0.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let next = &mut self.0[0];
                let take = next.len().min(buf.remaining());
                buf.put_slice(&next[..take]);
                next.drain(..take);
                if next.is_empty() {
                    self.0.remove(0);
                }
                Poll::Ready(Ok(()))
            }
        }

        // Case A: `pos = 36` (< 64 KiB) while `filled = 480 KiB` (`free = 32 KiB < 64 KiB`) ->
        // Actually in a 512 KiB reader, if read #1 yields 36-byte status + 480 KiB - 36 bytes?
        // Wait: MAX_LINE_BYTES is 64 KiB, so to have `filled = 480 KiB` and `pos = 36` when `fill_more`
        // runs, use a 96 KiB reader (`buf.len() = 96 KiB`, `free = 32 KiB < 64 KiB`):
        // Read #1 yields `36` bytes (`222 ...\r\n`) + `64 KiB - 36` bytes (`65,500` bytes < MAX_LINE_BYTES, no `\n` yet) = `64 KiB` total (`filled = 64 KiB`, `buf.len() - filled = 32 KiB < 64 KiB`).
        // 1) `read_status_code` consumes the 36-byte status -> `pos = 36` (< 64 KiB).
        // 2) Next `read_line` sees `65,500` bytes without `\n`, calls `fill_more`:
        //    Since `pos = 36 < 64 KiB` and `filled (64 KiB) < buf.len() (96 KiB)`, `fill_more` MUST NOT
        //    memmove-compact (`pos` remains 36 during fill, then advances to `36 + 65,502` or resets to 0 on exact drain)!
        let mut chunk1 = status.to_vec();
        chunk1.extend(std::iter::repeat_n(b'A', 64 * 1024 - status.len())); // total 64 KiB
        let chunk2 = b"\r\ntrailing\r\n".to_vec(); // leaves "trailing\r\n" unread so `pos != filled`!
        let mut reader_a = ScriptedReads(vec![chunk1, chunk2]);
        let mut sr_a = NntpStreamReader::with_capacity(96 * 1024);
        assert_eq!(sr_a.buffer_capacity(), 96 * 1024);
        assert_eq!(sr_a.read_status_code(&mut reader_a).await.unwrap(), 222);
        assert_eq!(sr_a.buffer_pos(), status.len());
        let line_a = sr_a.read_line(&mut reader_a).await.unwrap();
        assert_eq!(line_a.len(), 64 * 1024 - status.len());
        // If `fill_more` had compacted before reading `chunk2`, `pos` before consuming `line_a`
        // would have been reset to 0 and after consuming `line_a` (`65500 + 2` bytes) `pos` would be `65502`;
        // WITHOUT compaction, `pos` advanced to `36 + 65502 = 65538`!
        assert_eq!(
            sr_a.buffer_pos(),
            64 * 1024 + 2,
            "fill_more must NOT memmove-compact when pos (36) < 64 KiB and free tail space exists"
        );
        assert_eq!(sr_a.read_line(&mut reader_a).await.unwrap(), b"trailing");

        // Case B: Once `pos >= 64 KiB` AND `buf.len() - filled < 64 KiB`, `fill_more` MUST compact to `pos = 0`.
        let mut big_chunk1 = vec![b'B'; 64 * 1024];
        big_chunk1.extend_from_slice(b"\r\n222 partial"); // total 64 KiB + 13 bytes -> free < 64 KiB
        let big_chunk2 = b" ok\r\nrest".to_vec();
        let mut reader_b = ScriptedReads(vec![big_chunk1, big_chunk2]);
        let mut sr_b = NntpStreamReader::with_capacity(96 * 1024);
        let first_big = sr_b.read_line(&mut reader_b).await.unwrap();
        assert_eq!(first_big.len(), 64 * 1024);
        assert_eq!(sr_b.buffer_pos(), 64 * 1024 + 2);
        assert_eq!(sr_b.read_status_code(&mut reader_b).await.unwrap(), 222);
        // `fill_more` compacted the 11-byte `"222 partial"` prefix to index 0, then consumed `"222 partial ok\r\n"` (16 bytes), leaving `"rest"` at `pos == 16`!
        assert_eq!(
            sr_b.buffer_pos(),
            16,
            "fill_more MUST compact to index 0 when pos >= 64 KiB and free space < 64 KiB"
        );
    }

    #[tokio::test]
    async fn test_peek_yenc_payload_len_hint_multipart_singlepart_dot_stuffed_and_1byte_chunks() {
        let part_payload: Vec<u8> = (0..96u8).map(|i| i.wrapping_mul(13)).collect();
        let multipart_yenc = nzbrush_core::yenc::encode_yenc(
            &part_payload,
            "archive part=9 size=999999.bin",
            64,
            Some((2, 5, 97, 192, 480, None)),
        );
        let mut multipart_wire = b"222 0 <mp@test>\r\n".to_vec();
        multipart_wire.extend_from_slice(&dot_stuff_body(&multipart_yenc));

        // Single-part yEnc whose payload produces leading dots on the wire and whose filename
        // embeds `part=` / `size=` tokens that must NOT confuse header parsing.
        let mut single_payload = vec![b'.'.wrapping_sub(42); 8];
        single_payload.extend((0..56u8).map(|i| i.wrapping_add(7)));
        let single_yenc = nzbrush_core::yenc::encode_yenc(
            &single_payload,
            "single part=2 size=999999.bin",
            32,
            None,
        );
        let mut single_wire = b"222 0 <sp@test>\r\n".to_vec();
        single_wire.extend_from_slice(&dot_stuff_body(&single_yenc));

        for chunk_size in [1usize, 2, 7, 31, 4096] {
            // 1. Multipart `=ybegin` + `=ypart`
            let mut reader = ChunkedReader {
                data: &multipart_wire,
                pos: 0,
                chunk_size,
            };
            let mut sr = NntpStreamReader::with_capacity(4096);
            assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
            let consumed_before = sr.bytes_consumed();
            let pos_before = sr.buffer_pos();
            let hint = sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap();
            assert_eq!(hint, Some(part_payload.len()));
            assert_eq!(sr.bytes_consumed(), consumed_before);
            if chunk_size == 4096 {
                assert_eq!(sr.buffer_pos(), pos_before);
            }
            let (_blen, frame) = sr
                .read_multiline_yenc_with_hint(&mut reader, hint.unwrap())
                .await
                .unwrap();
            let frame = frame.unwrap();
            assert_eq!(frame.data, part_payload);
            assert_eq!(frame.offset, 96);

            // 2. Single-part `=ybegin`
            let mut reader = ChunkedReader {
                data: &single_wire,
                pos: 0,
                chunk_size,
            };
            let mut sr = NntpStreamReader::with_capacity(4096);
            assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
            let consumed_before = sr.bytes_consumed();
            let hint = sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap();
            assert_eq!(hint, Some(single_payload.len()));
            assert_eq!(sr.bytes_consumed(), consumed_before);
            let (_blen, frame) = sr
                .read_multiline_yenc_with_hint(&mut reader, hint.unwrap())
                .await
                .unwrap();
            assert_eq!(frame.unwrap().data, single_payload);

            // 3. Dot-stuffed leading lines (`..\r\n` and `..=ybegin ...`) and empty body `.\r\n`
            let dot_wire = concat!(
                "222 0 <d1@test>\r\n..\r\n..=ybegin line=128 size=10 name=fake.bin\r\n.\r\n",
                "222 0 <empty@test>\r\n.\r\n"
            )
            .as_bytes();
            let mut reader = ChunkedReader {
                data: dot_wire,
                pos: 0,
                chunk_size,
            };
            let mut sr = NntpStreamReader::with_capacity(4096);
            assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
            let consumed_before = sr.bytes_consumed();
            assert_eq!(
                sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
                None
            );
            assert_eq!(sr.bytes_consumed(), consumed_before);
            let body1 = sr.read_multiline_body(&mut reader).await.unwrap();
            assert_eq!(body1, b".\r\n.=ybegin line=128 size=10 name=fake.bin\r\n");

            assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
            assert_eq!(
                sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
                None
            );
            let body2 = sr.read_multiline_body(&mut reader).await.unwrap();
            assert!(body2.is_empty());
        }
    }

    #[tokio::test]
    async fn test_peek_yenc_payload_len_hint_pipelined_non_yenc_zero_consume_and_zero_blocking() {
        use tokio::io::AsyncWriteExt;

        let second_payload = b"hello pipelined yenc payload!";
        let second_yenc = nzbrush_core::yenc::encode_yenc(second_payload, "second.bin", 128, None);
        let mut second_resp = b"222 0 <second@test>\r\n".to_vec();
        second_resp.extend_from_slice(&dot_stuff_body(&second_yenc));

        // 1. Back-to-back pipelined responses on the same stream across 1-byte and full chunks:
        //    `222 ...\r\nbad\r\n.\r\n` followed immediately by `222 ...\r\n=ybegin ...`.
        let mut combined = b"222 0 <first@test>\r\nbad\r\n.\r\n".to_vec();
        combined.extend_from_slice(&second_resp);
        for chunk_size in [1usize, 4096] {
            let mut reader = ChunkedReader {
                data: &combined,
                pos: 0,
                chunk_size,
            };
            let mut sr = NntpStreamReader::with_capacity(4096);
            assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
            let pos_before = sr.buffer_pos();
            let consumed_before = sr.bytes_consumed();
            assert_eq!(
                sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
                None
            );
            assert_eq!(sr.bytes_consumed(), consumed_before);
            if chunk_size == 4096 {
                assert_eq!(sr.buffer_pos(), pos_before);
            }
            assert_eq!(
                sr.read_multiline_body(&mut reader).await.unwrap(),
                b"bad\r\n"
            );

            assert_eq!(sr.read_status_code(&mut reader).await.unwrap(), 222);
            let consumed_second = sr.bytes_consumed();
            assert_eq!(
                sr.peek_yenc_payload_len_hint(&mut reader).await.unwrap(),
                Some(second_payload.len())
            );
            assert_eq!(sr.bytes_consumed(), consumed_second);
            let (_blen, frame) = sr
                .read_multiline_yenc_with_hint(&mut reader, second_payload.len())
                .await
                .unwrap();
            assert_eq!(frame.unwrap().data, second_payload);
        }

        // 2. Live open duplex socket where the peer sends ONLY `222 ...\r\nbad\r\n.\r\n` (kept open,
        //    no EOF, 2nd pipelined response NOT sent yet): peek MUST return `Ok(None)` immediately
        //    without blocking for bytes after `.\r\n`.
        let (mut client, mut server) = tokio::io::duplex(4096);
        server.write_all(b"222 0 <live1@test>\r\n").await.unwrap();
        let mut sr = NntpStreamReader::with_capacity(4096);
        assert_eq!(sr.read_status_code(&mut client).await.unwrap(), 222);
        // Body arrives in a separate packet while `sr.pos == sr.filled`.
        server.write_all(b"bad\r\n.\r\n").await.unwrap();
        let consumed_before = sr.bytes_consumed();
        let peek_out = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            sr.peek_yenc_payload_len_hint(&mut client),
        )
        .await
        .expect("peek_yenc_payload_len_hint must never block past short non-yEnc body")
        .unwrap();
        assert_eq!(peek_out, None);
        assert_eq!(sr.bytes_consumed(), consumed_before);
        assert_eq!(
            sr.read_multiline_body(&mut client).await.unwrap(),
            b"bad\r\n"
        );

        // Now send the 2nd pipelined response on the same live stream and verify synchronization.
        server.write_all(&second_resp).await.unwrap();
        assert_eq!(sr.read_status_code(&mut client).await.unwrap(), 222);
        assert_eq!(
            sr.peek_yenc_payload_len_hint(&mut client).await.unwrap(),
            Some(second_payload.len())
        );
        let (_blen, frame) = sr
            .read_multiline_yenc_with_hint(&mut client, second_payload.len())
            .await
            .unwrap();
        assert_eq!(frame.unwrap().data, second_payload);

        // 3. Leading blank & text preamble lines before `=ybegin`, preamble followed by `.\r\n`,
        //    and preamble spanning across a small 64-byte read buffer before a 2nd pipelined reply.
        let p1 = vec![0x5Au8; 64 * 1024];
        let mut pre_yenc = b"\r\nX-Banner: preamble\r\nMore text\r\n\r\n".to_vec();
        pre_yenc.extend_from_slice(&nzbrush_core::yenc::encode_yenc(
            &p1,
            "pre.bin",
            128,
            Some((1, 2, 1, p1.len() as u64, 128 * 1024, None)),
        ));
        let mut wire = b"222 0 <pre1@test>\r\n".to_vec();
        wire.extend_from_slice(&dot_stuff_body(&pre_yenc));
        wire.extend_from_slice(b"222 0 <pre_term@test>\r\n\r\nJust preamble\r\n.\r\n");
        wire.extend_from_slice(&second_resp);
        for (chunk_size, buf_cap) in [
            (1usize, 64usize),
            (19usize, 64usize),
            (4096usize, 4096usize),
        ] {
            let mut r = ChunkedReader {
                data: &wire,
                pos: 0,
                chunk_size,
            };
            let mut sr = NntpStreamReader::with_capacity(buf_cap);
            assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 222);
            let c0 = sr.bytes_consumed();
            assert_eq!(
                sr.peek_yenc_payload_len_hint(&mut r).await.unwrap(),
                Some(p1.len())
            );
            assert_eq!(sr.bytes_consumed(), c0);
            let (_, f1) = sr
                .read_multiline_yenc_with_hint(&mut r, p1.len())
                .await
                .unwrap();
            assert_eq!(f1.unwrap().data, p1);
            assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 222);
            assert_eq!(sr.peek_yenc_payload_len_hint(&mut r).await.unwrap(), None);
            assert_eq!(
                sr.read_multiline_body(&mut r).await.unwrap(),
                b"\r\nJust preamble\r\n"
            );
            assert_eq!(sr.read_status_code(&mut r).await.unwrap(), 222);
            assert_eq!(
                sr.peek_yenc_payload_len_hint(&mut r).await.unwrap(),
                Some(second_payload.len())
            );
            let (_, f2) = sr
                .read_multiline_yenc_with_hint(&mut r, second_payload.len())
                .await
                .unwrap();
            assert_eq!(f2.unwrap().data, second_payload);
        }
    }
}
