use bytes::{Buf, BytesMut};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum single NNTP status/body line size (64 KiB) to bound memory against malformed peers.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Maximum single NNTP article body size (64 MiB) to bound memory.
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error, Clone)]
pub enum NntpError {
    #[error("Article not found (430)")]
    ArticleNotFound,
    #[error("Authentication failed: {0}")]
    AuthFailed(String),
    #[error("Server quota or limit exceeded: {0}")]
    QuotaExceeded(String),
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

pub type NntpResult<T> = std::result::Result<T, NntpError>;

#[derive(Debug, Clone)]
pub struct StatusLine {
    pub code: u16,
    pub message: String,
}

impl StatusLine {
    pub fn parse(line: &[u8]) -> NntpResult<Self> {
        let s = String::from_utf8_lossy(line);
        let trimmed = s.trim_end_matches(['\r', '\n']);
        if trimmed.len() < 3 {
            return Err(NntpError::Protocol(format!(
                "Status line too short: '{trimmed}'"
            )));
        }
        let code = trimmed[..3].parse::<u16>().map_err(|_| {
            NntpError::Protocol(format!("Invalid NNTP status code: '{trimmed}'"))
        })?;
        let message = trimmed[3..].trim().to_string();
        Ok(Self { code, message })
    }

    pub fn classify_error(&self) -> NntpError {
        let lower = self.message.to_ascii_lowercase();
        match self.code {
            430 => NntpError::ArticleNotFound,
            481 | 482 => NntpError::AuthFailed(format!("{} {}", self.code, self.message)),
            502 => {
                if lower.contains("quota")
                    || lower.contains("limit")
                    || lower.contains("exceed")
                    || lower.contains("bandwidth")
                    || lower.contains("transfer")
                {
                    NntpError::QuotaExceeded(format!("{} {}", self.code, self.message))
                } else {
                    NntpError::AuthFailed(format!("{} {}", self.code, self.message))
                }
            }
            400 => {
                if lower.contains("quota") || lower.contains("limit") {
                    NntpError::QuotaExceeded(format!("{} {}", self.code, self.message))
                } else {
                    NntpError::ConnectionClosed
                }
            }
            _ => NntpError::Protocol(format!("{} {}", self.code, self.message)),
        }
    }
}

/// Streaming NNTP line & RFC 3977 multiline reader resilient to arbitrary TCP chunking.
/// Handles split `\r\n`, split `\r\n.\r\n`, and leading dot-unstuffing (`..` -> `.`).
pub struct NntpStreamReader {
    buf: BytesMut,
}

impl Default for NntpStreamReader {
    fn default() -> Self {
        Self::new()
    }
}

impl NntpStreamReader {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(64 * 1024),
        }
    }

    /// Read a single CRLF-terminated line (without trailing CRLF).
    pub async fn read_line<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> NntpResult<Vec<u8>> {
        loop {
            if let Some(crlf_pos) = find_crlf(&self.buf) {
                let line = self.buf.split_to(crlf_pos).to_vec();
                self.buf.advance(2); // consume \r\n
                return Ok(line);
            }
            if self.buf.len() > MAX_LINE_BYTES {
                return Err(NntpError::Protocol(format!(
                    "NNTP line exceeded {MAX_LINE_BYTES} bytes without CRLF"
                )));
            }
            let n = reader
                .read_buf(&mut self.buf)
                .await
                .map_err(|_| NntpError::ConnectionClosed)?;
            if n == 0 {
                return Err(NntpError::ConnectionClosed);
            }
        }
    }

    /// Read a single NNTP status line (`NNN message\r\n`).
    pub async fn read_status<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<StatusLine> {
        let line = self.read_line(reader).await?;
        StatusLine::parse(&line)
    }

    /// Read an RFC 3977 dot-stuffed multiline response body until the terminating `.\r\n` line.
    /// Returns the complete unstuffed body (with `\r\n` preserved between lines).
    /// If EOF occurs before the terminating `.\r\n`, returns `Err(NntpError::ConnectionClosed)` and
    /// discards partial data so partial bodies NEVER enter the verified set.
    pub async fn read_multiline_body<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> NntpResult<Vec<u8>> {
        let mut out = Vec::with_capacity(32 * 1024);
        loop {
            let line = self.read_line(reader).await?;
            if line == b"." {
                return Ok(out);
            }
            // RFC 3977 §3.1.1: leading ".." is unstuffed to "."
            let unstuffed = if line.starts_with(b"..") {
                &line[1..]
            } else {
                &line[..]
            };
            if out.len() + unstuffed.len() + 2 > MAX_BODY_BYTES {
                return Err(NntpError::Protocol(format!(
                    "NNTP multiline body exceeded {MAX_BODY_BYTES} bytes"
                )));
            }
            out.extend_from_slice(unstuffed);
            out.extend_from_slice(b"\r\n");
        }
    }
}

/// Apply RFC 3977 dot-stuffing and terminating `.\r\n` to raw article bytes (used by mock servers & tests).
pub fn dot_stuff_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    for line in raw.split(|&b| b == b'\n') {
        let clean = line.strip_suffix(b"\r").unwrap_or(line);
        // Skip empty trailing element produced when `raw` ends with `\n`
        if clean.is_empty() && raw.ends_with(b"\n") {
            // Only skip if this is literally the trailing slice after final \n
        }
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

#[inline]
fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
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
        let raw_payload = b"=ybegin line=128 size=5 name=a.bin\r\n.leadingdot\r\n..twodots\r\n=yend size=5\r\n";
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
}
