use super::{NntpError, NntpResult};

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
                } else if lower.starts_with("pipelining rejected")
                    || lower.starts_with("pipelining denied")
                {
                    // "rejected" and "denied" alone would be mistaken for account errors.
                    NntpError::Protocol(format!("502 {}", self.message))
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
                } else if lower.contains("pipelin") {
                    let err = NntpError::Protocol(format!("400 {}", self.message));
                    if err.is_pipeline_refusal() {
                        err
                    } else {
                        NntpError::ConnectionClosed
                    }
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
