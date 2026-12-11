use crate::config::redact_urls_in_text;

/// Centrally scrub secrets from any log text before writing to stderr, file, or memory.
///
/// Redacts:
/// - URL embedded credentials, webhook/bot path tokens, and sensitive query params (via [`redact_urls_in_text`]),
/// - SABnzbd/NZBrush braced passwords `{{password}}` -> `{{**********}}` while preserving leading
///   filename category prefixes like `{{movies}}Release.2026.nzb`,
/// - NNTP `AUTHINFO PASS <secret>` commands (case-insensitive),
/// - HTTP `Authorization` / `Proxy-Authorization` (`Bearer`, `Basic`, `Token`, `Digest`, or raw)
///   and `Cookie` / `Set-Cookie` headers,
/// - CLI secret flags (`--password <val>`, `--pass <val>`, `--apikey <val>`, `--api-key <val>`,
///   `--token <val>`, `--secret <val>`),
/// - secret key/value pairs (`=` or `:` with optional whitespace, JSON quotes, Rust Debug escaped
///   JSON `\"key\":\"val\"`, or `Some("...")` wrappers) for exact keys (`apikey`, `api_key`,
///   `api-key`, `nzbkey`, `nzb_key`, `password`, `passwd`, `pass` when non-benign, `pw`, `pwd`,
///   `token`, `secret`, `session_key`, `cookie`, `set-cookie`, `authorization`, plus specific
///   `*_key` secret suffixes) while preserving benign status/boolean/metadata fields (`pass=ok`,
///   `no_password=true`, `has_password=true`, `active_split_key=...`, `password: invalid UTF-8 sequence`).
pub fn redact_log_message(text: &str) -> String {
    let url_redacted = redact_urls_in_text(text);
    let braced_redacted = redact_braced_passwords(&url_redacted);
    let auth_redacted = redact_authinfo_pass(&braced_redacted);
    redact_kv_secrets(&auth_redacted)
}

/// Redact SABnzbd/NZBrush braced passwords `{{password}}` -> `{{**********}}`, while preserving
/// leading SABnzbd filename category prefixes like `{{movies}}Release.2026.nzb` or
/// `{{tv}}Show{{RealPass}}.nzb` -> `{{tv}}Show{{**********}}.nzb`.
pub fn redact_braced_passwords(text: &str) -> String {
    if !text.contains("{{") {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'{' && bytes[i + 1] == b'{' {
            let content_start = i + 2;
            let mut j = content_start;
            while j < bytes.len() && bytes[j] != b'\r' && bytes[j] != b'\n' {
                if j + 1 < bytes.len() && bytes[j] == b'}' && bytes[j + 1] == b'}' {
                    break;
                }
                if j + 1 < bytes.len() && bytes[j] == b'{' && bytes[j + 1] == b'{' {
                    break;
                }
                j += 1;
            }
            if j > content_start && j + 1 < bytes.len() && bytes[j] == b'}' && bytes[j + 1] == b'}'
            {
                let after_close = j + 2;
                let inner = &text[content_start..j];
                let at_token_start = if i == 0 {
                    true
                } else {
                    text[..i].chars().next_back().is_some_and(|prev| {
                        prev.is_whitespace() || matches!(prev, '=' | '\'' | '"' | '/' | '\\' | ':')
                    })
                };
                let followed_by_title_char = text[after_close..]
                    .chars()
                    .next()
                    .is_some_and(|next| next.is_alphanumeric() || next == '_');
                let valid_category_inner = {
                    let count = inner.chars().count();
                    (1..=32).contains(&count)
                        && inner.chars().all(|c| {
                            !c.is_whitespace()
                                && !c.is_control()
                                && !matches!(c, '"' | '\'' | '/' | '\\' | '{' | '}')
                        })
                };

                if at_token_start && followed_by_title_char && valid_category_inner {
                    out.push_str(&text[i..after_close]);
                } else {
                    out.push_str("{{**********}}");
                }
                i = after_close;
                continue;
            }
            out.push_str("{{");
            i = content_start;
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_authinfo_pass(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("authinfo pass") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let needle = "authinfo pass";
    while let Some(rel) = lower[i..].find(needle) {
        let start = i + rel;
        let after_kw = start + needle.len();
        out.push_str(&input[i..after_kw]);
        // Require at least one space/tab between `AUTHINFO PASS` and the secret value.
        let mut j = after_kw;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
            out.push(bytes[j] as char);
            j += 1;
        }
        if j > after_kw && j < bytes.len() && bytes[j] != b'\r' && bytes[j] != b'\n' {
            let mut k = j;
            while k < bytes.len()
                && !matches!(
                    bytes[k],
                    b'\r' | b'\n' | b' ' | b'\t' | b'"' | b'\'' | b')' | b']' | b'}' | b',' | b';'
                )
            {
                k += 1;
            }
            out.push_str("**********");
            i = k;
        } else {
            i = j;
        }
    }
    out.push_str(&input[i..]);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SensitiveKeyKind {
    None,
    /// Bare `pass` key: redacted unless the value is a benign status/boolean (`0`/`1`/bool/status word).
    BarePass,
    /// Secret key with a boolean-status prefix (`has_`, `no_`, `wrong_`, etc.):
    /// exempt when the value is `true`/`false` (case-insensitive) or `"0"`/`"1"`.
    BooleanStatusPrefixed,
    /// Unconditionally sensitive secret key (subject only to unquoted colon-prose exemption).
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueQuote {
    None,
    Single,
    Double,
    EscapedDouble,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SepKind {
    Equals,
    Colon,
    CliSpace,
}

const ESCAPED_QUOTE: &[u8] = br#"\""#;
const ESCAPED_INNER_QUOTE: &[u8] = br#"\\\""#;
const ESCAPED_FOUR_BS: &[u8] = br"\\\\";

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn has_boolean_status_prefix(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "has_",
        "has-",
        "no_",
        "no-",
        "wrong_",
        "wrong-",
        "missing_",
        "missing-",
        "is_",
        "is-",
        "needs_",
        "needs-",
        "requires_",
        "requires-",
        "use_",
        "use-",
        "with_",
        "with-",
        "allow_",
        "allow-",
    ];
    PREFIXES.iter().any(|p| trimmed.starts_with(p))
        || trimmed.split(['_', '-']).any(|seg| seg == "has")
}

fn is_auth_header_key(trimmed: &str) -> bool {
    trimmed == "authorization"
        || trimmed.ends_with("_authorization")
        || trimmed.ends_with("-authorization")
}

fn is_cookie_header_key(trimmed: &str) -> bool {
    matches!(trimmed, "cookie" | "set-cookie" | "set_cookie")
        || trimmed.ends_with("_cookie")
        || trimmed.ends_with("-cookie")
}

fn classify_sensitive_kv_key(key_lower: &str) -> SensitiveKeyKind {
    let trimmed = key_lower.trim_start_matches('-');
    if trimmed.is_empty() {
        return SensitiveKeyKind::None;
    }
    if trimmed == "pass" {
        return SensitiveKeyKind::BarePass;
    }

    const EXACT: &[&str] = &[
        "apikey",
        "api_key",
        "api-key",
        "nzbkey",
        "nzb_key",
        "nzb-key",
        "password",
        "passwd",
        "pw",
        "pwd",
        "token",
        "secret",
        "cookie",
        "set-cookie",
        "set_cookie",
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "secret_key",
        "secret-key",
        "private_key",
        "private-key",
        "access_key",
        "access-key",
        "auth_key",
        "auth-key",
        "signing_key",
        "signing-key",
        "encryption_key",
        "encryption-key",
        "sessionkey",
        "session_key",
        "session-key",
    ];
    const SUFFIXES: &[&str] = &[
        "_password",
        "-password",
        "_passwd",
        "-passwd",
        "_pw",
        "-pw",
        "_pwd",
        "-pwd",
        "_apikey",
        "-apikey",
        "_api_key",
        "-api-key",
        "_nzbkey",
        "-nzbkey",
        "_nzb_key",
        "-nzb-key",
        "_secret_key",
        "-secret-key",
        "_private_key",
        "-private-key",
        "_access_key",
        "-access-key",
        "_auth_key",
        "-auth-key",
        "_signing_key",
        "-signing-key",
        "_encryption_key",
        "-encryption-key",
        "_sessionkey",
        "-sessionkey",
        "_session_key",
        "-session-key",
        "_token",
        "-token",
        "_secret",
        "-secret",
        "_cookie",
        "-cookie",
        "_authorization",
        "-authorization",
    ];

    let matches_secret =
        EXACT.contains(&trimmed) || SUFFIXES.iter().any(|suf| trimmed.ends_with(suf));
    if !matches_secret {
        return SensitiveKeyKind::None;
    }
    if has_boolean_status_prefix(trimmed) {
        SensitiveKeyKind::BooleanStatusPrefixed
    } else {
        SensitiveKeyKind::Secret
    }
}

fn is_bool_flag_value(val: &str) -> bool {
    val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("false")
        || val == "0"
        || val == "1"
}

fn is_benign_pass_value(val: &str) -> bool {
    if val.is_empty() || val == "0" || val == "1" {
        return true;
    }
    matches!(
        val.to_ascii_lowercase().as_str(),
        "ok" | "true" | "false" | "passed" | "pass" | "yes" | "no" | "none"
    )
}

fn is_benign_cli_pass_value(val: &str) -> bool {
    if val.is_empty() || val == "0" || val == "1" {
        return true;
    }
    matches!(val.to_ascii_lowercase().as_str(), "ok" | "true" | "false")
}

fn is_colon_prose(token: &str, trailing: &str) -> bool {
    const PROSE_WORDS: &[&str] = &[
        "invalid",
        "missing",
        "required",
        "wrong",
        "failed",
        "empty",
        "none",
        "rejected",
        "expired",
        "unsupported",
        "unknown",
        "mismatch",
        "denied",
        "error",
        "ok",
        "true",
        "false",
        "not",
        "no",
        "unavailable",
    ];
    let lower = token.to_ascii_lowercase();
    if !PROSE_WORDS.contains(&lower.as_str()) {
        return false;
    }
    let bytes = trailing.as_bytes();
    let mut p = 0usize;
    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
        p += 1;
    }
    p > 0 && p < bytes.len() && bytes[p] != b'\r' && bytes[p] != b'\n'
}

fn match_auth_scheme(lower_rem: &[u8]) -> Option<(usize, bool)> {
    let (slen, is_digest) = if lower_rem.starts_with(b"bearer") {
        (6, false)
    } else if lower_rem.starts_with(b"basic") || lower_rem.starts_with(b"token") {
        (5, false)
    } else if lower_rem.starts_with(b"digest") {
        (6, true)
    } else {
        return None;
    };
    if slen < lower_rem.len() && (lower_rem[slen] == b' ' || lower_rem[slen] == b'\t') {
        Some((slen, is_digest))
    } else {
        None
    }
}

pub(super) fn should_redact_structured_field(key_lower: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    match classify_sensitive_kv_key(key_lower) {
        SensitiveKeyKind::None => false,
        SensitiveKeyKind::BarePass => !is_benign_pass_value(value),
        SensitiveKeyKind::BooleanStatusPrefixed => !is_bool_flag_value(value),
        SensitiveKeyKind::Secret => true,
    }
}

pub(super) fn redact_structured_field_value(key_lower: &str, value: &str) -> String {
    let trimmed = key_lower.trim_start_matches('-');
    if is_auth_header_key(trimmed) {
        let lower_val = value.to_ascii_lowercase();
        if let Some((slen, _)) = match_auth_scheme(lower_val.as_bytes()) {
            let bytes = value.as_bytes();
            let mut cred_start = slen;
            while cred_start < bytes.len()
                && (bytes[cred_start] == b' ' || bytes[cred_start] == b'\t')
            {
                cred_start += 1;
            }
            if cred_start < bytes.len() {
                return format!("{}**********", &value[..cred_start]);
            }
        }
    }
    "**********".to_string()
}

fn is_kv_value_stop(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'&' | b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'' | b'>' | b'|'
        )
}

fn is_cli_flag_non_value_start(b: u8) -> bool {
    matches!(
        b,
        b'\r' | b'\n' | b',' | b';' | b')' | b']' | b'}' | b'>' | b'|' | b'&'
    )
}

fn scan_quoted_value_end(bytes: &[u8], start: usize, quote: ValueQuote) -> usize {
    let mut p = start;
    match quote {
        ValueQuote::Single | ValueQuote::Double => {
            let q = if quote == ValueQuote::Double {
                b'"'
            } else {
                b'\''
            };
            while p < bytes.len() && bytes[p] != q && bytes[p] != b'\r' && bytes[p] != b'\n' {
                if bytes[p] == b'\\'
                    && p + 1 < bytes.len()
                    && bytes[p + 1] != b'\r'
                    && bytes[p + 1] != b'\n'
                {
                    p += 2;
                } else {
                    p += 1;
                }
            }
        }
        ValueQuote::EscapedDouble => {
            while p < bytes.len() && bytes[p] != b'\r' && bytes[p] != b'\n' {
                if bytes[p..].starts_with(ESCAPED_FOUR_BS)
                    || bytes[p..].starts_with(ESCAPED_INNER_QUOTE)
                {
                    p += 4;
                } else if bytes[p..].starts_with(ESCAPED_QUOTE) {
                    break;
                } else {
                    p += 1;
                }
            }
        }
        ValueQuote::None => {
            while p < bytes.len() && !is_kv_value_stop(bytes[p]) {
                p += 1;
            }
        }
    }
    p
}

fn scan_digest_param_end(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut p = start;
    let mut saw_eq = false;
    while p < bytes.len() {
        let b = bytes[p];
        if b == b'=' {
            saw_eq = true;
            p += 1;
            if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
                let q = if bytes[p] == b'"' {
                    ValueQuote::Double
                } else {
                    ValueQuote::Single
                };
                p = scan_quoted_value_end(bytes, p + 1, q);
                if p < bytes.len()
                    && ((q == ValueQuote::Double && bytes[p] == b'"')
                        || (q == ValueQuote::Single && bytes[p] == b'\''))
                {
                    p += 1;
                }
            }
            continue;
        }
        if is_kv_value_stop(b) {
            break;
        }
        p += 1;
    }
    (p, saw_eq)
}

fn scan_digest_unquoted_end(bytes: &[u8], start: usize) -> usize {
    let (mut p, saw_eq) = scan_digest_param_end(bytes, start);
    if !saw_eq {
        return p;
    }
    while p < bytes.len() && bytes[p] == b',' {
        let mut next = p + 1;
        while next < bytes.len() && (bytes[next] == b' ' || bytes[next] == b'\t') {
            next += 1;
        }
        let mut k = next;
        while k < bytes.len() && is_key_byte(bytes[k]) {
            k += 1;
        }
        if k > next && k < bytes.len() && bytes[k] == b'=' {
            let (next_end, _) = scan_digest_param_end(bytes, next);
            p = next_end;
        } else {
            break;
        }
    }
    p
}

fn consume_closing_quote_and_some(
    out: &mut String,
    bytes: &[u8],
    mut pos: usize,
    quote: ValueQuote,
    in_some: bool,
) -> usize {
    match quote {
        ValueQuote::Double => {
            if pos < bytes.len() && bytes[pos] == b'"' {
                out.push('"');
                pos += 1;
            }
        }
        ValueQuote::Single => {
            if pos < bytes.len() && bytes[pos] == b'\'' {
                out.push('\'');
                pos += 1;
            }
        }
        ValueQuote::EscapedDouble => {
            if bytes[pos..].starts_with(ESCAPED_QUOTE) {
                out.push_str("\\\"");
                pos += 2;
            }
        }
        ValueQuote::None => {}
    }
    if in_some && pos < bytes.len() && bytes[pos] == b')' {
        out.push(')');
        pos += 1;
    }
    pos
}

fn redact_kv_secrets(input: &str) -> String {
    if !input.contains('=') && !input.contains(':') && !input.contains("--") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let key_match: Option<(usize, usize, usize, bool)> =
            if bytes[i..].starts_with(ESCAPED_QUOTE) {
                let k_start = i + 2;
                let mut k_end = k_start;
                while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                    k_end += 1;
                }
                if k_end > k_start && bytes[k_end..].starts_with(ESCAPED_QUOTE) {
                    Some((k_start, k_end, k_end + 2, true))
                } else {
                    None
                }
            } else if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                let k_start = i + 1;
                let mut k_end = k_start;
                while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                    k_end += 1;
                }
                if k_end > k_start && k_end < bytes.len() && bytes[k_end] == q {
                    Some((k_start, k_end, k_end + 1, true))
                } else {
                    None
                }
            } else if is_key_byte(bytes[i]) && (i == 0 || !is_key_byte(bytes[i - 1])) {
                let k_start = i;
                let mut k_end = k_start;
                while k_end < bytes.len() && is_key_byte(bytes[k_end]) {
                    k_end += 1;
                }
                Some((k_start, k_end, k_end, false))
            } else {
                None
            };

        if let Some((k_start, k_end, after_key, key_quoted)) = key_match {
            let key_lower = &lower[k_start..k_end];
            let kind = classify_sensitive_kv_key(key_lower);
            if kind != SensitiveKeyKind::None {
                let mut sep = after_key;
                while sep < bytes.len() && (bytes[sep] == b' ' || bytes[sep] == b'\t') {
                    sep += 1;
                }
                let sep_match = if sep < bytes.len() && bytes[sep] == b'=' {
                    Some((SepKind::Equals, sep + 1))
                } else if sep < bytes.len()
                    && bytes[sep] == b':'
                    && !(sep + 1 < bytes.len() && bytes[sep + 1] == b':')
                {
                    Some((SepKind::Colon, sep + 1))
                } else if !key_quoted
                    && matches!(kind, SensitiveKeyKind::Secret | SensitiveKeyKind::BarePass)
                    && bytes[k_start..k_end].starts_with(b"--")
                    && sep > after_key
                    && sep < bytes.len()
                    && !bytes[sep..].starts_with(b"--")
                    && !is_cli_flag_non_value_start(bytes[sep])
                {
                    Some((SepKind::CliSpace, sep))
                } else {
                    None
                };

                if let Some((sep_kind, val_scan_start)) = sep_match {
                    let mut p = val_scan_start;
                    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                        p += 1;
                    }
                    let in_some = if bytes[p..].starts_with(b"Some(") {
                        p += 5;
                        while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
                            p += 1;
                        }
                        true
                    } else {
                        false
                    };
                    let val_quote = if bytes[p..].starts_with(ESCAPED_QUOTE) {
                        p += 2;
                        ValueQuote::EscapedDouble
                    } else if p < bytes.len() && bytes[p] == b'"' {
                        p += 1;
                        ValueQuote::Double
                    } else if p < bytes.len() && bytes[p] == b'\'' {
                        p += 1;
                        ValueQuote::Single
                    } else {
                        ValueQuote::None
                    };

                    let trimmed_key = key_lower.trim_start_matches('-');
                    // Preserve HTTP `Authorization` / `Proxy-Authorization` auth scheme name
                    // (`Bearer`, `Basic`, `Token`, `Digest`) while redacting the credential.
                    if is_auth_header_key(trimmed_key) {
                        let mut scheme_pos = p;
                        while scheme_pos < bytes.len()
                            && (bytes[scheme_pos] == b' ' || bytes[scheme_pos] == b'\t')
                        {
                            scheme_pos += 1;
                        }
                        if let Some((slen, is_digest)) =
                            match_auth_scheme(&lower_bytes[scheme_pos..])
                        {
                            let mut cred_start = scheme_pos + slen;
                            while cred_start < bytes.len()
                                && (bytes[cred_start] == b' ' || bytes[cred_start] == b'\t')
                            {
                                cred_start += 1;
                            }
                            let cred_end = if val_quote == ValueQuote::None && is_digest {
                                scan_digest_unquoted_end(bytes, cred_start)
                            } else {
                                scan_quoted_value_end(bytes, cred_start, val_quote)
                            };
                            out.push_str(&input[i..cred_start]);
                            if cred_end > cred_start {
                                out.push_str("**********");
                            }
                            i = consume_closing_quote_and_some(
                                &mut out, bytes, cred_end, val_quote, in_some,
                            );
                            continue;
                        }
                    }

                    let v_start = p;
                    let mut v_end = scan_quoted_value_end(bytes, v_start, val_quote);
                    let initial_val = &input[v_start..v_end];

                    let exempt = v_end == v_start
                        || (kind == SensitiveKeyKind::BarePass
                            && if sep_kind == SepKind::CliSpace {
                                is_benign_cli_pass_value(initial_val)
                            } else {
                                is_benign_pass_value(initial_val)
                            })
                        || (kind == SensitiveKeyKind::BooleanStatusPrefixed
                            && is_bool_flag_value(initial_val))
                        || (!key_quoted
                            && sep_kind == SepKind::Colon
                            && !in_some
                            && val_quote == ValueQuote::None
                            && is_colon_prose(initial_val, &input[v_end..]));

                    if exempt {
                        out.push_str(&input[i..v_end]);
                        i = consume_closing_quote_and_some(
                            &mut out, bytes, v_end, val_quote, in_some,
                        );
                        continue;
                    }

                    // For unquoted HTTP `Cookie:` / `Set-Cookie:` headers, continue consuming
                    // semicolon-delimited cookie pairs/attributes belonging to the same header.
                    if val_quote == ValueQuote::None
                        && sep_kind == SepKind::Colon
                        && is_cookie_header_key(trimmed_key)
                    {
                        while v_end < bytes.len() && bytes[v_end] == b';' {
                            let mut next = v_end + 1;
                            while next < bytes.len()
                                && (bytes[next] == b' ' || bytes[next] == b'\t')
                            {
                                next += 1;
                            }
                            if next < bytes.len() && !is_kv_value_stop(bytes[next]) {
                                v_end = scan_quoted_value_end(bytes, next, ValueQuote::None);
                            } else {
                                break;
                            }
                        }
                    }

                    out.push_str(&input[i..v_start]);
                    out.push_str("**********");
                    i = consume_closing_quote_and_some(&mut out, bytes, v_end, val_quote, in_some);
                    continue;
                }
            }
            if !key_quoted {
                out.push_str(&input[i..k_end]);
                i = k_end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
