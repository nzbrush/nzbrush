use super::SECRET_MASK;

fn push_redacted_authority(out: &mut String, authority: &str) {
    if let Some(at_pos) = authority.rfind('@') {
        let userinfo = &authority[..at_pos];
        if let Some(colon) = userinfo.find(':') {
            out.push_str(&userinfo[..colon + 1]);
            out.push_str(SECRET_MASK);
        } else {
            out.push_str(SECRET_MASK);
        }
        out.push('@');
        out.push_str(&authority[at_pos + 1..]);
    } else {
        out.push_str(authority);
    }
}

fn is_slack_id_segment(seg: &str, prefixes: &[u8]) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2
        && prefixes.contains(&bytes[0])
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_telegram_bot_segment(seg: &str, is_telegram_host: bool) -> bool {
    if seg.len() <= 3 || !seg.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("bot")) {
        return false;
    }
    if is_telegram_host {
        return true;
    }
    let mut rest = &seg[3..];
    if rest.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("bot")) {
        rest = &rest[3..];
    }
    let digit_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_end == 0 {
        return false;
    }
    let after_digits = &rest[digit_end..];
    if let Some(tok) = after_digits.strip_prefix(':') {
        !tok.is_empty()
    } else if after_digits
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case("%3a"))
    {
        after_digits.len() > 3
    } else {
        false
    }
}

fn is_discord_api_version(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2
        && (bytes[0] == b'v' || bytes[0] == b'V')
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
}

fn redact_nth_non_empty_path_segment(path: &str, target_ordinal: usize) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    let mut seen = 0usize;
    let mut changed = false;
    for seg in &mut segs {
        if !seg.is_empty() {
            if seen == target_ordinal {
                *seg = SECRET_MASK;
                changed = true;
                break;
            }
            seen += 1;
        }
    }
    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

fn redact_last_non_empty_path_segment(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    for seg in segs.iter_mut().rev() {
        if !seg.is_empty() {
            *seg = SECRET_MASK;
            return segs.join("/");
        }
    }
    path.to_string()
}

fn is_slack_token_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let is_xox = bytes.len() >= 6
        && bytes[..3].eq_ignore_ascii_case(b"xox")
        && bytes[3].is_ascii_alphabetic()
        && matches!(bytes[4], b'-' | b'.');
    let is_xapp = bytes.len() >= 6 && bytes[..5].eq_ignore_ascii_case(b"xapp-");
    is_xox || is_xapp
}

fn redact_all_non_empty_path_segments(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    let mut changed = false;
    for seg in &mut segs {
        if !seg.is_empty() {
            *seg = SECRET_MASK;
            changed = true;
        }
    }
    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

fn redact_slack_apprise_path(path: &str, host_is_bot_token: bool) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segs: Vec<&str> = path.split('/').collect();
    let mut changed = false;
    for seg in &mut segs {
        if seg.is_empty() || seg.starts_with('#') || seg.starts_with('@') {
            continue;
        }
        if host_is_bot_token && !is_slack_token_segment(seg) {
            continue;
        }
        *seg = SECRET_MASK;
        changed = true;
    }
    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

fn redact_webhook_path(path: &str, host_lower: &str) -> String {
    if path.is_empty() || !path.contains('/') {
        return path.to_string();
    }
    let mut segs: Vec<std::borrow::Cow<'_, str>> =
        path.split('/').map(std::borrow::Cow::Borrowed).collect();
    let mut changed = false;

    // 1. Telegram Bot API (`.../bot<id>:<token>/...`, plus malformed/percent-encoded variants
    //    and any `bot<non-empty>` segment on `api.telegram.org`) and Slack OAuth/Bot tokens
    //    (`xox*-...`, `xapp-...`)
    let is_telegram_host = host_lower.trim_end_matches('.') == "api.telegram.org";
    for seg in &mut segs {
        if is_telegram_bot_segment(seg, is_telegram_host) {
            *seg = std::borrow::Cow::Owned(format!("bot{SECRET_MASK}"));
            changed = true;
        } else if is_slack_token_segment(seg) {
            *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
            changed = true;
        }
    }

    // 2. Discord webhooks: `/api/webhooks/<id>/<token>` or `/api/v<N>/webhooks/<id>/<token>`
    let len = segs.len();
    for idx in 0..len {
        if segs[idx].eq_ignore_ascii_case("api") {
            if idx + 3 < len
                && segs[idx + 1].eq_ignore_ascii_case("webhooks")
                && !segs[idx + 2].is_empty()
                && !segs[idx + 3].is_empty()
            {
                segs[idx + 3] = std::borrow::Cow::Borrowed(SECRET_MASK);
                changed = true;
            } else if idx + 4 < len
                && is_discord_api_version(&segs[idx + 1])
                && segs[idx + 2].eq_ignore_ascii_case("webhooks")
                && !segs[idx + 3].is_empty()
                && !segs[idx + 4].is_empty()
            {
                segs[idx + 4] = std::borrow::Cow::Borrowed(SECRET_MASK);
                changed = true;
            }
        }
    }

    // Mattermost incoming webhooks can live under a reverse proxy prefix.
    for idx in 1..len {
        if segs[idx - 1].eq_ignore_ascii_case("hooks") && !segs[idx].is_empty() {
            segs[idx] = std::borrow::Cow::Borrowed(SECRET_MASK);
            changed = true;
        }
    }

    // 3. Slack HTTPS webhooks:
    //    - `/services/<T...>/<B...>/<TOKEN>[/...]` -> preserve `<T...>/<B...>`, mask `<TOKEN>`
    //    - `/services/xox*[/...]` -> mask the `xox*` token and any subsequent segments
    //    - `/triggers/<...>` and `/workflows/<...>` -> mask secret path segments
    let is_slack_host = host_lower.contains("slack");
    for idx in 0..len {
        if segs[idx].eq_ignore_ascii_case("services") {
            if idx + 1 < len && segs[idx + 1] == SECRET_MASK {
                for seg in &mut segs[idx + 2..] {
                    if !seg.is_empty() {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            } else if idx + 3 < len
                && !segs[idx + 1].is_empty()
                && !segs[idx + 2].is_empty()
                && !segs[idx + 3].is_empty()
            {
                let looks_like_slack = (is_slack_id_segment(&segs[idx + 1], b"TE")
                    && is_slack_id_segment(&segs[idx + 2], b"B"))
                    || is_slack_host;
                if looks_like_slack {
                    for seg in &mut segs[idx + 3..] {
                        if !seg.is_empty() {
                            *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                            changed = true;
                        }
                    }
                }
            } else if is_slack_host {
                for seg in &mut segs[idx + 1..] {
                    if !seg.is_empty() && !is_slack_id_segment(seg, b"TEB") {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            }
        } else if segs[idx].eq_ignore_ascii_case("triggers")
            || segs[idx].eq_ignore_ascii_case("workflows")
        {
            if is_slack_host {
                for seg in &mut segs[idx + 1..] {
                    if !seg.is_empty() {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            } else if idx + 2 < len && is_slack_id_segment(&segs[idx + 1], b"TE") {
                for seg in &mut segs[idx + 2..] {
                    if !seg.is_empty() {
                        *seg = std::borrow::Cow::Borrowed(SECRET_MASK);
                        changed = true;
                    }
                }
            }
        }
    }

    if changed {
        segs.join("/")
    } else {
        path.to_string()
    }
}

/// Mask userinfo credentials, webhook/bot path tokens, and sensitive query parameters in a URL
/// for safe API display and runtime logging.
pub fn redact_url_secrets(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let Some(scheme_pos) = raw.find("://") else {
        return SECRET_MASK.to_string();
    };
    let scheme_lower = raw[..scheme_pos].to_ascii_lowercase();
    let after_scheme = scheme_pos + 3;
    let mut out = String::with_capacity(raw.len());
    out.push_str(&raw[..after_scheme]);
    let rest = &raw[after_scheme..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    let (before_frag, frag) = if scheme_lower == "slack" {
        // In Apprise `slack://` URLs, `#channel` is a channel target in the path rather than a
        // URI fragment, and query parameters may follow `#channel`.
        (tail, "")
    } else {
        match tail.find('#') {
            Some(f) => (&tail[..f], &tail[f..]),
            None => (tail, ""),
        }
    };
    let (path, query) = match before_frag.find('?') {
        Some(q) => (&before_frag[..q], Some(&before_frag[q + 1..])),
        None => (before_frag, None),
    };

    match scheme_lower.as_str() {
        // Apprise API embeds its configuration key in the last path segment.
        // Hide the entire path and parameters even for malformed gateway URLs.
        "apprise" | "apprises" => {
            out.push_str(authority.rsplit('@').next().unwrap_or_default());
            out.push('/');
            out.push_str(SECRET_MASK);
            return out;
        }
        // String-level authority scrubbing avoids `url::Url::parse` failures on `tgram://`
        // bot tokens containing `:` (which otherwise fail with `InvalidPort`).
        "tgram" | "pbul" => {
            if !authority.is_empty() {
                out.push_str(SECRET_MASK);
            }
            out.push_str(path);
        }
        "pover" => {
            if authority.contains('@') {
                out.push_str(SECRET_MASK);
                out.push('@');
                out.push_str(SECRET_MASK);
            } else if !authority.is_empty() {
                out.push_str(SECRET_MASK);
            }
            out.push_str(path);
        }
        "discord" => {
            push_redacted_authority(&mut out, authority);
            out.push_str(&redact_nth_non_empty_path_segment(path, 0));
        }
        "slack" => {
            let authority_host = if let Some((user, host)) = authority.rsplit_once('@') {
                if !user.is_empty() {
                    out.push_str(SECRET_MASK);
                }
                out.push('@');
                if !host.is_empty() {
                    out.push_str(SECRET_MASK);
                }
                host
            } else {
                if !authority.is_empty() {
                    out.push_str(SECRET_MASK);
                }
                authority
            };
            let host_is_bot_token = is_slack_token_segment(authority_host);
            out.push_str(&redact_slack_apprise_path(path, host_is_bot_token));
        }
        "gotify" | "gotifys" | "mmost" | "mmosts" => {
            push_redacted_authority(&mut out, authority);
            out.push_str(&redact_last_non_empty_path_segment(path));
        }
        "ntfy" | "ntfys" => {
            // Topic names can be access secrets, including the bare cloud shorthand.
            if path.trim_matches('/').is_empty() {
                out.push_str(SECRET_MASK);
            } else {
                push_redacted_authority(&mut out, authority);
                out.push_str(&redact_all_non_empty_path_segments(path));
            }
        }
        "bark" | "barks" => {
            push_redacted_authority(&mut out, authority);
            out.push_str(&redact_all_non_empty_path_segments(path));
        }
        _ => {
            push_redacted_authority(&mut out, authority);
            let host_port = authority
                .rfind('@')
                .map(|at| &authority[at + 1..])
                .unwrap_or(authority);
            let host_lower = host_port
                .split(':')
                .next()
                .unwrap_or(host_port)
                .to_ascii_lowercase();
            out.push_str(&redact_webhook_path(path, &host_lower));
        }
    }

    append_redacted_query(&mut out, query);
    out.push_str(frag);
    out
}

/// Redact credentials, webhook/bot path tokens, and sensitive query parameters from every URL
/// embedded anywhere in `text`, including URLs wrapped in parentheses, quotes, or trailing
/// punctuation (e.g. HTTP client errors and Apprise schemes).
pub fn redact_urls_in_text(text: &str) -> String {
    if !text.contains("://") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix = &rest[..scheme_pos];
        let scheme_start = prefix
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        out.push_str(&prefix[..scheme_start]);
        let url_and_after = &rest[scheme_start..];
        let mut url_end = url_and_after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')'))
            .unwrap_or(url_and_after.len());
        while url_end > 0
            && matches!(
                url_and_after.as_bytes()[url_end - 1],
                b'.' | b',' | b';' | b':' | b']' | b'\\'
            )
        {
            url_end -= 1;
        }
        let raw_url = &url_and_after[..url_end];
        out.push_str(&redact_url_secrets(raw_url));
        rest = &url_and_after[url_end..];
    }
    out.push_str(rest);
    out
}

fn append_redacted_query(out: &mut String, query: Option<&str>) {
    if let Some(query_str) = query {
        out.push('?');
        for (idx, pair) in query_str.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, v)) = pair.split_once('=') {
                if !v.is_empty() && is_sensitive_or_signed_query_key(k) {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(SECRET_MASK);
                } else {
                    out.push_str(pair);
                }
            } else {
                out.push_str(pair);
            }
        }
    }
}

pub(super) fn decode_percent_ascii_lower(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                decoded.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            decoded.push(b' ');
            i += 1;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&decoded)
        .trim()
        .to_ascii_lowercase()
}

fn is_classic_credential_query_key(kl: &str) -> bool {
    kl.contains("token")
        || kl.contains("key")
        || kl.contains("secret")
        || kl.contains("pass")
        || kl.contains("auth")
        || kl == "api"
}

/// Returns true when a URL query parameter name is credential-bearing or signed-URL-related
/// (including percent-encoded key names such as `%61pikey`, `api%5Fkey`, or `x%2Damz%2Dsignature`).
pub fn is_sensitive_or_signed_query_key(raw_key: &str) -> bool {
    let kl = decode_percent_ascii_lower(raw_key);
    if kl.is_empty() {
        return false;
    }
    is_classic_credential_query_key(&kl) || is_signed_query_key(&kl)
}

fn is_signed_query_key(kl: &str) -> bool {
    kl.contains("signature")
        || kl.contains("hmac")
        || kl.contains("credential")
        || kl.contains("dlhash")
        || kl.starts_with("x-amz-")
        || kl.starts_with("x_amz_")
        || kl.starts_with("x-goog-")
        || kl.starts_with("x_goog_")
        || matches!(
            kl,
            "sig"
                | "hash"
                | "h"
                | "r"
                | "i"
                | "digest"
                | "mac"
                | "jwt"
                | "session"
                | "nonce"
                | "sign"
                | "dl"
                | "access"
        )
        || kl.ends_with("-sig")
        || kl.ends_with("_sig")
        || kl.ends_with("-hash")
        || kl.ends_with("_hash")
        || kl.ends_with("-digest")
        || kl.ends_with("_digest")
        || kl.ends_with("-mac")
        || kl.ends_with("_mac")
        || kl.ends_with("-sign")
        || kl.ends_with("_sign")
        || kl.ends_with("-nonce")
        || kl.ends_with("_nonce")
        || kl.ends_with("-session")
        || kl.ends_with("_session")
        || kl.ends_with("-access")
        || kl.ends_with("_access")
}

pub(super) fn should_collect_query_secret_value(raw_key: &str, value: &str) -> bool {
    if value.is_empty() || value == SECRET_MASK {
        return false;
    }
    let kl = decode_percent_ascii_lower(raw_key);
    if is_classic_credential_query_key(&kl) {
        return true;
    }
    // For signed-URL parameters (e.g. `dl=1`, `i=999`, `h=<hash>`), only extract values
    // long enough to avoid replacing single-digit flags in arbitrary error messages/titles.
    is_sensitive_or_signed_query_key(raw_key) && value.len() >= 6
}
