use super::RuntimeLogEntry;
use crate::config::LogFormat;
use jiff::tz::Offset;
use jiff::Timestamp;
use std::fmt;

pub(super) fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn format_utc_timestamp(ts: Timestamp) -> String {
    let dt = Offset::UTC.to_datetime(ts);
    let ms = dt.subsec_nanosecond() / 1_000_000;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        ms
    )
}

fn is_unicode_log_control(c: char) -> bool {
    matches!(
        c,
        '\u{0080}'..='\u{009F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn needs_text_log_escaping(c: char) -> bool {
    (c as u32) < 0x20 || c == '\x7f' || is_unicode_log_control(c)
}

fn push_escaped_text_log_controls(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let _ = fmt::Write::write_fmt(out, format_args!("\\x{:02x}", c as u32));
            }
            c if is_unicode_log_control(c) => {
                let _ = fmt::Write::write_fmt(out, format_args!("\\u{{{:04X}}}", c as u32));
            }
            c => out.push(c),
        }
    }
}

pub(super) fn sanitize_log_metadata(value: String) -> String {
    if !value.chars().any(needs_text_log_escaping) {
        return value;
    }
    let mut out = String::with_capacity(value.len());
    push_escaped_text_log_controls(&mut out, &value);
    out
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    if idx == 0 {
        return 0;
    }
    let mut i = idx.min(s.len()) - 1;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn json_string_inner_len(s: &str) -> usize {
    let mut len = 0usize;
    for ch in s.chars() {
        len += match ch {
            '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
    }
    len
}

fn truncate_str_for_json_budget(s: &str, max_encoded_bytes: usize) -> &str {
    if max_encoded_bytes == 0 || s.is_empty() {
        return "";
    }
    let initial = floor_char_boundary(s, max_encoded_bytes);
    if json_string_inner_len(&s[..initial]) <= max_encoded_bytes {
        return &s[..initial];
    }
    let mut used = 0usize;
    let mut cut = 0usize;
    for (idx, ch) in s[..initial].char_indices() {
        let ch_len = match ch {
            '"' | '\\' | '\x08' | '\x0c' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
        if used + ch_len > max_encoded_bytes {
            break;
        }
        used += ch_len;
        cut = idx + ch.len_utf8();
    }
    &s[..cut]
}

fn serialize_json_entry(
    ts_str: Option<&str>,
    level: &str,
    component: Option<&str>,
    nzo_id: Option<&str>,
    server: Option<&str>,
    message: &str,
    truncated: bool,
) -> String {
    let mut map = serde_json::Map::new();
    if let Some(ts) = ts_str {
        map.insert("ts".into(), serde_json::Value::String(ts.to_string()));
    }
    map.insert("level".into(), serde_json::Value::String(level.to_string()));
    if let Some(comp) = component {
        map.insert(
            "component".into(),
            serde_json::Value::String(comp.to_string()),
        );
    }
    if let Some(id) = nzo_id {
        map.insert("nzo_id".into(), serde_json::Value::String(id.to_string()));
    }
    if let Some(srv) = server {
        map.insert("server".into(), serde_json::Value::String(srv.to_string()));
    }
    map.insert(
        "message".into(),
        serde_json::Value::String(message.to_string()),
    );
    if truncated {
        map.insert("truncated".into(), serde_json::Value::Bool(true));
    }
    serde_json::Value::Object(map).to_string()
}

fn format_json_entry_with_budget(
    ts_str: Option<&str>,
    level: &str,
    component: Option<&str>,
    nzo_id: Option<&str>,
    server: Option<&str>,
    message: &str,
    max_json_bytes: usize,
) -> Option<String> {
    let skeleton = serialize_json_entry(ts_str, level, component, nzo_id, server, "", true);
    if skeleton.len() > max_json_bytes {
        return None;
    }
    let budget = max_json_bytes - skeleton.len();
    let mut cut = truncate_str_for_json_budget(message, budget).len();
    let mut candidate = serialize_json_entry(
        ts_str,
        level,
        component,
        nzo_id,
        server,
        &message[..cut],
        true,
    );
    while candidate.len() > max_json_bytes && cut > 0 {
        cut = prev_char_boundary(message, cut);
        candidate = serialize_json_entry(
            ts_str,
            level,
            component,
            nzo_id,
            server,
            &message[..cut],
            true,
        );
    }
    if candidate.len() <= max_json_bytes {
        Some(candidate)
    } else {
        Some(skeleton)
    }
}

/// Format a [`RuntimeLogEntry`] in either compact human-readable text or structured JSON.
pub fn format_log_entry(entry: &RuntimeLogEntry, format: LogFormat) -> String {
    format_log_entry_bounded(entry, format, None)
}

/// Format a [`RuntimeLogEntry`] in compact text or structured JSON, optionally bounding the
/// serialized JSON line (including its trailing `\n`) to `max_line_bytes` while keeping the output
/// strictly valid JSON with `"truncated": true`.
pub fn format_log_entry_bounded(
    entry: &RuntimeLogEntry,
    format: LogFormat,
    max_line_bytes: Option<usize>,
) -> String {
    let ts = Timestamp::from_millisecond(entry.time_ms)
        .unwrap_or_else(|_| Timestamp::from_second(entry.time).unwrap_or(Timestamp::UNIX_EPOCH));
    match format {
        LogFormat::Text => {
            let mut out = String::with_capacity(64 + entry.message.len());
            out.push_str(&format_utc_timestamp(ts));
            out.push(' ');
            let level_clean = if entry.level_name.chars().any(needs_text_log_escaping) {
                let mut s = String::with_capacity(entry.level_name.len());
                push_escaped_text_log_controls(&mut s, &entry.level_name);
                s
            } else {
                entry.level_name.clone()
            };
            let _ = fmt::Write::write_fmt(&mut out, format_args!("{level_clean:<7}"));
            out.push_str(" [");
            push_escaped_text_log_controls(&mut out, &entry.component);
            out.push(']');
            if let Some(ref id) = entry.nzo_id {
                out.push_str(" nzo_id=");
                push_escaped_text_log_controls(&mut out, id);
            }
            if let Some(ref srv) = entry.server {
                out.push_str(" server=");
                push_escaped_text_log_controls(&mut out, srv);
            }
            if !entry.message.is_empty() {
                out.push(' ');
                push_escaped_text_log_controls(&mut out, &entry.message);
            }
            out
        }
        LogFormat::Json => {
            let ts_str = ts.to_string();
            let full = serialize_json_entry(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                entry.nzo_id.as_deref(),
                entry.server.as_deref(),
                &entry.message,
                false,
            );
            let Some(cap) = max_line_bytes.filter(|&c| c >= 64) else {
                return full;
            };
            let max_json_bytes = cap.saturating_sub(1);
            if full.len() <= max_json_bytes {
                return full;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                entry.nzo_id.as_deref(),
                entry.server.as_deref(),
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                entry.nzo_id.as_deref(),
                None,
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                Some(&entry.component),
                None,
                None,
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            if let Some(bounded) = format_json_entry_with_budget(
                Some(&ts_str),
                &entry.level_name,
                None,
                None,
                None,
                &entry.message,
                max_json_bytes,
            ) {
                return bounded;
            }
            format_json_entry_with_budget(
                None,
                &entry.level_name,
                None,
                None,
                None,
                &entry.message,
                max_json_bytes,
            )
            .unwrap_or_else(|| serialize_json_entry(None, "INFO", None, None, None, "", true))
        }
    }
}
