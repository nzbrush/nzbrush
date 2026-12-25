use super::*;
use serde_json::Value;

use crate::rss::metadata::push;
pub use crate::rss::metadata::SearchMetadata;

#[derive(Debug, Clone, Copy)]
pub enum ReleaseLookup {
    Details,
    MediaInfo,
    Nfo,
}
impl ReleaseLookup {
    pub fn operation(self) -> &'static str {
        match self {
            Self::Details => "details",
            Self::MediaInfo => "mediainfo",
            Self::Nfo => "info",
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum LookupError {
    Missing,
    Quota,
    Unavailable,
    Changed,
}

pub(crate) struct MetadataRequest<'a> {
    pub cfg: &'a Config,
    pub idx: &'a IndexerConfig,
    pub scheduler: &'a OriginHttpScheduler,
    pub cancel: &'a Arc<Notify>,
    pub check: PreSendCheck,
    pub on_abort: Box<dyn FnOnce() + Send>,
}

pub(crate) async fn lookup(
    req: MetadataRequest<'_>,
    kind: ReleaseLookup,
    id: &str,
) -> Result<Vec<(String, String)>, LookupError> {
    let guard = LocalAbortGuard::new(Some(req.on_abort));
    let idx = req.idx;
    let mut url = super::indexer_endpoint(&idx.url).map_err(|_| LookupError::Unavailable)?;
    let credentials = !idx.api_key.is_empty() || url_has_credentials_or_signature(&url);
    validate_credentialed_http_scheme(&url, credentials).map_err(|_| LookupError::Unavailable)?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("t", kind.operation())
            .append_pair("id", id);
        if matches!(kind, ReleaseLookup::Nfo) {
            // Request the plain document in one quota-counted lookup. Different
            // indexers recognize one or the other of these output selectors.
            pairs.append_pair("raw", "1").append_pair("o", "file");
        }
        if matches!(kind, ReleaseLookup::MediaInfo) {
            pairs.append_pair("o", "json");
        }
        if !idx.api_key.is_empty() {
            pairs.append_pair("apikey", &idx.api_key);
        }
    }
    let scope = AuthScopeKey::for_indexer(&idx.id, &idx.name, idx.credential_version);
    let mut trace = IndexerTestDiagnostics::default();
    let (body, permit) = fetch_indexer_xml_scheduled(
        req.cfg,
        idx,
        url,
        credentials,
        Some(req.scheduler),
        Some(req.cancel),
        Some(scope),
        Some(req.check.clone()),
        guard,
        matches!(kind, ReleaseLookup::Nfo),
        Some(&mut trace),
    )
    .await
    .map_err(|_| match (trace.api_code, trace.http_status) {
        (Some(300), _) => LookupError::Missing,
        (Some(429 | 500 | 501), _) | (_, Some(429)) => LookupError::Quota,
        _ => LookupError::Unavailable,
    })?;
    if let Some(p) = permit {
        p.finish_success();
    }
    (req.check)().map_err(|_| LookupError::Changed)?;
    tokio::task::spawn_blocking(move || decode_lookup(kind, body))
        .await
        .map_err(|_| LookupError::Unavailable)?
}

fn decode_lookup(kind: ReleaseLookup, body: String) -> Result<Vec<(String, String)>, LookupError> {
    if body.len() > 1024 * 1024 {
        return Err(LookupError::Unavailable);
    }
    if body.trim().is_empty() {
        return Err(LookupError::Missing);
    }
    let mut rows = Vec::new();
    if let Ok(json) = serde_json::from_str::<Value>(&body) {
        if let Some(code) = json
            .pointer("/error/code")
            .or_else(|| json.get("code"))
            .or_else(|| json.pointer("/error/@attributes/code"))
            .or_else(|| json.pointer("/@attributes/code"))
        {
            return Err(
                match code
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .or_else(|| code.as_u64())
                {
                    Some(300) => LookupError::Missing,
                    Some(429 | 500 | 501) => LookupError::Quota,
                    _ => LookupError::Unavailable,
                },
            );
        }
        if json.get("error").is_none() && !matches!(kind, ReleaseLookup::Nfo) {
            json_fields(&mut rows, "", &json);
        }
    } else if matches!(kind, ReleaseLookup::Nfo) {
        return nfo_text(body)
            .map(|text| vec![("nfo".to_owned(), text)])
            .ok_or(LookupError::Unavailable);
    } else {
        rows = parse(&body);
    }
    if rows.is_empty() {
        Err(LookupError::Unavailable)
    } else {
        Ok(rows)
    }
}

// Preserve UTF-8. Legacy scene releases commonly use DOS line drawing characters.
pub(super) fn decode_nfo(mut raw: Vec<u8>) -> String {
    // A DOS EOF marker may precede an optional COMNT block and a fixed
    // 128-byte SAUCE record. Never display the binary trailer as text.
    if let Some((start, record)) = raw.len().checked_sub(128).map(|i| (i, &raw[i..])) {
        if record.starts_with(b"SAUCE00") {
            let comments = usize::from(record[104]);
            let mut end = start;
            if comments > 0 {
                if let Some(i) = start.checked_sub(5 + comments * 64) {
                    if raw[i..start].starts_with(b"COMNT") {
                        end = i;
                    }
                }
            }
            if end > 0 && raw[end - 1] == 0x1a {
                raw.truncate(end);
            }
        }
    }
    if raw.last() == Some(&0x1a) {
        raw.pop();
    }
    const HIGH: [char; 128] = [
        'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ',
        'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú',
        'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡',
        '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟',
        '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘',
        '┌', '█', '▄', '▌', '▐', '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ',
        '∞', 'φ', 'ε', '∩', '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²',
        '■', '\u{a0}',
    ];
    let text = String::from_utf8(raw).unwrap_or_else(|err| {
        err.into_bytes()
            .into_iter()
            .map(|b| {
                if b.is_ascii() {
                    char::from(b)
                } else {
                    HIGH[usize::from(b - 128)]
                }
            })
            .collect()
    });
    // These DOS decorations also occur in otherwise ASCII-only files.
    text.replace('\x10', "►")
        .replace('\x11', "◄")
        .replace('\x1e', "▲")
        .replace('\x1f', "▼")
}

// t=info is a plain text document. Do not expose upstream error pages,
// structured envelopes, terminal escapes or binary downloads as a release.
fn nfo_text(mut text: String) -> Option<String> {
    if text.len() > 256 * 1024
        || text.trim().is_empty()
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return None;
    }
    let head = text.trim_start_matches('\u{feff}').trim_start();
    if head.starts_with('<')
        || (head.starts_with(['{', '[']) && serde_json::from_str::<Value>(head).is_ok())
    {
        return None;
    }
    text.retain(|c| !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'));
    Some(text)
}

fn json_fields(rows: &mut Vec<(String, String)>, name: &str, val: &Value) {
    if rows.len() >= 128 {
        return;
    }
    match val {
        Value::Array(items) => {
            for v in items {
                json_fields(rows, name, v)
            }
        }
        Value::Object(obj) => {
            for (k, v) in obj {
                if k == "@type" {
                    json_fields(rows, k, v)
                }
            }
            for (k, v) in obj {
                if k != "@type" {
                    json_fields(rows, k, v)
                }
            }
        }
        Value::String(v) => push(rows, name, v),
        Value::Number(_) | Value::Bool(_) => push(rows, name, &val.to_string()),
        _ => {}
    }
}
fn parse(body: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    if body.trim_start().starts_with(['{', '[']) {
        if let Ok(v) = serde_json::from_str::<Value>(body) {
            if v.get("error").is_none() {
                json_fields(&mut rows, "", &v)
            }
        }
        return rows;
    }
    let mut reader = Reader::from_str(body);
    let mut field = String::new();
    let mut depth = 0usize;
    loop {
        match reader.read_event() {
            Ok(ev @ (Event::Start(_) | Event::Empty(_))) => {
                if matches!(ev, Event::Start(_)) {
                    depth += 1;
                }
                if depth > 64 {
                    return Vec::new();
                }
                let (Event::Start(ref tag) | Event::Empty(ref tag)) = ev else {
                    unreachable!()
                };
                field = String::from_utf8_lossy(tag.local_name().as_ref()).to_ascii_lowercase();
                if matches!(field.as_str(), "html" | "error") {
                    return Vec::new();
                }
                let attr = |key: &[u8]| {
                    tag.try_get_attribute(key)
                        .ok()
                        .flatten()
                        .and_then(|a| a.unescape_value().ok().map(|v| v.into_owned()))
                };
                if field == "attr" {
                    if let (Some(k), Some(v)) = (attr(b"name"), attr(b"value")) {
                        push(&mut rows, &k, &v)
                    }
                } else if field == "track" {
                    if let Some(t) = attr(b"type") {
                        push(&mut rows, "type", &t)
                    }
                }
                if matches!(ev, Event::Empty(_)) {
                    field.clear();
                }
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                field.clear();
            }
            Ok(Event::Text(t)) => {
                if let Ok(v) = t.unescape() {
                    push(&mut rows, &field, &v)
                }
            }
            Ok(Event::CData(t)) => push(&mut rows, &field, &String::from_utf8_lossy(&t)),
            Ok(Event::Eof) if depth == 0 => break,
            Err(_) | Ok(Event::Eof | Event::DocType(_)) => return Vec::new(),
            _ => {}
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    #[test]
    fn distinguishes_missing_from_errors_and_untrusted_flags() {
        use super::{decode_lookup, LookupError, ReleaseLookup, SearchMetadata};
        for kind in [ReleaseLookup::Nfo, ReleaseLookup::MediaInfo] {
            assert_eq!(
                decode_lookup(kind, r#"{"error":{"code":"300"}}"#.into()),
                Err(LookupError::Missing)
            );
            assert_eq!(
                decode_lookup(kind, r#"{"code":500}"#.into()),
                Err(LookupError::Quota)
            );
            assert_eq!(
                decode_lookup(kind, "<html>denied</html>".into()),
                Err(LookupError::Unavailable)
            );
        }
        let mut meta = SearchMetadata::default();
        for (name, value) in [
            ("nfo", "0"),
            ("hasmediainfo", "unknown"),
            ("filename", "secret"),
            ("language", "https://secret"),
            ("imdbid", "0"),
        ] {
            meta.attribute(name, value);
        }
        assert!(!meta.nfo && !meta.mediainfo && meta.fields.is_empty());
    }

    #[test]
    fn dos_nfo_trailers_and_arrows_do_not_hide_release_text() {
        let parse = |raw| super::nfo_text(super::decode_nfo(raw));
        assert_eq!(
            parse(b"\x10Title\x11\x1a".to_vec()).as_deref(),
            Some("►Title◄")
        );
        let mut doc = vec![30, 219, 31, 26];
        let mut sauce = [0; 128];
        sauce[..7].copy_from_slice(b"SAUCE00");
        sauce[104] = 1;
        doc.extend(b"COMNT");
        doc.extend([0; 64]);
        doc.extend(sauce);
        assert_eq!(parse(doc).as_deref(), Some("▲█▼"));
        assert!(parse(b"a\x1ab".to_vec()).is_none());
        assert!(parse(b"a\x1bb".to_vec()).is_none());
    }

    #[test]
    fn raw_nfo_preserves_utf8_and_dos_art() {
        assert_eq!(super::decode_nfo("标题 █".as_bytes().to_vec()), "标题 █");
        assert_eq!(
            super::decode_nfo(vec![218, 196, 191, 10, 179, 32, 179]),
            "┌─┐\n│ │"
        );
        assert!(super::nfo_text(super::decode_nfo(vec![179, 0])).is_none());
    }

    use super::*;
    #[test]
    fn nfo_plain_text_only() {
        for body in [
            " ",
            "<?xml version='1.0'?><error/>",
            "<html>login</html>",
            r#"{"error":"bad"}"#,
            "archive\0data",
            "\x1b[31m",
        ] {
            assert!(super::nfo_text(body.into()).is_none());
        }
        assert!(super::nfo_text("x".repeat(256 * 1024 + 1)).is_none());
        let art = "  | title |\n  └───────┘";
        assert_eq!(super::nfo_text(art.into()).as_deref(), Some(art));
    }

    #[test]
    fn restrict_untrusted_metadata_to_bounded_fields() {
        for body in [
            r#"<html><title>login</title></html>"#,
            r#"<error code="300" description="Not available"/>"#,
            r#"{"error":{"title":"private"}}"#,
            "<item><title>truncated",
            "<title>https://example.invalid</title>",
        ] {
            assert!(parse(body).is_empty());
        }
        let rows = parse(
            r#"<MediaInfo><track type="Audio"><Format>AAC</Format><Language><![CDATA[en]]></Language></track></MediaInfo>"#,
        );
        assert_eq!(
            rows,
            vec![
                ("type".into(), "Audio".into()),
                ("format".into(), "AAC".into()),
                ("language".into(), "en".into())
            ]
        );
        assert_eq!(
            parse(&format!("<rss>{}</rss>", "<title>item</title>".repeat(500))).len(),
            128
        );
    }
}
