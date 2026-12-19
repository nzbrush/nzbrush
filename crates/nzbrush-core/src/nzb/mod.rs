mod container;
#[cfg(test)]
mod tests;

pub use container::{
    extract_nzbs_from_container, extract_nzbs_from_container_owned, read_bounded_nzb_stream,
    ExtractedNzbEntry, MAX_NZB_DECOMPRESSED_BYTES,
};

use crate::error::{NzbError, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

/// Parsed NZB metadata from `<head><meta type="...">...</meta></head>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NzbMeta {
    pub title: Option<String>,
    /// True when `<head>` contained multiple `<meta type="title">` tags with conflicting values.
    #[serde(default)]
    pub title_conflict: bool,
    pub password: Option<String>,
    pub category: Option<String>,
    /// All non-empty `<meta type="category">` values in document order.
    #[serde(default)]
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub extra: HashMap<String, String>,
}

impl NzbMeta {
    /// Return all non-empty `<meta type="category">` values in document order,
    /// supporting callers that populate either `categories` or legacy `category`.
    pub fn all_categories(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for c in &self.categories {
            let t = c.trim();
            if !t.is_empty() && !out.contains(&t) {
                out.push(t);
            }
        }
        if let Some(ref c) = self.category {
            let t = c.trim();
            if !t.is_empty() && !out.contains(&t) {
                out.push(t);
            }
        }
        out
    }
}

/// Single NNTP article segment inside an NZB `<file>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NzbSegment {
    pub number: u32,
    pub bytes: u64,
    /// Raw Message-ID without angle brackets (normalized).
    pub message_id: String,
}

impl NzbSegment {
    /// Returns `<message-id>` formatted for NNTP `BODY <...>`.
    pub fn bracketed_id(&self) -> String {
        let trimmed = self.message_id.trim();
        if trimmed.starts_with('<') && trimmed.ends_with('>') {
            trimmed.to_string()
        } else {
            format!("<{}>", trimmed.trim_matches(|c| c == '<' || c == '>'))
        }
    }
}

/// Single file entry inside an NZB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NzbFile {
    pub poster: String,
    pub date: i64,
    pub subject: String,
    pub filename: String,
    pub groups: Vec<String>,
    pub segments: Vec<NzbSegment>,
}

pub use crate::par2::{
    is_par2_filename, is_par2_recovery_filename, par2_base_stem, par2_volume_slice_count,
    parse_par2_volume_spec, Par2VolumeSpec,
};

impl NzbFile {
    pub fn declared_bytes(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.bytes)
            .fold(0, u64::saturating_add)
    }

    pub fn is_par2(&self) -> bool {
        is_par2_filename(&self.filename)
    }

    pub fn is_par2_recovery_volume(&self) -> bool {
        is_par2_recovery_filename(&self.filename)
    }
}

/// Complete parsed NZB document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NzbDocument {
    pub meta: NzbMeta,
    pub files: Vec<NzbFile>,
    /// Content hash over normalized sorted message-ids for duplicate detection.
    pub content_hash: String,
}

impl NzbDocument {
    pub fn total_declared_bytes(&self) -> u64 {
        self.files
            .iter()
            .map(|f| f.declared_bytes())
            .fold(0, u64::saturating_add)
    }

    pub fn total_segments(&self) -> usize {
        self.files.iter().map(|f| f.segments.len()).sum()
    }

    pub fn oldest_post_date(&self) -> Option<i64> {
        self.files.iter().map(|f| f.date).filter(|&d| d > 0).min()
    }

    pub fn newest_post_date(&self) -> Option<i64> {
        self.files.iter().map(|f| f.date).filter(|&d| d > 0).max()
    }

    pub fn compute_content_hash(files: &[NzbFile]) -> String {
        let mut ids: Vec<&str> = files
            .iter()
            .flat_map(|f| f.segments.iter().map(|s| s.message_id.as_str()))
            .collect();
        ids.sort_unstable();
        let mut hasher = digest::Context::new(&digest::SHA256);
        for id in ids {
            hasher.update(id.as_bytes());
            hasher.update(b"\n");
        }
        hex::encode(hasher.finish().as_ref())
    }

    /// Serialize back to valid NZB XML.
    pub fn to_xml(&self) -> String {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        out.push_str("<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n");
        let meta_categories = self.meta.all_categories();
        if self.meta.title.is_some()
            || self.meta.password.is_some()
            || !meta_categories.is_empty()
            || !self.meta.tags.is_empty()
            || !self.meta.extra.is_empty()
        {
            out.push_str("  <head>\n");
            if let Some(ref t) = self.meta.title {
                out.push_str(&format!(
                    "    <meta type=\"title\">{}</meta>\n",
                    xml_escape(t)
                ));
            }
            if let Some(ref p) = self.meta.password {
                out.push_str(&format!(
                    "    <meta type=\"password\">{}</meta>\n",
                    xml_escape(p)
                ));
            }
            for c in meta_categories {
                out.push_str(&format!(
                    "    <meta type=\"category\">{}</meta>\n",
                    xml_escape(c)
                ));
            }
            for tag in &self.meta.tags {
                out.push_str(&format!(
                    "    <meta type=\"tag\">{}</meta>\n",
                    xml_escape(tag)
                ));
            }
            let mut extra_entries: Vec<(&String, &String)> = self.meta.extra.iter().collect();
            extra_entries.sort_by_key(|(k, _)| extra_meta_sort_key(k));
            for (k, v) in extra_entries {
                out.push_str(&format!(
                    "    <meta type=\"{}\">{}</meta>\n",
                    xml_escape(k),
                    xml_escape(v)
                ));
            }
            out.push_str("  </head>\n");
        }
        for file in &self.files {
            out.push_str(&format!(
                "  <file poster=\"{}\" date=\"{}\" subject=\"{}\">\n",
                xml_escape(&file.poster),
                file.date,
                xml_escape(&file.subject)
            ));
            out.push_str("    <groups>\n");
            for g in &file.groups {
                out.push_str(&format!("      <group>{}</group>\n", xml_escape(g)));
            }
            out.push_str("    </groups>\n");
            out.push_str("    <segments>\n");
            for seg in &file.segments {
                out.push_str(&format!(
                    "      <segment bytes=\"{}\" number=\"{}\">{}</segment>\n",
                    seg.bytes,
                    seg.number,
                    xml_escape(&seg.message_id)
                ));
            }
            out.push_str("    </segments>\n");
            out.push_str("  </file>\n");
        }
        out.push_str("</nzb>\n");
        out
    }
}

/// Report returned by NZB parsing, capturing recovery details for `allow_incomplete_nzb`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NzbParseReport {
    pub document: NzbDocument,
    pub warnings: Vec<String>,
    /// True if the input had syntax/structural errors and was salvaged under `allow_incomplete_nzb`.
    pub recovered_incomplete: bool,
    /// True if the NZB is structurally incomplete (salvaged XML errors, dropped invalid segments,
    /// dropped empty files, or missing segment-number gaps).
    #[serde(default)]
    pub incomplete: bool,
    pub recovered_files: usize,
    pub recovered_segments: usize,
    /// Password extracted from `{{password}}` in source filename/title if present.
    pub filename_password: Option<String>,
}

/// Extract declared `encoding="..."` attribute from a leading `<?xml ... ?>` declaration.
fn declared_xml_encoding(data: &[u8]) -> Option<String> {
    let start = data.iter().position(|&b| !b.is_ascii_whitespace())?;
    let rest = &data[start..];
    if !rest.starts_with(b"<?xml") {
        return None;
    }
    let end = rest.windows(2).position(|w| w == b"?>")?;
    let decl = String::from_utf8_lossy(&rest[..end + 2]).to_ascii_lowercase();
    let idx = decl.find("encoding")?;
    let after = decl[idx + "encoding".len()..].trim_start();
    let after = after.strip_prefix('=')?.trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &after[1..];
    let close = inner.find(quote)?;
    Some(inner[..close].trim().to_string())
}

fn decode_windows_1252(data: &[u8]) -> String {
    const CP1252_EXTRA: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    data.iter()
        .map(|&b| {
            if (0x80..=0x9F).contains(&b) {
                CP1252_EXTRA[(b - 0x80) as usize]
            } else {
                b as char
            }
        })
        .collect()
}

/// Decode raw XML bytes strictly as UTF-8 unless an explicit single-byte legacy encoding
/// (`ISO-8859-1` / `Windows-1252`) is declared in the `<?xml... ?>` header.
fn decode_xml_bytes(raw: &[u8]) -> Result<String> {
    // Strip UTF-8 BOM if present
    let data = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    if let Some(enc) = declared_xml_encoding(data) {
        match enc.as_str() {
            "iso-8859-1" | "iso_8859-1" | "latin1" | "latin-1" => {
                return match std::str::from_utf8(data) {
                    Ok(s) => Ok(s.to_string()),
                    Err(_) => Ok(data.iter().map(|&b| b as char).collect()),
                };
            }
            "windows-1252" | "cp1252" => {
                return match std::str::from_utf8(data) {
                    Ok(s) => Ok(s.to_string()),
                    Err(_) => Ok(decode_windows_1252(data)),
                };
            }
            _ => {}
        }
    }

    std::str::from_utf8(data)
        .map(|s| s.to_string())
        .map_err(|e| NzbError::Parse(format!("Invalid UTF-8 byte sequence in NZB: {e}")))
}

/// Tolerantly unescape XML and common HTML character entities (`&quot;`, `&apos;`, `&lt;`,
/// `&gt;`, `&amp;`, `&nbsp;`, `&#...;`, `&#x...;`), leaving any bare or unrecognized `&` intact.
fn unescape_xml_entities_tolerant(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let Some(rel_amp) = memchr::memchr(b'&', &bytes[i..]) else {
            out.push_str(&raw[i..]);
            break;
        };
        out.push_str(&raw[i..i + rel_amp]);
        let amp = i + rel_amp;
        let rest = &bytes[amp + 1..];
        let mut semi_rel = None;
        for (j, &b) in rest.iter().take(16).enumerate() {
            if b == b';' {
                if j > 0 {
                    semi_rel = Some(j);
                }
                break;
            }
            let valid_tok_char = b.is_ascii_alphanumeric() || (j == 0 && b == b'#');
            if !valid_tok_char {
                break;
            }
        }
        if let Some(end) = semi_rel {
            let entity = &raw[amp + 1..amp + 1 + end];
            let decoded: Option<char> = if entity.eq_ignore_ascii_case("quot") {
                Some('"')
            } else if entity.eq_ignore_ascii_case("apos") {
                Some('\'')
            } else if entity.eq_ignore_ascii_case("lt") {
                Some('<')
            } else if entity.eq_ignore_ascii_case("gt") {
                Some('>')
            } else if entity.eq_ignore_ascii_case("amp") {
                Some('&')
            } else if entity.eq_ignore_ascii_case("nbsp") {
                Some(' ')
            } else if entity.starts_with("#x") || entity.starts_with("#X") {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            } else if let Some(dec) = entity.strip_prefix('#') {
                dec.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                None
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i = amp + 1 + end + 1;
                continue;
            }
        }
        out.push('&');
        i = amp + 1;
    }
    out
}

fn decode_attr_value_tolerant(attr: &quick_xml::events::attributes::Attribute<'_>) -> String {
    match attr.unescape_value() {
        Ok(s) => s.into_owned(),
        Err(_) => unescape_xml_entities_tolerant(&String::from_utf8_lossy(&attr.value)),
    }
}

/// Parse an NZB from raw bytes, supporting strict mode and `allow_incomplete_nzb` tolerant mode.
pub fn parse_nzb(raw: &[u8], allow_incomplete: bool) -> Result<NzbParseReport> {
    if raw.is_empty() {
        return Err(NzbError::Parse("Empty NZB input".into()));
    }
    // Bound size to prevent unbounded memory DoS in fuzzing/production (256 MiB max NZB XML)
    const MAX_NZB_BYTES: usize = 256 * 1024 * 1024;
    if raw.len() > MAX_NZB_BYTES {
        return Err(NzbError::Parse(format!(
            "NZB exceeds maximum allowed size ({MAX_NZB_BYTES} bytes)"
        )));
    }

    let mut warnings = Vec::new();
    let text = decode_xml_bytes(raw)?;

    let mut had_syntax_error = false;
    let mut dropped_invalid_segment = false;
    let mut dropped_empty_file = false;
    let mut saw_nzb_open = false;
    let mut saw_nzb_close = false;
    let mut trailing_after_close = false;

    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(false);
    // In tolerant mode, relax end-tag checks so we can salvage truncated XML.
    reader.config_mut().check_end_names = !allow_incomplete;

    let mut meta = NzbMeta::default();
    let mut files: Vec<NzbFile> = Vec::new();

    struct CurrentFile {
        poster: String,
        date: i64,
        subject: String,
        groups: Vec<String>,
        segments: BTreeMap<u32, NzbSegment>,
        seen_numbers: HashSet<u32>,
    }

    let mut cur_file: Option<CurrentFile> = None;
    let mut in_meta_type: Option<String> = None;
    let mut in_group = false;
    let mut cur_segment: Option<(u32, u64)> = None;
    let mut text_buf = String::new();

    let flush_file = |cf: CurrentFile,
                      files: &mut Vec<NzbFile>,
                      warnings: &mut Vec<String>,
                      dropped_empty: &mut bool| {
        if cf.segments.is_empty() {
            *dropped_empty = true;
            warnings.push(format!(
                "Skipping empty file entry with no valid segments: {}",
                cf.subject
            ));
            return;
        }
        let filename = extract_filename_from_subject(&cf.subject)
            .unwrap_or_else(|| format!("file_{}.bin", files.len() + 1));
        let segments: Vec<NzbSegment> = cf.segments.into_values().collect();
        files.push(NzbFile {
            poster: cf.poster,
            date: cf.date,
            subject: cf.subject,
            filename,
            groups: cf.groups,
            segments,
        });
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if saw_nzb_close {
                    trailing_after_close = true;
                    if !allow_incomplete {
                        return Err(NzbError::Parse(
                            "Unexpected XML element after closing </nzb>".into(),
                        ));
                    }
                    warnings.push("Ignored trailing XML element after </nzb>".into());
                    break;
                }
                let local = e.local_name();
                let name = String::from_utf8_lossy(local.as_ref()).to_ascii_lowercase();
                match name.as_str() {
                    "nzb" => saw_nzb_open = true,
                    "meta" => {
                        let mut meta_type = None;
                        for attr in e.attributes().flatten() {
                            if attr.key.as_ref().eq_ignore_ascii_case(b"type") {
                                meta_type = Some(decode_attr_value_tolerant(&attr));
                            }
                        }
                        in_meta_type = meta_type;
                        text_buf.clear();
                    }
                    "file" => {
                        // If a previous file wasn't closed cleanly, salvage it in tolerant mode
                        if let Some(prev) = cur_file.take() {
                            had_syntax_error = true;
                            warnings.push("Unclosed <file> tag salvaged".into());
                            flush_file(prev, &mut files, &mut warnings, &mut dropped_empty_file);
                        }
                        let mut poster = String::new();
                        let mut date: i64 = 0;
                        let mut subject = String::new();
                        let mut has_subject = false;
                        for attr in e.attributes().flatten() {
                            let k = String::from_utf8_lossy(attr.key.as_ref()).to_ascii_lowercase();
                            let v = decode_attr_value_tolerant(&attr);
                            match k.as_str() {
                                "poster" => poster = v,
                                "date" => date = v.parse::<i64>().unwrap_or(0),
                                "subject" => {
                                    subject = v;
                                    has_subject = true;
                                }
                                _ => {}
                            }
                        }
                        if !has_subject || subject.trim().is_empty() {
                            had_syntax_error = true;
                            if !allow_incomplete {
                                return Err(NzbError::Parse(
                                    "Missing required 'subject' attribute on <file>".into(),
                                ));
                            }
                            warnings.push(
                                "Missing 'subject' attribute on <file>; synthesized fallback"
                                    .into(),
                            );
                            subject = format!("recovered_file_{}.bin", files.len() + 1);
                        }
                        cur_file = Some(CurrentFile {
                            poster,
                            date,
                            subject,
                            groups: Vec::new(),
                            segments: BTreeMap::new(),
                            seen_numbers: HashSet::new(),
                        });
                    }
                    "group" => {
                        if cur_file.is_some() {
                            in_group = true;
                            text_buf.clear();
                        }
                    }
                    "segment" if cur_file.is_some() => {
                        let mut bytes_val: Option<u64> = None;
                        let mut number_val: Option<u32> = None;
                        for attr in e.attributes().flatten() {
                            let k = String::from_utf8_lossy(attr.key.as_ref()).to_ascii_lowercase();
                            let v = decode_attr_value_tolerant(&attr);
                            match k.as_str() {
                                "bytes" => bytes_val = v.parse::<u64>().ok(),
                                "number" => number_val = v.parse::<u32>().ok(),
                                _ => {}
                            }
                        }
                        let seg_bytes = match bytes_val {
                            Some(b) => b,
                            None => {
                                had_syntax_error = true;
                                if !allow_incomplete {
                                    return Err(NzbError::Parse(
                                        "Missing or invalid 'bytes' attribute on <segment>".into(),
                                    ));
                                }
                                warnings
                                    .push("Missing 'bytes' on <segment>; defaulting to 0".into());
                                0
                            }
                        };
                        match number_val {
                            Some(n) if n > 0 => {
                                cur_segment = Some((n, seg_bytes));
                                text_buf.clear();
                            }
                            _ => {
                                // Drop segments without a valid positive `number` attribute
                                // rather than synthesizing a guessed sequence number.
                                dropped_invalid_segment = true;
                                warnings.push(
                                    "Dropped <segment> with missing or invalid 'number' attribute"
                                        .into(),
                                );
                                cur_segment = None;
                                text_buf.clear();
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                let s = e.unescape().map(|v| v.into_owned()).unwrap_or_else(|_| {
                    unescape_xml_entities_tolerant(&String::from_utf8_lossy(e.as_ref()))
                });
                if saw_nzb_close {
                    if !s.trim().is_empty() {
                        trailing_after_close = true;
                        if !allow_incomplete {
                            return Err(NzbError::Parse(
                                "Trailing non-whitespace text after closing </nzb>".into(),
                            ));
                        }
                        warnings.push("Ignored trailing text after </nzb>".into());
                    }
                } else if in_meta_type.is_some() || in_group || cur_segment.is_some() {
                    text_buf.push_str(&s);
                }
            }
            Ok(Event::CData(e)) => {
                let s = String::from_utf8_lossy(e.as_ref());
                if in_meta_type.is_some() || in_group || cur_segment.is_some() {
                    text_buf.push_str(&s);
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let name = String::from_utf8_lossy(local.as_ref()).to_ascii_lowercase();
                match name.as_str() {
                    "meta" => {
                        if let Some(mt) = in_meta_type.take() {
                            let val = text_buf.trim().to_string();
                            match mt.to_ascii_lowercase().as_str() {
                                "title" => {
                                    if !val.is_empty() {
                                        if let Some(ref existing) = meta.title {
                                            if existing != &val {
                                                meta.title_conflict = true;
                                            }
                                        } else {
                                            meta.title = Some(val);
                                        }
                                    }
                                }
                                "password" => {
                                    if let Some(pw) = normalize_meta_password(&text_buf) {
                                        meta.password = Some(pw);
                                    }
                                }
                                "category" => {
                                    if !val.is_empty() {
                                        if meta.category.is_none() {
                                            meta.category = Some(val.clone());
                                        }
                                        meta.categories.push(val);
                                    }
                                }
                                "tag" => meta.tags.push(val),
                                other if is_retry_password_meta_key(other) => {
                                    if let Some(pw) = normalize_meta_password(&text_buf) {
                                        meta.extra.insert(other.to_string(), pw);
                                    }
                                }
                                other => {
                                    meta.extra.insert(other.to_string(), val);
                                }
                            }
                        }
                        text_buf.clear();
                    }
                    "group" => {
                        if in_group {
                            let g = text_buf.trim().to_string();
                            if !g.is_empty() {
                                if let Some(ref mut cf) = cur_file {
                                    cf.groups.push(g);
                                }
                            }
                            in_group = false;
                            text_buf.clear();
                        }
                    }
                    "segment" => {
                        if let Some((num, bytes)) = cur_segment.take() {
                            let mid = text_buf
                                .trim()
                                .trim_matches(|c| c == '<' || c == '>')
                                .to_string();
                            if mid.is_empty() {
                                dropped_invalid_segment = true;
                                warnings.push(format!("Empty message-id for segment {num}"));
                            } else if let Some(ref mut cf) = cur_file {
                                if cf.seen_numbers.contains(&num) {
                                    warnings.push(format!(
                                        "Duplicate segment number {num} in '{}'; keeping first",
                                        cf.subject
                                    ));
                                } else {
                                    cf.seen_numbers.insert(num);
                                    cf.segments.insert(
                                        num,
                                        NzbSegment {
                                            number: num,
                                            bytes,
                                            message_id: mid,
                                        },
                                    );
                                }
                            }
                        }
                        text_buf.clear();
                    }
                    "file" => {
                        if let Some(cf) = cur_file.take() {
                            flush_file(cf, &mut files, &mut warnings, &mut dropped_empty_file);
                        }
                    }
                    "nzb" => {
                        if let Some(cf) = cur_file.take() {
                            had_syntax_error = true;
                            warnings.push("Unclosed <file> before </nzb> salvaged".into());
                            flush_file(cf, &mut files, &mut warnings, &mut dropped_empty_file);
                        }
                        saw_nzb_close = true;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                had_syntax_error = true;
                if !allow_incomplete {
                    return Err(NzbError::Parse(format!("XML parse error: {e}")));
                }
                warnings.push(format!("XML parse error salvaged: {e}"));
                break;
            }
            _ => {}
        }
    }

    // Salvage any open file on truncated EOF
    if let Some(cf) = cur_file.take() {
        had_syntax_error = true;
        if !allow_incomplete {
            return Err(NzbError::Parse("Truncated NZB: unclosed <file> tag".into()));
        }
        warnings.push("Truncated NZB: salvaged open <file> at EOF".into());
        flush_file(cf, &mut files, &mut warnings, &mut dropped_empty_file);
    }

    if !saw_nzb_open {
        return Err(NzbError::Parse(
            "Input does not contain an <nzb> root element".into(),
        ));
    }

    if !saw_nzb_close {
        had_syntax_error = true;
        if !allow_incomplete {
            return Err(NzbError::Parse(
                "Truncated NZB: missing closing </nzb>".into(),
            ));
        }
        warnings.push("Truncated NZB: missing closing </nzb>".into());
    }

    if trailing_after_close {
        had_syntax_error = true;
    }

    if files.is_empty() {
        return Err(NzbError::Parse(
            "NZB contains no valid files or segments".into(),
        ));
    }

    let recovered_files = files.len();
    let recovered_segments: usize = files.iter().map(|f| f.segments.len()).sum();
    let has_segment_gap = files.iter().any(|f| {
        f.segments
            .last()
            .map(|s| s.number as usize != f.segments.len())
            .unwrap_or(false)
    });
    let recovered_incomplete = allow_incomplete && had_syntax_error;
    let incomplete =
        recovered_incomplete || dropped_invalid_segment || dropped_empty_file || has_segment_gap;
    let content_hash = NzbDocument::compute_content_hash(&files);
    let filename_password = meta.title.as_deref().and_then(extract_braced_password);

    Ok(NzbParseReport {
        document: NzbDocument {
            meta,
            files,
            content_hash,
        },
        warnings,
        recovered_incomplete,
        incomplete,
        recovered_files,
        recovered_segments,
        filename_password,
    })
}

fn normalize_meta_password(text: &str) -> Option<String> {
    let raw = text.trim_matches(|c| c == '\r' || c == '\n');
    if raw.trim().is_empty() {
        None
    } else {
        Some(raw.to_string())
    }
}

/// Parse the 1-based retry password index from a `<meta type="retry_password*">` key
/// (`"retry_password"` -> `Some(1)`, `"retry_password_2"` -> `Some(2)`, case-insensitive).
pub(crate) fn retry_password_meta_index(key: &str) -> Option<usize> {
    let lower = key.to_ascii_lowercase();
    if lower == "retry_password" {
        return Some(1);
    }
    let suffix = lower.strip_prefix("retry_password_")?;
    if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
        suffix.parse::<usize>().ok()
    } else {
        None
    }
}

/// Returns `true` for canonical retry-password `<meta type="...">` keys
/// (`"retry_password"` or `"retry_password_<digits>"`, case-insensitive).
pub fn is_retry_password_meta_key(key: &str) -> bool {
    retry_password_meta_index(key).is_some()
}

/// Returns `true` for any password-bearing `<meta type="...">` key
/// (`"password"`, `"retry_password"`, or `"retry_password_<digits>"`, case-insensitive).
pub fn is_password_meta_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("password") || is_retry_password_meta_key(key)
}

/// Action taken for each password-bearing `<meta>` element visited by [`rewrite_nzb_meta_passwords`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NzbMetaRewriteAction {
    /// Preserve the original `<meta>` element bytes verbatim.
    Keep,
    /// Replace the `<meta>` element's text content with this value (XML-escaped on write).
    Replace(String),
    /// Remove the entire `<meta>` element from the XML.
    Remove,
}

fn trim_removed_meta_line(out: &mut String, nzb_xml: &str, elem_end: usize) -> usize {
    let line_start = out.rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    let only_indent_before = out[line_start..].bytes().all(|b| b == b' ' || b == b'\t');
    if !only_indent_before {
        return elem_end;
    }
    let rest = &nzb_xml[elem_end..];
    if rest.starts_with("\r\n") {
        out.truncate(line_start);
        elem_end + 2
    } else if rest.starts_with('\n') {
        out.truncate(line_start);
        elem_end + 1
    } else {
        elem_end
    }
}

/// Rewrite password-bearing `<meta>` elements (`password`, `retry_password`, `retry_password_<digits>`,
/// case-insensitive) appearing before `<file>` in an NZB XML document, leaving all `<file>` and
/// `<segment>` bytes untouched.
pub fn rewrite_nzb_meta_passwords<F>(nzb_xml: &str, mut transform: F) -> Result<String>
where
    F: FnMut(&str, Option<&str>) -> Result<NzbMetaRewriteAction>,
{
    if nzb_xml.is_empty() {
        return Ok(String::new());
    }

    let mut reader = Reader::from_str(nzb_xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    struct ActiveMeta {
        meta_type: String,
        elem_start: usize,
        content_start: usize,
        text_buf: String,
    }

    let mut active: Option<ActiveMeta> = None;
    let mut out: Option<String> = None;
    let mut last_copied = 0usize;

    loop {
        let ev_start = reader.buffer_position() as usize;
        let ev = reader.read_event();
        let ev_end = reader.buffer_position() as usize;
        match ev {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"file") {
                    break;
                }
                if local.as_ref().eq_ignore_ascii_case(b"meta") {
                    active = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref().eq_ignore_ascii_case(b"type") {
                            let val = decode_attr_value_tolerant(&attr);
                            if is_password_meta_key(&val) {
                                active = Some(ActiveMeta {
                                    meta_type: val,
                                    elem_start: ev_start,
                                    content_start: ev_end,
                                    text_buf: String::new(),
                                });
                                break;
                            }
                        }
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"file") {
                    break;
                }
                if local.as_ref().eq_ignore_ascii_case(b"meta") {
                    let mut matched_type = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref().eq_ignore_ascii_case(b"type") {
                            let val = decode_attr_value_tolerant(&attr);
                            if is_password_meta_key(&val) {
                                matched_type = Some(val);
                                break;
                            }
                        }
                    }
                    if let Some(meta_type) = matched_type {
                        match transform(&meta_type, None)? {
                            NzbMetaRewriteAction::Keep => {}
                            NzbMetaRewriteAction::Remove => {
                                let buf =
                                    out.get_or_insert_with(|| String::with_capacity(nzb_xml.len()));
                                buf.push_str(&nzb_xml[last_copied..ev_start]);
                                last_copied = trim_removed_meta_line(buf, nzb_xml, ev_end);
                            }
                            NzbMetaRewriteAction::Replace(replacement) => {
                                let buf =
                                    out.get_or_insert_with(|| String::with_capacity(nzb_xml.len()));
                                buf.push_str(&nzb_xml[last_copied..ev_start]);
                                buf.push_str(&format!(
                                    "<meta type=\"{}\">{}</meta>",
                                    xml_escape(&meta_type),
                                    xml_escape(&replacement)
                                ));
                                last_copied = ev_end;
                            }
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if let Some(ref mut cur) = active {
                    let s = e.unescape().map(|v| v.into_owned()).unwrap_or_else(|_| {
                        unescape_xml_entities_tolerant(&String::from_utf8_lossy(e.as_ref()))
                    });
                    cur.text_buf.push_str(&s);
                }
            }
            Ok(Event::CData(e)) => {
                if let Some(ref mut cur) = active {
                    cur.text_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"meta") {
                    if let Some(cur) = active.take() {
                        let decoded = normalize_meta_password(&cur.text_buf);
                        match transform(&cur.meta_type, decoded.as_deref())? {
                            NzbMetaRewriteAction::Keep => {}
                            NzbMetaRewriteAction::Replace(replacement) => {
                                let buf =
                                    out.get_or_insert_with(|| String::with_capacity(nzb_xml.len()));
                                buf.push_str(&nzb_xml[last_copied..cur.content_start]);
                                buf.push_str(&xml_escape(&replacement));
                                buf.push_str(&nzb_xml[ev_start..ev_end]);
                                last_copied = ev_end;
                            }
                            NzbMetaRewriteAction::Remove => {
                                let buf =
                                    out.get_or_insert_with(|| String::with_capacity(nzb_xml.len()));
                                buf.push_str(&nzb_xml[last_copied..cur.elem_start]);
                                last_copied = trim_removed_meta_line(buf, nzb_xml, ev_end);
                            }
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&nzb_xml[last_copied..]);
            Ok(buf)
        }
        None => Ok(nzb_xml.to_string()),
    }
}

/// Strip all password-bearing `<meta>` elements (`password`, `retry_password`, `retry_password_*`,
/// case-insensitive) from an NZB XML document while preserving valid XML and all files/segments.
pub fn strip_nzb_meta_passwords(nzb_xml: &str) -> String {
    rewrite_nzb_meta_passwords(nzb_xml, |_, _| Ok(NzbMetaRewriteAction::Remove))
        .unwrap_or_else(|_| nzb_xml.to_string())
}

fn extra_meta_sort_key(k: &str) -> (&str, Option<usize>, &str) {
    if let Some(idx) = retry_password_meta_index(k) {
        ("retry_password", Some(idx), k)
    } else {
        (k, None, k)
    }
}

/// Quickly extract `<meta type="password">` from an NZB XML document's `<head>`
/// without parsing `<file>` or `<segment>` entries.
pub fn extract_nzb_meta_password(nzb_xml: &str) -> Option<String> {
    extract_nzb_meta_passwords(nzb_xml).into_iter().next()
}

/// Quickly extract `<meta type="password">` followed by any supplemental
/// `<meta type="retry_password">` / `<meta type="retry_password_<digits>">` values from an NZB XML
/// document's `<head>`, preserving primary-first and natural retry-index order while deduplicating
/// exact raw matches.
pub fn extract_nzb_meta_passwords(nzb_xml: &str) -> Vec<String> {
    let mut reader = Reader::from_str(nzb_xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    enum MetaPwKind {
        None,
        Primary,
        Retry { index: usize, key_lower: String },
    }

    let mut kind = MetaPwKind::None;
    let mut text_buf = String::new();
    let mut primary: Option<String> = None;
    let mut extras: Vec<(usize, String, usize, String)> = Vec::new();
    let mut appearance = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"file") {
                    break;
                }
                if local.as_ref().eq_ignore_ascii_case(b"meta") {
                    kind = MetaPwKind::None;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref().eq_ignore_ascii_case(b"type") {
                            let val = decode_attr_value_tolerant(&attr);
                            if val.eq_ignore_ascii_case("password") {
                                kind = MetaPwKind::Primary;
                                break;
                            } else if let Some(index) = retry_password_meta_index(&val) {
                                kind = MetaPwKind::Retry {
                                    index,
                                    key_lower: val.to_ascii_lowercase(),
                                };
                                break;
                            }
                        }
                    }
                    text_buf.clear();
                }
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().as_ref().eq_ignore_ascii_case(b"file") {
                    break;
                }
            }
            Ok(Event::Text(e)) if !matches!(kind, MetaPwKind::None) => {
                let s = e.unescape().map(|v| v.into_owned()).unwrap_or_else(|_| {
                    unescape_xml_entities_tolerant(&String::from_utf8_lossy(e.as_ref()))
                });
                text_buf.push_str(&s);
            }
            Ok(Event::CData(e)) if !matches!(kind, MetaPwKind::None) => {
                text_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"meta") {
                    match std::mem::replace(&mut kind, MetaPwKind::None) {
                        MetaPwKind::Primary => {
                            if let Some(pw) = normalize_meta_password(&text_buf) {
                                primary = Some(pw);
                            }
                        }
                        MetaPwKind::Retry { index, key_lower } => {
                            if let Some(pw) = normalize_meta_password(&text_buf) {
                                extras.push((index, key_lower, appearance, pw));
                                appearance += 1;
                            }
                        }
                        MetaPwKind::None => {}
                    }
                    text_buf.clear();
                } else if local.as_ref().eq_ignore_ascii_case(b"head") {
                    break;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    extras.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut out = Vec::new();
    if let Some(pw) = primary {
        out.push(pw);
    }
    for (_, _, _, pw) in extras {
        if !out.contains(&pw) {
            out.push(pw);
        }
    }
    out
}

/// Extract password from `name{{password}}` syntax.
pub fn extract_braced_password(name: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\{\{((?:[^}]|\}[^}])+\}?|\})\}\}").unwrap());
    re.captures(name)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .filter(|s| !s.is_empty())
}

/// Strip `{{password}}` suffix from display job name.
pub fn strip_braced_password(name: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\{\{(?:(?:[^}]|\}[^}])+\}?|\})\}\}").unwrap());
    re.replace_all(name, "").trim().to_string()
}

/// Extract filename from a Usenet subject line, e.g. `Something "payload.bin" yEnc (1/3)`.
pub fn extract_filename_from_subject(subject: &str) -> Option<String> {
    // Prefer quoted filename
    static QUOTED_RE: OnceLock<Regex> = OnceLock::new();
    let quoted = QUOTED_RE.get_or_init(|| Regex::new(r#""([^"]+)""#).unwrap());
    if let Some(caps) = quoted.captures(subject) {
        let candidate = caps[1].trim();
        if !candidate.is_empty() {
            return Some(sanitize_filename(candidate));
        }
    }
    // Fallback: token containing a dot before yEnc / (x/y)
    let cleaned = subject.split("yEnc").next().unwrap_or(subject).trim();
    for tok in cleaned.split_whitespace().rev() {
        let t = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '[' | ']' | '(' | ')'));
        if t.contains('.') && !t.starts_with('.') && !t.ends_with('.') && t.len() >= 3 {
            return Some(sanitize_filename(t));
        }
    }
    if !cleaned.is_empty() {
        Some(sanitize_filename(cleaned))
    } else {
        None
    }
}

fn sanitize_single_component_raw(name: &str) -> String {
    // Strip path components to prevent traversal
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let sanitized: String = base
        .chars()
        .map(|c| match c {
            '\0' | '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            _ => c,
        })
        .collect();
    sanitized.trim().trim_matches('.').to_string()
}

/// Extract a trailing compound suffix (up to 2 short dot-separated segments <= 32 bytes total,
/// such as `.part01.rar`, `.vol00+01.par2`, `.CD1.mkv`, `.7z.001`, `.tar.gz`, or a single
/// extension like `.mp4`) so overlong (>255-byte) filename truncation preserves volume/part identity.
fn split_compound_suffix(name: &str) -> (&str, &str) {
    const MAX_COMPOUND_SUFFIX_BYTES: usize = 32;
    let Some((before_last, last_seg)) = name.rsplit_once('.') else {
        return (name, "");
    };
    let valid_ext_seg = |seg: &str, max_len: usize| {
        !seg.is_empty()
            && seg.len() <= max_len
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'_')
    };
    if before_last.is_empty() || !valid_ext_seg(last_seg, 12) {
        return (name, "");
    }
    let single_suffix_start = before_last.len();
    // Check if there is a second short trailing qualifier segment (e.g. `.part01`, `.vol00+01`, `.CD1`, `.7z`, `.tar`)
    if let Some((before_prev, prev_seg)) = before_last.rsplit_once('.') {
        if !before_prev.is_empty() && valid_ext_seg(prev_seg, 18) {
            let compound = &name[before_prev.len()..];
            if compound.len() <= MAX_COMPOUND_SUFFIX_BYTES {
                return (before_prev, compound);
            }
        }
    }
    (&name[..single_suffix_start], &name[single_suffix_start..])
}

/// Sanitize a file name for safe single-component disk storage.
///
/// Preserves all valid filenames up to the standard 255-byte filesystem component limit verbatim
/// (never truncating valid 221..255-byte multi-volume filenames like `.part01.rar` or `.vol00+01.par2`).
/// Only when a sanitized filename exceeds 255 bytes does it truncate cleanly along a UTF-8 boundary,
/// preserving compound suffixes and inserting a deterministic 8-hex SHA-256 tag (`~<hash8>`) of the
/// full original name so distinct overlong filenames never collide or overwrite each other.
pub fn sanitize_filename(name: &str) -> String {
    const MAX_FILENAME_BYTES: usize = 255;
    let trimmed = sanitize_single_component_raw(name);
    if trimmed.is_empty() {
        return "unnamed.bin".to_string();
    }
    if trimmed.len() <= MAX_FILENAME_BYTES {
        return trimmed;
    }
    let digest_bytes = digest::digest(&digest::SHA256, trimmed.as_bytes());
    let hash_hex = hex::encode(&digest_bytes.as_ref()[..4]);
    let tag = format!("~{hash_hex}");
    let (stem, suffix) = split_compound_suffix(&trimmed);
    let reserved = tag.len() + suffix.len();
    let stem_budget = MAX_FILENAME_BYTES.saturating_sub(reserved);
    let trunc_stem = stem[..stem.floor_char_boundary(stem_budget)]
        .trim()
        .trim_end_matches('.');
    let out = if trunc_stem.is_empty() {
        format!("{tag}{suffix}")
    } else {
        format!("{trunc_stem}{tag}{suffix}")
    };
    let final_trimmed = out.trim().trim_matches('.');
    if final_trimmed.is_empty() {
        "unnamed.bin".to_string()
    } else {
        final_trimmed.to_string()
    }
}

/// Sanitize a job/publish directory name, truncating cleanly along UTF-8 boundaries to `<= 220`
/// bytes so collision suffixes (`.1`, `.2`, ...) appended by `unique_dir_path` stay well under
/// the 255-byte filesystem component limit.
pub fn sanitize_dir_name(name: &str) -> String {
    const MAX_DIR_COMPONENT_BYTES: usize = 220;
    let trimmed = sanitize_single_component_raw(name);
    if trimmed.is_empty() {
        return "unnamed_job".to_string();
    }
    if trimmed.len() <= MAX_DIR_COMPONENT_BYTES {
        return trimmed;
    }
    let trunc = trimmed[..trimmed.floor_char_boundary(MAX_DIR_COMPONENT_BYTES)]
        .trim()
        .trim_matches('.');
    if trunc.is_empty() {
        "unnamed_job".to_string()
    } else {
        trunc.to_string()
    }
}

/// Returns `true` if `name` looks like an internal NZBrush job identifier (`NZBrush_nzo_<id>`).
pub fn is_internal_job_id(name: &str) -> bool {
    let trimmed = name.trim();
    let Some(rest) = trimmed.strip_prefix("NZBrush_nzo_") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns `true` if `filename` is an internal NZBrush saved NZB name rather than a user-supplied
/// `.nzb` filename (e.g. `__nzbrush_job.nzb` or `NZBrush_nzo_<id>.nzb`).
pub fn is_internal_saved_nzb_filename(filename: &str) -> bool {
    let trimmed = filename.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "__nzbrush_job.nzb" {
        return true;
    }
    if let Some(stem) = trimmed
        .strip_suffix(".nzb")
        .or_else(|| trimmed.strip_suffix(".NZB"))
    {
        if is_internal_job_id(stem) {
            return true;
        }
    }
    false
}

/// Validate that a candidate display/release name is a safe single path component (cannot escape
/// `complete_dir` via separators, NULs, control characters, or dot-only segments).
pub fn sanitize_safe_job_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.chars().all(|c| c == '.')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control())
    {
        return None;
    }
    let safe_path = sanitize_filename(trimmed);
    if safe_path.is_empty() || (safe_path == "unnamed.bin" && trimmed != "unnamed.bin") {
        return None;
    }
    Some(trimmed.to_string())
}

/// Validate a candidate title/release name for orphan recovery fallback: must be safe, non-empty,
/// not an internal job ID, and not a generic placeholder.
pub fn is_trusted_orphan_title(raw: &str) -> Option<String> {
    let stripped = strip_braced_password(raw);
    let safe = sanitize_safe_job_name(&stripped)?;
    if is_internal_job_id(&safe) {
        return None;
    }
    let lower = safe.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "__nzbrush_job" | "__nzbrush_job.nzb" | "unnamed_job" | "orphan_job" | "unnamed.bin"
    ) {
        return None;
    }
    Some(safe)
}

fn is_subject_counter_bracket(tok: &str) -> bool {
    let t = tok.trim();
    if t.is_empty() {
        return true;
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((a, b)) = t.split_once('/') {
        let a = a.trim();
        let b = b.trim();
        if !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    if let Some((a, b)) = t.split_once('-') {
        let a = a.trim();
        let b = b.trim();
        if !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    let lower = t.to_ascii_lowercase();
    if let Some((a, b)) = lower.split_once(" of ") {
        let a = a.trim();
        let b = b.trim();
        if !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    if let Some(rest) = lower
        .strip_prefix("part ")
        .or_else(|| lower.strip_prefix("file "))
    {
        let r = rest.trim();
        if !r.is_empty() && r.bytes().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn subject_prefix_before_filename(subject: &str) -> &str {
    // Prefer slicing strictly before the quoted filename `"..."` so brackets inside a filename
    // (e.g. `"Episode [1080p].mp4"`) are never mistaken for the post's release-name header.
    if let Some(first_quote) = subject.find('"') {
        if subject[first_quote + 1..].contains('"') {
            return &subject[..first_quote];
        }
    }
    subject.split("yEnc").next().unwrap_or(subject)
}

fn extract_bracketed_release_tokens(subject: &str) -> Option<Vec<String>> {
    let prefix = subject_prefix_before_filename(subject);
    let mut tokens = Vec::new();
    let mut rest = prefix;
    while let Some(open) = rest.find('[') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(']') else {
            break;
        };
        let raw_tok = after_open[..close].trim();
        rest = &after_open[close + 1..];
        if raw_tok.is_empty() || is_subject_counter_bracket(raw_tok) {
            continue;
        }
        // Reject nested brackets or unsafe/path-escaping tokens immediately.
        if raw_tok.contains('[') {
            return None;
        }
        let trusted = is_trusted_orphan_title(raw_tok)?;
        if trusted.len() < 3 {
            continue;
        }
        tokens.push(trusted);
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

/// Extract a unanimous bracketed release name across multiple NZB `<file subject="...">` entries.
///
/// Requires at least two files and unanimous agreement on the non-counter bracketed header
/// token list across every file in the NZB, rejecting conflicting subjects or unsafe path tokens.
pub fn extract_consistent_subject_release_name(files: &[NzbFile]) -> Option<String> {
    if files.len() < 2 {
        return None;
    }
    let baseline = extract_bracketed_release_tokens(&files[0].subject)?;
    for file in &files[1..] {
        let current = extract_bracketed_release_tokens(&file.subject)?;
        if current != baseline {
            return None;
        }
    }
    // When multiple unanimous bracketed tags appear (e.g. `[SiteTag] [Actual.Release.2026.1080p]`),
    // prefer the most specific (longest) token.
    baseline
        .into_iter()
        .max_by_key(|s| s.len())
        .filter(|s| s.len() >= 3)
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}
