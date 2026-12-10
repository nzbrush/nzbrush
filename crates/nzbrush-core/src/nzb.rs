use crate::error::{NzbError, Result};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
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

/// Parsed specification of a PAR2 recovery volume filename.
///
/// Supports both standard count syntax (`<base>.vol<start>+<count>.par2`) and
/// half-open range syntax (`<base>.vol<start>-<end>.par2`, where `end` is exclusive
/// so `vol31-63` represents `63 - 31 = 32` recovery slices with exponents `31..62`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Par2VolumeSpec {
    pub base_stem: String,
    pub start_slice: usize,
    pub slice_count: usize,
}

#[inline]
fn is_non_empty_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` if `filename` ends with `.par2` (ASCII case-insensitive) with a non-empty stem.
pub fn is_par2_filename(filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    lower
        .strip_suffix(".par2")
        .is_some_and(|stem| !stem.is_empty())
}

/// Strictly parse a PAR2 recovery volume filename.
///
/// Accepted forms (case-insensitive `.par2` and `.vol`, leading zeros permitted):
/// - `<base>.vol<start>+<count>.par2` where `count > 0`
/// - `<base>.vol<start>-<end>.par2` where `end > start` (`slice_count = end - start`)
///
/// Rejects ordinary index `.par2` files, empty base stems (e.g. `.vol0+1.par2`),
/// non-ASCII-digit tokens, zero-length or inverted ranges (`+0`, `10-10`, `10-5`),
/// mixed/multiple operators, and integer overflow.
pub fn parse_par2_volume_spec(filename: &str) -> Option<Par2VolumeSpec> {
    let lower = filename.trim().to_ascii_lowercase();
    let without_ext = lower.strip_suffix(".par2")?;
    let (base_stem, vol_part) = without_ext.rsplit_once(".vol")?;
    if base_stem.is_empty() || vol_part.is_empty() {
        return None;
    }
    if let Some((start_str, count_str)) = vol_part.split_once('+') {
        if !is_non_empty_ascii_digits(start_str) || !is_non_empty_ascii_digits(count_str) {
            return None;
        }
        let start_slice = start_str.parse::<usize>().ok()?;
        let slice_count = count_str.parse::<usize>().ok()?;
        if slice_count == 0 || start_slice.checked_add(slice_count).is_none() {
            return None;
        }
        return Some(Par2VolumeSpec {
            base_stem: base_stem.to_string(),
            start_slice,
            slice_count,
        });
    }
    if let Some((start_str, end_str)) = vol_part.split_once('-') {
        if !is_non_empty_ascii_digits(start_str) || !is_non_empty_ascii_digits(end_str) {
            return None;
        }
        let start_slice = start_str.parse::<usize>().ok()?;
        let end_slice = end_str.parse::<usize>().ok()?;
        let slice_count = end_slice.checked_sub(start_slice)?;
        if slice_count == 0 {
            return None;
        }
        return Some(Par2VolumeSpec {
            base_stem: base_stem.to_string(),
            start_slice,
            slice_count,
        });
    }
    None
}

/// Returns `true` if `filename` is a valid PAR2 recovery volume (`vol<start>+<count>` or `vol<start>-<end>`).
pub fn is_par2_recovery_filename(filename: &str) -> bool {
    parse_par2_volume_spec(filename).is_some()
}

/// Returns the declared recovery slice count for a valid PAR2 recovery volume filename.
pub fn par2_volume_slice_count(filename: &str) -> Option<usize> {
    parse_par2_volume_spec(filename).map(|spec| spec.slice_count)
}

/// Extract the normalized base stem of any `.par2` filename, stripping `.par2` and any
/// valid recovery `.vol<start>+<count>` or `.vol<start>-<end>` suffix.
pub fn par2_base_stem(filename: &str) -> Option<String> {
    if let Some(spec) = parse_par2_volume_spec(filename) {
        return Some(spec.base_stem);
    }
    let lower = filename.trim().to_ascii_lowercase();
    let without_ext = lower.strip_suffix(".par2")?;
    (!without_ext.is_empty()).then(|| without_ext.to_string())
}

impl NzbFile {
    pub fn declared_bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.bytes).sum()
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
        self.files.iter().map(|f| f.declared_bytes()).sum()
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
            for (k, v) in &self.meta.extra {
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
                                meta_type = attr.unescape_value().ok().map(|v| v.into_owned());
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
                            let v = attr
                                .unescape_value()
                                .map(|s| s.into_owned())
                                .unwrap_or_default();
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
                            let v = attr
                                .unescape_value()
                                .map(|s| s.into_owned())
                                .unwrap_or_default();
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
                let s = e
                    .unescape()
                    .map(|v| v.into_owned())
                    .unwrap_or_else(|_| String::from_utf8_lossy(e.as_ref()).into_owned());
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

/// Quickly extract `<meta type="password">` from an NZB XML document's `<head>`
/// without parsing `<file>` or `<segment>` entries.
pub fn extract_nzb_meta_password(nzb_xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(nzb_xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut in_password_meta = false;
    let mut text_buf = String::new();
    let mut found: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"file") {
                    break;
                }
                if local.as_ref().eq_ignore_ascii_case(b"meta") {
                    let is_pw = e.attributes().flatten().any(|attr| {
                        attr.key.as_ref().eq_ignore_ascii_case(b"type")
                            && attr
                                .unescape_value()
                                .ok()
                                .is_some_and(|v| v.eq_ignore_ascii_case("password"))
                    });
                    in_password_meta = is_pw;
                    text_buf.clear();
                }
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().as_ref().eq_ignore_ascii_case(b"file") {
                    break;
                }
            }
            Ok(Event::Text(e)) if in_password_meta => {
                let s = e
                    .unescape()
                    .map(|v| v.into_owned())
                    .unwrap_or_else(|_| String::from_utf8_lossy(e.as_ref()).into_owned());
                text_buf.push_str(&s);
            }
            Ok(Event::CData(e)) if in_password_meta => {
                text_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case(b"meta") {
                    if in_password_meta {
                        if let Some(pw) = normalize_meta_password(&text_buf) {
                            found = Some(pw);
                        }
                        in_password_meta = false;
                        text_buf.clear();
                    }
                } else if local.as_ref().eq_ignore_ascii_case(b"head") {
                    break;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    found
}

/// Extract password from `name{{password}}` syntax.
pub fn extract_braced_password(name: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\{\{([^}]+)\}\}").unwrap());
    re.captures(name)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .filter(|s| !s.is_empty())
}

/// Strip `{{password}}` suffix from display job name.
pub fn strip_braced_password(name: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\{\{[^}]+\}\}").unwrap());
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

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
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
    let trunc_stem = truncate_utf8_bytes(stem, stem_budget)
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
    let trunc = truncate_utf8_bytes(&trimmed, MAX_DIR_COMPONENT_BYTES)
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

/// Maximum allowed decompressed byte size for an NZB container entry (128 MiB).
pub const MAX_NZB_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// Extracted NZB entry from a raw file or compressed container.
#[derive(Debug, Clone)]
pub struct ExtractedNzbEntry {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Read a decompressed NZB byte stream with strict size and early binary/non-XML rejection bounds.
///
/// - Reads in 16 KiB chunks so decompression bombs never expand unboundedly into RAM.
/// - Within the first 64 KiB of decompressed output:
///   - Any NUL byte (`0x00`) immediately aborts decompression.
///   - Reaching 64 KiB without encountering `<` immediately aborts decompression.
/// - Exceeding `max_bytes` immediately aborts decompression.
pub fn read_bounded_nzb_stream<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>> {
    const CHUNK_SIZE: usize = 16 * 1024;
    const HEADER_SCAN_LIMIT: usize = 64 * 1024;

    let mut out = Vec::new();
    let mut chunk = [0u8; CHUNK_SIZE];
    let mut saw_angle_bracket = false;

    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(NzbError::Archive(format!("{e}"))),
        };
        let slice = &chunk[..n];

        if out.len() < HEADER_SCAN_LIMIT {
            let scan_end = (HEADER_SCAN_LIMIT - out.len()).min(n);
            let header_part = &slice[..scan_end];
            if header_part.contains(&0u8) {
                return Err(NzbError::Parse(
                    "Compressed NZB contains invalid binary/NUL data".into(),
                ));
            }
            if !saw_angle_bracket && header_part.contains(&b'<') {
                saw_angle_bracket = true;
            }
        }

        if out.len().saturating_add(n) > max_bytes {
            return Err(NzbError::Parse(format!(
                "Decompressed NZB exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }

        out.extend_from_slice(slice);

        if out.len() >= HEADER_SCAN_LIMIT && !saw_angle_bracket {
            return Err(NzbError::Parse(
                "Compressed NZB does not appear to contain XML".into(),
            ));
        }
    }

    Ok(out)
}

/// Extract one or more NZB payloads from raw `.nzb`, `.gz`, `.bz2`, `.zip`, `.7z`, or `.rar`.
/// Ignores `.nfo` files inside containers.
pub fn extract_nzbs_from_container(filename: &str, data: &[u8]) -> Result<Vec<ExtractedNzbEntry>> {
    let lower = filename.to_ascii_lowercase();

    // Detect by magic bytes first, then by extension
    if data.starts_with(&[0x1F, 0x8B]) || lower.ends_with(".gz") || lower.ends_with(".gzip") {
        let decoder = GzDecoder::new(data);
        let out =
            read_bounded_nzb_stream(decoder, MAX_NZB_DECOMPRESSED_BYTES).map_err(|e| match e {
                NzbError::Archive(msg) => {
                    NzbError::Archive(format!("Corrupt gzip container '{filename}': {msg}"))
                }
                other => other,
            })?;
        let inner_name = filename
            .strip_suffix(".gz")
            .or_else(|| filename.strip_suffix(".GZ"))
            .unwrap_or("archive.nzb")
            .to_string();
        return Ok(vec![ExtractedNzbEntry {
            name: inner_name,
            bytes: out,
        }]);
    }

    if data.starts_with(b"BZh") || lower.ends_with(".bz2") {
        let decoder = BzDecoder::new(data);
        let out =
            read_bounded_nzb_stream(decoder, MAX_NZB_DECOMPRESSED_BYTES).map_err(|e| match e {
                NzbError::Archive(msg) => {
                    NzbError::Archive(format!("Corrupt bzip2 container '{filename}': {msg}"))
                }
                other => other,
            })?;
        let inner_name = filename
            .strip_suffix(".bz2")
            .or_else(|| filename.strip_suffix(".BZ2"))
            .unwrap_or("archive.nzb")
            .to_string();
        return Ok(vec![ExtractedNzbEntry {
            name: inner_name,
            bytes: out,
        }]);
    }

    if data.starts_with(&[0x50, 0x4B, 0x03, 0x04]) || lower.ends_with(".zip") {
        let cursor = std::io::Cursor::new(data);
        let mut archive = zip::ZipArchive::new(cursor)
            .map_err(|e| NzbError::Archive(format!("Corrupt ZIP container '{filename}': {e}")))?;
        let mut results = Vec::new();
        let mut remaining_budget = MAX_NZB_DECOMPRESSED_BYTES;
        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|e| NzbError::Archive(format!("ZIP entry error: {e}")))?;
            if entry.is_dir() {
                continue;
            }
            let ename = entry.name().to_string();
            let elower = ename.to_ascii_lowercase();
            if elower.ends_with(".nfo") {
                continue;
            }
            if elower.ends_with(".nzb") {
                if entry.size() > remaining_budget as u64 {
                    return Err(NzbError::Parse(format!(
                        "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
                    )));
                }
                let buf =
                    read_bounded_nzb_stream(entry, remaining_budget).map_err(|e| match e {
                        NzbError::Archive(msg) => {
                            NzbError::Archive(format!("ZIP read error on '{ename}': {msg}"))
                        }
                        other => other,
                    })?;
                remaining_budget = remaining_budget.saturating_sub(buf.len());
                let base = ename
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(&ename)
                    .to_string();
                results.push(ExtractedNzbEntry {
                    name: base,
                    bytes: buf,
                });
            }
        }
        if results.is_empty() {
            return Err(NzbError::Archive(format!(
                "ZIP container '{filename}' contains no .nzb files"
            )));
        }
        return Ok(results);
    }

    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) || lower.ends_with(".7z") {
        let mut results = Vec::new();
        let mut remaining_budget = MAX_NZB_DECOMPRESSED_BYTES;
        let mut bound_err: Option<NzbError> = None;
        let cursor = std::io::Cursor::new(data);
        let extract_res = sevenz_rust::decompress_with_extract_fn(
            cursor,
            std::path::Path::new("."),
            |entry, reader, _| {
                if entry.is_directory() {
                    return Ok(true);
                }
                let ename = entry.name().to_string();
                let elower = ename.to_ascii_lowercase();
                if elower.ends_with(".nfo") {
                    return Ok(true);
                }
                if elower.ends_with(".nzb") {
                    if entry.size() > remaining_budget as u64 {
                        bound_err = Some(NzbError::Parse(format!(
                            "Decompressed NZB exceeds maximum allowed size ({MAX_NZB_DECOMPRESSED_BYTES} bytes)"
                        )));
                        return Err(sevenz_rust::Error::other("bounded decompression limit"));
                    }
                    match read_bounded_nzb_stream(reader, remaining_budget) {
                        Ok(buf) => {
                            remaining_budget = remaining_budget.saturating_sub(buf.len());
                            let base = ename
                                .rsplit(['/', '\\'])
                                .next()
                                .unwrap_or(&ename)
                                .to_string();
                            results.push(ExtractedNzbEntry {
                                name: base,
                                bytes: buf,
                            });
                        }
                        Err(e) => {
                            bound_err = Some(e);
                            return Err(sevenz_rust::Error::other("bounded decompression aborted"));
                        }
                    }
                }
                Ok(true)
            },
        );
        if let Some(e) = bound_err {
            return Err(e);
        }
        extract_res
            .map_err(|e| NzbError::Archive(format!("Corrupt 7z container '{filename}': {e}")))?;
        if results.is_empty() {
            return Err(NzbError::Archive(format!(
                "7z container '{filename}' contains no .nzb files"
            )));
        }
        return Ok(results);
    }

    if data.starts_with(b"Rar!\x1a\x07") || lower.ends_with(".rar") {
        let entries = crate::archive::read_rar_stored_entries(data)?;
        let mut results = Vec::new();
        for (ename, ebytes) in entries {
            let elower = ename.to_ascii_lowercase();
            if elower.ends_with(".nfo") {
                continue;
            }
            if elower.ends_with(".nzb") {
                let base = ename
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(&ename)
                    .to_string();
                results.push(ExtractedNzbEntry {
                    name: base,
                    bytes: ebytes,
                });
            }
        }
        if results.is_empty() {
            return Err(NzbError::Archive(format!(
                "RAR container '{filename}' contains no .nzb files"
            )));
        }
        return Ok(results);
    }

    // Raw NZB
    Ok(vec![ExtractedNzbEntry {
        name: filename.to_string(),
        bytes: data.to_vec(),
    }])
}

/// Owned variant of [`extract_nzbs_from_container`] that moves raw `.nzb` bytes directly
/// without allocating a second copy on large uploads.
pub fn extract_nzbs_from_container_owned(
    filename: &str,
    data: Vec<u8>,
) -> Result<Vec<ExtractedNzbEntry>> {
    let lower = filename.to_ascii_lowercase();
    let is_container = data.starts_with(&[0x1f, 0x8b])
        || lower.ends_with(".gz")
        || data.starts_with(b"BZh")
        || lower.ends_with(".bz2")
        || data.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || lower.ends_with(".zip")
        || data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || lower.ends_with(".7z")
        || data.starts_with(b"Rar!\x1a\x07")
        || lower.ends_with(".rar");
    if is_container {
        extract_nzbs_from_container(filename, &data)
    } else {
        Ok(vec![ExtractedNzbEntry {
            name: filename.to_string(),
            bytes: data,
        }])
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bad_utf8_rejected_in_both_strict_and_tolerant_modes() {
        let with_utf8_decl = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <nzb><file poster=\"p\" date=\"1\" subject=\"bad \xff name\">\
            <groups><group>alt.test</group></groups>\
            <segments><segment bytes=\"100\" number=\"1\">a@b</segment></segments>\
            </file></nzb>";
        assert!(parse_nzb(with_utf8_decl, false).is_err());
        assert!(parse_nzb(with_utf8_decl, true).is_err());

        // No explicit encoding declaration defaults to UTF-8 per XML 1.0
        let without_decl = b"<nzb><file poster=\"p\" date=\"1\" subject=\"bad \xfe\xff name\">\
            <groups><group>alt.test</group></groups>\
            <segments><segment bytes=\"100\" number=\"1\">a@b</segment></segments>\
            </file></nzb>";
        assert!(parse_nzb(without_decl, false).is_err());
        assert!(parse_nzb(without_decl, true).is_err());

        // Explicit ISO-8859-1 declaration is decoded cleanly
        let latin1_decl = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\
            <nzb><file poster=\"p\" date=\"1\" subject='\"caf\xe9.bin\" yEnc (1/1)'>\
            <groups><group>alt.test</group></groups>\
            <segments><segment bytes=\"100\" number=\"1\">a@b</segment></segments>\
            </file></nzb>";
        let ok = parse_nzb(latin1_decl, false).unwrap();
        assert_eq!(ok.document.files.len(), 1);
        assert_eq!(ok.document.files[0].filename, "caf\u{00E9}.bin");
        assert!(!ok.incomplete);
    }

    #[test]
    fn test_seg_without_number_dropped_and_marked_incomplete() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject='"part1.dat" yEnc (1/1)'>
    <groups><group>alt.test</group></groups>
    <segments>
      <segment bytes="500000">no-num@test</segment>
    </segments>
  </file>
  <file poster="p" date="1700000000" subject='"part2.dat" yEnc (1/2)'>
    <groups><group>alt.test</group></groups>
    <segments>
      <segment bytes="500000" number="1">p2-1@test</segment>
      <segment bytes="500000" number="0">zero-num@test</segment>
      <segment bytes="500000" number="2">p2-2@test</segment>
    </segments>
  </file>
</nzb>"#;

        for allow in [false, true] {
            let rep = parse_nzb(xml, allow).unwrap();
            assert!(
                rep.incomplete,
                "missing/zero segment number must set incomplete=true"
            );
            assert!(
                !rep.recovered_incomplete,
                "well-formed XML with skipped segment should not set recovered_incomplete"
            );
            assert!(!rep.warnings.is_empty());
            // part1.dat had 0 valid segments and was dropped; part2.dat kept only segments 1 and 2
            assert_eq!(rep.document.files.len(), 1);
            assert_eq!(rep.document.files[0].filename, "part2.dat");
            assert_eq!(rep.document.files[0].segments.len(), 2);
            assert_eq!(rep.document.files[0].segments[0].number, 1);
            assert_eq!(rep.document.files[0].segments[1].number, 2);
        }

        // If every segment lacks a valid number, the NZB has 0 valid files and must error
        let all_missing_num = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><file poster="p" date="1" subject='"only.bin"'>
  <segments><segment bytes="100">m1@test</segment></segments>
</file></nzb>"#;
        assert!(parse_nzb(all_missing_num, false).is_err());
        assert!(parse_nzb(all_missing_num, true).is_err());
    }

    #[test]
    fn test_segment_gap_sets_incomplete() {
        let gap_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb><file poster="p" date="1" subject='"gap.bin" yEnc (1/3)'>
  <groups><group>alt.test</group></groups>
  <segments>
    <segment bytes="100" number="1">s1@test</segment>
    <segment bytes="100" number="3">s3@test</segment>
  </segments>
</file></nzb>"#;
        let rep = parse_nzb(gap_xml, false).unwrap();
        assert!(rep.incomplete);
        assert!(!rep.recovered_incomplete);
    }

    struct CountingReader<R> {
        inner: R,
        bytes_read: usize,
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.bytes_read += n;
            Ok(n)
        }
    }

    #[test]
    fn test_zero_byte_bzip2_bomb_rejected_immediately() {
        use bzip2::write::BzEncoder;
        use bzip2::Compression;
        use std::io::Write;
        use std::time::Instant;

        // Build a 10 MiB all-zero bzip2 bomb
        let mut enc = BzEncoder::new(Vec::new(), Compression::best());
        let zeros = vec![0u8; 64 * 1024];
        for _ in 0..(10 * 1024 * 1024 / zeros.len()) {
            enc.write_all(&zeros).unwrap();
        }
        let bomb = enc.finish().unwrap();
        assert!(bomb.len() < 4096, "bomb should compress tightly");

        // Verify CountingReader stops before reading 64 KiB
        let mut counting = CountingReader {
            inner: BzDecoder::new(bomb.as_slice()),
            bytes_read: 0,
        };
        let t0 = Instant::now();
        let err = read_bounded_nzb_stream(&mut counting, MAX_NZB_DECOMPRESSED_BYTES).unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            matches!(err, NzbError::Parse(ref m) if m.contains("NUL")),
            "expected NUL rejection, got {err:?}"
        );
        assert!(
            counting.bytes_read <= 64 * 1024,
            "must abort within 64 KiB, read {} bytes",
            counting.bytes_read
        );
        assert!(
            elapsed.as_millis() < 100,
            "bomb rejection took too long: {elapsed:?}"
        );

        // End-to-end through extract_nzbs_from_container
        let t1 = Instant::now();
        let err2 = extract_nzbs_from_container("bomb.nzb.bz2", &bomb).unwrap_err();
        assert!(matches!(err2, NzbError::Parse(_)));
        assert!(t1.elapsed().as_millis() < 100);
    }

    #[test]
    fn test_non_xml_and_oversized_xml_bombs_rejected() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        // 1) Non-XML repeating spaces exceeding 64 KiB rejected early
        let mut space_enc = GzEncoder::new(Vec::new(), Compression::fast());
        let spaces = vec![b' '; 32 * 1024];
        for _ in 0..8 {
            space_enc.write_all(&spaces).unwrap();
        }
        let space_gz = space_enc.finish().unwrap();
        let mut counting = CountingReader {
            inner: GzDecoder::new(space_gz.as_slice()),
            bytes_read: 0,
        };
        let err = read_bounded_nzb_stream(&mut counting, MAX_NZB_DECOMPRESSED_BYTES).unwrap_err();
        assert!(
            matches!(err, NzbError::Parse(ref m) if m.contains("XML")),
            "expected non-XML rejection, got {err:?}"
        );
        assert!(counting.bytes_read <= 64 * 1024);

        // 2) Valid-looking repeating XML exceeding custom cap rejected cleanly
        let mut xml_enc = GzEncoder::new(Vec::new(), Compression::fast());
        xml_enc
            .write_all(b"<?xml version=\"1.0\"?><nzb><file poster=\"p\" date=\"1\" subject=\"a.bin\"><segments>")
            .unwrap();
        let seg_chunk = "<segment bytes=\"100\" number=\"1\">seg@test</segment>\n".repeat(1024);
        for _ in 0..10 {
            xml_enc.write_all(seg_chunk.as_bytes()).unwrap();
        }
        xml_enc.write_all(b"</segments></file></nzb>").unwrap();
        let xml_gz = xml_enc.finish().unwrap();

        let cap = 256 * 1024;
        let err = read_bounded_nzb_stream(GzDecoder::new(xml_gz.as_slice()), cap).unwrap_err();
        assert!(
            matches!(err, NzbError::Parse(ref m) if m.contains("exceeds maximum allowed size")),
            "expected size-cap rejection, got {err:?}"
        );

        // 3) Oversized valid-looking XML exceeding MAX_NZB_DECOMPRESSED_BYTES in gzip container
        let mut big_gz_enc = GzEncoder::new(Vec::new(), Compression::fast());
        big_gz_enc
            .write_all(b"<?xml version=\"1.0\"?><nzb>")
            .unwrap();
        let xml_pad = "<segment bytes=\"1\" number=\"1\">a@b</segment>\n".repeat(2048); // ~90 KiB
        let needed = (MAX_NZB_DECOMPRESSED_BYTES / xml_pad.len()) + 2;
        for _ in 0..needed {
            big_gz_enc.write_all(xml_pad.as_bytes()).unwrap();
        }
        let big_gz = big_gz_enc.finish().unwrap();
        let err = extract_nzbs_from_container("huge.nzb.gz", &big_gz).unwrap_err();
        assert!(
            matches!(err, NzbError::Parse(ref m) if m.contains("exceeds maximum allowed size")),
            "expected MAX_NZB_DECOMPRESSED_BYTES rejection, got {err:?}"
        );

        // 4) ZIP bomb with zero-filled .nzb rejected immediately
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("bomb.nzb", opts).unwrap();
            let zeros = vec![0u8; 64 * 1024];
            for _ in 0..16 {
                zw.write_all(&zeros).unwrap();
            }
            zw.finish().unwrap();
        }
        let err = extract_nzbs_from_container("bomb.zip", zip_buf.get_ref()).unwrap_err();
        assert!(matches!(err, NzbError::Parse(ref m) if m.contains("NUL")));
    }

    #[test]
    fn test_legitimate_10mib_nzb_uncompressed_gzip_and_bzip2() {
        use bzip2::write::BzEncoder;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut xml = String::with_capacity(11 * 1024 * 1024);
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n");
        xml.push_str(
            "<file poster=\"p\" date=\"1700000000\" subject='\"big.bin\" yEnc (1/140000)'>\n",
        );
        xml.push_str("<groups><group>alt.binaries.test</group></groups>\n<segments>\n");
        let mut seg_num = 1u32;
        while xml.len() < 10 * 1024 * 1024 {
            use std::fmt::Write as _;
            let _ = writeln!(
                xml,
                "<segment bytes=\"750000\" number=\"{seg_num}\">seg{seg_num:07}@example.test</segment>"
            );
            seg_num += 1;
        }
        xml.push_str("</segments>\n</file>\n</nzb>\n");
        let expected_segs = (seg_num - 1) as usize;
        let raw = xml.as_bytes();
        assert!(raw.len() >= 10 * 1024 * 1024);

        // Uncompressed
        let rep_raw = parse_nzb(raw, false).unwrap();
        assert_eq!(rep_raw.document.files.len(), 1);
        assert_eq!(rep_raw.document.files[0].segments.len(), expected_segs);

        // Gzipped
        let mut gz_enc = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz_enc.write_all(raw).unwrap();
        let gz_bytes = gz_enc.finish().unwrap();
        let gz_entries = extract_nzbs_from_container("big.nzb.gz", &gz_bytes).unwrap();
        assert_eq!(gz_entries.len(), 1);
        assert_eq!(gz_entries[0].bytes.len(), raw.len());

        // Bzip2
        let mut bz_enc = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz_enc.write_all(raw).unwrap();
        let bz_bytes = bz_enc.finish().unwrap();
        let bz_entries = extract_nzbs_from_container("big.nzb.bz2", &bz_bytes).unwrap();
        assert_eq!(bz_entries.len(), 1);
        assert_eq!(bz_entries[0].bytes.len(), raw.len());
    }

    #[test]
    fn test_strict_par2_volume_parser_plus_range_and_edge_cases() {
        // Standard plus syntax (count)
        assert_eq!(
            parse_par2_volume_spec("proof.vol00+01.par2"),
            Some(Par2VolumeSpec {
                base_stem: "proof".into(),
                start_slice: 0,
                slice_count: 1,
            })
        );
        assert_eq!(
            parse_par2_volume_spec("My-Show.2026.VOL0031+0032.PAR2"),
            Some(Par2VolumeSpec {
                base_stem: "my-show.2026".into(),
                start_slice: 31,
                slice_count: 32,
            })
        );

        // Half-open range syntax (right-exclusive: [start, end), so 31-63 => 32 slices)
        assert_eq!(
            parse_par2_volume_spec("proof.vol31-63.par2"),
            Some(Par2VolumeSpec {
                base_stem: "proof".into(),
                start_slice: 31,
                slice_count: 32,
            })
        );
        assert_eq!(
            parse_par2_volume_spec("proof.VOL0000-0001.PAR2"),
            Some(Par2VolumeSpec {
                base_stem: "proof".into(),
                start_slice: 0,
                slice_count: 1,
            })
        );
        assert_eq!(
            parse_par2_volume_spec("my-release-part-1.vol07-15.Par2"),
            Some(Par2VolumeSpec {
                base_stem: "my-release-part-1".into(),
                start_slice: 7,
                slice_count: 8,
            })
        );

        // Ordinary index .par2 files are classified as PAR2 but NOT recovery volumes
        for idx_name in [
            "proof.par2",
            "My-Show-2026.PAR2",
            "archive.vol1.par2",
            "obfuscated-name.par2",
        ] {
            assert!(is_par2_filename(idx_name), "{idx_name} should be PAR2");
            assert!(
                !is_par2_recovery_filename(idx_name),
                "{idx_name} must NOT be recovery volume"
            );
            assert_eq!(par2_volume_slice_count(idx_name), None);
            assert!(par2_base_stem(idx_name).is_some());
        }

        // Invalid ranges, malformed volume tokens, empty stems, overflow, non-.par2 extensions
        for bad in [
            "proof.vol0+0.par2",
            "proof.vol00+00.par2",
            "proof.vol10-10.par2",
            "proof.vol10-5.par2",
            "proof.vol0031-0030.par2",
            ".vol0+1.par2",
            ".vol0-1.par2",
            "proof.vol+1.par2",
            "proof.vol0+.par2",
            "proof.vol-1.par2",
            "proof.vol0-.par2",
            "proof.vol1+2-3.par2",
            "proof.vol1-2+3.par2",
            "proof.vol1-2-3.par2",
            "proof.vol1+2+3.par2",
            "proof.volabc+1.par2",
            "proof.vol18446744073709551615+1.par2",
            "proof.vol0-999999999999999999999999999999.par2",
            "proof.vol0+1.par2.rar",
            "proof.vol0-1.par2.txt",
            ".par2",
        ] {
            assert!(
                parse_par2_volume_spec(bad).is_none(),
                "expected None for invalid volume name '{bad}'"
            );
            assert!(!is_par2_recovery_filename(bad));
        }

        // Base stem consistency between index, plus volume, and range volume
        assert_eq!(par2_base_stem("Show-Name.PAR2"), Some("show-name".into()));
        assert_eq!(
            par2_base_stem("Show-Name.vol00+04.par2"),
            Some("show-name".into())
        );
        assert_eq!(
            par2_base_stem("Show-Name.VOL0031-0063.PAR2"),
            Some("show-name".into())
        );
        assert_eq!(par2_base_stem("payload.bin"), None);
        assert_eq!(par2_base_stem(".par2"), None);

        // NzbFile helper methods use the exact same parser
        let mk = |name: &str| NzbFile {
            poster: "p".into(),
            date: 0,
            subject: name.into(),
            filename: name.into(),
            groups: vec![],
            segments: vec![],
        };
        assert!(mk("set.par2").is_par2());
        assert!(!mk("set.par2").is_par2_recovery_volume());
        assert!(mk("set.vol31-63.par2").is_par2());
        assert!(mk("set.vol31-63.par2").is_par2_recovery_volume());
        assert!(mk("set.vol31+32.par2").is_par2_recovery_volume());
        assert!(!mk("set.vol31-31.par2").is_par2_recovery_volume());
    }

    #[test]
    fn test_orphan_release_name_and_title_conflict_helpers() {
        assert!(is_internal_job_id("NZBrush_nzo_0123456789abcdefaccc16e2"));
        assert!(!is_internal_job_id("My.Release.2026.1080p"));
        assert!(is_internal_saved_nzb_filename("__nzbrush_job.nzb"));
        assert!(is_internal_saved_nzb_filename("NZBrush_nzo_accc16e2.nzb"));
        assert!(!is_internal_saved_nzb_filename("My.Release.2026.nzb"));

        // Safe vs unsafe titles
        assert_eq!(
            is_trusted_orphan_title("My.Release.2026.1080p"),
            Some("My.Release.2026.1080p".to_string())
        );
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "...",
            "../escape",
            "../../etc/passwd",
            "nested/subdir",
            r"win\path",
            "bad\0null",
            "bad\nline",
            "NZBrush_nzo_accc16e2",
            "__nzbrush_job",
        ] {
            assert!(
                is_trusted_orphan_title(bad).is_none(),
                "expected None for untrusted title '{bad:?}'"
            );
        }

        let mk_file = |subj: &str| NzbFile {
            poster: "p".into(),
            date: 1_700_000_000,
            subject: subj.into(),
            filename: "part.rar".into(),
            groups: vec!["alt.binaries.test".into()],
            segments: vec![NzbSegment {
                number: 1,
                bytes: 1024,
                message_id: "m1@example".into(),
            }],
        };

        // Consistent bracketed release name across 54 files with [01/54] counters
        let many: Vec<NzbFile> = (1..=54)
            .map(|i| {
                mk_file(&format!(
                    "[Sample.Release.2026.1080p.WEB-DL] - [{i:02}/54] - \"sample.part{i:02}.rar\" yEnc (1/20)"
                ))
            })
            .collect();
        assert_eq!(
            extract_consistent_subject_release_name(&many),
            Some("Sample.Release.2026.1080p.WEB-DL".to_string())
        );

        // Single file does not qualify as multi-subject consensus
        assert_eq!(extract_consistent_subject_release_name(&many[..1]), None);

        // Conflicting bracketed subjects must return None
        let conflicting = vec![
            mk_file("[Release.Alpha.2026] - [1/2] - \"a.rar\" yEnc (1/1)"),
            mk_file("[Release.Beta.2026] - [2/2] - \"b.rar\" yEnc (1/1)"),
        ];
        assert_eq!(extract_consistent_subject_release_name(&conflicting), None);

        // Shared site tag + conflicting release names must also return None
        let partial_conflict = vec![
            mk_file("[PRiVATE] [Release.Alpha] - [1/2] - \"a.rar\" yEnc (1/1)"),
            mk_file("[PRiVATE] [Release.Beta] - [2/2] - \"b.rar\" yEnc (1/1)"),
        ];
        assert_eq!(
            extract_consistent_subject_release_name(&partial_conflict),
            None
        );

        // Path traversal inside bracketed subjects must be rejected
        let traversal = vec![
            mk_file("[../../escape] - [1/2] - \"a.rar\" yEnc (1/1)"),
            mk_file("[../../escape] - [2/2] - \"b.rar\" yEnc (1/1)"),
        ];
        assert_eq!(extract_consistent_subject_release_name(&traversal), None);

        // Conflicting <meta type="title"> tags set title_conflict=true
        let conflict_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Release.One</meta>
    <meta type="title">Release.Two</meta>
  </head>
  <file poster="p" date="1700000000" subject="&quot;a.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="10" number="1">m1@test</segment></segments>
  </file>
</nzb>"#;
        let parsed = parse_nzb(conflict_xml, true).unwrap();
        assert!(parsed.document.meta.title_conflict);
    }

    #[test]
    fn test_sanitize_filename_preserves_valid_255_and_disambiguates_overlong() {
        // Valid 236..239-byte multi-volume filenames (<= 255 bytes) MUST be preserved verbatim
        let prefix212 = "Z".repeat(212);
        let rar1 = format!("Long.Release.{prefix212}.part01.rar");
        let rar2 = format!("Long.Release.{prefix212}.part02.rar");
        let par1 = format!("Long.Release.{prefix212}.vol00+01.par2");
        assert!(rar1.len() > 220 && rar1.len() <= 255);
        assert_eq!(sanitize_filename(&rar1), rar1);
        assert_eq!(sanitize_filename(&rar2), rar2);
        assert_eq!(sanitize_filename(&par1), par1);

        // Overlong (> 255-byte) sibling filenames MUST stay <= 255 bytes, preserve compound
        // suffixes, and remain distinct via their deterministic hash tag
        let prefix230 = "Y".repeat(230);
        let cd1 = format!("Very.Long.Release.Name.{prefix230}.CD1.mkv");
        let cd2 = format!("Very.Long.Release.Name.{prefix230}.CD2.mkv");
        let par_long = format!("Very.Long.Release.Name.{prefix230}.vol01-05.par2");
        assert!(cd1.len() > 255);
        let s_cd1 = sanitize_filename(&cd1);
        let s_cd2 = sanitize_filename(&cd2);
        let s_par = sanitize_filename(&par_long);
        assert!(s_cd1.len() <= 255);
        assert!(s_cd2.len() <= 255);
        assert!(s_par.len() <= 255);
        assert!(s_cd1.ends_with(".CD1.mkv"), "got {s_cd1}");
        assert!(s_cd2.ends_with(".CD2.mkv"), "got {s_cd2}");
        assert!(s_par.ends_with(".vol01-05.par2"), "got {s_par}");
        assert_ne!(s_cd1, s_cd2);

        // Overlong multi-byte UTF-8 filename truncates cleanly without panicking
        let utf8_long = format!("{}.part01.rar", "中".repeat(100));
        let s_utf8 = sanitize_filename(&utf8_long);
        assert!(s_utf8.len() <= 255);
        assert!(s_utf8.ends_with(".part01.rar"));

        // Directory name sanitizer caps <= 220 bytes along UTF-8 boundaries
        let dir_long = format!("Dir.{}", "汉".repeat(100));
        let s_dir = sanitize_dir_name(&dir_long);
        assert!(s_dir.len() <= 220);
        assert!(!s_dir.is_empty());
    }

    #[test]
    fn test_multiple_meta_categories_preserve_order_and_roundtrip() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="category">Unmapped &gt; Misc</meta>
    <meta type="category">   </meta>
    <meta type="category">MOVIE &gt; HD</meta>
  </head>
  <file poster="a@b.com" date="1700000000" subject='test "a.bin" yEnc (1/1)'>
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="100" number="1">m1@test</segment></segments>
  </file>
</nzb>"#;
        let parsed = parse_nzb(xml, false).unwrap();
        assert_eq!(
            parsed.document.meta.category.as_deref(),
            Some("Unmapped > Misc")
        );
        assert_eq!(
            parsed.document.meta.all_categories(),
            vec!["Unmapped > Misc", "MOVIE > HD"]
        );

        let rt = parse_nzb(parsed.document.to_xml().as_bytes(), false).unwrap();
        assert_eq!(
            rt.document.meta.all_categories(),
            vec!["Unmapped > Misc", "MOVIE > HD"]
        );
    }
}
