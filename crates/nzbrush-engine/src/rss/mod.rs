mod expression;
mod feed_script;
pub mod metadata;
mod options;
use crate::http_client::{
    feed_client, parse_retry_after_header, read_bounded_response_text, FIXED_USER_AGENT,
};
use crate::http_redirect::{
    url_has_credentials_or_signature, validate_credentialed_http_scheme, RedirectRequestConfig,
};
pub use crate::origin_rate_limit::{
    classify_newznab_error, detect_newznab_xml_error, detect_newznab_xml_error_bytes,
    NewznabApiError, NewznabErrorKind, MAX_XML_RESPONSE_BYTES,
};
use crate::origin_rate_limit::{duration_ceil_secs, AuthScopeKey, OriginHttpScheduler};
use globset::Glob;
use jiff::Timestamp;
use nzbrush_core::config::{
    is_sensitive_or_signed_query_key, redact_urls_in_text, Config, PostProcessLevel, Priority,
    RssFeedConfig, RssFilterAction, RssFilterRule,
};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::state::{RssItemRecord, StateStore};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::Notify;

/// Parsed raw RSS entry from an XML feed.
#[derive(Clone, Serialize, Deserialize)]
pub struct ParsedRssEntry {
    #[serde(skip)]
    pub fields: std::collections::HashMap<String, String>,
    pub guid: String,
    pub title: String,
    pub url: String,
    // Search-only metadata. Keep the serialized RSS preview contract unchanged.
    #[serde(skip)]
    pub details_url: String,
    #[serde(skip)]
    pub metadata: metadata::SearchMetadata,
    #[serde(skip)]
    pub password: bool,
    pub pub_date: i64,
    pub size_bytes: u64,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thumbnail_candidates: Vec<String>,
}

impl std::fmt::Debug for ParsedRssEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedRssEntry")
            .field("size_bytes", &self.size_bytes)
            .field("pub_date", &self.pub_date)
            .finish_non_exhaustive()
    }
}

/// Evaluation outcome of ordered RSS filter rules.
#[derive(Debug, Clone)]
pub struct RssEvalOutcome {
    pub selection: options::Selection,
    pub dupe_mode: Option<nzbrush_core::config::DupeMode>,
    pub score_rule: Option<usize>,
    pub accepted: bool,
    pub matched_rule_index: Option<usize>,
    pub category: Option<String>,
    pub pp: Option<PostProcessLevel>,
    pub script: Option<String>,
    pub priority: Option<Priority>,
    pub warnings: Vec<String>,
}

/// Apply only the accepting rule, preserving explicit zero and negative scores.
pub(crate) fn media_candidate(
    feed: &RssFeedConfig,
    title: &str,
    matched: Option<usize>,
) -> (Option<String>, i32) {
    let Some(key) = feed
        .dupe_by_media
        .then(|| nzbrush_core::dedup::smart_dedup_key(title))
        .flatten()
    else {
        return (None, 0);
    };
    let score = matched
        .and_then(|i| feed.filters.get(i))
        .and_then(|rule| rule.dupe_score)
        .unwrap_or(feed.dupe_score);
    (Some(key), score)
}

impl RssEvalOutcome {
    fn rejected(matched_rule_index: Option<usize>, warnings: Vec<String>) -> Self {
        Self {
            selection: Default::default(),
            dupe_mode: None,
            score_rule: None,
            accepted: false,
            matched_rule_index,
            category: None,
            pp: None,
            script: None,
            priority: None,
            warnings,
        }
    }
}

/// Summary of one RSS polling round across all enabled feeds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RssPollReport {
    pub feeds_polled: usize,
    pub feeds_failed: Vec<(String, String)>,
    pub items_seen: usize,
    pub items_enqueued: Vec<(String, String, String)>, // (feed_name, title, nzo_id)
    pub items_rejected: usize,
    pub warnings: Vec<String>,
}

fn for_each_xml_attr(e: &quick_xml::events::BytesStart<'_>, mut visit: impl FnMut(&str, String)) {
    for attr in e.attributes().flatten() {
        let k = String::from_utf8_lossy(attr.key.as_ref()).to_ascii_lowercase();
        let v = attr
            .unescape_value()
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| {
                unescape_xml_lenient(&String::from_utf8_lossy(attr.value.as_ref()))
            });
        visit(&k, v);
    }
}

fn normalize_public_http_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed
            .query_pairs()
            .any(|(k, v)| !v.is_empty() && is_sensitive_or_signed_query_key(&k))
    {
        return None;
    }
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

fn extract_img_srcs_from_description(desc: &str, out: &mut Vec<String>) {
    static IMG_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static IMG_SRC_RE: OnceLock<Regex> = OnceLock::new();

    if desc.is_empty() {
        return;
    }
    let img_re = IMG_TAG_RE
        .get_or_init(|| Regex::new(r#"(?is)<img\b(?:[^>"']|"[^"]*"|'[^']*')*>"#).unwrap());
    let src_re = IMG_SRC_RE
        .get_or_init(|| Regex::new(r#"(?is)\ssrc\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());

    for tag_match in img_re.find_iter(desc) {
        if let Some(caps) = src_re.captures(tag_match.as_str()) {
            let raw_src = caps
                .get(1)
                .or_else(|| caps.get(2))
                .map(|m| m.as_str())
                .unwrap_or("");
            let unescaped = unescape_xml_lenient(raw_src);
            if let Some(valid) = normalize_public_http_url(&unescaped) {
                if !out.contains(&valid) {
                    out.push(valid);
                }
            }
        }
    }
}

fn push_unique_thumbnail(bucket: &mut Vec<String>, raw: &str) {
    if let Some(valid) = normalize_public_http_url(raw) {
        if !bucket.contains(&valid) {
            bucket.push(valid);
        }
    }
}

/// Parse RSS 2.0 / Newznab / Atom XML feed into entries.
///
/// Rejects Newznab `<error .../>` API error responses, non-RSS/HTML documents, empty bodies,
/// missing `<channel>` in `<rss>` feeds, and truncated/unclosed XML documents so callers never
/// misinterpret an error response as a valid empty feed.
pub fn parse_rss_xml(xml: &str) -> Result<Vec<ParsedRssEntry>> {
    Ok(parse_rss_page(xml)?.0)
}

pub(crate) fn parse_rss_page(xml: &str) -> Result<(Vec<ParsedRssEntry>, Option<u64>)> {
    let mut total = None;
    let mut comments = String::new();
    let mut details = String::new();
    let mut metadata = metadata::SearchMetadata::default();
    let mut fields = std::collections::HashMap::new();
    let mut password = false;
    let mut reader = Reader::from_str(xml);
    let mut entries = Vec::new();
    let mut depth = 0usize;
    let mut item_depth = 0usize;
    let mut root_tag: Option<String> = None;
    let mut root_closed = false;
    let mut saw_channel = false;
    let mut in_item = false;
    let mut cur_tag = String::new();
    let mut title = String::new();
    let mut link = String::new();
    let mut enclosure_url = String::new();
    let mut guid = String::new();
    let mut category = String::new();
    let mut pub_date: i64 = 0;
    let mut size_bytes: u64 = 0;
    let mut attr_cover_thumbs: Vec<String> = Vec::new();
    let mut attr_primary_thumbs: Vec<String> = Vec::new();
    let mut attr_backdrop_thumbs: Vec<String> = Vec::new();
    let mut media_thumbs: Vec<String> = Vec::new();
    let mut enclosure_thumbs: Vec<String> = Vec::new();
    let mut desc_thumbs: Vec<String> = Vec::new();
    let mut text_buf = String::new();

    loop {
        let (e, is_empty_event) = match reader.read_event() {
            Ok(Event::Start(e)) => (e, false),
            Ok(Event::Empty(e)) => (e, true),
            Ok(Event::Text(e)) => {
                if in_item && !cur_tag.is_empty() {
                    let s = e.unescape().map(|t| t.into_owned()).unwrap_or_else(|_| {
                        unescape_xml_lenient(&String::from_utf8_lossy(e.as_ref()))
                    });
                    text_buf.push_str(&s);
                }
                continue;
            }
            Ok(Event::CData(e)) => {
                if in_item && !cur_tag.is_empty() {
                    text_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
                continue;
            }
            Ok(Event::End(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
                if depth == 0 {
                    return Err(NzbError::Parse(format!(
                        "Unexpected closing RSS XML tag </{local}>"
                    )));
                }
                depth -= 1;
                if depth == 0 && root_tag.is_some() {
                    root_closed = true;
                }
                let is_entry_tag =
                    local == "item" || (root_tag.as_deref() == Some("feed") && local == "entry");
                if is_entry_tag && in_item && depth + 1 == item_depth {
                    in_item = false;
                    item_depth = 0;
                    cur_tag.clear();
                    text_buf.clear();
                    let final_url = if !enclosure_url.is_empty() {
                        enclosure_url.clone()
                    } else {
                        link.clone()
                    };
                    let final_guid = if !guid.is_empty() {
                        guid.clone()
                    } else {
                        final_url.clone()
                    };
                    let mut thumbnail_candidates = Vec::new();
                    for bucket in [
                        &mut attr_cover_thumbs,
                        &mut attr_primary_thumbs,
                        &mut attr_backdrop_thumbs,
                        &mut media_thumbs,
                        &mut enclosure_thumbs,
                        &mut desc_thumbs,
                    ] {
                        for cand in bucket.drain(..) {
                            if !thumbnail_candidates.contains(&cand) {
                                thumbnail_candidates.push(cand);
                            }
                        }
                    }
                    let final_thumb = thumbnail_candidates.first().cloned();
                    if !final_url.is_empty() && !title.is_empty() {
                        entries.push(ParsedRssEntry {
                            fields: std::mem::take(&mut fields),
                            metadata: std::mem::take(&mut metadata),
                            guid: final_guid,
                            title: title.clone(),
                            details_url: [&comments, &details, &guid, &link]
                                .into_iter()
                                .filter(|v| !v.is_empty() && **v != final_url)
                                .find_map(|v| normalize_public_http_url(v))
                                .unwrap_or_default(),
                            password,
                            url: final_url,
                            pub_date,
                            size_bytes,
                            category: category.clone(),
                            thumbnail_url: final_thumb,
                            thumbnail_candidates,
                        });
                    }
                } else if in_item && depth == item_depth && local == cur_tag {
                    let v = text_buf.trim().to_string();
                    match cur_tag.as_str() {
                        "title" => title = v,
                        "link" => {
                            if !v.is_empty() {
                                link = v;
                            }
                        }
                        "guid" => guid = v,
                        "comments" => comments = v,
                        "details" | "detailsurl" => details = v,
                        "id" if root_tag.as_deref() == Some("feed") => {
                            if guid.is_empty() {
                                guid = v;
                            }
                        }
                        "category" => {
                            if category.is_empty() && !v.is_empty() {
                                category = v;
                            }
                        }
                        "pubdate" => {
                            if let Ok(zdt) = jiff::fmt::rfc2822::parse(&v) {
                                pub_date = zdt.timestamp().as_second();
                            } else if let Ok(ts) = v.parse::<Timestamp>() {
                                pub_date = ts.as_second();
                            }
                        }
                        "updated" | "published" if root_tag.as_deref() == Some("feed") => {
                            if pub_date == 0 || cur_tag == "published" {
                                if let Ok(ts) = v.parse::<Timestamp>() {
                                    pub_date = ts.as_second();
                                } else if let Ok(zdt) = jiff::fmt::rfc2822::parse(&v) {
                                    pub_date = zdt.timestamp().as_second();
                                }
                            }
                        }
                        "size" => {
                            if let Ok(sz) = v.parse::<u64>() {
                                size_bytes = sz;
                            }
                        }
                        "description" => {
                            extract_img_srcs_from_description(&v, &mut desc_thumbs);
                        }
                        _ => {}
                    }
                    cur_tag.clear();
                    text_buf.clear();
                }
                continue;
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(NzbError::Parse(format!("RSS XML error: {e}"))),
            _ => continue,
        };

        let local = String::from_utf8_lossy(e.local_name().as_ref()).to_ascii_lowercase();
        if depth == 0 {
            if root_tag.is_some() {
                return Err(NzbError::Parse(format!(
                    "Unexpected trailing root element <{local}> in RSS XML"
                )));
            }
            if local == "error" {
                let mut code = String::new();
                let mut desc = String::new();
                for_each_xml_attr(&e, |k, v| match k {
                    "code" => code = v,
                    "description" => desc = v,
                    _ => {}
                });
                let msg = match (code.is_empty(), desc.is_empty()) {
                    (false, false) => format!("RSS indexer API error (code {code}): {desc}"),
                    (false, true) => format!("RSS indexer API error (code {code})"),
                    (true, false) => format!("RSS indexer API error: {desc}"),
                    (true, true) => "RSS indexer API returned <error> response".to_string(),
                };
                return Err(NzbError::Parse(msg));
            }
            if !matches!(local.as_str(), "rss" | "rdf" | "feed") {
                return Err(NzbError::Parse(format!(
                    "Response is not a valid RSS/Atom feed (root <{local}>)"
                )));
            }
            root_tag = Some(local.clone());
            if is_empty_event {
                root_closed = true;
            } else {
                depth += 1;
            }
            continue;
        }
        if !is_empty_event {
            depth += 1;
        }
        if !in_item && local == "response" && total.is_none() {
            for_each_xml_attr(&e, |k, v| {
                if k == "total" {
                    total = v.trim().parse::<u64>().ok();
                }
            });
        }
        if local == "channel" {
            saw_channel = true;
        }
        let is_entry_tag =
            local == "item" || (root_tag.as_deref() == Some("feed") && local == "entry");
        if !in_item && is_entry_tag {
            if !is_empty_event {
                in_item = true;
                item_depth = depth;
                cur_tag.clear();
                text_buf.clear();
                title.clear();
                link.clear();
                enclosure_url.clear();
                guid.clear();
                comments.clear();
                details.clear();
                fields.clear();
                metadata = Default::default();
                password = false;
                category.clear();
                pub_date = 0;
                size_bytes = 0;
                attr_cover_thumbs.clear();
                attr_primary_thumbs.clear();
                attr_backdrop_thumbs.clear();
                media_thumbs.clear();
                enclosure_thumbs.clear();
                desc_thumbs.clear();
            }
        } else if in_item {
            let is_direct_child = if is_empty_event {
                depth == item_depth
            } else {
                depth == item_depth + 1
            };
            if !is_direct_child {
                continue;
            }
            if local == "enclosure" {
                let mut enc_url = String::new();
                let mut enc_type = String::new();
                let mut enc_length: Option<u64> = None;
                for_each_xml_attr(&e, |k, v| match k {
                    "url" if !v.is_empty() => enc_url = v,
                    "type" => enc_type = v.trim().to_ascii_lowercase(),
                    "length" => {
                        if let Ok(sz) = v.parse::<u64>() {
                            enc_length = Some(sz);
                        }
                    }
                    _ => {}
                });
                if enc_type.starts_with("image/") {
                    push_unique_thumbnail(&mut enclosure_thumbs, &enc_url);
                } else {
                    if !enc_url.is_empty() {
                        enclosure_url = enc_url;
                    }
                    if let Some(sz) = enc_length {
                        size_bytes = sz;
                    }
                }
            } else if local == "link" && root_tag.as_deref() == Some("feed") {
                let mut href = String::new();
                let mut rel = String::new();
                let mut length = String::new();
                for_each_xml_attr(&e, |k, v| match k {
                    "href" => href = v,
                    "rel" => rel = v.to_ascii_lowercase(),
                    "length" => length = v,
                    _ => {}
                });
                if !href.is_empty() {
                    if rel == "enclosure" {
                        enclosure_url = href;
                        if let Ok(sz) = length.parse::<u64>() {
                            size_bytes = sz;
                        }
                    } else if (rel.is_empty() || rel == "alternate") && link.is_empty() {
                        link = href;
                        if size_bytes == 0 {
                            if let Ok(sz) = length.parse::<u64>() {
                                size_bytes = sz;
                            }
                        }
                    }
                } else if !is_empty_event {
                    cur_tag = local;
                    text_buf.clear();
                }
            } else if local == "category" && root_tag.as_deref() == Some("feed") {
                for_each_xml_attr(&e, |k, v| {
                    if k == "term" && category.is_empty() && !v.is_empty() {
                        category = v;
                    }
                });
                if !is_empty_event {
                    cur_tag = local;
                    text_buf.clear();
                }
            } else if local == "attr" {
                let mut aname = String::new();
                let mut aval = String::new();
                for_each_xml_attr(&e, |k, v| match k {
                    "name" => aname = v.to_ascii_lowercase(),
                    "value" => aval = v,
                    _ => {}
                });
                metadata.attribute(&aname, &aval);
                if aname == "size" {
                    if let Ok(sz) = aval.parse::<u64>() {
                        size_bytes = sz;
                    }
                } else if aname == "category" && category.is_empty() {
                    category = aval;
                } else if aname == "password" {
                    let flag = aval.trim();
                    password |= flag.eq_ignore_ascii_case("true")
                        || flag.eq_ignore_ascii_case("yes")
                        || flag.parse::<u64>().is_ok_and(|n| n > 0);
                } else if matches!(aname.as_str(), "details" | "detailsurl") {
                    details = aval;
                } else if matches!(
                    aname.as_str(),
                    "filename"
                        | "genre"
                        | "dupekey"
                        | "rating"
                        | "imdbrating"
                        | "imdbid"
                        | "rageid"
                        | "tvdbid"
                        | "tvmazeid"
                        | "season"
                        | "episode"
                        | "priority"
                        | "dupescore"
                ) {
                    fields.insert(
                        if aname == "imdbrating" {
                            "rating".to_owned()
                        } else {
                            aname
                        },
                        aval,
                    );
                } else if aname == "coverurl" {
                    push_unique_thumbnail(&mut attr_cover_thumbs, &aval);
                } else if matches!(aname.as_str(), "poster" | "thumb" | "thumbnail" | "image") {
                    push_unique_thumbnail(&mut attr_primary_thumbs, &aval);
                } else if aname == "backdropcoverurl" {
                    push_unique_thumbnail(&mut attr_backdrop_thumbs, &aval);
                }
            } else if local == "thumbnail" {
                for_each_xml_attr(&e, |k, v| {
                    if k == "url" {
                        push_unique_thumbnail(&mut media_thumbs, &v);
                    }
                });
            } else if local == "content" {
                let mut media_url = String::new();
                let mut medium = String::new();
                let mut media_type = String::new();
                for_each_xml_attr(&e, |k, v| match k {
                    "url" => media_url = v,
                    "medium" => medium = v.trim().to_ascii_lowercase(),
                    "type" => media_type = v.trim().to_ascii_lowercase(),
                    _ => {}
                });
                if medium == "image" || media_type.starts_with("image/") {
                    push_unique_thumbnail(&mut media_thumbs, &media_url);
                }
            } else if !is_empty_event {
                cur_tag = local;
                text_buf.clear();
            }
        }
    }

    if root_tag.is_none() {
        return Err(NzbError::Parse("Empty RSS response".into()));
    }
    if depth != 0 || !root_closed || in_item {
        return Err(NzbError::Parse(
            "Truncated or unclosed RSS XML document".into(),
        ));
    }
    if root_tag.as_deref() == Some("rss") && !saw_channel {
        return Err(NzbError::Parse(
            "Malformed RSS feed missing <channel>".into(),
        ));
    }

    Ok((entries, total))
}

fn unescape_xml_lenient(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            if !entity.is_empty()
                && entity.len() <= 16
                && !entity.contains(['&', ' ', '\t', '\r', '\n'])
            {
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                        u32::from_str_radix(&entity[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    _ if entity.starts_with('#') => {
                        entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    rest = &after[semi + 1..];
                    continue;
                }
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Keep numeric metadata and short genre labels across restarts. Never copy
/// arbitrary attributes, alternate URLs, filenames or password-bearing titles.
pub(crate) fn cache_filter_fields(
    entry: &ParsedRssEntry,
    secrets: &[String],
) -> std::collections::HashMap<String, String> {
    entry
        .fields
        .iter()
        .filter_map(|(key, value)| {
            let allowed = match key.as_str() {
                "genre" => {
                    value.len() <= 128
                        && value
                            .chars()
                            .all(|c| c.is_alphanumeric() || " ,;/-&".contains(c))
                }
                "rating" | "imdbid" | "rageid" | "tvdbid" | "tvmazeid" | "season" | "episode"
                | "priority" | "dupescore" => {
                    value.len() <= 32
                        && value
                            .bytes()
                            .all(|v| v.is_ascii_digit() || b"t.sSeE+-".contains(&v))
                }
                _ => false,
            };
            allowed.then(|| {
                (
                    key.clone(),
                    nzbrush_core::config::sanitize_upstream_field(value, secrets),
                )
            })
        })
        .collect()
}

/// Evaluate ordered RSS filter rules on an entry.
/// - `Accept` / `Reject` decide immediately when matched.
/// - `Requires`, `RequiresCat`, `MinSize`, `MaxSize`, `MaxAge`, `FromSeasonEpisode` gate
///   continuation: if NOT satisfied, immediately reject; if satisfied, continue!
/// - If there are only conditional rules and no `Accept` rule matches, entry is NOT accepted.
pub fn evaluate_rss_rules(
    entry: &ParsedRssEntry,
    rules: &[RssFilterRule],
    now_ts: i64,
) -> RssEvalOutcome {
    evaluate(entry, rules, now_ts, None)
}
pub(crate) fn evaluate_feed(
    entry: &ParsedRssEntry,
    feed: &RssFeedConfig,
    now: i64,
) -> RssEvalOutcome {
    evaluate(entry, &feed.filters, now, Some(feed))
}
fn evaluate(
    entry: &ParsedRssEntry,
    rules: &[RssFilterRule],
    now_ts: i64,
    feed: Option<&RssFeedConfig>,
) -> RssEvalOutcome {
    let mut warnings = Vec::new();
    if rules.is_empty() {
        return RssEvalOutcome::rejected(None, warnings);
    }

    let mut defaults = RssEvalOutcome::rejected(None, Vec::new());
    for (idx, rule) in rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        match rule.action {
            RssFilterAction::RejectExpression | RssFilterAction::RequiresExpression => {
                match rss_expression(Some(entry), &rule.pattern, now_ts) {
                    Ok(matched)
                        if matched != (rule.action == RssFilterAction::RejectExpression) => {}
                    Ok(_) => return RssEvalOutcome::rejected(Some(idx), warnings),
                    Err(w) => {
                        warnings.push(w);
                        return RssEvalOutcome::rejected(Some(idx), warnings);
                    }
                }
            }
            RssFilterAction::OptionsExpression
            | RssFilterAction::Accept
            | RssFilterAction::AcceptExpression => {
                match options::check(entry, rule, now_ts, idx, &mut defaults, feed) {
                    Ok(true) if rule.action != RssFilterAction::OptionsExpression => {
                        defaults.accepted = true;
                        defaults.matched_rule_index = Some(idx);
                        defaults.warnings = warnings;
                        return defaults;
                    }
                    Err(w) if rule.action != RssFilterAction::Accept => {
                        warnings.push(w);
                        return RssEvalOutcome::rejected(Some(idx), warnings);
                    }
                    Err(w) => warnings.push(w),
                    _ => {}
                }
            }
            RssFilterAction::Reject => match matches_text_pattern(&entry.title, &rule.pattern) {
                Ok(true) => return RssEvalOutcome::rejected(Some(idx), warnings),
                Ok(false) => {}
                Err(w) => warnings.push(w),
            },
            RssFilterAction::Requires => match matches_text_pattern(&entry.title, &rule.pattern) {
                Ok(true) => {} // continue
                Ok(false) => return RssEvalOutcome::rejected(Some(idx), warnings),
                Err(w) => {
                    warnings.push(w);
                    return RssEvalOutcome::rejected(Some(idx), warnings);
                }
            },
            RssFilterAction::RequiresCat => {
                if entry.category.is_empty()
                    || !matches_text_pattern(&entry.category, &rule.pattern).unwrap_or(false)
                {
                    return RssEvalOutcome::rejected(Some(idx), warnings);
                }
            }
            RssFilterAction::MinSize => {
                if let Some(min_b) = parse_size_spec(&rule.pattern) {
                    if entry.size_bytes == 0 || entry.size_bytes < min_b {
                        return RssEvalOutcome::rejected(Some(idx), warnings);
                    }
                }
            }
            RssFilterAction::MaxSize => {
                if let Some(max_b) = parse_size_spec(&rule.pattern) {
                    if entry.size_bytes == 0 || entry.size_bytes > max_b {
                        return RssEvalOutcome::rejected(Some(idx), warnings);
                    }
                }
            }
            RssFilterAction::MaxAge => {
                if let Some(max_secs) = parse_age_spec(&rule.pattern) {
                    if entry.pub_date <= 0 || now_ts.saturating_sub(entry.pub_date) > max_secs {
                        return RssEvalOutcome::rejected(Some(idx), warnings);
                    }
                }
            }
            RssFilterAction::FromSeasonEpisode => {
                if !matches_from_season_episode(&entry.title, &rule.pattern) {
                    return RssEvalOutcome::rejected(Some(idx), warnings);
                }
            }
        }
    }

    RssEvalOutcome::rejected(None, warnings)
}

/// Use the same runtime parser for the CLI and WebUI migration pathways.
/// A skipped reject/require rule could turn a narrow feed into an unrestricted
/// one, so reject the entire filter set and require deliberate reconfiguration.
pub fn validate_imported_feeds(
    cfg: &mut Config,
    report: &mut nzbrush_core::migrate::MigrationReport,
) {
    for (index, feed) in cfg.rss_feeds.iter_mut().enumerate() {
        if feed
            .filters
            .iter()
            .any(|rule| validate_rss_rule(&rule.pattern, rule.action).is_err())
        {
            feed.filters.clear();
            feed.enabled = false;
            report.warnings.push(format!(
                "RSS feed #{} disabled: invalid or unsupported NZBGet expression, rules cleared",
                index + 1
            ));
        }
    }
}

/// Expressions use OR of AND clauses. Text predicates retain the existing
/// wildcard and regex syntax. Do not allow querying signed URL fields.
pub fn validate_rss_rule(
    pattern: &str,
    action: RssFilterAction,
) -> std::result::Result<(), String> {
    if let Some((_, source)) = options::split(pattern, action)? {
        expression::evaluate(None, source, 0).map(|_| ())
    } else {
        validate_rss_expression(pattern)
    }
}
pub fn validate_rss_expression(pattern: &str) -> std::result::Result<(), String> {
    rss_expression(None, pattern, 0).map(|_| ())
}

fn rss_expression(
    entry: Option<&ParsedRssEntry>,
    pattern: &str,
    now: i64,
) -> std::result::Result<bool, String> {
    if pattern.len() > 2048 {
        return Err("RSS expression exceeds 2048 bytes".into());
    }
    if let Some(source) = pattern.trim().strip_prefix("nzbget:") {
        return expression::evaluate(entry, source, now);
    }
    let mut terms = 0;
    let mut matched = false;
    for group in pattern.split("||") {
        let mut accepted = true;
        for term in group.split("&&") {
            terms += 1;
            if terms > 32 {
                return Err("RSS expression exceeds 32 terms".into());
            }
            let term = term.trim();
            let (negated, body) = term
                .strip_prefix('!')
                .map_or((false, term), |s| (true, s.trim()));
            let (field, value) = body
                .split_once(':')
                .filter(|(_, v)| !v.trim().is_empty())
                .ok_or("Expected field:value in RSS expression")?;
            let value = value.trim();
            let condition = match field.trim() {
                "title" => matches_text_pattern(entry.map_or("", |e| &e.title), value)?,
                "category" => {
                    matches_text_pattern(entry.map_or("", |e| &e.category), value)?
                        && entry.is_some_and(|e| !e.category.is_empty())
                }
                size @ ("min_size" | "max_size") => {
                    let bytes = parse_size_spec(value)
                        .filter(|n| *n > 0 && *n < u64::MAX)
                        .ok_or("Invalid RSS size")?;
                    entry.is_some_and(|e| {
                        e.size_bytes > 0
                            && if size == "min_size" {
                                e.size_bytes >= bytes
                            } else {
                                e.size_bytes <= bytes
                            }
                    })
                }
                "max_age" => {
                    let secs = parse_age_spec(value)
                        .filter(|n| *n > 0)
                        .ok_or("Invalid RSS age")?;
                    entry.is_some_and(|e| e.pub_date > 0 && now.saturating_sub(e.pub_date) <= secs)
                }
                _ => return Err("Expected title, category, min_size, max_size or max_age".into()),
            };
            accepted &= condition != negated;
        }
        matched |= accepted;
    }
    Ok(matched)
}

fn matches_text_pattern(text: &str, pattern: &str) -> std::result::Result<bool, String> {
    let p = pattern.trim();
    if p.is_empty() || p == "*" {
        return Ok(true);
    }
    if let Some(re_pat) = p.strip_prefix("re:").or_else(|| p.strip_prefix("RE:")) {
        let re = Regex::new(re_pat).map_err(|e| format!("Invalid RSS regex '{re_pat}': {e}"))?;
        return Ok(re.is_match(text));
    }
    let tl = text.to_ascii_lowercase();
    let pl = p.to_ascii_lowercase();
    if pl.contains('*') || pl.contains('?') {
        let g = Glob::new(&pl).map_err(|e| format!("Invalid RSS wildcard '{p}': {e}"))?;
        Ok(g.compile_matcher().is_match(&tl))
    } else {
        Ok(tl.contains(&pl))
    }
}

fn parse_size_spec(s: &str) -> Option<u64> {
    let t = s.trim().to_ascii_uppercase();
    let (num_part, mult) = if let Some(n) = t.strip_suffix("GB").or_else(|| t.strip_suffix('G')) {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = t.strip_suffix("MB").or_else(|| t.strip_suffix('M')) {
        (n, 1024u64 * 1024)
    } else if let Some(n) = t.strip_suffix("KB").or_else(|| t.strip_suffix('K')) {
        (n, 1024u64)
    } else {
        (t.as_str(), 1u64)
    };
    let val: f64 = num_part.trim().parse().ok()?;
    Some((val * mult as f64) as u64)
}

fn parse_age_spec(s: &str) -> Option<i64> {
    let t = s.trim().to_ascii_lowercase();
    if let Some(n) = t.strip_suffix('d') {
        n.trim().parse::<i64>().ok()?.checked_mul(86_400)
    } else if let Some(n) = t.strip_suffix('h') {
        n.trim().parse::<i64>().ok()?.checked_mul(3_600)
    } else if let Some(n) = t.strip_suffix('m') {
        n.trim().parse::<i64>().ok()?.checked_mul(60)
    } else {
        t.parse::<i64>().ok()?.checked_mul(86_400)
    }
}

/// Supports `S02E05` or `Show Name S02E05` (starting season/episode threshold).
fn matches_from_season_episode(title: &str, pattern: &str) -> bool {
    static SE_RE: OnceLock<Regex> = OnceLock::new();
    let re = SE_RE.get_or_init(|| Regex::new(r"(?i)S(\d{1,2})E(\d{1,3})").unwrap());
    let Some(p_caps) = re.captures(pattern) else {
        return false;
    };
    let min_s: u32 = p_caps[1].parse().unwrap_or(0);
    let min_e: u32 = p_caps[2].parse().unwrap_or(0);

    // Optional show name prefix before SxxExx
    let show_prefix = pattern[..p_caps.get(0).unwrap().start()].trim();
    if !show_prefix.is_empty()
        && !title
            .to_ascii_lowercase()
            .replace(['.', '_'], " ")
            .contains(&show_prefix.to_ascii_lowercase().replace(['.', '_'], " "))
    {
        return false;
    }

    let Some(t_caps) = re.captures(title) else {
        return false;
    };
    let s: u32 = t_caps[1].parse().unwrap_or(0);
    let e: u32 = t_caps[2].parse().unwrap_or(0);
    (s, e) >= (min_s, min_e)
}

/// Fetch one or more URLs configured on an RSS feed with per-URL failure isolation.
pub async fn fetch_rss_feed_detailed(
    cfg: &Config,
    feed: &RssFeedConfig,
) -> (Vec<ParsedRssEntry>, Vec<(String, String)>) {
    fetch_rss_feed_detailed_scheduled(cfg, feed, None, None, false, false).await
}

/// Fetch one or more URLs configured on an RSS feed using the shared per-origin HTTP scheduler.
///
/// When `track_auth_failures` is `true` (saved RSS polling), auth failures are scoped to
/// `(feed.name, uri_fingerprint)` so a broken feed stops hammering upstream until updated.
/// When `false` (draft RSS preview), auth failures are never recorded and never block saved feeds.
pub async fn fetch_rss_feed_detailed_scheduled(
    cfg: &Config,
    feed: &RssFeedConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    fail_fast_on_cooldown: bool,
    track_auth_failures: bool,
) -> (Vec<ParsedRssEntry>, Vec<(String, String)>) {
    fetch_rss_feed_detailed_scheduled_tracked(
        cfg,
        feed,
        scheduler,
        cancel,
        fail_fast_on_cooldown,
        track_auth_failures,
        None,
    )
    .await
}

/// Same as [`fetch_rss_feed_detailed_scheduled`], additionally setting `dispatched_flag`
/// immediately before sending an HTTP request on the wire (after permit acquisition).
pub async fn fetch_rss_feed_detailed_scheduled_tracked(
    cfg: &Config,
    feed: &RssFeedConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    fail_fast_on_cooldown: bool,
    track_auth_failures: bool,
    dispatched_flag: Option<Arc<AtomicBool>>,
) -> (Vec<ParsedRssEntry>, Vec<(String, String)>) {
    let urls = feed.effective_uris();
    if urls.is_empty() {
        return (
            Vec::new(),
            vec![(String::new(), "No URLs configured for feed".to_string())],
        );
    }
    let mut all_entries = Vec::new();
    let mut errors = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();

    for url in urls {
        let safe_url = nzbrush_core::config::redact_url_secrets(&url);
        let auth_scope = track_auth_failures.then(|| AuthScopeKey::for_rss_feed(&feed.name, &url));
        match fetch_single_rss_url_scheduled(
            cfg,
            feed,
            &url,
            scheduler,
            cancel,
            fail_fast_on_cooldown,
            auth_scope,
            dispatched_flag.clone(),
        )
        .await
        {
            Ok(entries) => {
                for entry in entries {
                    let key = if !entry.guid.is_empty() {
                        entry.guid.clone()
                    } else {
                        entry.url.clone()
                    };
                    if seen_keys.insert(key) {
                        all_entries.push(entry);
                    }
                }
            }
            Err(e) => {
                errors.push((safe_url, e.to_string()));
            }
        }
    }
    (all_entries, errors)
}

#[allow(clippy::too_many_arguments)]
async fn fetch_single_rss_url_scheduled(
    cfg: &Config,
    feed: &RssFeedConfig,
    url: &str,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    fail_fast_on_cooldown: bool,
    auth_scope: Option<AuthScopeKey>,
    dispatched_flag: Option<Arc<AtomicBool>>,
) -> Result<Vec<ParsedRssEntry>> {
    let feed_name = &feed.name;
    let url = url.trim();
    let safe_url = nzbrush_core::config::redact_url_secrets(url);
    let parsed_url = url::Url::parse(url).map_err(|e| {
        NzbError::Config(format!(
            "RSS feed '{feed_name}' has invalid URL: {}",
            redact_urls_in_text(&e.to_string())
        ))
    })?;
    validate_credentialed_http_scheme(&parsed_url, url_has_credentials_or_signature(&parsed_url))?;
    let mut redirect_cfg = RedirectRequestConfig::cross_origin_guarded(20, true);
    redirect_cfg.auth_scope = auth_scope.clone();
    if let Some(flag) = dispatched_flag {
        let existing_check = redirect_cfg.pre_send_check.take();
        redirect_cfg.pre_send_check = Some(Arc::new(move || {
            if let Some(ref check) = existing_check {
                check()?;
            }
            flag.store(true, Ordering::SeqCst);
            Ok(())
        }));
    }
    let mut guarded = crate::http_redirect::execute_guarded_get_with_redirects_scheduled(
        url,
        &redirect_cfg,
        FIXED_USER_AGENT,
        scheduler,
        cancel,
        fail_fast_on_cooldown,
        |hop, timeout| {
            feed_client(
                &cfg.proxy,
                hop,
                timeout,
                &parsed_url,
                feed.cert_verification,
            )
        },
    )
    .await
    .map_err(NzbError::from)
    .map_err(|e| match e {
        NzbError::Storage(msg) => NzbError::Storage(format!(
            "RSS fetch '{feed_name}' failed: {}",
            redact_urls_in_text(&msg)
        )),
        other => other,
    })?;

    let status = guarded.response.status();
    let code = status.as_u16();
    let headers = guarded.response.headers().clone();

    if code == 429 {
        let retry_after = parse_retry_after_header(&headers, scheduler);
        let permit = guarded.permit.take();
        drop(guarded);
        let wait = match permit {
            Some(p) => p.finish_rate_limited(retry_after),
            None => retry_after.unwrap_or_else(|| std::time::Duration::from_secs(2)),
        };
        let secs = duration_ceil_secs(wait).max(1);
        return Err(NzbError::Storage(format!(
            "RSS feed '{feed_name}' rate limited; retry after {secs}s"
        )));
    }
    if code == 401 || code == 403 {
        let permit = guarded.permit.take();
        drop(guarded);
        if let Some(p) = permit {
            p.finish_auth_failed(auth_scope.as_ref(), format!("HTTP {status}"));
        }
        return Err(NzbError::Storage(format!(
            "RSS feed '{feed_name}' authentication failed (HTTP {status})"
        )));
    }
    if !status.is_success() {
        drop(guarded);
        return Err(NzbError::Storage(format!(
            "RSS feed '{feed_name}' returned HTTP {status}"
        )));
    }

    // Keep `guarded.permit` alive across the entire bounded streaming response read and settlement.
    let text = read_bounded_response_text(
        &mut guarded.response,
        MAX_XML_RESPONSE_BYTES,
        url,
        &safe_url,
    )
    .await
    .map_err(|e| match e {
        NzbError::Parse(msg) => NzbError::Parse(format!("RSS feed '{feed_name}': {msg}")),
        NzbError::Storage(msg) => {
            NzbError::Storage(format!("RSS read '{feed_name}' failed: {msg}"))
        }
        other => other,
    })?;
    let permit = guarded.permit.take();
    drop(guarded);

    if let Some(api_err) = detect_newznab_xml_error(&text) {
        let msg = api_err.safe_message();
        match api_err.kind {
            NewznabErrorKind::Auth => {
                if let Some(p) = permit {
                    p.finish_auth_failed(auth_scope.as_ref(), msg.clone());
                }
                return Err(NzbError::Storage(format!(
                    "RSS feed '{feed_name}' authentication failed: {msg}"
                )));
            }
            NewznabErrorKind::RateLimit => {
                let retry_after = parse_retry_after_header(&headers, scheduler);
                let wait = match permit {
                    Some(p) => p.finish_rate_limited(retry_after),
                    None => retry_after.unwrap_or_else(|| std::time::Duration::from_secs(2)),
                };
                let secs = duration_ceil_secs(wait).max(1);
                return Err(NzbError::Storage(format!(
                    "RSS feed '{feed_name}' rate limited; retry after {secs}s ({msg})"
                )));
            }
            NewznabErrorKind::Other => {
                drop(permit);
                return Err(NzbError::Parse(format!("RSS feed '{feed_name}': {msg}")));
            }
        }
    }

    // Release the HTTP permit before waiting on an extension process.
    if let Some(p) = permit {
        p.finish_success();
    }
    let text = if let Some(script) = feed.feed_script.as_deref().filter(|s| !s.trim().is_empty()) {
        feed_script::transform(cfg, feed_name, script, &text).await?
    } else {
        text
    };
    let entries = parse_rss_xml(&text)?;
    Ok(entries)
}

/// Fetch one RSS feed over HTTP(S) honoring proxy configuration.
pub async fn fetch_rss_feed(cfg: &Config, feed: &RssFeedConfig) -> Result<Vec<ParsedRssEntry>> {
    let (entries, errors) = fetch_rss_feed_detailed(cfg, feed).await;
    if entries.is_empty() && !errors.is_empty() {
        return Err(NzbError::Storage(
            errors
                .into_iter()
                .map(|(_, e)| e)
                .collect::<Vec<_>>()
                .join("; "),
        ));
    }
    Ok(entries)
}

/// Re-evaluate stored RSS items when filter rules are updated.
pub fn reevaluate_stored_feed_items(
    store: &StateStore,
    feed: &RssFeedConfig,
) -> Result<Vec<(RssItemRecord, RssEvalOutcome)>> {
    let now = Timestamp::now().as_second();
    let stored = store.list_rss_items(&feed.name)?;
    let mut matched = Vec::new();
    for mut item in stored {
        if item.status == "downloaded" && !feed.allow_duplicates {
            continue;
        }
        let entry = ParsedRssEntry {
            guid: item.guid.clone(),
            title: item.title.clone(),
            url: item.url.clone(),
            details_url: String::new(),
            metadata: Default::default(),
            fields: item.filter_fields.clone(),
            password: false,
            pub_date: item.pub_date,
            size_bytes: item.size_bytes,
            category: item.category.clone(),
            thumbnail_url: None,
            thumbnail_candidates: Vec::new(),
        };
        let eval = evaluate_feed(&entry, feed, now);
        item.status = if eval.accepted {
            "matched".into()
        } else {
            "rejected".into()
        };
        store.upsert_rss_item(&item)?;
        if eval.accepted {
            matched.push((item, eval));
        }
    }
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rss_xml_handles_unescaped_ampersands_and_inline_empty_elements() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Tom & Jerry <br/> S01E01 &quot;Pilot&quot;</title>
      <guid>item-1&sub=2</guid>
      <enclosure url="https://idx.example/get?id=1&apikey=secret&cat=5000" length="1048576" type="application/x-nzb" />
      <newznab:attr name="category" value="TV & Animation" />
      <newznab:attr name="size" value="2097152" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Tom & Jerry  S01E01 \"Pilot\"");
        assert_eq!(entries[0].guid, "item-1&sub=2");
        assert_eq!(
            entries[0].url,
            "https://idx.example/get?id=1&apikey=secret&cat=5000"
        );
        assert_eq!(entries[0].category, "TV & Animation");
        assert_eq!(entries[0].size_bytes, 2_097_152);
    }

    #[test]
    fn parse_rss_xml_rejects_api_errors_html_and_truncated_xml_while_accepting_valid_empty_feeds() {
        let api_err = r#"<?xml version="1.0" encoding="UTF-8"?>
<error code="100" description="Incorrect user credentials"/>"#;
        let err = parse_rss_xml(api_err).expect_err("Newznab <error> must fail parsing");
        assert!(err.to_string().contains("100"));
        assert!(err.to_string().contains("Incorrect user credentials"));

        let html = "<!DOCTYPE html><html><body><h1>Login Required</h1></body></html>";
        assert!(
            parse_rss_xml(html).is_err(),
            "HTML login page must not be treated as a valid empty RSS feed"
        );

        let truncated = r#"<?xml version="1.0"?><rss version="2.0"><channel><item><title>E01"#;
        assert!(
            parse_rss_xml(truncated).is_err(),
            "Truncated RSS XML must fail parsing"
        );

        assert!(
            parse_rss_xml("").is_err(),
            "Empty body must not be treated as valid RSS"
        );
        assert!(
            parse_rss_xml("<rss version=\"2.0\"></rss>").is_err(),
            "<rss> without <channel> must fail parsing"
        );

        let valid_empty = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Empty</title></channel></rss>"#;
        assert!(parse_rss_xml(valid_empty).unwrap().is_empty());

        let valid_self_closing_channel = r#"<rss version="2.0"><channel/></rss>"#;
        assert!(parse_rss_xml(valid_self_closing_channel)
            .unwrap()
            .is_empty());

        let valid_empty_atom = r#"<feed xmlns="http://www.w3.org/2005/Atom"></feed>"#;
        assert!(parse_rss_xml(valid_empty_atom).unwrap().is_empty());
    }

    #[test]
    fn parse_rss_xml_parses_atom_feed_entries() {
        let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Example Atom NZB Feed</title>
  <id>urn:uuid:feed-root-1</id>
  <updated>2026-01-15T12:00:00Z</updated>
  <entry>
    <title>Example.Show.S01E02.1080p</title>
    <id>urn:uuid:atom-entry-42</id>
    <updated>2026-01-15T12:34:56Z</updated>
    <link rel="alternate" href="https://idx.example/details/42" />
    <link rel="enclosure" href="https://idx.example/get?id=42&amp;apikey=tok" length="4194304" type="application/x-nzb" />
    <category term="TV/HD" />
    <source>
      <title>Nested Source Title Should Not Clobber</title>
      <id>urn:uuid:nested-source</id>
    </source>
  </entry>
</feed>"#;

        let entries = parse_rss_xml(atom).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Example.Show.S01E02.1080p");
        assert_eq!(entries[0].guid, "urn:uuid:atom-entry-42");
        assert_eq!(entries[0].url, "https://idx.example/get?id=42&apikey=tok");
        assert_eq!(entries[0].size_bytes, 4_194_304);
        assert_eq!(entries[0].category, "TV/HD");
        assert_eq!(
            entries[0].pub_date,
            "2026-01-15T12:34:56Z"
                .parse::<Timestamp>()
                .unwrap()
                .as_second()
        );

        // Also verify fallback to rel="alternate" / no-rel link and <published>
        let atom_alt = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>AltLinkRelease</title>
    <id>urn:uuid:alt-1</id>
    <published>2026-02-01T08:00:00Z</published>
    <link rel="self" href="https://idx.example/self/1" />
    <link rel="alternate" href="https://idx.example/download/1.nzb" />
    <category term="Movies" />
  </entry>
</feed>"#;
        let alt_entries = parse_rss_xml(atom_alt).unwrap();
        assert_eq!(alt_entries.len(), 1);
        assert_eq!(alt_entries[0].url, "https://idx.example/download/1.nzb");
        assert_eq!(alt_entries[0].category, "Movies");
        assert_eq!(
            alt_entries[0].pub_date,
            "2026-02-01T08:00:00Z"
                .parse::<Timestamp>()
                .unwrap()
                .as_second()
        );
    }

    #[test]
    fn parse_rss_xml_prefers_coverurl_over_backdropcoverurl() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Movie.With.Both.Covers</title>
      <guid>cover-1</guid>
      <enclosure url="https://idx.example/get?id=1" length="1024" type="application/x-nzb" />
      <newznab:attr name="backdropcoverurl" value="https://cdn.example/backdrop.jpg" />
      <newznab:attr name="coverurl" value="https://cdn.example/cover.jpg" />
    </item>
    <item>
      <title>Movie.Backdrop.Only</title>
      <guid>cover-2</guid>
      <enclosure url="https://idx.example/get?id=2" length="1024" type="application/x-nzb" />
      <newznab:attr name="backdropcoverurl" value="https://cdn.example/backdrop-only.jpg" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/cover.jpg")
        );
        assert_eq!(
            entries[1].thumbnail_url.as_deref(),
            Some("https://cdn.example/backdrop-only.jpg")
        );
    }

    #[test]
    fn parse_rss_xml_extracts_media_thumbnail_and_media_content_images() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <item>
      <title>Media.Thumb.Item</title>
      <guid>m-1</guid>
      <enclosure url="https://idx.example/get?id=10" length="2048" type="application/x-nzb" />
      <media:thumbnail url="https://cdn.example/media-thumb.png" />
    </item>
    <item>
      <title>Media.Content.Image.Medium</title>
      <guid>m-2</guid>
      <enclosure url="https://idx.example/get?id=11" length="2048" type="application/x-nzb" />
      <media:content url="https://cdn.example/video-preview.mp4" medium="video" type="video/mp4" />
      <media:content url="https://cdn.example/media-image.jpg" medium="image" />
    </item>
    <item>
      <title>Media.Content.Image.Mime</title>
      <guid>m-3</guid>
      <enclosure url="https://idx.example/get?id=12" length="2048" type="application/x-nzb" />
      <media:content url="http://cdn.example/media-mime.webp" type="IMAGE/WEBP" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/media-thumb.png")
        );
        assert_eq!(
            entries[1].thumbnail_url.as_deref(),
            Some("https://cdn.example/media-image.jpg")
        );
        assert_eq!(
            entries[2].thumbnail_url.as_deref(),
            Some("http://cdn.example/media-mime.webp")
        );
    }

    #[test]
    fn parse_rss_xml_extracts_image_enclosure_without_clobbering_nzb_enclosure() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <item>
      <title>Image.After.Nzb</title>
      <guid>enc-1</guid>
      <enclosure url="https://idx.example/get?id=100" length="5242880" type="application/x-nzb" />
      <enclosure url="https://cdn.example/poster-100.jpg" length="12345" type="image/jpeg" />
    </item>
    <item>
      <title>Image.Before.Nzb</title>
      <guid>enc-2</guid>
      <enclosure url="https://cdn.example/poster-200.png" length="9999" type="IMAGE/PNG" />
      <enclosure url="https://idx.example/get?id=200" length="8388608" type="application/x-nzb" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].url, "https://idx.example/get?id=100");
        assert_eq!(entries[0].size_bytes, 5_242_880);
        assert_eq!(
            entries[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/poster-100.jpg")
        );

        assert_eq!(entries[1].url, "https://idx.example/get?id=200");
        assert_eq!(entries[1].size_bytes, 8_388_608);
        assert_eq!(
            entries[1].thumbnail_url.as_deref(),
            Some("https://cdn.example/poster-200.png")
        );
    }

    #[test]
    fn parse_rss_xml_falls_back_to_description_img_only_when_structured_absent() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>Desc.Fallback.DoubleQuotes</title>
      <guid>desc-1</guid>
      <enclosure url="https://idx.example/get?id=1" length="1024" type="application/x-nzb" />
      <description>&lt;p&gt;&lt;img class="cover" src="https://cdn.example/desc-1.jpg?w=200&amp;amp;q=80" /&gt;&lt;/p&gt;</description>
    </item>
    <item>
      <title>Desc.Fallback.SingleQuotes.CData</title>
      <guid>desc-2</guid>
      <enclosure url="https://idx.example/get?id=2" length="1024" type="application/x-nzb" />
      <description><![CDATA[<div><IMG alt='poster' SRC='http://cdn.example/desc-2.png'/></div>]]></description>
    </item>
    <item>
      <title>Structured.Overrides.Desc</title>
      <guid>desc-3</guid>
      <enclosure url="https://idx.example/get?id=3" length="1024" type="application/x-nzb" />
      <description><![CDATA[<img src="https://cdn.example/desc-ignored.jpg"/>]]></description>
      <newznab:attr name="coverurl" value="https://cdn.example/structured-wins.jpg" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/desc-1.jpg?w=200&q=80")
        );
        assert_eq!(
            entries[1].thumbnail_url.as_deref(),
            Some("http://cdn.example/desc-2.png")
        );
        assert_eq!(
            entries[2].thumbnail_url.as_deref(),
            Some("https://cdn.example/structured-wins.jpg")
        );
    }

    #[test]
    fn parse_rss_xml_rejects_non_http_thumbnail_schemes() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <item>
      <title>Unsafe.Schemes.All.Rejected</title>
      <guid>bad-1</guid>
      <enclosure url="https://idx.example/get?id=1" length="1024" type="application/x-nzb" />
      <newznab:attr name="coverurl" value="javascript:alert(1)" />
      <newznab:attr name="backdropcoverurl" value="data:image/png;base64,AAAA" />
      <media:thumbnail url="file:///etc/passwd" />
      <description><![CDATA[<img src="javascript:alert(2)"/><img src="data:image/gif;base64,R0lGODlh"/>]]></description>
    </item>
    <item>
      <title>Unsafe.Primary.Falls.Through.To.Safe.Desc</title>
      <guid>bad-2</guid>
      <enclosure url="https://idx.example/get?id=2" length="1024" type="application/x-nzb" />
      <newznab:attr name="coverurl" value="javascript:alert(1)" />
      <description><![CDATA[<img src="data:image/png;base64,AAAA"/><img src="https://cdn.example/safe.jpg"/>]]></description>
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].thumbnail_url, None);
        assert_eq!(
            entries[1].thumbnail_url.as_deref(),
            Some("https://cdn.example/safe.jpg")
        );
    }

    #[test]
    fn parse_rss_xml_thumbnail_precedence_is_order_independent() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <item>
      <title>Media.Before.CoverUrl</title>
      <guid>prec-1</guid>
      <enclosure url="https://idx.example/get?id=1" length="1024" type="application/x-nzb" />
      <media:thumbnail url="https://cdn.example/low-res-media.jpg" />
      <newznab:attr name="coverurl" value="https://cdn.example/hi-res-cover.jpg" />
    </item>
    <item>
      <title>Enclosure.Before.Backdrop</title>
      <guid>prec-2</guid>
      <enclosure url="https://cdn.example/enc-image.jpg" length="999" type="image/jpeg" />
      <enclosure url="https://idx.example/get?id=2" length="4096" type="application/x-nzb" />
      <newznab:attr name="backdropcoverurl" value="https://cdn.example/backdrop.jpg" />
    </item>
    <item>
      <title>Full.Five.Tier.Reverse.Order</title>
      <guid>prec-3</guid>
      <enclosure url="https://idx.example/get?id=3" length="2048" type="application/x-nzb" />
      <description><![CDATA[<img src="https://cdn.example/tier5-desc.jpg"/>]]></description>
      <enclosure url="https://cdn.example/tier4-enc.jpg" length="111" type="image/jpeg" />
      <media:thumbnail url="https://cdn.example/tier3-media.jpg" />
      <newznab:attr name="backdropcoverurl" value="https://cdn.example/tier2-backdrop.jpg" />
      <newznab:attr name="thumb" value="https://cdn.example/tier1-thumb.jpg" />
      <newznab:attr name="coverurl" value="https://cdn.example/tier1-cover.jpg" />
    </item>
    <item>
      <title>Tier3.Beats.Tier4.And.Tier5</title>
      <guid>prec-4</guid>
      <enclosure url="https://idx.example/get?id=4" length="2048" type="application/x-nzb" />
      <description><![CDATA[<img src="https://cdn.example/tier5-desc.jpg"/>]]></description>
      <enclosure url="https://cdn.example/tier4-enc.jpg" length="111" type="image/jpeg" />
      <media:thumbnail url="https://cdn.example/tier3-media.jpg" />
    </item>
    <item>
      <title>Tier4.Beats.Tier5</title>
      <guid>prec-5</guid>
      <enclosure url="https://idx.example/get?id=5" length="2048" type="application/x-nzb" />
      <description><![CDATA[<img src="https://cdn.example/tier5-desc.jpg"/>]]></description>
      <enclosure url="https://cdn.example/tier4-enc.jpg" length="111" type="image/jpeg" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!(
            entries[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/hi-res-cover.jpg")
        );
        assert_eq!(
            entries[1].thumbnail_url.as_deref(),
            Some("https://cdn.example/backdrop.jpg")
        );
        assert_eq!(entries[1].url, "https://idx.example/get?id=2");
        assert_eq!(entries[1].size_bytes, 4096);
        assert_eq!(
            entries[2].thumbnail_url.as_deref(),
            Some("https://cdn.example/tier1-cover.jpg")
        );
        assert_eq!(
            entries[3].thumbnail_url.as_deref(),
            Some("https://cdn.example/tier3-media.jpg")
        );
        assert_eq!(
            entries[4].thumbnail_url.as_deref(),
            Some("https://cdn.example/tier4-enc.jpg")
        );
    }

    #[test]
    fn parse_rss_xml_skips_credentialed_coverurl_and_falls_back_to_clean_media_thumbnail() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <item>
      <title>Credentialed.Cover.Falls.Back</title>
      <guid>cred-1</guid>
      <enclosure url="https://idx.example/get?id=1" length="1024" type="application/x-nzb" />
      <newznab:attr name="coverurl" value="https://cdn.example/cover.jpg?apikey=secret" />
      <newznab:attr name="backdropcoverurl" value="https://user:pass@cdn.example/backdrop.jpg" />
      <media:thumbnail url="https://cdn.example/clean-media.jpg" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/clean-media.jpg")
        );
    }

    #[test]
    fn parse_rss_xml_unifies_signed_thumbnail_filtering_and_preserves_candidates() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <item>
      <title>Signed.Param.Falls.Back</title>
      <guid>sign-1</guid>
      <enclosure url="https://idx.example/get?id=1" length="1024" type="application/x-nzb" />
      <newznab:attr name="coverurl" value="https://cdn.example/signed.jpg?sign=abcdef123456" />
      <newznab:attr name="backdropcoverurl" value="https://cdn.example/clean.jpg" />
      <media:thumbnail url="https://cdn.example/media-backup.jpg" />
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].thumbnail_url.as_deref(),
            Some("https://cdn.example/clean.jpg")
        );
        assert_eq!(
            entries[0].thumbnail_candidates,
            vec![
                "https://cdn.example/clean.jpg".to_string(),
                "https://cdn.example/media-backup.jpg".to_string(),
            ]
        );
    }

    #[test]
    fn parse_rss_xml_retains_same_tier_and_trailing_description_candidates() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/">
  <channel>
    <item>
      <title>SameTier.And.TrailingDesc</title>
      <guid>alt-1</guid>
      <enclosure url="https://idx.example/get?id=1" length="1024" type="application/x-nzb" />
      <newznab:attr name="coverurl" value="https://cdn.example/secret-path/cover.jpg" />
      <newznab:attr name="poster" value="https://cdn.example/clean-poster.jpg" />
      <newznab:attr name="thumb" value="https://cdn.example/clean-thumb.jpg" />
      <description><![CDATA[<img src="https://cdn.example/desc-after-1.jpg"/><img src="https://cdn.example/desc-after-2.jpg"/>]]></description>
    </item>
  </channel>
</rss>"#;

        let entries = parse_rss_xml(xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].thumbnail_candidates,
            vec![
                "https://cdn.example/secret-path/cover.jpg".to_string(),
                "https://cdn.example/clean-poster.jpg".to_string(),
                "https://cdn.example/clean-thumb.jpg".to_string(),
                "https://cdn.example/desc-after-1.jpg".to_string(),
                "https://cdn.example/desc-after-2.jpg".to_string(),
            ]
        );
    }
}

#[test]
fn rss_expressions_check_every_term_and_and_before_or() {
    let e=parse_rss_xml("<rss><channel><item><title>Show.1080p</title><link>https://example.test/show</link><category>TV</category></item></channel></rss>").unwrap();
    let matches = |p| rss_expression(Some(&e[0]), p, 100);
    assert!(matches("title:other || category:TV && !title:720p").unwrap());
    assert!(!matches("title:other || category:TV && title:720p").unwrap());
    assert!(matches("title:* || title:").is_err());
    assert!(matches("max_age:999999999999999999d").is_err());
    assert!(matches("url:anything").is_err());
}
