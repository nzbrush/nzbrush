//! NZBGet-style RSS search terms. Keep regex terms intact when splitting
//! compact groups and alternations in ordinary word queries.
use super::{parse_age_spec, parse_size_spec, ParsedRssEntry};
use regex::{Regex, RegexBuilder};
use std::{cell::RefCell, collections::VecDeque, sync::OnceLock};

pub(super) fn evaluate(
    entry: Option<&ParsedRssEntry>,
    source: &str,
    now: i64,
) -> Result<bool, String> {
    matching(entry, source, now, &mut Vec::new())
}
pub(super) fn matching(
    entry: Option<&ParsedRssEntry>,
    source: &str,
    now: i64,
    groups: &mut Vec<String>,
) -> Result<bool, String> {
    let mut tokens = Vec::new();
    for word in source.split_whitespace() {
        let term = word.strip_prefix(['-', '+']).unwrap_or(word);
        if term.starts_with(['$', '@'])
            || term
                .split_once(':')
                .is_some_and(|(_, body)| body.starts_with(['$', '@']))
        {
            tokens.push(word);
            continue;
        }
        let mut start = 0;
        for (at, _) in word.match_indices(['(', ')', '|']) {
            if at < start {
                continue;
            }
            if at > start {
                tokens.push(&word[start..at]);
            }
            start = at + if word[at..].starts_with("||") { 2 } else { 1 };
            tokens.push(&word[at..start]);
        }
        if start < word.len() {
            tokens.push(&word[start..]);
        }
    }
    if tokens.len() > 96 {
        return Err("Too many RSS tokens".into());
    }
    let mut parser = Parser {
        entry,
        now,
        words: &tokens,
        terms: 0,
        groups,
    };
    let result = parser.group(0)?;
    if !parser.words.is_empty() {
        return Err("Unexpected RSS closing parenthesis".into());
    }
    Ok(result)
}

struct Parser<'a> {
    entry: Option<&'a ParsedRssEntry>,
    now: i64,
    words: &'a [&'a str],
    terms: usize,
    groups: &'a mut Vec<String>,
}
impl Parser<'_> {
    fn group(&mut self, depth: usize) -> Result<bool, String> {
        if depth > 8 {
            return Err("RSS nesting exceeds eight groups".into());
        }
        let base = self.groups.len();
        let mut kept = None;
        let (mut result, mut and, mut found) = (false, true, false);
        while let Some((&word, rest)) = self.words.split_first() {
            if word == ")" {
                break;
            }
            self.words = rest;
            match word {
                "|" | "||" if found => {
                    if and && kept.is_none() {
                        kept = Some(self.groups.split_off(base));
                    }
                    self.groups.truncate(base);
                    result |= and;
                    and = true;
                    found = false;
                    continue;
                }
                "|" | "||" | "&&" => return Err("Unexpected RSS operator".into()),
                "(" => {
                    and &= self.group(depth + 1)?;
                    if self.words.first() != Some(&")") {
                        return Err("Unclosed RSS group".into());
                    }
                    self.words = &self.words[1..];
                }
                _ => {
                    self.terms += 1;
                    if self.terms > 32 {
                        return Err("RSS expression exceeds 32 terms".into());
                    }
                    and &= self.term(word)?;
                }
            }
            found = true;
        }
        if !found {
            return Err("Missing RSS term".into());
        }
        if let Some(kept) = kept {
            self.groups.truncate(base);
            self.groups.extend(kept)
        } else if !and {
            self.groups.truncate(base)
        }
        Ok(result || and)
    }
    fn term(&mut self, word: &str) -> Result<bool, String> {
        let negate = word.starts_with('-');
        let token = word.strip_prefix(['+', '-']).unwrap_or(word);
        let (field, value) = if token.starts_with(['$', '@']) {
            ("title", token)
        } else {
            token.split_once(':').unwrap_or(("title", token))
        };
        if value.is_empty() {
            return Err("Empty RSS term".into());
        }
        let field = field.to_ascii_lowercase();
        let matches = match field.as_str() {
            "title" | "filename" | "category" | "genre" | "link" | "dupekey" => {
                let target = self.entry.map_or("", |e| match field.as_str() {
                    "title" => &e.title,
                    "category" => &e.category,
                    "link" => e.url.split(['?', '#']).next().unwrap_or(""),
                    _ => e.fields.get(&field).map(String::as_str).unwrap_or_else(|| {
                        if field == "filename" {
                            &e.title
                        } else {
                            ""
                        }
                    }),
                });
                text_match(
                    target,
                    value,
                    if !negate && matches!(field.as_str(), "title" | "category") {
                        Some(self.groups)
                    } else {
                        None
                    },
                )?
            }
            "size" | "age" | "rating" | "imdbid" | "rageid" | "tvdbid" | "tvmazeid" | "season"
            | "episode" | "priority" | "dupescore" => {
                let op = ["<=", ">=", "=", "<", ">"]
                    .into_iter()
                    .find(|s| value.starts_with(s))
                    .ok_or("RSS comparison operator required")?;
                let n = number(&field, &value[op.len()..]).ok_or("Invalid RSS number or unit")?;
                let actual = self.entry.and_then(|e| match field.as_str() {
                    "size" => i64::try_from(e.size_bytes).ok().filter(|&x| x > 0),
                    "age" => (e.pub_date > 0).then(|| self.now.saturating_sub(e.pub_date).max(0)),
                    _ => e
                        .fields
                        .get(&field)
                        .and_then(|s| number(&field, s))
                        .or_else(|| episode_field(&field, &e.title)),
                });
                actual.is_some_and(|a| match op {
                    "<" => a < n,
                    ">" => a > n,
                    "<=" => a <= n,
                    ">=" => a >= n,
                    _ => a == n,
                })
            }
            _ => return Err("Unknown NZBGet RSS field".into()),
        };
        Ok(matches != negate)
    }
}

fn number(field: &str, value: &str) -> Option<i64> {
    match field {
        "size" => {
            let n = parse_size_spec(value)?;
            if n == 0 && value != "0" {
                return None;
            }
            i64::try_from(n).ok()
        }
        "age" => parse_age_spec(value).filter(|v| *v >= 0),
        "rating" if value.contains('.') => value
            .parse::<f64>()
            .ok()
            .filter(|x| (0.0..=10.).contains(x))
            .map(|x| (x * 10.).round() as i64),
        "imdbid" => value.trim_start_matches("tt").parse().ok(),
        "season" | "episode" => value.trim_start_matches(['s', 'S', 'e', 'E']).parse().ok(),
        _ => value.parse().ok(),
    }
}
pub(super) fn episode_field(field: &str, title: &str) -> Option<i64> {
    let idx = match field {
        "season" => 1,
        "episode" => 2,
        _ => return None,
    };
    static EP: OnceLock<Regex> = OnceLock::new();
    EP.get_or_init(|| Regex::new(r"(?i)(?:s|\b)([0-9]{1,3})[ex]([0-9]{1,4})").unwrap())
        .captures(title)?[idx]
        .parse()
        .ok()
}

fn collect_matches(re: &Regex, text: &str, groups: Option<&mut Vec<String>>) -> bool {
    if text.is_empty() {
        return false;
    }
    let Some(groups) = groups.filter(|_| re.captures_len() > 1) else {
        return re.is_match(text);
    };
    let Some(found) = re.captures(text) else {
        return false;
    };
    for group in found
        .iter()
        .skip(1)
        .take(32usize.saturating_sub(groups.len()))
    {
        let capture = group.map_or("", |s| s.as_str());
        groups.push(if capture.len() <= 256 {
            capture.to_owned()
        } else {
            String::new()
        });
    }
    true
}
fn text_match(text: &str, pattern: &str, groups: Option<&mut Vec<String>>) -> Result<bool, String> {
    thread_local! {
        static CACHE:RefCell<VecDeque<(String,Regex)>>=const{RefCell::new(VecDeque::new())};
    }
    CACHE.with_borrow_mut(|cache| {
        if let Some((_, re)) = cache.iter().find(|(key, _)| key == pattern) {
            return Ok(collect_matches(re, text, groups));
        }
        let src = if let Some(raw) = pattern.strip_prefix('$') {
            if raw.is_empty() {
                return Err("Empty RSS regex".into());
            }
            raw.to_owned()
        } else {
            let word = pattern.strip_prefix('@').unwrap_or(pattern);
            if word.is_empty() {
                return Err("Empty RSS word".into());
            }
            let whole = word.starts_with('*') && word.ends_with('*')
                || word
                    .chars()
                    .any(|c| c.is_ascii_punctuation() && !matches!(c, '*' | '?' | '#' | '_'));
            let mut expr = String::new();
            let mut group = false;
            for c in word.chars() {
                let special = matches!(c, '#' | '*' | '?');
                if special != group {
                    expr.push(if special { '(' } else { ')' });
                    group = special
                }
                match c {
                    '*' => expr.push_str(if whole { ".*" } else { r"\w*" }),
                    '?' => expr.push_str(if whole { "." } else { r"\w" }),
                    '#' => expr.push_str("[0-9]"),
                    _ => expr.push_str(&regex::escape(&c.to_string())),
                }
            }
            if group {
                expr.push(')')
            }
            if whole {
                expr
            } else {
                format!(r"\b{expr}\b")
            }
        };
        let re = RegexBuilder::new(&src)
            .case_insensitive(true)
            .size_limit(256 * 1024)
            .dfa_size_limit(128 * 1024)
            .build()
            .map_err(|_| "Invalid or oversized RSS regex")?;
        let result = collect_matches(&re, text, groups);
        if cache.len() >= 32 {
            cache.pop_front();
        }
        cache.push_back((pattern.into(), re));
        Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use crate::rss::{evaluate_rss_rules, parse_rss_xml, rss_expression, validate_rss_expression};
    #[test]
    fn rss_cached_numeric_fields_survive_reopening_without_raw_attributes() {
        use crate::rss::{cache_filter_fields, reevaluate_stored_feed_items};
        use nzbrush_core::state::{RssItemRecord, StateStore};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let store = StateStore::open(&path).unwrap();
        let entry=parse_rss_xml(r#"<rss xmlns:newznab="urn:attr"><channel><item><title>Orbit</title><link>https://example.test/get</link>
 <newznab:attr name="imdbid" value="tt12345"/><newznab:attr name="rating" value="8.2"/>
 <newznab:attr name="genre" value="Drama"/><newznab:attr name="filename" value="secret-name"/>
 <newznab:attr name="dupekey" value="https://example.test/key?signed=secret"/>
 </item></channel></rss>"#).unwrap().remove(0);
        let filter_fields = cache_filter_fields(&entry, &[]);
        assert_eq!(filter_fields.len(), 3);
        let item = RssItemRecord {
            feed_name: "local".into(),
            guid: "one".into(),
            title: entry.title,
            url: entry.url,
            pub_date: 10,
            size_bytes: 0,
            category: String::new(),
            status: "seen".into(),
            nzo_id: None,
            url_secret_ref: None,
            filter_fields,
        };
        store.upsert_rss_item(&item).unwrap();
        drop(store);
        let store = StateStore::open(path).unwrap();
        let feed=serde_json::from_str(r#"{"name":"local","uri":"https://example.test/rss","filters":[{"action":"accept_expression","pattern":"nzbget:rating:>8.0 imdbid:=12345 genre:Drama"}]}"#).unwrap();
        let matches = reevaluate_stored_feed_items(&store, &feed).unwrap();
        assert_eq!(matches.len(), 1);
        assert!(!serde_json::to_string(&matches[0].0)
            .unwrap()
            .contains("12345"));
    }
    #[test]
    fn rss_nzbget_grouped_terms_and_options() {
        let entries = parse_rss_xml(
            r#"<rss xmlns:newznab="urn:attr"><channel><item>
        <title>Orbit.Travel.S02E05.REAL.1080p.WEB-DL</title>
        <link>https://example.test/one</link><category>TV HD</category>
        <size>1610612736</size>
        <newznab:attr name="rating" value="8.4"/>
        <newznab:attr name="imdbid" value="tt1234567"/>
        </item></channel></rss>"#,
        )
        .unwrap();
        let mut entry = entries[0].clone();
        entry.pub_date = 100;
        let matches =
            |p: &str| rss_expression(Some(&entry), &format!("nzbget:{p}"), 100 + 3600 * 5).unwrap();
        for s in [
            "Orbit Trav* S02E## -sample ( 2160p | 1080p )",
            "Orbit (2160p|1080p) -sample",
            "Orbit ((720p|1080p)|480p) web-dl",
            "title:$(720p|1080p)",
            "$(720p|1080p)",
            "category:*HD* age:>=3h age:<1d size:>1GB size:<=1.5G",
            r"$orbit.*\.s02e[0-9]+ season:=2 episode:>4",
            "imdbid:=1234567 rating:>8.2 rating:<85",
            "( ( orbit | travel ) | other ) web-dl",
            "orbit?travel.S0",
        ] {
            assert!(matches(s), "{s}")
        }
        for s in [
            "orb",
            "s02e#",
            "orbit -travel",
            "orbit*travel",
            "travel ( 720p | 480p )",
            "size:<1GB",
            "age:>6h",
        ] {
            assert!(!matches(s), "{s}")
        }
        for s in [
            "nzbget:( orbit",
            "nzbget:orbit |",
            "nzbget:orbit | | travel",
            "nzbget:rating:>NaN",
            "nzbget:$[",
        ] {
            assert!(validate_rss_expression(s).is_err(), "{s}")
        }
        let rules: Vec<_> = serde_json::from_str(
            r#"[
        {"action":"reject_expression","pattern":"nzbget:sample"},
        {"action":"requires_expression","pattern":"nzbget:category:*hd*"},
        {"action":"options_expression","pattern":"nzbget:1080p","category":"tv","dupe_mode":"all","dupe_score":30},
        {"action":"accept_expression","pattern":"nzbget:orbit"}
        ]"#,
        )
        .unwrap();
        let out = evaluate_rss_rules(&entry, &rules, 1000);
        assert!(out.accepted);
        assert_eq!(out.category.as_deref(), Some("tv"));
        assert_eq!(out.score_rule, Some(2));
        assert_eq!(out.dupe_mode, Some(nzbrush_core::config::DupeMode::All));
        assert_eq!(out.matched_rule_index, Some(3));
        entry.title.push_str(".sample");
        assert!(!evaluate_rss_rules(&entry, &rules, 1000).accepted);
    }
}
