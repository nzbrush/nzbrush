use super::{
    expression, ParsedRssEntry, Priority, RssEvalOutcome, RssFeedConfig, RssFilterAction,
    RssFilterRule,
};
use nzbrush_core::config::FeedOptions;

#[derive(Default, Debug, Clone)]
pub struct Selection {
    key: Option<String>,
    suffix: String,
    score: Option<i32>,
    priority: Option<i32>,
    paused: Option<bool>,
}
pub fn split(
    pattern: &str,
    action: RssFilterAction,
) -> Result<Option<(FeedOptions<'_>, &str)>, String> {
    let Some(body) = pattern.trim().strip_prefix("nzbget:") else {
        return Ok(None);
    };
    let Some((head, rest)) = body.trim().split_once('(') else {
        return Ok(None);
    };
    let required = match head.to_ascii_lowercase().as_str() {
        "a" | "accept" => RssFilterAction::AcceptExpression,
        "o" | "options" => RssFilterAction::OptionsExpression,
        _ => return Ok(None),
    };
    if required != action {
        return Err("NZBGet options do not match RSS rule action".into());
    }
    let Some((args, rest)) = rest.split_once(')') else {
        return Err("Unclosed NZBGet options".into());
    };
    let opts = FeedOptions::parse(args).ok_or("Invalid NZBGet rule options")?;
    let expr = rest
        .trim_start()
        .strip_prefix(':')
        .ok_or("Missing NZBGet rule separator")?
        .trim();
    if pattern.len() > 2048 || expr.is_empty() {
        return Err("Invalid NZBGet filter length".into());
    }
    Ok(Some((opts, expr)))
}

fn expand(s: &str, groups: &[String], entry: &ParsedRssEntry) -> Option<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some((before, tail)) = rest.split_once("${") {
        let (name, next) = tail.split_once('}')?;
        out.push_str(before);
        match name {
            "season" | "episode" => {
                let n = entry
                    .fields
                    .get(name)
                    .and_then(|v| {
                        v.trim_start_matches(['s', 'S', 'e', 'E'])
                            .parse::<u32>()
                            .ok()
                    })
                    .map(i64::from)
                    .or_else(|| expression::episode_field(name, &entry.title))?;
                out.push_str(&format!(
                    "{}{n:02}",
                    if name == "season" { "S" } else { "E" }
                ));
            }
            _ => out.push_str(
                groups
                    .get(name.parse::<usize>().ok()?.checked_sub(1)?)?
                    .as_str(),
            ),
        }
        if out.len() > 256 {
            return None;
        }
        rest = next;
    }
    out.push_str(rest);
    (!out.is_empty()
        && out.len() <= 256
        && !out.contains(['/', '\\', '?', '&', '{', '}'])
        && !out.chars().any(char::is_control)
        && !matches!(out.as_str(), "." | ".."))
    .then_some(out)
}

impl Selection {
    pub(crate) fn candidate(
        &self,
        feed: &RssFeedConfig,
        title: &str,
        rule: Option<usize>,
    ) -> (Option<String>, i32) {
        let (detected, _) = super::media_candidate(feed, title, rule);
        let Some(mut key) = self.key.clone().or(detected) else {
            return (None, 0);
        };
        if key.len() + self.suffix.len() <= 256 {
            key.push_str(&self.suffix)
        }
        (Some(key), self.score.unwrap_or(feed.dupe_score))
    }
}

pub(super) fn check(
    entry: &ParsedRssEntry,
    rule: &RssFilterRule,
    now: i64,
    idx: usize,
    defaults: &mut RssEvalOutcome,
    feed: Option<&RssFeedConfig>,
) -> Result<bool, String> {
    let mut groups = Vec::new();
    let opts = if rule.action == RssFilterAction::Accept {
        if !super::matches_text_pattern(&entry.title, &rule.pattern)? {
            return Ok(false);
        }
        FeedOptions::default()
    } else if let Some((opts, source)) = split(&rule.pattern, rule.action)? {
        if !expression::matching(Some(entry), source, now, &mut groups)? {
            return Ok(false);
        }
        opts
    } else {
        if !super::rss_expression(Some(entry), &rule.pattern, now)? {
            return Ok(false);
        }
        FeedOptions::default()
    };
    let s = &mut defaults.selection;
    if let Some(tpl) = opts.key {
        s.key =
            Some(expand(tpl, &groups, entry).ok_or("Invalid or unavailable RSS key substitution")?);
        s.suffix.clear();
    } else if let Some(series) = opts.series {
        s.key = expand(
            &format!("series={series}-${{season}}-${{episode}}"),
            &groups,
            entry,
        );
        s.suffix.clear();
    }
    for extra in opts.append {
        let extra = expand(extra, &groups, entry).ok_or("Invalid RSS key suffix")?;
        if s.key.as_ref().map_or(0, String::len) + s.suffix.len() + extra.len() > 256 {
            return Err("RSS key too long".into());
        }
        s.suffix.push_str(&extra)
    }
    if let Some(category) = opts.category {
        defaults.category =
            Some(expand(category, &groups, entry).ok_or("Invalid RSS category substitution")?);
    } else if let Some(category) = &rule.category {
        defaults.category = Some(category.clone())
    }
    defaults.pp = rule.pp.or(defaults.pp);
    if let Some(script) = &rule.script {
        defaults.script = Some(script.clone())
    }
    defaults.dupe_mode = opts.mode.or(rule.dupe_mode).or(defaults.dupe_mode);
    if let Some(score) = opts.score.or(rule.dupe_score) {
        defaults.score_rule = Some(idx);
        s.score = Some(score)
    }
    if opts.score_delta != 0 {
        s.score = Some(
            s.score
                .unwrap_or_else(|| feed.map_or(0, |f| f.dupe_score))
                .saturating_add(opts.score_delta),
        )
    }
    let mapped = |p: Priority| match p {
        Priority::Force => 900,
        Priority::High => 50,
        Priority::Low => -50,
        _ => 0,
    };
    s.priority = opts
        .priority
        .or_else(|| rule.priority.filter(|p| *p != Priority::Paused).map(mapped))
        .or(s.priority);
    let base = feed.and_then(|f| f.priority).unwrap_or_default();
    if opts.priority_delta != 0 {
        s.priority = Some(
            s.priority
                .unwrap_or_else(|| mapped(base))
                .saturating_add(opts.priority_delta),
        )
    }
    if let Some(paused) = opts.pause {
        s.paused = Some(paused)
    } else if let Some(p) = rule.priority {
        s.paused = Some(p == Priority::Paused)
    }
    if s.paused == Some(true) {
        defaults.priority = Some(Priority::Paused)
    } else if s.priority.is_some() || s.paused == Some(false) {
        defaults.priority = Some(FeedOptions::priority_level(
            s.priority.unwrap_or_else(|| mapped(base)),
        ))
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rss::{evaluate_feed, parse_rss_xml, validate_rss_rule};
    #[test]
    fn imported_rss_drops_whole_invalid_set_without_reporting_private_filter_text() {
        let config="Feed1.URL=https://example.test/rss\nFeed1.Filter=R: unknown:secret % A: *\nFeed2.URL=https://example.test/rss2\nFeed2.Filter=Q: (1080p|720p) % A: title:$(720p|1080p)\nFeed3.URL=https://example.test/rss3\nFeed3.Filter=A: $[";
        let (mut cfg, mut report) =
            nzbrush_core::migrate::import_legacy_ini(config, std::path::PathBuf::from("/test"))
                .unwrap();
        crate::rss::validate_imported_feeds(&mut cfg, &mut report);
        assert_eq!(cfg.rss_feeds.len(), 3);
        for i in [0, 2] {
            assert!(!cfg.rss_feeds[i].enabled);
            assert!(cfg.rss_feeds[i].filters.is_empty())
        }
        assert!(cfg.rss_feeds[1].enabled);
        assert_eq!(cfg.rss_feeds[1].filters.len(), 2);
        assert_eq!(report.warnings.len(), 2);
        assert!(!report.warnings.join(" ").contains("secret"));
    }
    #[test]
    fn rss_templates_import_rank_and_recheck() {
        let config="Feed1.URL=https://example.test/rss\nFeed1.Filter=Options(dupekey:orbit-${1}-${2},pr:40): ( bad* | Orbit ) S##E## % O(ds+:30,r+:-100,k+:-HD): 1080p % A(c:TV-${season},ds+=5,m:a): *";
        let (cfg, _) =
            nzbrush_core::migrate::import_legacy_ini(config, std::path::PathBuf::from("/test"))
                .unwrap();
        let mut feed = cfg.rss_feeds[0].clone();
        feed.dupe_score = 20;
        feed.dupe_by_media = false;
        let mut entry=parse_rss_xml("<rss><channel><item><title>Orbit.S02E05.1080p</title><link>https://example.test/private/path?key=secret</link></item></channel></rss>").unwrap().remove(0);
        let result = evaluate_feed(&entry, &feed, 0);
        assert!(result.accepted, "{:?}", result.warnings);
        assert_eq!(result.category.as_deref(), Some("TV-S02"));
        assert_eq!(result.priority, Some(Priority::Low));
        assert_eq!(
            result
                .selection
                .candidate(&feed, &entry.title, result.score_rule),
            (Some("orbit-02-05-HD".to_owned()), 55)
        );
        let mut check = |pattern: &str, expected: Option<&str>| {
            feed.filters = vec![serde_json::from_value(
                serde_json::json!({"action":"accept_expression","pattern":pattern}),
            )
            .unwrap()];
            let result = evaluate_feed(&entry, &feed, 0);
            assert_eq!(result.accepted, expected.is_some());
            assert_eq!(
                result
                    .selection
                    .candidate(&feed, &entry.title, result.score_rule)
                    .0
                    .as_deref(),
                expected
            );
        };
        check(
            r"nzbget:A(k:${1}-${2}): $Orbit\.S([0-9]+)E([0-9]+)",
            Some("02-05"),
        );
        check(
            "nzbget:Accept(series:orbit): orbit",
            Some("series=orbit-S02-E05"),
        );
        check("nzbget:A(k:${1}): link:*private*", None);
        assert!(
            validate_rss_rule("nzbget:A(pr+:abc): *", RssFilterAction::AcceptExpression).is_err()
        );
        assert!(
            validate_rss_rule("nzbget:O(k:bad): *", RssFilterAction::AcceptExpression).is_err()
        );
        assert!(validate_rss_rule(
            "nzbget:A(dupekey:${apikey}): *",
            RssFilterAction::AcceptExpression
        )
        .is_err());
        entry.title = "Orbit.2x05".into();
        assert_eq!(
            expand("${season}-${episode}", &[], &entry).as_deref(),
            Some("S02-E05")
        );
    }
}
