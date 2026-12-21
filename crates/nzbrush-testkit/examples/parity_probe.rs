//! Local JSON-lines oracle for tools/compatibility/differential.py.
use nzbrush_core::policy::sorting::{parse_media_name, ParsedMedia};
use nzbrush_engine::rss::{evaluate_rss_rules, parse_rss_xml, validate_imported_feeds};
use serde_json::{json, Value};
fn main() {
    for l in std::io::stdin().lines() {
        let v: Value = serde_json::from_str(&l.unwrap()).unwrap();
        if let Some(name) = v.as_str() {
            let data = match parse_media_name(name) {
                Some(ParsedMedia::Tv {
                    show,
                    season,
                    episode,
                    ..
                }) => json!(["episode", show, season, episode]),
                Some(ParsedMedia::Episodes {
                    show,
                    season,
                    episodes,
                }) => {
                    if episodes.len() == 1 {
                        json!(["episode", show, season, episodes[0]])
                    } else {
                        json!(["episode", show, season, episodes])
                    }
                }
                Some(ParsedMedia::Movie { title, year }) => json!(["movie", title, year]),
                Some(ParsedMedia::Date {
                    show,
                    year,
                    month,
                    day,
                }) => json!(["episode", show, format!("{year}-{month}-{day}")]),
                None => Value::Null,
            };
            println!("{data}");
        } else {
            let ini = format!(
                "Feed1.URL=https://example.test/rss\nFeed1.Filter={}",
                v["filter"].as_str().unwrap()
            );
            let (mut cfg, mut report) =
                nzbrush_core::migrate::import_legacy_ini(&ini, ".".into()).unwrap();
            validate_imported_feeds(&mut cfg, &mut report);
            let feed = &cfg.rss_feeds[0];
            assert!(!feed.filters.is_empty(), "{:?}", report.warnings);
            let result: Vec<_> = parse_rss_xml(v["xml"].as_str().unwrap())
                .unwrap()
                .iter()
                .filter_map(|item| {
                    let r = evaluate_rss_rules(item, &feed.filters, 0);
                    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
                    r.accepted
                        .then(|| json!([item.title, r.category.unwrap_or_default()]))
                })
                .collect();
            println!("{}", json!(result));
        }
    }
}
