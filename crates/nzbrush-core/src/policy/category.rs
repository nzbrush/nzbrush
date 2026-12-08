use crate::config::{CategoryConfig, Config, PostProcessLevel, Priority};
use crate::nzb::NzbDocument;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Candidate category inputs from various ingestion sources.
#[derive(Debug, Clone, Default)]
pub struct CategoryInputs<'a> {
    pub explicit_api_cat: Option<&'a str>,
    pub rss_rule_cat: Option<&'a str>,
    pub rss_feed_cat: Option<&'a str>,
    pub rss_entry_cat: Option<&'a str>,
    pub watch_subdir_cat: Option<&'a str>,
    pub filename: Option<&'a str>,
    pub indexer_header_cats: &'a [String],
    pub nzb: Option<&'a NzbDocument>,
}

/// Resolved category and inherited job options.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedCategory {
    pub category: String,
    pub matched_source: String,
    pub pp_level: PostProcessLevel,
    pub priority: Priority,
    pub script: String,
    pub target_base_dir: PathBuf,
    pub omit_job_subdir: bool,
}

/// Extract `{{category}}` prefix from a filename if present.
pub fn extract_filename_category_prefix(filename: &str) -> Option<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^\{\{([^}]+)\}\}(.*)$").unwrap());
    let caps = re.captures(filename)?;
    let cat = caps.get(1)?.as_str().trim().to_string();
    let rest = caps.get(2)?.as_str().trim().to_string();
    if cat.is_empty() {
        None
    } else {
        Some((cat, rest))
    }
}

/// Full-string wildcard match supporting `*` (0+ chars) and `?` (1 char) on already-lowercased chars.
fn wildcard_match_chars(pat: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

fn ordered_categories(categories: &[CategoryConfig]) -> Vec<&CategoryConfig> {
    let mut ordered: Vec<&CategoryConfig> = categories.iter().collect();
    ordered.sort_by_key(|c| c.order);
    ordered
}

fn is_auto_unspecified(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "*" || t.eq_ignore_ascii_case("none")
}

fn is_explicit_unspecified(categories: &[CategoryConfig], s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t == "*" {
        return true;
    }
    if t.eq_ignore_ascii_case("none") || t.eq_ignore_ascii_case("default") {
        return !categories.iter().any(|c| c.name.eq_ignore_ascii_case(t));
    }
    false
}

fn match_groups<'a>(
    ordered: &[&'a CategoryConfig],
    text_chars: &[char],
) -> Option<&'a CategoryConfig> {
    for &cat in ordered {
        for pat in &cat.groups {
            let p = pat.trim().to_lowercase();
            if p.is_empty() {
                continue;
            }
            let pat_chars: Vec<char> = p.chars().collect();
            if wildcard_match_chars(&pat_chars, text_chars) {
                return Some(cat);
            }
        }
    }
    None
}

/// Convert an automatic category candidate (HTTP `X-DNZB-Category`/`Category_ID`, RSS entry
/// category, NZB `<meta type="category">`, `<meta type="tag">`, or Usenet `<group>`) to a
/// configured user category following SABnzbd's ordered `cat_convert` precedence:
///
/// 1. Configured `groups` (aliases / indexer categories / `*`,`?` wildcards) in category `order`
/// 2. Exact case-insensitive category name match (excluding default `*`)
/// 3. Case-insensitive category name prefix match in configured order (excluding default `*`)
pub fn match_auto_category<'a>(
    categories: &'a [CategoryConfig],
    candidate: &str,
) -> Option<&'a CategoryConfig> {
    let trimmed = candidate.trim();
    if is_auto_unspecified(trimmed) {
        return None;
    }
    let ordered = ordered_categories(categories);
    let lower = trimmed.to_lowercase();
    let text_chars: Vec<char> = lower.chars().collect();

    // 1. Ordered configured `groups` (aliases / indexer categories / wildcards)
    if let Some(c) = match_groups(&ordered, &text_chars) {
        return Some(c);
    }

    // 2. Exact case-insensitive category name match (excluding default `*`)
    for &cat in &ordered {
        let cname = cat.name.trim();
        if cname.is_empty() || cname == "*" {
            continue;
        }
        if lower == cname.to_lowercase() {
            return Some(cat);
        }
    }

    // 3. Case-insensitive category name prefix match in configured order (excluding default `*`)
    for &cat in &ordered {
        let cname = cat.name.trim();
        if cname.is_empty() || cname == "*" {
            continue;
        }
        let cname_lower = cname.to_lowercase();
        if lower.starts_with(&cname_lower) {
            return Some(cat);
        }
    }

    None
}

/// Match an explicit user/API/RSS-rule/watch/`{{cat}}` category selection:
/// checks exact case-insensitive category name first, then configured `groups` aliases/wildcards
/// (without prefix-rewriting unknown explicit category labels).
fn find_explicit_category_config<'a>(
    categories: &'a [CategoryConfig],
    candidate: &str,
) -> Option<&'a CategoryConfig> {
    let trimmed = candidate.trim();
    if is_explicit_unspecified(categories, trimmed) {
        return None;
    }
    let ordered = ordered_categories(categories);
    let lower = trimmed.to_lowercase();

    for &cat in &ordered {
        let cname = cat.name.trim();
        if cname.is_empty() || cname == "*" {
            continue;
        }
        if lower == cname.to_lowercase() {
            return Some(cat);
        }
    }

    let text_chars: Vec<char> = lower.chars().collect();
    match_groups(&ordered, &text_chars)
}

/// Resolve category and effective defaults according to precedence rules.
///
/// Precedence:
/// 1. Explicit UI/API category (API beats everything)
/// 2. RSS accept rule category -> RSS feed default category (RSS rule > feed default > auto)
/// 3. Watch-dir subdirectory -> `{{category}}` filename prefix
/// 4. Automatic RSS entry category (via `match_auto_category`, unmatched falls through)
/// 5. Automatic HTTP URL headers `X-DNZB-Category` / `Category_ID` (via `match_auto_category`,
///    unmatched falls through)
/// 6. Automatic NZB `<meta type="category">` (all tags in document order) -> `<meta type="tag">`
///    -> `<group>` (all via `match_auto_category`)
/// 7. Default category `*`
pub fn resolve_category(
    cfg: &Config,
    inputs: &CategoryInputs<'_>,
    explicit_pp: Option<PostProcessLevel>,
    explicit_priority: Option<Priority>,
    explicit_script: Option<&str>,
) -> ResolvedCategory {
    let mut chosen: Option<(&CategoryConfig, String)> = None;
    let mut fallback_cat_name: Option<(String, String)> = None;

    // 1. Explicit API / UI category
    if let Some(api_cat) = inputs.explicit_api_cat {
        let t = api_cat.trim();
        if !is_explicit_unspecified(&cfg.categories, t) {
            if let Some(c) = find_explicit_category_config(&cfg.categories, t) {
                chosen = Some((c, "api".into()));
            } else {
                fallback_cat_name = Some((t.to_string(), "api_unknown".into()));
            }
        }
    }

    // 2. RSS rule -> RSS feed default
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(rc) = inputs.rss_rule_cat {
            let t = rc.trim();
            if !is_explicit_unspecified(&cfg.categories, t) {
                if let Some(c) = find_explicit_category_config(&cfg.categories, t) {
                    chosen = Some((c, "rss_rule".into()));
                } else {
                    fallback_cat_name = Some((t.to_string(), "rss_rule".into()));
                }
            }
        }
    }
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(fc) = inputs.rss_feed_cat {
            let t = fc.trim();
            if !is_explicit_unspecified(&cfg.categories, t) {
                if let Some(c) = find_explicit_category_config(&cfg.categories, t) {
                    chosen = Some((c, "rss_feed".into()));
                } else {
                    fallback_cat_name = Some((t.to_string(), "rss_feed".into()));
                }
            }
        }
    }

    // 3. Watch-dir subdir -> `{{cat}}` filename prefix
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(wc) = inputs.watch_subdir_cat {
            let t = wc.trim();
            if !is_explicit_unspecified(&cfg.categories, t) {
                if let Some(c) = find_explicit_category_config(&cfg.categories, t) {
                    chosen = Some((c, "watch_subdir".into()));
                } else {
                    fallback_cat_name = Some((t.to_string(), "watch_subdir".into()));
                }
            }
        }
    }
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(fname) = inputs.filename {
            if let Some((pref_cat, _)) = extract_filename_category_prefix(fname) {
                if !is_explicit_unspecified(&cfg.categories, &pref_cat) {
                    if let Some(c) = find_explicit_category_config(&cfg.categories, &pref_cat) {
                        chosen = Some((c, "filename_prefix".into()));
                    } else {
                        fallback_cat_name = Some((pref_cat, "filename_prefix".into()));
                    }
                }
            }
        }
    }

    // 4. RSS entry category (auto-match only; unmatched falls through cleanly)
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(ec) = inputs.rss_entry_cat {
            if let Some(c) = match_auto_category(&cfg.categories, ec) {
                chosen = Some((c, "rss_entry".into()));
            }
        }
    }

    // 5. HTTP URL indexer headers (`X-DNZB-Category`, `Category_ID`) — auto-match only
    if chosen.is_none() && fallback_cat_name.is_none() {
        for hdr_cat in inputs.indexer_header_cats {
            if let Some(c) = match_auto_category(&cfg.categories, hdr_cat) {
                chosen = Some((c, "indexer_header".into()));
                break;
            }
        }
    }

    // 6. NZB metadata categories (all tags in document order) / tags / newsgroups
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(nzb) = inputs.nzb {
            for meta_cat in nzb.meta.all_categories() {
                if let Some(c) = match_auto_category(&cfg.categories, meta_cat) {
                    chosen = Some((c, "nzb_meta_category".into()));
                    break;
                }
            }
            if chosen.is_none() {
                for tag in &nzb.meta.tags {
                    if let Some(c) = match_auto_category(&cfg.categories, tag) {
                        chosen = Some((c, "nzb_meta_tag".into()));
                        break;
                    }
                }
            }
            if chosen.is_none() {
                'outer: for f in &nzb.files {
                    for g in &f.groups {
                        if let Some(c) = match_auto_category(&cfg.categories, g) {
                            chosen = Some((c, "nzb_newsgroup".into()));
                            break 'outer;
                        }
                    }
                }
            }
        }
    }

    // 7. Fallback to default `*` category config
    let default_cat = cfg
        .categories
        .iter()
        .find(|c| c.name == "*")
        .cloned()
        .unwrap_or_default();

    let (cat_cfg, cat_name, matched_source) = match (chosen, fallback_cat_name) {
        (Some((c, src)), _) => (c.clone(), c.name.clone(), src),
        (None, Some((name, src))) => (default_cat, name, src),
        (None, None) => (default_cat, "*".to_string(), "default".to_string()),
    };

    let (target_base_dir, omit_job_subdir) = resolve_category_dir(&cfg.complete_dir, &cat_cfg.dir);

    let pp_level = explicit_pp.or(cat_cfg.pp).unwrap_or(cfg.default_pp);
    let priority = explicit_priority
        .or(cat_cfg.priority)
        .unwrap_or(Priority::Normal);
    let script = explicit_script
        .filter(|s| !s.is_empty() && *s != "Default")
        .map(String::from)
        .or_else(|| {
            cat_cfg
                .script
                .clone()
                .filter(|s| !s.is_empty() && s != "Default")
        })
        .unwrap_or_default();

    ResolvedCategory {
        category: cat_name,
        matched_source,
        pp_level,
        priority,
        script,
        target_base_dir,
        omit_job_subdir,
    }
}

/// Resolve category directory path: relative to `complete_dir`, or absolute; trailing `*` omits job subdir.
pub fn resolve_category_dir(complete_dir: &Path, cat_dir: &str) -> (PathBuf, bool) {
    let trimmed = cat_dir.trim();
    if trimmed.is_empty() {
        return (complete_dir.to_path_buf(), false);
    }
    let omit_subdir = trimmed.ends_with('*');
    let raw_path = trimmed.trim_end_matches('*').trim_end_matches(['/', '\\']);
    if raw_path.is_empty() {
        return (complete_dir.to_path_buf(), omit_subdir);
    }
    let p = PathBuf::from(raw_path);
    if p.is_absolute() {
        (p, omit_subdir)
    } else {
        (complete_dir.join(p), omit_subdir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nzb::{NzbDocument, NzbFile, NzbMeta};

    fn make_cfg() -> Config {
        let mut cfg = Config::with_base_dir("/tmp/nzbrush-cat-test");
        cfg.categories = vec![
            CategoryConfig::default(),
            CategoryConfig {
                name: "movies".into(),
                order: 0,
                dir: "movies".into(),
                groups: vec![],
                ..Default::default()
            },
            CategoryConfig {
                name: "movie".into(),
                order: 1,
                dir: "MOVIE".into(),
                groups: vec![],
                ..Default::default()
            },
            CategoryConfig {
                name: "tv".into(),
                order: 2,
                dir: "tv".into(),
                groups: vec!["alt.binaries.tv*".into()],
                ..Default::default()
            },
        ];
        cfg
    }

    #[test]
    fn auto_category_matches_groups_then_exact_then_prefix() {
        let mut cfg = make_cfg();

        // Hierarchical and prefix matches work without configuring explicit `groups` aliases.
        assert_eq!(
            match_auto_category(&cfg.categories, "MOVIE > HD").map(|c| c.name.as_str()),
            Some("movie")
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "MOVIE").map(|c| c.name.as_str()),
            Some("movie")
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "MOVIEHD").map(|c| c.name.as_str()),
            Some("movie")
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "alt.binaries.test").map(|c| c.name.as_str()),
            None
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "unmapped-test-category").map(|c| c.name.as_str()),
            None
        );
        // Default `*` must never prefix-match strings starting with `*`.
        assert_eq!(
            match_auto_category(&cfg.categories, "*something").map(|c| c.name.as_str()),
            None
        );

        // Configured `groups` wildcard beats category-name prefix match even if declared later
        // in the vector when `order` is smaller (and even when `order` is larger, because Pass 1
        // always precedes Pass 2/3).
        cfg.categories.push(CategoryConfig {
            name: "anime".into(),
            order: 5,
            dir: "anime".into(),
            groups: vec!["tv > anime*".into(), "movie > [hd]*".into()],
            ..Default::default()
        });
        assert_eq!(
            match_auto_category(&cfg.categories, "TV > Anime").map(|c| c.name.as_str()),
            Some("anime")
        );
        // Literal bracket characters in `groups` match literally (not as glob character class).
        assert_eq!(
            match_auto_category(&cfg.categories, "MOVIE > [HD] Clip").map(|c| c.name.as_str()),
            Some("anime")
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "TV > HD").map(|c| c.name.as_str()),
            Some("tv")
        );

        // Exact category name match beats earlier-ordered prefix match.
        cfg.categories.push(CategoryConfig {
            name: "tv_4k".into(),
            order: 1,
            dir: "tv_4k".into(),
            groups: vec![],
            ..Default::default()
        });
        assert_eq!(
            match_auto_category(&cfg.categories, "tv_4k").map(|c| c.name.as_str()),
            Some("tv_4k")
        );
        // Plain group token without `*` does full-string match, not unintended prefix match.
        cfg.categories.push(CategoryConfig {
            name: "exact_alias".into(),
            order: 0,
            dir: "exact_alias".into(),
            groups: vec!["tv".into()],
            ..Default::default()
        });
        assert_eq!(
            match_auto_category(&cfg.categories, "tv").map(|c| c.name.as_str()),
            Some("exact_alias")
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "TV > HD").map(|c| c.name.as_str()),
            Some("tv")
        );
    }

    #[test]
    fn resolve_category_handles_multiple_meta_categories_headers_and_explicit_overrides() {
        let cfg = make_cfg();
        let nzb = NzbDocument {
            meta: NzbMeta {
                category: Some("Unmapped > Misc".into()),
                categories: vec!["Unmapped > Misc".into(), "MOVIE > HD".into()],
                ..Default::default()
            },
            files: vec![NzbFile {
                poster: "p@test".into(),
                date: 1,
                subject: "s".into(),
                filename: "a.bin".into(),
                groups: vec!["alt.binaries.tv.hd".into()],
                segments: vec![],
            }],
            content_hash: String::new(),
        };

        // 1. Multiple `<meta type="category">`: skips unmapped first, picks second (`movie`),
        //    before falling back to `<group>` (`tv`).
        let r1 = resolve_category(
            &cfg,
            &CategoryInputs {
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r1.category, "movie");
        assert_eq!(r1.matched_source, "nzb_meta_category");

        // 2. Unmapped `X-DNZB-Category` header falls through to NZB `<meta type="category">`
        //    instead of creating a bogus unknown category.
        let unmapped_hdr = vec!["Other > Unmapped".to_string()];
        let r2 = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("*"),
                indexer_header_cats: &unmapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r2.category, "movie");
        assert_eq!(r2.matched_source, "nzb_meta_category");

        // 3. Matched `X-DNZB-Category` / `Category_ID` header uses prefix matching (`movies`).
        let mapped_hdr = vec!["Unmapped".to_string(), "Movies > UHD".to_string()];
        let r3 = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("Default"),
                indexer_header_cats: &mapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r3.category, "movies");
        assert_eq!(r3.matched_source, "indexer_header");

        // 4. RSS rule / feed and `{{cat}}` filename prefix beat `X-DNZB-Category` header.
        let r4 = resolve_category(
            &cfg,
            &CategoryInputs {
                rss_feed_cat: Some("tv"),
                indexer_header_cats: &mapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r4.category, "tv");
        assert_eq!(r4.matched_source, "rss_feed");

        // 5. Explicit unknown API category is preserved as-is, not prefix-rewritten to `tv`.
        let r5 = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("tv_custom_only"),
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r5.category, "tv_custom_only");
        assert_eq!(r5.matched_source, "api_unknown");
    }
}
