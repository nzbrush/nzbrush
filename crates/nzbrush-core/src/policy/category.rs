use crate::config::{CategoryConfig, Config, PostProcessLevel, Priority};
use crate::nzb::NzbDocument;
use globset::Glob;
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

fn has_literal_category(categories: &[CategoryConfig], name: &str) -> bool {
    categories
        .iter()
        .any(|c| c.name.trim().eq_ignore_ascii_case(name))
}

fn is_auto_unspecified(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t == "*" || t.eq_ignore_ascii_case("none")
}

/// Returns true when an API/UI `cat` value means "omitted/unspecified" and should proceed
/// through full auto-categorization (`""`, or `"none"` when no category is literally named `"none"`).
fn is_api_omitted(categories: &[CategoryConfig], s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return true;
    }
    if t.eq_ignore_ascii_case("none") {
        return !has_literal_category(categories, t);
    }
    false
}

/// Returns true when an API/UI `cat` value explicitly requests the default category (`"*"`, or
/// `"default"` when no category is literally named `"default"`).
fn is_api_explicit_default(categories: &[CategoryConfig], s: &str) -> bool {
    let t = s.trim();
    if t == "*" {
        return true;
    }
    if t.eq_ignore_ascii_case("default") {
        return !has_literal_category(categories, t);
    }
    false
}

/// Returns true when a non-API override (`rss_rule_cat`, `rss_feed_cat`, `watch_subdir_cat`, or
/// `{{cat}}` filename prefix) specifies no override so auto-categorization still runs.
fn is_explicit_unspecified(categories: &[CategoryConfig], s: &str) -> bool {
    is_api_omitted(categories, s) || is_api_explicit_default(categories, s)
}

fn has_globset_syntax(pat: &str) -> bool {
    pat.contains(['[', ']', '{', '}'])
}

fn has_glob_meta(pat: &str) -> bool {
    pat.contains(['*', '?', '[', ']', '{', '}'])
}

/// Tier 1a: Ordered `groups` exact / `*`,`?` full-string wildcard match (case-insensitive).
/// Treats `[`/`]`/`{`/`}` literally so patterns like `"movie > [hd]*"` match literal brackets.
fn match_groups_wildcard<'a>(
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

/// Tier 1b: Ordered `groups` legacy `globset::Glob` fallback for patterns containing
/// `[`/`]`/`{`/`}` (e.g. `show[0-9]`, `{movies,films}*`).
fn match_groups_globset<'a>(
    ordered: &[&'a CategoryConfig],
    lower: &str,
) -> Option<&'a CategoryConfig> {
    for &cat in ordered {
        for pat in &cat.groups {
            let p = pat.trim().to_lowercase();
            if p.is_empty() || !has_globset_syntax(&p) {
                continue;
            }
            if let Ok(g) = Glob::new(&p) {
                if g.compile_matcher().is_match(lower) {
                    return Some(cat);
                }
            }
        }
    }
    None
}

/// Legacy `groups` non-wildcard plain-prefix fallback (`!has_glob_meta && lower.starts_with(&p)`)
/// in configured `order`.
fn match_groups_plain_prefix<'a>(
    ordered: &[&'a CategoryConfig],
    lower: &str,
) -> Option<&'a CategoryConfig> {
    for &cat in ordered {
        for pat in &cat.groups {
            let p = pat.trim().to_lowercase();
            if p.is_empty() || has_glob_meta(&p) {
                continue;
            }
            if lower.starts_with(&p) {
                return Some(cat);
            }
        }
    }
    None
}

/// Convert an automatic category candidate (HTTP `X-DNZB-Category`/`Category_ID`, RSS entry
/// category, NZB `<meta type="category">`, `<meta type="tag">`, or Usenet `<group>`) to a
/// configured user category following SABnzbd's ordered `cat_convert` precedence with
/// backwards-compatible legacy `groups` fallbacks:
///
/// - **Tier 1a**: Ordered `groups` exact / `*`,`?` full-string wildcard match (literal brackets)
/// - **Tier 1b**: Ordered `groups` legacy `globset::Glob` match for `[`/`]`/`{`/`}` patterns
/// - **Tier 2**: Exact case-insensitive category name match (excluding default `*`)
/// - **Tier 3**: Case-insensitive category name prefix match in configured `order` (excluding `*`)
/// - **Tier 4**: Legacy `groups` non-wildcard plain-prefix fallback in configured `order`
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

    // Tier 1a: Ordered configured `groups` exact / `*`,`?` full-string wildcards
    if let Some(c) = match_groups_wildcard(&ordered, &text_chars) {
        return Some(c);
    }

    // Tier 1b: Ordered configured `groups` legacy `globset::Glob` fallback (`[`/`]`/`{`/`}`)
    if let Some(c) = match_groups_globset(&ordered, &lower) {
        return Some(c);
    }

    // Tier 2: Exact case-insensitive category name match (excluding default `*`)
    for &cat in &ordered {
        let cname = cat.name.trim();
        if cname.is_empty() || cname == "*" {
            continue;
        }
        if lower == cname.to_lowercase() {
            return Some(cat);
        }
    }

    // Tier 3: Case-insensitive category name prefix match in configured order (excluding default `*`)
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

    // Tier 4: Legacy `groups` non-wildcard plain-prefix fallback in configured order
    match_groups_plain_prefix(&ordered, &lower)
}

/// Match an explicit user/API/RSS-rule/watch/`{{cat}}` category selection:
/// checks exact case-insensitive category name first (excluding `*`), then configured `groups`
/// via Tier 1a (`wildcard_match_chars`), Tier 1b (legacy `globset::Glob`), and legacy non-wildcard
/// plain-prefix fallback (without ever prefix-rewriting unknown explicit labels onto category names).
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
    if let Some(c) = match_groups_wildcard(&ordered, &text_chars) {
        return Some(c);
    }
    if let Some(c) = match_groups_globset(&ordered, &lower) {
        return Some(c);
    }
    match_groups_plain_prefix(&ordered, &lower)
}

/// Resolve category and effective defaults according to precedence rules.
///
/// Precedence:
/// 1. Explicit UI/API category:
///    - Truly omitted (`None`, `""`, or `"None"` when no literal `"none"` category exists):
///      proceeds through stages 2–8 below.
///    - Explicit default (`"*"`, or `"Default"` when no literal `"default"` category exists):
///      checks `indexer_header_cats` via `match_auto_category` (`"indexer_header"`), otherwise
///      resolves directly to default category `"*"` (`"api_default"`) without falling through
///      to `{{cat}}` filename prefix or NZB metadata.
///    - Explicit non-default category: matches via `find_explicit_category_config` (`"api"`),
///      otherwise preserves the label as `"api_unknown"`.
/// 2. RSS accept rule category -> RSS feed default category (RSS rule > feed default > auto)
/// 3. Watch-dir subdirectory
/// 4. Automatic RSS entry category (via `match_auto_category`, unmatched falls through)
/// 5. Automatic HTTP URL headers `X-DNZB-Category` / `Category_ID` (via `match_auto_category`,
///    unmatched falls through)
/// 6. `{{category}}` filename prefix
/// 7. Automatic NZB `<meta type="category">` (all tags in document order) -> `<meta type="tag">`
///    -> `<group>` (all via `match_auto_category`)
/// 8. Default category `*` (`"default"`)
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
        if !is_api_omitted(&cfg.categories, t) {
            if is_api_explicit_default(&cfg.categories, t) {
                for hdr_cat in inputs.indexer_header_cats {
                    if let Some(c) = match_auto_category(&cfg.categories, hdr_cat) {
                        chosen = Some((c, "indexer_header".into()));
                        break;
                    }
                }
                if chosen.is_none() {
                    fallback_cat_name = Some(("*".to_string(), "api_default".into()));
                }
            } else if let Some(c) = find_explicit_category_config(&cfg.categories, t) {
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

    // 3. Watch-dir subdir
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

    // 6. `{{cat}}` filename prefix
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

    // 7. NZB metadata categories (all tags in document order) / tags / newsgroups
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

    // 8. Fallback to default `*` category config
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
        // Plain group token without `*` does exact match in Tier 1a and falls back to plain-prefix
        // only in Tier 4 (after Tiers 2–3), so `TV > HD` still resolves to `tv` via Tier 3.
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

        // Legacy `groups` non-wildcard plain-prefix fallback (Tier 4) and legacy `globset::Glob`
        // character-class / brace-expansion fallback (Tier 1b).
        cfg.categories.push(CategoryConfig {
            name: "shows".into(),
            order: 3,
            dir: "shows".into(),
            groups: vec![
                "alt.binaries.shows".into(),
                "show[0-9]".into(),
                "{doc,docs}*".into(),
            ],
            ..Default::default()
        });
        // Auto lookup: plain non-wildcard prefix matches in Tier 4.
        assert_eq!(
            match_auto_category(&cfg.categories, "alt.binaries.shows.hd").map(|c| c.name.as_str()),
            Some("shows")
        );
        // Auto lookup: legacy globset character class and brace expansion match in Tier 1b.
        assert_eq!(
            match_auto_category(&cfg.categories, "show5").map(|c| c.name.as_str()),
            Some("shows")
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "showx").map(|c| c.name.as_str()),
            None
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "show5extra").map(|c| c.name.as_str()),
            None
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "docs > 4k").map(|c| c.name.as_str()),
            Some("shows")
        );
        // Literal bracket wildcard still matches literally in Tier 1a.
        assert_eq!(
            match_auto_category(&cfg.categories, "MOVIE > [HD] Clip").map(|c| c.name.as_str()),
            Some("anime")
        );

        // Explicit lookup: preserves legacy plain-prefix, legacy globset, and literal brackets,
        // while exact category name still wins over another category's group alias.
        assert_eq!(
            find_explicit_category_config(&cfg.categories, "alt.binaries.shows.hd")
                .map(|c| c.name.as_str()),
            Some("shows")
        );
        assert_eq!(
            find_explicit_category_config(&cfg.categories, "show5").map(|c| c.name.as_str()),
            Some("shows")
        );
        assert_eq!(
            find_explicit_category_config(&cfg.categories, "MOVIE > [HD] Clip")
                .map(|c| c.name.as_str()),
            Some("anime")
        );
        assert_eq!(
            find_explicit_category_config(&cfg.categories, "tv").map(|c| c.name.as_str()),
            Some("tv")
        );
        assert_eq!(
            find_explicit_category_config(&cfg.categories, "movies_custom")
                .map(|c| c.name.as_str()),
            None
        );
        // Without a `"tv"` group alias, unknown explicit labels are never prefix-matched onto `tv`.
        assert_eq!(
            find_explicit_category_config(&make_cfg().categories, "tv_custom")
                .map(|c| c.name.as_str()),
            None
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

        // 1. Omitted `cat` (`None`, `""`, `"None"`): skips unmapped first `<meta type="category">`,
        //    picks second (`movie`), before falling back to `<group>` (`tv`).
        for omitted in [None, Some(""), Some("   "), Some("None"), Some("none")] {
            let r = resolve_category(
                &cfg,
                &CategoryInputs {
                    explicit_api_cat: omitted,
                    nzb: Some(&nzb),
                    ..Default::default()
                },
                None,
                None,
                None,
            );
            assert_eq!(r.category, "movie", "omitted={omitted:?}");
            assert_eq!(r.matched_source, "nzb_meta_category", "omitted={omitted:?}");
        }

        // 2. Explicit `cat=*` and `cat=Default` on direct upload (empty `indexer_header_cats`)
        //    stay `"*"` (`api_default`) even when NZB `<meta>` and `{{tv}}` filename prefix exist.
        for explicit_def in [Some("*"), Some("Default"), Some("default")] {
            let r = resolve_category(
                &cfg,
                &CategoryInputs {
                    explicit_api_cat: explicit_def,
                    filename: Some("{{tv}}clip.nzb"),
                    nzb: Some(&nzb),
                    ..Default::default()
                },
                None,
                None,
                None,
            );
            assert_eq!(r.category, "*", "explicit_def={explicit_def:?}");
            assert_eq!(
                r.matched_source, "api_default",
                "explicit_def={explicit_def:?}"
            );
        }

        // 3. Explicit `cat=*` / `cat=Default` on URL fetch: matched URL header resolves to that
        //    category (`indexer_header`), whereas unmapped URL header stays `"*"` (`api_default`)
        //    without falling through to `{{cat}}` or NZB `<meta>`.
        let movie_hdr = vec!["MOVIE > HD".to_string()];
        let r_star_mapped = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("*"),
                filename: Some("{{tv}}clip.nzb"),
                indexer_header_cats: &movie_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_star_mapped.category, "movie");
        assert_eq!(r_star_mapped.matched_source, "indexer_header");

        let mapped_hdr = vec!["Unmapped".to_string(), "Movies > UHD".to_string()];
        let r_default_mapped = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("Default"),
                filename: Some("{{tv}}clip.nzb"),
                indexer_header_cats: &mapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_default_mapped.category, "movies");
        assert_eq!(r_default_mapped.matched_source, "indexer_header");

        let unmapped_hdr = vec!["Other > Unmapped".to_string()];
        let r_star_unmapped = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("*"),
                filename: Some("{{tv}}clip.nzb"),
                indexer_header_cats: &unmapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_star_unmapped.category, "*");
        assert_eq!(r_star_unmapped.matched_source, "api_default");

        // 4. When `explicit_api_cat` is omitted, URL header beats `{{tv}}clip.nzb` filename
        //    prefix, and an unmapped URL header falls through to `{{tv}}clip.nzb` -> `"tv"`.
        let movies_hdr = vec!["movies".to_string()];
        let r_hdr_beats_fname = resolve_category(
            &cfg,
            &CategoryInputs {
                filename: Some("{{tv}}clip.nzb"),
                indexer_header_cats: &movies_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_hdr_beats_fname.category, "movies");
        assert_eq!(r_hdr_beats_fname.matched_source, "indexer_header");

        let r_unmapped_hdr_falls_to_fname = resolve_category(
            &cfg,
            &CategoryInputs {
                filename: Some("{{tv}}clip.nzb"),
                indexer_header_cats: &unmapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_unmapped_hdr_falls_to_fname.category, "tv");
        assert_eq!(
            r_unmapped_hdr_falls_to_fname.matched_source,
            "filename_prefix"
        );

        // Without `{{cat}}` prefix, unmapped URL header falls through to NZB `<meta>`.
        let r_unmapped_hdr_falls_to_meta = resolve_category(
            &cfg,
            &CategoryInputs {
                indexer_header_cats: &unmapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_unmapped_hdr_falls_to_meta.category, "movie");
        assert_eq!(
            r_unmapped_hdr_falls_to_meta.matched_source,
            "nzb_meta_category"
        );

        // 5. RSS feed/rule/watch set to `*` or `Default` still allow auto-categorization, while
        //    explicit RSS feed/rule categories beat URL headers.
        let r_rss_default = resolve_category(
            &cfg,
            &CategoryInputs {
                rss_rule_cat: Some("*"),
                rss_feed_cat: Some("Default"),
                watch_subdir_cat: Some("*"),
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_rss_default.category, "movie");
        assert_eq!(r_rss_default.matched_source, "nzb_meta_category");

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

        // 6. Explicit unknown API category is preserved as-is, not prefix-rewritten to `tv`.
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

    #[test]
    fn resolve_category_respects_literal_default_and_none_category_names() {
        let mut cfg = make_cfg();
        cfg.categories.push(CategoryConfig {
            name: "default".into(),
            order: 10,
            dir: "literal-default".into(),
            groups: vec![],
            ..Default::default()
        });
        cfg.categories.push(CategoryConfig {
            name: "none".into(),
            order: 11,
            dir: "literal-none".into(),
            groups: vec![],
            ..Default::default()
        });

        let r_def = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("Default"),
                filename: Some("{{tv}}clip.nzb"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_def.category, "default");
        assert_eq!(r_def.matched_source, "api");

        let r_none = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("None"),
                filename: Some("{{tv}}clip.nzb"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_none.category, "none");
        assert_eq!(r_none.matched_source, "api");
    }

    #[test]
    fn resolve_category_explicit_and_auto_legacy_group_rules() {
        let mut cfg = make_cfg();
        cfg.categories.push(CategoryConfig {
            name: "shows".into(),
            order: 3,
            dir: "shows".into(),
            groups: vec!["alt.binaries.shows".into(), "show[0-9]".into()],
            ..Default::default()
        });

        // Explicit API category resolved through legacy plain-prefix group rule.
        let r_plain = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("alt.binaries.shows.hd"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_plain.category, "shows");
        assert_eq!(r_plain.matched_source, "api");

        // Explicit API category resolved through legacy globset character-class group rule.
        let r_glob = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("show5"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_glob.category, "shows");
        assert_eq!(r_glob.matched_source, "api");
    }
}
