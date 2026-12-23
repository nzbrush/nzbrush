use crate::config::{CategoryConfig, Config, PostProcessLevel, Priority, RssCategorySource};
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
    pub rss_category_source: RssCategorySource,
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

/// Returns true when an API/UI `cat` value explicitly requests `"*"` default categorization.
/// Matches SABnzbd RC3: allows URL indexer headers (`X-DNZB-Category` / `Category_ID`) to
/// populate the category, otherwise stays on default `"*"` without falling through to `{{cat}}`
/// or NZB metadata.
fn is_api_explicit_star(s: &str) -> bool {
    s.trim() == "*"
}

/// Returns true when an API/UI `cat` value explicitly requests `"default"` (case-insensitive)
/// and no category is literally named `"default"`.
/// Matches SABnzbd RC3: always stays on default `"*"`, even when URL indexer headers are present.
fn is_api_explicit_default_keyword(categories: &[CategoryConfig], s: &str) -> bool {
    let t = s.trim();
    t.eq_ignore_ascii_case("default") && !has_literal_category(categories, t)
}

/// Returns true when a non-API override (`rss_rule_cat`, `rss_feed_cat`, `watch_subdir_cat`, or
/// `{{cat}}` filename prefix) specifies no override so auto-categorization still runs.
fn is_explicit_unspecified(categories: &[CategoryConfig], s: &str) -> bool {
    is_api_omitted(categories, s)
        || is_api_explicit_star(s)
        || is_api_explicit_default_keyword(categories, s)
}

fn has_globset_syntax(pat: &str) -> bool {
    pat.contains(['[', ']', '{', '}'])
}

fn has_glob_meta(pat: &str) -> bool {
    pat.contains(['*', '?', '[', ']', '{', '}'])
}

fn is_category_hierarchy_delimiter(ch: char) -> bool {
    matches!(ch, '.' | '>' | '/' | ':') || ch.is_whitespace()
}

/// Returns true when a legacy plain `groups` rule (no glob metacharacters) matches `lower` on a
/// hierarchy boundary (newsgroup dot `.` or indexer subcategory delimiter `>`, `/`, `:`, or
/// whitespace). Preserves legacy rules like `"alt.binaries.tv"` matching `"alt.binaries.tv.hd"`
/// without rewriting distinct explicit category slugs like `"tv_4k"` onto a `"tv"` group alias.
fn matches_legacy_group_prefix_boundary(pattern: &str, lower: &str) -> bool {
    if !lower.starts_with(pattern) {
        return false;
    }
    if lower.len() == pattern.len() {
        return true;
    }
    if pattern
        .chars()
        .last()
        .is_some_and(is_category_hierarchy_delimiter)
    {
        return true;
    }
    lower[pattern.len()..]
        .chars()
        .next()
        .is_some_and(is_category_hierarchy_delimiter)
}

/// Tier 1: Ordered `groups` exact / `*`,`?` full-string wildcard match (case-insensitive).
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

/// Ordered `groups` legacy `globset::Glob` fallback for patterns containing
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

/// Tier 4 (auto-match): Per-category legacy `groups` fallback in configured `order`, combining
/// `globset::Glob` (`[`/`]`/`{`/`}`) and non-wildcard plain-prefix matching after SABnzbd's
/// Tiers 1-3 have had priority.
fn match_groups_legacy_auto_fallback<'a>(
    ordered: &[&'a CategoryConfig],
    lower: &str,
) -> Option<&'a CategoryConfig> {
    for &cat in ordered {
        for pat in &cat.groups {
            let p = pat.trim().to_lowercase();
            if p.is_empty() {
                continue;
            }
            if has_globset_syntax(&p) {
                if let Ok(g) = Glob::new(&p) {
                    if g.compile_matcher().is_match(lower) {
                        return Some(cat);
                    }
                }
            } else if !has_glob_meta(&p) && lower.starts_with(&p) {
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
/// - **Tier 1**: Ordered `groups` exact / `*`,`?` full-string wildcard match (literal brackets)
/// - **Tier 2**: Exact case-insensitive category name match (excluding default `*`)
/// - **Tier 3**: Case-insensitive category name prefix match in configured `order` (excluding `*`)
/// - **Tier 4**: Per-category legacy `groups` fallback (`globset::Glob` and non-wildcard
///   plain-prefix) in configured `order`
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

    // Tier 1: Ordered configured `groups` exact / `*`,`?` full-string wildcards (literal brackets)
    if let Some(c) = match_groups_wildcard(&ordered, &text_chars) {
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

    if let Some(alias) = match_alias(&ordered, &text_chars) {
        return Some(alias);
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

    // Tier 4: Per-category legacy `groups` fallback (`globset::Glob` + non-wildcard plain-prefix)
    match_groups_legacy_auto_fallback(&ordered, &lower)
}

fn match_alias<'a>(categories: &[&'a CategoryConfig], text: &[char]) -> Option<&'a CategoryConfig> {
    categories.iter().copied().find(|cat| {
        cat.aliases.iter().any(|pat| {
            let pattern = pat.trim().to_lowercase();
            !pattern.is_empty() && wildcard_match_chars(&pattern.chars().collect::<Vec<_>>(), text)
        })
    })
}

/// Match an explicit user/API/RSS-rule/watch/`{{cat}}` category selection:
/// 1. Exact case-insensitive category name match (excluding `*`).
/// 2. Per-category ordered `groups` scan checking exact / `*`,`?` wildcards (literal brackets) and
///    hierarchy-delimited legacy plain prefixes (e.g. `alt.binaries.tv` -> `alt.binaries.tv.hd`)
///    in each category's configured `order`, without rewriting distinct unknown slugs like `tv_4k`
///    onto a `tv` group alias or onto category names.
/// 3. Legacy `globset::Glob` fallback (`[`/`]`/`{`/`}`) in configured `order`.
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
    if let Some(alias) = match_alias(&ordered, &text_chars) {
        return Some(alias);
    }
    for &cat in &ordered {
        for pat in &cat.groups {
            let p = pat.trim().to_lowercase();
            if p.is_empty() {
                continue;
            }
            let pat_chars: Vec<char> = p.chars().collect();
            if wildcard_match_chars(&pat_chars, &text_chars) {
                return Some(cat);
            }
            if !has_glob_meta(&p) && matches_legacy_group_prefix_boundary(&p, &lower) {
                return Some(cat);
            }
        }
    }

    match_groups_globset(&ordered, &lower)
}

fn match_nzb_category<'a>(
    cfg: &'a Config,
    nzb: Option<&NzbDocument>,
) -> Option<(&'a CategoryConfig, String)> {
    let nzb = nzb?;
    nzb.meta
        .all_categories()
        .into_iter()
        .map(|name| (name, "nzb_meta_category"))
        .chain(
            nzb.meta
                .tags
                .iter()
                .map(|name| (name.as_str(), "nzb_meta_tag")),
        )
        .chain(
            nzb.files
                .iter()
                .flat_map(|file| &file.groups)
                .map(|name| (name.as_str(), "nzb_newsgroup")),
        )
        .find_map(|(name, source)| {
            match_auto_category(&cfg.categories, name).map(|cat| (cat, source.into()))
        })
}

/// Resolve category and effective defaults according to precedence rules.
///
/// Precedence:
/// 1. Explicit UI/API category:
///    - Truly omitted (`None`, `""`, or `"None"` when no literal `"none"` category exists):
///      proceeds through stages 2–8 below.
///    - Explicit `"*"`: checks `indexer_header_cats` via `match_auto_category`
///      (`"indexer_header"`), otherwise resolves directly to default category `"*"`
///      (`"api_default"`) without falling through to `{{cat}}` filename prefix or NZB metadata.
///    - Explicit `"Default"` (when no literal `"default"` category exists): resolves directly to
///      default category `"*"` (`"api_default"`), ignoring URL indexer headers, `{{cat}}`, and NZB
///      metadata.
///    - Explicit non-default category: matches via `find_explicit_category_config` (`"api"`),
///      otherwise preserves the label as `"api_unknown"`.
/// 2. Explicit RSS accept rule always wins over source selection. NZB-first/only
///    check stage 7 here. Only NZB-only skips both the feed default and stage 4.
///    When previewing without an NZB, NZB-first shows the RSS fallback.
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

    let source = inputs.rss_category_source;
    let allow_feed = source != RssCategorySource::NzbOnly;
    let legacy = source == RssCategorySource::FeedFirst;

    // 1. Explicit API / UI category
    if let Some(api_cat) = inputs.explicit_api_cat {
        let t = api_cat.trim();
        if !is_api_omitted(&cfg.categories, t) {
            if is_api_explicit_star(t) {
                for hdr_cat in inputs.indexer_header_cats {
                    if let Some(c) = match_auto_category(&cfg.categories, hdr_cat) {
                        chosen = Some((c, "indexer_header".into()));
                        break;
                    }
                }
                if chosen.is_none() {
                    fallback_cat_name = Some(("*".to_string(), "api_default".into()));
                }
            } else if is_api_explicit_default_keyword(&cfg.categories, t) {
                fallback_cat_name = Some(("*".to_string(), "api_default".into()));
            } else if let Some(c) = find_explicit_category_config(&cfg.categories, t) {
                chosen = Some((c, "api".into()));
            } else {
                fallback_cat_name = Some((t.to_string(), "api_unknown".into()));
            }
        }
    }

    // 2. Explicit rule, then selected source and optional fallback.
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
    if chosen.is_none()
        && fallback_cat_name.is_none()
        && matches!(
            source,
            RssCategorySource::NzbFirst | RssCategorySource::NzbOnly
        )
    {
        chosen = match_nzb_category(cfg, inputs.nzb);
    }
    if allow_feed && chosen.is_none() && fallback_cat_name.is_none() {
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
    if allow_feed && chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(ec) = inputs.rss_entry_cat {
            if let Some(c) = match_auto_category(&cfg.categories, ec) {
                chosen = Some((c, "rss_entry".into()));
            }
        }
    }

    // 5. HTTP URL indexer headers (`X-DNZB-Category`, `Category_ID`) — auto-match only
    if legacy && chosen.is_none() && fallback_cat_name.is_none() {
        for hdr_cat in inputs.indexer_header_cats {
            if let Some(c) = match_auto_category(&cfg.categories, hdr_cat) {
                chosen = Some((c, "indexer_header".into()));
                break;
            }
        }
    }

    // 6. `{{cat}}` filename prefix
    if legacy && chosen.is_none() && fallback_cat_name.is_none() {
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

    // 7. With RSS-first (also the non-RSS default), try metadata last.
    if legacy && chosen.is_none() && fallback_cat_name.is_none() {
        chosen = match_nzb_category(cfg, inputs.nzb);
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

    #[test]
    fn aliases_match_full_category_and_preserve_exact_names() {
        let mut cfg = make_cfg();
        cfg.categories[1].aliases = vec!["TV*".into(), "Film ?".into()];
        for name in ["Tv - HD", "FILM 1"] {
            assert_eq!(
                find_explicit_category_config(&cfg.categories, name)
                    .unwrap()
                    .name,
                "movies"
            );
            assert_eq!(
                match_auto_category(&cfg.categories, name).unwrap().name,
                "movies"
            );
        }
        assert_eq!(
            find_explicit_category_config(&cfg.categories, "tv")
                .unwrap()
                .name,
            "tv"
        );
        assert!(find_explicit_category_config(&cfg.categories, "Film 12").is_none());
    }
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

        for (hint, local) in [
            ("MOVIE: HD", "movie"),
            ("Movies > HD", "movies"),
            ("TV > UHD", "tv"),
        ] {
            assert_eq!(
                match_auto_category(&cfg.categories, hint).map(|c| c.name.as_str()),
                Some(local)
            );
        }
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
        // Literal bracket characters in `groups` match literally in Tier 1, while SAB-style
        // bracket rules (`movie > [hd]*`) must NOT hijack Tier 3 category-name prefix matching
        // (`MOVIE > HD` -> `movie`) via legacy globset character-class fallback.
        assert_eq!(
            match_auto_category(&cfg.categories, "MOVIE > [HD] Clip").map(|c| c.name.as_str()),
            Some("anime")
        );
        assert_eq!(
            match_auto_category(&cfg.categories, "MOVIE > HD").map(|c| c.name.as_str()),
            Some("movie")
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
        // Plain group token without `*` does exact match in Tier 1 and falls back to plain-prefix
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

        // Legacy `groups` non-wildcard plain-prefix and `globset::Glob` character-class /
        // brace-expansion fallbacks (Tier 4).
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
        // Auto lookup: legacy globset character class and brace expansion match in Tier 4.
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

        // 3. Explicit `cat=*` on URL fetch: matched URL header resolves to that category
        //    (`indexer_header`), whereas unmapped URL header stays `"*"` (`api_default`)
        //    without falling through to `{{cat}}` or NZB `<meta>`.
        //    Explicit `cat=Default` on URL fetch ALWAYS stays `"*"` (`api_default`) and is NOT
        //    overridden by URL indexer headers (SABnzbd RC3 parity).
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
        let r_star_second_hdr = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some("*"),
                filename: Some("{{tv}}clip.nzb"),
                indexer_header_cats: &mapped_hdr,
                nzb: Some(&nzb),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_star_second_hdr.category, "movies");
        assert_eq!(r_star_second_hdr.matched_source, "indexer_header");

        let r_default_ignores_hdr = resolve_category(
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
        assert_eq!(r_default_ignores_hdr.category, "*");
        assert_eq!(r_default_ignores_hdr.matched_source, "api_default");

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

        // Regression: per-category `order` is preserved for overlapping explicit legacy prefix vs
        // later wildcard rule (`alt.binaries.tv` at lower order beats `alt.binaries.tv.*` at higher
        // order when explicit `cat=alt.binaries.tv.hd`).
        let mut order_cfg = Config::with_base_dir("/tmp/nzbrush-order-test");
        order_cfg.categories = vec![
            CategoryConfig::default(),
            CategoryConfig {
                name: "tv_plain".into(),
                order: 0,
                dir: "tv_plain".into(),
                groups: vec!["alt.binaries.tv".into()],
                ..Default::default()
            },
            CategoryConfig {
                name: "tv_wild".into(),
                order: 1,
                dir: "tv_wild".into(),
                groups: vec!["alt.binaries.tv.*".into()],
                ..Default::default()
            },
        ];
        let r_order = resolve_category(
            &order_cfg,
            &CategoryInputs {
                explicit_api_cat: Some("alt.binaries.tv.hd"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_order.category, "tv_plain");
        assert_eq!(r_order.matched_source, "api");

        // Regression: explicit unknown category slugs (e.g. `cat=tv_4k`) must NOT be rewritten to
        // a category whose `groups` has plain alias `"tv"`, while exact alias `"tv"` and
        // hierarchy-delimited `"TV > HD"` still match `series`.
        let mut slug_cfg = Config::with_base_dir("/tmp/nzbrush-slug-test");
        slug_cfg.categories = vec![
            CategoryConfig::default(),
            CategoryConfig {
                name: "series".into(),
                order: 0,
                dir: "series".into(),
                groups: vec!["tv".into()],
                ..Default::default()
            },
        ];
        let r_unknown_slug = resolve_category(
            &slug_cfg,
            &CategoryInputs {
                explicit_api_cat: Some("tv_4k"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_unknown_slug.category, "tv_4k");
        assert_eq!(r_unknown_slug.matched_source, "api_unknown");

        let r_exact_alias = resolve_category(
            &slug_cfg,
            &CategoryInputs {
                explicit_api_cat: Some("tv"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_exact_alias.category, "series");
        assert_eq!(r_exact_alias.matched_source, "api");

        let r_delim_alias = resolve_category(
            &slug_cfg,
            &CategoryInputs {
                explicit_api_cat: Some("TV > HD"),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        assert_eq!(r_delim_alias.category, "series");
        assert_eq!(r_delim_alias.matched_source, "api");
    }
}
