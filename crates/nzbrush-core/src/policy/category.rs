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
    pub watch_subdir_cat: Option<&'a str>,
    pub filename: Option<&'a str>,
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

/// Match a category by exact name or ordered `groups` prefix/wildcard rules.
fn find_category_config<'a>(
    categories: &'a [CategoryConfig],
    candidate: &str,
) -> Option<&'a CategoryConfig> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    // First check exact case-insensitive category name match
    if let Some(c) = categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(trimmed))
    {
        return Some(c);
    }
    // Then check ordered category group/tag rules (prefix or glob wildcard)
    let mut ordered: Vec<&CategoryConfig> = categories.iter().collect();
    ordered.sort_by_key(|c| c.order);

    let lower = trimmed.to_ascii_lowercase();
    for cat in ordered {
        for pat in &cat.groups {
            let p = pat.trim().to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if p.contains('*') || p.contains('?') {
                if let Ok(g) = Glob::new(&p) {
                    if g.compile_matcher().is_match(&lower) {
                        return Some(cat);
                    }
                }
            } else if lower == p || lower.starts_with(&p) {
                return Some(cat);
            }
        }
    }
    None
}

/// Resolve category and effective defaults according to precedence rules.
///
/// Precedence:
/// 1. Explicit UI/API category (API beats NZB)
/// 2. RSS accept rule category -> RSS feed default category (RSS rule > feed default > NZB)
/// 3. Watch-dir subdirectory -> `{{category}}` filename prefix (subdir > filename prefix > NZB group)
/// 4. NZB `<meta type="category">`, `<meta type="tag">`, `<group>` via ordered rules
/// 5. Default category `*`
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
        if !t.is_empty() && t != "*" {
            if let Some(c) = find_category_config(&cfg.categories, t) {
                chosen = Some((c, "api".into()));
            } else {
                fallback_cat_name = Some((t.to_string(), "api_unknown".into()));
            }
        }
    }

    // 2. RSS rule -> RSS feed default
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(rc) = inputs.rss_rule_cat {
            if let Some(c) = find_category_config(&cfg.categories, rc) {
                chosen = Some((c, "rss_rule".into()));
            } else if !rc.trim().is_empty() && rc.trim() != "*" {
                fallback_cat_name = Some((rc.trim().to_string(), "rss_rule".into()));
            }
        }
    }
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(fc) = inputs.rss_feed_cat {
            if let Some(c) = find_category_config(&cfg.categories, fc) {
                chosen = Some((c, "rss_feed".into()));
            } else if !fc.trim().is_empty() && fc.trim() != "*" {
                fallback_cat_name = Some((fc.trim().to_string(), "rss_feed".into()));
            }
        }
    }

    // 3. Watch-dir subdir -> `{{cat}}` filename prefix
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(wc) = inputs.watch_subdir_cat {
            if let Some(c) = find_category_config(&cfg.categories, wc) {
                chosen = Some((c, "watch_subdir".into()));
            } else if !wc.trim().is_empty() && wc.trim() != "*" {
                fallback_cat_name = Some((wc.trim().to_string(), "watch_subdir".into()));
            }
        }
    }
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(fname) = inputs.filename {
            if let Some((pref_cat, _)) = extract_filename_category_prefix(fname) {
                if let Some(c) = find_category_config(&cfg.categories, &pref_cat) {
                    chosen = Some((c, "filename_prefix".into()));
                } else {
                    fallback_cat_name = Some((pref_cat, "filename_prefix".into()));
                }
            }
        }
    }

    // 4. NZB metadata category / tags / newsgroups
    if chosen.is_none() && fallback_cat_name.is_none() {
        if let Some(nzb) = inputs.nzb {
            if let Some(ref meta_cat) = nzb.meta.category {
                if let Some(c) = find_category_config(&cfg.categories, meta_cat) {
                    chosen = Some((c, "nzb_meta_category".into()));
                }
            }
            if chosen.is_none() {
                for tag in &nzb.meta.tags {
                    if let Some(c) = find_category_config(&cfg.categories, tag) {
                        chosen = Some((c, "nzb_meta_tag".into()));
                        break;
                    }
                }
            }
            if chosen.is_none() {
                'outer: for f in &nzb.files {
                    for g in &f.groups {
                        if let Some(c) = find_category_config(&cfg.categories, g) {
                            chosen = Some((c, "nzb_newsgroup".into()));
                            break 'outer;
                        }
                    }
                }
            }
        }
    }

    // 5. Fallback to default `*` category config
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
