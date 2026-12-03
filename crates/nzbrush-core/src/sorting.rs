use crate::config::{Config, SortType, SortingRule, UnwantedExtAction};
use crate::error::{NzbError, Result};
use globset::Glob;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Result of filename/directory sorting & deobfuscation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SortPlan {
    pub relative_output_path: PathBuf,
    pub matched_rule: Option<String>,
    pub deobfuscated: bool,
    pub recovered_extension: Option<String>,
}

/// Check if a filename looks obfuscated (random hex/alphanumeric gibberish without spaces/dots).
pub fn is_obfuscated_filename(stem: &str) -> bool {
    if stem.len() < 12 {
        return false;
    }
    let is_hex = stem.len() >= 16 && stem.chars().all(|c| c.is_ascii_hexdigit());
    let has_no_sep = !stem.contains(' ') && !stem.contains('.') && !stem.contains('-') && !stem.contains('_');
    let digits = stem.chars().filter(|c| c.is_ascii_digit()).count();
    let letters = stem.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let mixed_random = has_no_sep && stem.len() >= 16 && digits >= 3 && letters >= 3;
    is_hex || mixed_random
}

/// Detect file extension from magic bytes when missing or obfuscated.
pub fn detect_extension_by_magic(path: &Path) -> Option<&'static str> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 16];
    let n = f.read(&mut buf).ok()?;
    if n >= 4 && &buf[..4] == &[0x1A, 0x45, 0xDF, 0xA3] {
        return Some("mkv");
    }
    if n >= 8 && &buf[4..8] == b"ftyp" {
        return Some("mp4");
    }
    if n >= 12 && &buf[..4] == b"RIFF" && &buf[8..12] == b"AVI " {
        return Some("avi");
    }
    if n >= 8 && &buf[..8] == &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("png");
    }
    if n >= 3 && &buf[..3] == &[0xFF, 0xD8, 0xFF] {
        return Some("jpg");
    }
    if n >= 4 && &buf[..4] == b"%PDF" {
        return Some("pdf");
    }
    if n >= 4 && &buf[..4] == b"fLaC" {
        return Some("flac");
    }
    if n >= 3 && &buf[..3] == b"ID3" {
        return Some("mp3");
    }
    None
}

/// Apply naming normalization flags (`replace_spaces`, `replace_dots`, `replace_illegal`).
pub fn normalize_name(name: &str, cfg: &Config) -> String {
    let mut s = name.to_string();
    if cfg.replace_illegal {
        s = s
            .chars()
            .map(|c| match c {
                ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
                _ => c,
            })
            .collect();
    }
    if cfg.replace_dots {
        // Keep last extension dot intact
        if let Some(pos) = s.rfind('.') {
            let (stem, ext) = s.split_at(pos);
            s = format!("{}{}", stem.replace('.', " "), ext);
        } else {
            s = s.replace('.', " ");
        }
    }
    if cfg.replace_spaces {
        s = s.replace(' ', "_");
    }
    s
}

/// Parsed media title metadata for sorting templates.
#[derive(Debug, Clone)]
pub enum ParsedMedia {
    Tv {
        show: String,
        season: u32,
        episode: Option<u32>, // None for season pack
        ep_title: String,
    },
    Date {
        show: String,
        year: String,
        month: String,
        day: String,
    },
    Movie {
        title: String,
        year: String,
    },
}

pub fn parse_media_name(input: &str) -> Option<ParsedMedia> {
    static TV_EP_RE: OnceLock<Regex> = OnceLock::new();
    static TV_PACK_RE: OnceLock<Regex> = OnceLock::new();
    static DATE_RE: OnceLock<Regex> = OnceLock::new();
    static MOVIE_RE: OnceLock<Regex> = OnceLock::new();

    let tv_ep = TV_EP_RE.get_or_init(|| {
        Regex::new(r"(?i)^(.+?)[\.\s_-]+S(\d{1,2})E(\d{1,3})(?:[\.\s_-]+(.*?))?(?:\.(mkv|mp4|avi|bin))?$")
            .unwrap()
    });
    if let Some(c) = tv_ep.captures(input) {
        let show = clean_title(&c[1]);
        let season = c[2].parse().unwrap_or(1);
        let episode = c[3].parse().ok();
        let ep_title = c.get(4).map(|m| clean_title(m.as_str())).unwrap_or_default();
        return Some(ParsedMedia::Tv {
            show,
            season,
            episode,
            ep_title,
        });
    }

    let tv_pack = TV_PACK_RE.get_or_init(|| {
        Regex::new(r"(?i)^(.+?)[\.\s_-]+(?:S(\d{1,2})|Season[\.\s_-]+(\d{1,2}))(?:[\.\s_-]|$)").unwrap()
    });
    if let Some(c) = tv_pack.captures(input) {
        let show = clean_title(&c[1]);
        let season: u32 = c
            .get(2)
            .or_else(|| c.get(3))
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(1);
        return Some(ParsedMedia::Tv {
            show,
            season,
            episode: None,
            ep_title: String::new(),
        });
    }

    let date_re = DATE_RE.get_or_init(|| {
        Regex::new(r"(?i)^(.+?)[\.\s_-]+(20\d{2}|19\d{2})[\.\s_-](\d{2})[\.\s_-](\d{2})").unwrap()
    });
    if let Some(c) = date_re.captures(input) {
        return Some(ParsedMedia::Date {
            show: clean_title(&c[1]),
            year: c[2].to_string(),
            month: c[3].to_string(),
            day: c[4].to_string(),
        });
    }

    let movie_re = MOVIE_RE.get_or_init(|| {
        Regex::new(r"(?i)^(.+?)[\.\s_-]+\(?(19\d{2}|20\d{2})\)?(?:[\.\s_-]|$)").unwrap()
    });
    if let Some(c) = movie_re.captures(input) {
        return Some(ParsedMedia::Movie {
            title: clean_title(&c[1]),
            year: c[2].to_string(),
        });
    }

    None
}

fn clean_title(raw: &str) -> String {
    raw.replace(['.', '_'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Compute sorted/deobfuscated relative output path for a file inside a completed job.
/// Ordering: deobfuscate + magic extension recovery first if needed, then apply matching sorting rule!
pub fn plan_file_sort(
    job_name: &str,
    category: &str,
    file_path: &Path,
    file_size: u64,
    cfg: &Config,
) -> SortPlan {
    let orig_name = file_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());

    let mut stem = file_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| orig_name.clone());
    let mut ext = file_path
        .extension()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut recovered_extension = None;
    if ext.is_empty() {
        if let Some(magic_ext) = detect_extension_by_magic(file_path) {
            ext = magic_ext.to_string();
            recovered_extension = Some(ext.clone());
        }
    }

    let mut deobfuscated = false;
    if cfg.deobfuscate_final_filenames && is_obfuscated_filename(&stem) {
        stem = job_name.to_string();
        deobfuscated = true;
    }

    let effective_filename = if ext.is_empty() {
        stem.clone()
    } else {
        format!("{stem}.{ext}")
    };

    // Prefer parsing individual episode filename first (for season packs), falling back to job name
    let parsed_from_file = parse_media_name(&effective_filename);
    let parsed_from_job = parse_media_name(job_name);
    let parsed = match (parsed_from_file, parsed_from_job) {
        (p @ Some(ParsedMedia::Tv { episode: Some(_), .. }), _) => p,
        (Some(p), None) => Some(p),
        (None, Some(p)) => Some(p),
        (Some(p), Some(_)) => Some(p),
        (None, None) => None,
    };

    for rule in &cfg.sorting {
        if !rule.enabled || file_size < rule.min_size_bytes {
            continue;
        }
        if !rule.categories.is_empty()
            && !rule
                .categories
                .iter()
                .any(|c| c == "*" || c.eq_ignore_ascii_case(category))
        {
            continue;
        }
        if let Some(rendered) = render_sort_rule(rule, parsed.as_ref(), job_name, &stem, &ext) {
            let norm_path: PathBuf = rendered
                .split('/')
                .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
                .map(|seg| normalize_name(seg, cfg))
                .collect();
            return SortPlan {
                relative_output_path: norm_path,
                matched_rule: Some(rule.name.clone()),
                deobfuscated,
                recovered_extension,
            };
        }
    }

    let final_name = normalize_name(&effective_filename, cfg);
    SortPlan {
        relative_output_path: PathBuf::from(final_name),
        matched_rule: None,
        deobfuscated,
        recovered_extension,
    }
}

fn render_sort_rule(
    rule: &SortingRule,
    parsed: Option<&ParsedMedia>,
    job_name: &str,
    stem: &str,
    ext: &str,
) -> Option<String> {
    let ext_dot = if ext.is_empty() {
        String::new()
    } else {
        format!(".{ext}")
    };
    match (rule.sort_type, parsed) {
        (
            SortType::Tv,
            Some(ParsedMedia::Tv {
                show,
                season,
                episode,
                ep_title,
            }),
        ) => {
            let ep_num = episode.unwrap_or(0);
            let out = rule
                .template
                .replace("%ext", &ext_dot)
                .replace("%sn", show)
                .replace("%en", ep_title)
                .replace("%fn", stem)
                .replace("%dn", job_name)
                .replace("%0s", &format!("{season:02}"))
                .replace("%0e", &format!("{ep_num:02}"))
                .replace("%s", &season.to_string())
                .replace("%e", &ep_num.to_string());
            Some(out)
        }
        (
            SortType::Date,
            Some(ParsedMedia::Date {
                show,
                year,
                month,
                day,
            }),
        ) => {
            let out = rule
                .template
                .replace("%sn", show)
                .replace("%t", show)
                .replace("%y", year)
                .replace("%0m", month)
                .replace("%0d", day)
                .replace("%ext", &ext_dot)
                .replace("%fn", stem)
                .replace("%dn", job_name);
            Some(out)
        }
        (SortType::Movie, Some(ParsedMedia::Movie { title, year })) => {
            let out = rule
                .template
                .replace("%title", title)
                .replace("%y", year)
                .replace("%ext", &ext_dot)
                .replace("%fn", stem)
                .replace("%dn", job_name);
            Some(out)
        }
        (SortType::Generic, _) => {
            let out = rule
                .template
                .replace("%fn", stem)
                .replace("%dn", job_name)
                .replace("%ext", &ext_dot);
            Some(out)
        }
        _ => None,
    }
}

/// Security boundary check: verify `target` lies strictly inside one of `allowed_roots`.
/// Resolves existing ancestors canonically to prevent symlink and `..` escapes.
pub fn assert_within_allowed_roots(target: &Path, allowed_roots: &[PathBuf]) -> Result<()> {
    if allowed_roots.is_empty() {
        return Ok(());
    }
    let resolved_target = canonicalize_best_effort(target)?;
    for root in allowed_roots {
        let resolved_root = canonicalize_best_effort(root)?;
        if resolved_target.starts_with(&resolved_root) {
            return Ok(());
        }
    }
    Err(NzbError::SecurityBoundary(format!(
        "Path '{}' escapes configured allowed root directories",
        target.display()
    )))
}

fn canonicalize_best_effort(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return Ok(std::fs::canonicalize(path)?);
    }
    // Walk up until an existing ancestor is found, then append normalized remainder
    let mut missing_parts = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            missing_parts.push(name.to_os_string());
        } else {
            break;
        }
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    let mut base = if cur.exists() {
        std::fs::canonicalize(cur)?
    } else {
        cur.to_path_buf()
    };
    for part in missing_parts.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupReport {
    pub removed_files: Vec<PathBuf>,
    pub retained_files: Vec<PathBuf>,
    pub unwanted_matches: Vec<PathBuf>,
    pub errors: Vec<String>,
}

/// Apply cleanup list, sample removal, and unwanted-extension checks on output directory.
pub fn run_cleanup_and_checks(root_dir: &Path, cfg: &Config) -> Result<CleanupReport> {
    let allowed = cfg.effective_root_dirs();
    assert_within_allowed_roots(root_dir, &allowed)?;

    let mut report = CleanupReport::default();
    let files = collect_files_recursive(root_dir)?;

    let mut non_sample_count = 0usize;
    for f in &files {
        if !is_sample_file(f) {
            non_sample_count += 1;
        }
    }

    for file in files {
        // Refuse to follow symlinks escaping allowed root
        if file.is_symlink() {
            if assert_within_allowed_roots(&file, &allowed).is_err() {
                report.errors.push(format!(
                    "Skipped symlink escaping root boundary: {}",
                    file.display()
                ));
                continue;
            }
        }

        let rel = file
            .strip_prefix(root_dir)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        let fname = file
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ext = file
            .extension()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        // Check unwanted extensions (applies to final completed files too)
        if cfg.unwanted_extensions_mode != UnwantedExtAction::Off
            && !ext.is_empty()
            && cfg
                .unwanted_extensions
                .iter()
                .any(|u| u.trim_start_matches('.').eq_ignore_ascii_case(&ext))
        {
            report.unwanted_matches.push(file.clone());
        }

        // Check sample ignore
        let remove_sample = is_sample_file(&file)
            && (cfg.ignore_samples == 2 || (cfg.ignore_samples == 1 && non_sample_count > 0));

        // Check cleanup_list (extensions, filenames, wildcards, relative paths)
        let matches_cleanup = matches_cleanup_patterns(&rel, &fname, &ext, &cfg.cleanup_list);

        if remove_sample || matches_cleanup {
            assert_within_allowed_roots(&file, &allowed)?;
            match std::fs::remove_file(&file) {
                Ok(()) => report.removed_files.push(file),
                Err(e) => report
                    .errors
                    .push(format!("Failed removing '{}': {e}", file.display())),
            }
        } else {
            report.retained_files.push(file);
        }
    }

    Ok(report)
}

fn is_sample_file(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let in_sample_dir = path.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("sample")
    });
    in_sample_dir || lower.contains("sample.") || lower.ends_with("-sample.mkv") || lower.ends_with(".sample")
}

fn matches_cleanup_patterns(rel_path: &str, filename: &str, ext: &str, patterns: &[String]) -> bool {
    let rel_l = rel_path.to_ascii_lowercase();
    let fname_l = filename.to_ascii_lowercase();
    let ext_l = ext.to_ascii_lowercase();

    for raw in patterns {
        let p = raw.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        // Relative path match
        if p.contains('/') {
            if let Ok(g) = Glob::new(&p) {
                if g.compile_matcher().is_match(&rel_l) {
                    return true;
                }
            }
            if rel_l == p {
                return true;
            }
            continue;
        }
        // Glob wildcard match on filename
        if p.contains('*') || p.contains('?') {
            if let Ok(g) = Glob::new(&p) {
                if g.compile_matcher().is_match(&fname_l) {
                    return true;
                }
            }
            continue;
        }
        // Exact filename match or extension match (with or without leading dot)
        let p_no_dot = p.trim_start_matches('.');
        if fname_l == p || (!ext_l.is_empty() && ext_l == p_no_dot && !p.contains('.'))
            || (!ext_l.is_empty() && p.starts_with('.') && ext_l == p_no_dot)
        {
            return true;
        }
    }
    false
}

pub fn collect_files_recursive(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() && !p.is_symlink() {
            out.extend(collect_files_recursive(&p)?);
        } else {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}
