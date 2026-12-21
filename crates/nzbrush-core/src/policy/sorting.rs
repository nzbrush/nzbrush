use crate::config::Config;
#[cfg(test)]
use crate::config::{SortType, SortingRule};
use crate::error::{NzbError, Result};
use globset::Glob;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

mod episodes;
mod metadata;
mod template;

/// Result of filename/directory sorting & deobfuscation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SortPlan {
    pub relative_output_path: PathBuf,
    pub matched_rule: Option<String>,
    pub deobfuscated: bool,
    pub recovered_extension: Option<String>,
}

/// Minimum payload size (64 KiB) for single-file generic/meaningless filename deobfuscation.
const SINGLE_FILE_DEOBF_MIN_BYTES: u64 = 64 * 1024;
/// Minimum payload size (5 MiB) for renaming a single dominant obfuscated/meaningless payload
/// in a multi-file job.
const MULTI_FILE_DEOBF_MIN_BYTES: u64 = 5 * 1024 * 1024;

/// Check if a filename looks obfuscated (random hex/alphanumeric gibberish without spaces/dots).
pub fn is_obfuscated_filename(stem: &str) -> bool {
    if stem.len() < 12 {
        return false;
    }
    let is_hex = stem.len() >= 16 && stem.chars().all(|c| c.is_ascii_hexdigit());
    let has_no_sep =
        !stem.contains(' ') && !stem.contains('.') && !stem.contains('-') && !stem.contains('_');
    let digits = stem.chars().filter(|c| c.is_ascii_digit()).count();
    let letters = stem.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let mixed_random = has_no_sep && stem.len() >= 16 && digits >= 3 && letters >= 3;
    is_hex || mixed_random
}

fn ignore_deobfuscation(ext: &str, cfg: &Config) -> bool {
    !ext.is_empty()
        && cfg.ext_rename_ignore.iter().any(|item| {
            item.trim()
                .trim_start_matches('.')
                .eq_ignore_ascii_case(ext)
        })
}

fn is_archive_or_aux_extension(ext: &str) -> bool {
    let lower = ext.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "par2"
            | "nzb"
            | "nfo"
            | "sfv"
            | "srr"
            | "txt"
            | "rar"
            | "zip"
            | "7z"
            | "gz"
            | "bz2"
            | "srt"
            | "sub"
            | "idx"
            | "ass"
            | "ssa"
            | "vtt"
    ) {
        return true;
    }
    // Legacy split RAR extensions `.r00`..`.r99`
    let b = lower.as_bytes();
    b.len() == 3 && b[0] == b'r' && b[1].is_ascii_digit() && b[2].is_ascii_digit()
}

/// Rolled-over legacy RAR volume extensions `.s00`..`.z99`.
fn is_rolled_over_rar_extension(ext: &str) -> bool {
    let b = ext.as_bytes();
    b.len() == 3
        && (b's'..=b'z').contains(&b[0].to_ascii_lowercase())
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
}

fn file_starts_with_pk_zip_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 4];
    let Ok(n) = f.read(&mut hdr) else {
        return false;
    };
    n >= 4 && (&hdr == b"PK\x07\x08" || &hdr == b"PK\x03\x04" || &hdr == b"PK\x05\x06")
}

fn is_pkware_z_split_volume(path: &Path) -> bool {
    let Some((stem, _, dedup_opt)) = crate::archive::parse_z_split_volume_path(path) else {
        return false;
    };
    if dedup_opt.is_some() || !path.exists() || file_starts_with_pk_zip_magic(path) {
        return true;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if parent.join(format!("{stem}.zip")).is_file() {
        return true;
    }
    let z01 = parent.join(format!("{stem}.z01"));
    if z01 != path && z01.is_file() && file_starts_with_pk_zip_magic(&z01) {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    let want_zip = format!("{}.zip", stem.to_ascii_lowercase());
    let want_z01 = format!("{}.z01", stem.to_ascii_lowercase());
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower == want_zip && p.is_file() {
            return true;
        }
        if lower == want_z01 && p != path && p.is_file() && file_starts_with_pk_zip_magic(&p) {
            return true;
        }
        if let Some((base, _)) = crate::archive::strip_dedup_numeric_suffix(&lower) {
            if base == want_zip && p.is_file() {
                return true;
            }
        }
    }
    false
}

/// Archive or auxiliary file by extension. Rolled-over RAR extensions share their shape with
/// real formats (`.w64` audio, `.z80` snapshots, `.s19` S-records), so those count only when
/// the file carries a RAR signature (or belongs to a PKWARE `.z01`..`.zip` split archive).
fn is_archive_or_aux_file(path: &Path, ext: &str) -> bool {
    if crate::archive::parse_zip_volume_path(path).is_some()
        || crate::archive::parse_7z_volume_path(path).is_some()
        || is_pkware_z_split_volume(path)
    {
        return true;
    }
    if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
        if crate::archive::strip_split_volume_dedup_suffix(fname).is_some() {
            return true;
        }
        if let Some((stripped, _)) = crate::archive::strip_dedup_numeric_suffix(fname) {
            if let Some((_, stripped_ext)) = stripped.rsplit_once('.') {
                if is_archive_or_aux_extension(stripped_ext) {
                    return true;
                }
            }
        }
    }
    !ext.is_empty()
        && (is_archive_or_aux_extension(ext)
            || (is_rolled_over_rar_extension(ext)
                && matches!(
                    crate::archive::detect_archive_format(path),
                    Some(crate::archive::ArchiveFormat::Rar4 | crate::archive::ArchiveFormat::Rar5)
                )))
}

fn is_disc_structure_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "BDMV" | "VIDEO_TS" | "AUDIO_TS" | "CERTIFICATE" | "HVDVD_TS"
    )
}

/// Returns `true` if `root_dir` contains a DVD/Blu-ray disc directory structure
/// (`BDMV`, `VIDEO_TS`, `AUDIO_TS`, `CERTIFICATE`, or `HVDVD_TS`).
pub fn contains_disc_structure(root_dir: &Path) -> bool {
    if !root_dir.is_dir() {
        return false;
    }
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name.starts_with("__") {
                continue;
            }
            if is_disc_structure_dir_name(&name) {
                return true;
            }
            stack.push(p);
        }
    }
    false
}

/// Returns `true` if `path` is a non-auxiliary payload file (used to determine whether a job
/// has a single top-level payload eligible for sole-file deobfuscation).
pub fn is_payload_file(path: &Path) -> bool {
    !is_auxiliary_file(path)
}

/// If all candidate `(root_dir, file_path)` pairs lie beneath a single shared top-level wrapper
/// directory (with no loose files directly in `root_dir`), advance each candidate's `root_dir`
/// into that outer wrapper directory by at most one level so a redundant single-folder wrapper
/// (e.g. `Release.Name/ep.bin`, `Film/VIDEO_TS/...`, `Disc1/inner.bin`) is stripped at publish
/// time while preserving inner directory hierarchy (e.g. `Wrap/Movie.2024/BDMV/...` ->
/// `Movie.2024/BDMV/...`).
///
/// Does not unwrap protected disc-structure roots (`BDMV`, `VIDEO_TS`, `AUDIO_TS`,
/// `CERTIFICATE`, `HVDVD_TS`), auxiliary folders (`Sample`, `Subs`, `Extras`, ...), or
/// sanitized traversal directories (`%2E%2E`).
pub fn unwrap_single_wrapper_dir(candidates: &mut [(PathBuf, PathBuf)]) {
    if candidates.is_empty() {
        return;
    }
    let mut shared_dir: Option<std::ffi::OsString> = None;

    for (root, path) in candidates.iter() {
        let Ok(rel) = path.strip_prefix(root) else {
            return;
        };
        let mut comps = rel.components();
        let first = match comps.next() {
            Some(std::path::Component::Normal(s)) => s,
            _ => return,
        };
        if comps.next().is_none() {
            return;
        }
        let first_str = first.to_string_lossy();
        if is_disc_structure_dir_name(&first_str)
            || is_auxiliary_dir_name(&first_str)
            || first_str == "%2E%2E"
        {
            return;
        }
        match &shared_dir {
            None => shared_dir = Some(first.to_os_string()),
            Some(prev) if prev == first => {}
            Some(_) => return,
        }
    }

    if let Some(wrapper) = shared_dir {
        for (root, _) in candidates.iter_mut() {
            *root = root.join(&wrapper);
        }
    }
}

fn is_auxiliary_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "sample" | "samples" | "subs" | "subtitles" | "proof" | "extras" | "featurettes"
    )
}

fn is_in_auxiliary_dir(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    parent.components().any(|c| match c {
        std::path::Component::Normal(s) => is_auxiliary_dir_name(&s.to_string_lossy()),
        _ => false,
    })
}

fn is_auxiliary_stem(stem: &str) -> bool {
    let lower = stem.to_ascii_lowercase();
    if lower.starts_with("sample")
        || lower.ends_with("sample")
        || lower.starts_with("proof")
        || lower.ends_with("proof")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| matches!(tok, "sample" | "samples" | "proof" | "proofs"))
}

fn is_auxiliary_file(path: &Path) -> bool {
    if is_in_auxiliary_dir(path) {
        return true;
    }
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if fname.starts_with('.') || fname.starts_with("__") {
        return true;
    }
    let lower = fname.to_ascii_lowercase();
    if lower.ends_with(".nzb.gz") {
        return true;
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    if is_archive_or_aux_file(path, &ext) {
        return true;
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    is_auxiliary_stem(&stem)
}

/// Returns true if `stem` is a generic single-token filename without word separators
/// that does not already match the job name (or a word within it).
pub fn is_meaningless_single_word(stem: &str, job_name: &str) -> bool {
    let trimmed_job = job_name.trim();
    if stem.is_empty() || trimmed_job.is_empty() {
        return false;
    }
    if stem.eq_ignore_ascii_case(trimmed_job) {
        return false;
    }
    if is_obfuscated_filename(trimmed_job) {
        return false;
    }
    // Structured multi-word or disambiguated names (spaces, dots, hyphens, underscores, brackets)
    // are meaningful and must not be overwritten as generic single-word stems.
    if stem.contains([' ', '.', '-', '_', '(', ')', '[', ']']) {
        return false;
    }
    if parse_standard_name(stem).is_some() {
        return false;
    }
    // Preserve if the stem already appears as a whole word in the job name (e.g. `bench` in `bench-job`).
    if trimmed_job
        .split([' ', '.', '-', '_'])
        .any(|tok| !tok.is_empty() && tok.eq_ignore_ascii_case(stem))
    {
        return false;
    }
    true
}

fn count_payload_files_recursive(dir: &Path, payload_count: &mut usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *payload_count > 1 {
            return;
        }
        let p = entry.path();
        if p.is_symlink() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') || fname.starts_with("__") {
            continue;
        }
        if p.is_dir() {
            if is_auxiliary_dir_name(&fname) {
                continue;
            }
            count_payload_files_recursive(&p, payload_count);
        } else if p.is_file() && !is_auxiliary_file(&p) {
            *payload_count += 1;
        }
    }
}

/// Returns true if `file_path` is strictly the sole non-auxiliary payload file across
/// its output directory tree (including non-auxiliary subdirectories).
fn is_sole_payload_file(file_path: &Path) -> bool {
    if is_auxiliary_file(file_path) {
        return false;
    }
    let Some(parent) = file_path.parent() else {
        return true;
    };
    if parent.as_os_str().is_empty() || !parent.is_dir() {
        return true;
    }
    let mut payload_count = 0usize;
    count_payload_files_recursive(parent, &mut payload_count);
    if file_path.is_file() {
        payload_count == 1
    } else {
        payload_count == 0
    }
}

fn should_deobfuscate_single_file(
    job_name: &str,
    stem: &str,
    ext: &str,
    file_path: &Path,
    file_size: u64,
) -> bool {
    if file_size < SINGLE_FILE_DEOBF_MIN_BYTES {
        return false;
    }
    if is_in_auxiliary_dir(file_path) || is_auxiliary_stem(stem) {
        return false;
    }
    if is_archive_or_aux_file(file_path, ext) {
        return false;
    }
    is_meaningless_single_word(stem, job_name) && is_sole_payload_file(file_path)
}

/// Select the single file in `candidates` (if any) that should be renamed to `<job_name>.<ext>`
/// during final deobfuscation.
///
/// Rules:
/// - Auxiliary files (`.nfo`, `.srt`, files inside `Sample/`/`Extras/`/`Subs/`, sample/proof
///   stems) and disc-structure releases (`skip_deobfuscate == true`) are never renamed.
/// - **Single-payload jobs** (`total_payload_files == 1`): the sole payload file is eligible
///   whether it sits at the job root or inside a non-auxiliary subdirectory (e.g. `Inner/ep.bin`,
///   `Some.Folder/ep.bin` alongside a top-level `.nfo`), provided its stem is obfuscated or a
///   meaningless single word of at least `SINGLE_FILE_DEOBF_MIN_BYTES`.
/// - **Multi-payload jobs** (`total_payload_files > 1`): at most ONE file may be renamed, and
///   ONLY when there is strictly ONE obfuscated/meaningless payload file in the entire job,
///   that file is a largest payload (`size == max_payload_size`), carries at least half of all
///   payload bytes (`size * 2 >= total_payload_bytes`), and is at least
///   `MULTI_FILE_DEOBF_MIN_BYTES` (5 MiB). Multi-obfuscated releases (e.g. two hex episode files
///   across `Season 1`/`Season 2`, or multiple generic files) keep their original filenames.
pub fn select_deobfuscation_target(
    job_name: &str,
    candidates: &[(PathBuf, PathBuf)],
    skip_deobfuscate: bool,
    cfg: &Config,
) -> Option<PathBuf> {
    let candidate_stem = job_name.trim();
    if !cfg.deobfuscate_final_filenames || skip_deobfuscate || candidate_stem.is_empty() {
        return None;
    }

    let mut payload_count = 0usize;
    let mut total_payload_bytes = 0u64;
    let mut max_payload_size = 0u64;
    let mut eligible: Vec<(PathBuf, u64, bool)> = Vec::new();

    for (_, path) in candidates {
        if !path.is_file() || is_auxiliary_file(path) {
            continue;
        }
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        payload_count += 1;
        total_payload_bytes = total_payload_bytes.saturating_add(size);
        if size > max_payload_size {
            max_payload_size = size;
        }

        let orig_name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or(orig_name);
        let ext = path
            .extension()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        if ignore_deobfuscation(&ext, cfg) || is_archive_or_aux_file(path, &ext) {
            continue;
        }
        let is_obf = is_obfuscated_filename(&stem);
        let is_generic =
            size >= SINGLE_FILE_DEOBF_MIN_BYTES && is_meaningless_single_word(&stem, job_name);
        if is_obf || is_generic {
            eligible.push((path.clone(), size, is_obf));
        }
    }

    if payload_count == 0 || eligible.len() != 1 {
        return None;
    }

    let (target_path, target_size, _) = eligible.pop().unwrap();
    if payload_count == 1 {
        return Some(target_path);
    }

    if target_size == max_payload_size
        && target_size >= MULTI_FILE_DEOBF_MIN_BYTES
        && target_size.saturating_mul(2) >= total_payload_bytes
    {
        Some(target_path)
    } else {
        None
    }
}

/// Detect file extension from magic bytes when missing or obfuscated.
pub fn detect_extension_by_magic(path: &Path) -> Option<&'static str> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 16];
    let n = f.read(&mut buf).ok()?;
    if n >= 4 && buf[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return Some("mkv");
    }
    if n >= 8 && &buf[4..8] == b"ftyp" {
        return Some("mp4");
    }
    if n >= 12 && &buf[..4] == b"RIFF" && &buf[8..12] == b"AVI " {
        return Some("avi");
    }
    if n >= 8 && buf[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("png");
    }
    if n >= 3 && buf[..3] == [0xFF, 0xD8, 0xFF] {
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

/// Maximum UTF-8 byte length for any single sorted/deobfuscated path component or filename
/// (leaving headroom under 255-byte `NAME_MAX` for `.broken` / collision suffixes during publish).
const MAX_SORT_COMPONENT_BYTES: usize = 245;

fn sanitize_path_separators(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '/' | '\\' | '\0' => '_',
            _ => c,
        })
        .collect()
}

fn guard_dot_component(s: String) -> String {
    match s.as_str() {
        "." => "_".to_string(),
        ".." => "__".to_string(),
        _ => s,
    }
}

/// Truncate a single filename or directory component to at most `max_bytes` UTF-8 bytes on a
/// valid character boundary while preserving a trailing `.{ext}` suffix whenever possible.
fn cap_component_utf8_bytes(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_string();
    }
    if let Some(dot_pos) = name.rfind('.') {
        if dot_pos > 0 {
            let suffix = &name[dot_pos..];
            if suffix.len() > 1 && suffix.len() <= 64 && suffix.len() < max_bytes {
                let stem_budget = max_bytes - suffix.len();
                let cut = name[..dot_pos].floor_char_boundary(stem_budget);
                if cut > 0 {
                    return format!("{}{}", &name[..cut], suffix);
                }
            }
        }
    }
    let cut = name.floor_char_boundary(max_bytes);
    name[..cut].to_string()
}

fn sanitize_single_component(name: &str) -> String {
    let clean = sanitize_path_separators(name);
    let capped = cap_component_utf8_bytes(&clean, MAX_SORT_COMPONENT_BYTES);
    guard_dot_component(capped)
}

/// Apply naming normalization flags (`replace_spaces`, `replace_dots`, `replace_illegal`)
/// while unconditionally stripping path separators (`/`, `\`, `\0`), guarding `.` / `..`,
/// and capping the resulting component to `<= 245` UTF-8 bytes (preserving `.{ext}`).
pub fn normalize_name(name: &str, cfg: &Config) -> String {
    let mut s = sanitize_path_separators(name);
    if cfg.replace_illegal {
        s = s
            .chars()
            .map(|c| match c {
                ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
                _ => c,
            })
            .collect();
    }
    if cfg.replace_underscores && !cfg.replace_spaces {
        s = s.replace('_', " ");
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
    let capped = cap_component_utf8_bytes(&s, MAX_SORT_COMPONENT_BYTES);
    guard_dot_component(capped)
}

/// Parsed media title metadata for sorting templates.
#[derive(Debug, Clone)]
pub enum ParsedMedia {
    /// Multi-episode file or explicit absolute numbering without a season.
    Episodes {
        show: String,
        season: Option<u32>,
        episodes: Vec<u32>,
    },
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
    metadata::Name::new(input).parse()
}

fn parse_standard_name(input: &str) -> Option<ParsedMedia> {
    static TV_EP_RE: OnceLock<Regex> = OnceLock::new();
    static TV_PACK_RE: OnceLock<Regex> = OnceLock::new();
    static DATE_RE: OnceLock<Regex> = OnceLock::new();
    static MOVIE_RE: OnceLock<Regex> = OnceLock::new();

    let numbered = episodes::numbered(input);
    if matches!(
        numbered,
        Some(ParsedMedia::Episodes {
            season: Some(_),
            ..
        })
    ) {
        return numbered;
    }

    let tv_ep = TV_EP_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(.+?)[\.\s_-]+(?:S([0-9]{1,2})E|([0-9]{1,2})x)([0-9]{1,3})(?:[\.\s_-]+(.*?))?(?:\.(mkv|mp4|avi|bin))?$",
        )
        .unwrap()
    });
    if let Some(c) = tv_ep.captures(input) {
        let show = clean_title(&c[1]);
        let season = c.get(2).or_else(|| c.get(3))?.as_str().parse().ok()?;
        let episode = c[4].parse().ok();
        let ep_title = c
            .get(5)
            .map(|m| clean_title(m.as_str()))
            .unwrap_or_default();
        return Some(ParsedMedia::Tv {
            show,
            season,
            episode,
            ep_title,
        });
    }

    let tv_pack = TV_PACK_RE.get_or_init(|| {
        Regex::new(r"(?i)^(.+?)[\.\s_-]+(?:S(\d{1,2})|Season[\.\s_-]+(\d{1,2}))(?:[\.\s_-]|$)")
            .unwrap()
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

    if numbered.is_some() {
        return numbered;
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
    plan_file_sort_in_root(
        job_name, category, None, file_path, file_size, false, None, cfg,
    )
}

/// Compute sorted/deobfuscated relative output path for a file inside a job rooted at `root_dir`.
///
/// - Preserves relative subdirectory structure under `root_dir` whenever no sorting rule matches
///   and `!cfg.flat_unpack`.
/// - When `skip_deobfuscate` is `true` (e.g., DVD/Blu-ray `BDMV`/`VIDEO_TS`/`CERTIFICATE` trees),
///   skips deobfuscation completely so disc structure filenames remain intact.
/// - When `deobfuscate_override` is `Some(true)`, allows deobfuscating this exact job-selected
///   file (even inside a non-auxiliary subdirectory); when `Some(false)`, suppresses renaming for
///   this file; when `None`, falls back to standalone single-directory inspection.
#[allow(clippy::too_many_arguments)]
pub fn plan_file_sort_in_root(
    job_name: &str,
    category: &str,
    root_dir: Option<&Path>,
    file_path: &Path,
    file_size: u64,
    skip_deobfuscate: bool,
    deobfuscate_override: Option<bool>,
    cfg: &Config,
) -> SortPlan {
    let orig_name = file_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());

    // Extract relative parent directory beneath `root_dir` (e.g. `Season 1`, `Movie/BDMV/STREAM`).
    let rel_parent_dir: Option<PathBuf> = root_dir.and_then(|root| {
        let rel = file_path.strip_prefix(root).ok()?;
        let parent = rel.parent()?;
        if parent.as_os_str().is_empty() {
            None
        } else {
            let clean: PathBuf = parent
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => Some(s),
                    _ => None,
                })
                .collect();
            if clean.as_os_str().is_empty() {
                None
            } else {
                Some(clean)
            }
        }
    });

    let mut stem = file_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| orig_name.clone());
    let mut ext = file_path
        .extension()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut recovered_extension = None;
    if ext.is_empty() && !skip_deobfuscate {
        if let Some(magic_ext) = detect_extension_by_magic(file_path) {
            ext = magic_ext.to_string();
            recovered_extension = Some(ext.clone());
        }
    }

    let mut deobfuscated = false;
    let raw_trimmed_job = job_name.trim();
    let candidate_stem = guard_dot_component(sanitize_path_separators(raw_trimmed_job));
    let should_rename_file = match deobfuscate_override {
        Some(true) => {
            !is_in_auxiliary_dir(file_path)
                && !is_auxiliary_stem(&stem)
                && !is_archive_or_aux_file(file_path, &ext)
                && (is_obfuscated_filename(&stem)
                    || (file_size >= SINGLE_FILE_DEOBF_MIN_BYTES
                        && is_meaningless_single_word(&stem, &candidate_stem)))
        }
        Some(false) => false,
        None => {
            let is_in_nested_subdir = rel_parent_dir.is_some();
            let allow_single_file_deobf = !is_in_nested_subdir
                && should_deobfuscate_single_file(
                    &candidate_stem,
                    &stem,
                    &ext,
                    file_path,
                    file_size,
                );
            !is_in_auxiliary_dir(file_path)
                && (is_obfuscated_filename(&stem) || allow_single_file_deobf)
        }
    };

    if cfg.deobfuscate_final_filenames
        && !ignore_deobfuscation(&ext, cfg)
        && !skip_deobfuscate
        && !raw_trimmed_job.is_empty()
        && !candidate_stem.is_empty()
        && should_rename_file
    {
        let raw_candidate_name = if ext.is_empty() {
            candidate_stem.clone()
        } else {
            format!("{candidate_stem}.{ext}")
        };
        let candidate_name = guard_dot_component(cap_component_utf8_bytes(
            &raw_candidate_name,
            MAX_SORT_COMPONENT_BYTES,
        ));
        let capped_stem = if !ext.is_empty() {
            let suffix = format!(".{ext}");
            candidate_name
                .strip_suffix(&suffix)
                .unwrap_or(&candidate_name)
                .to_string()
        } else {
            candidate_name.clone()
        };
        let dest_already_exists = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| {
                !candidate_name.eq_ignore_ascii_case(&orig_name) && p.join(&candidate_name).exists()
            })
            .unwrap_or(false);
        if !dest_already_exists && !capped_stem.is_empty() {
            stem = capped_stem;
            deobfuscated = true;
        }
    }

    stem = guard_dot_component(sanitize_path_separators(&stem));
    ext = sanitize_path_separators(&ext);

    let raw_effective = if ext.is_empty() {
        stem.clone()
    } else {
        format!("{stem}.{ext}")
    };
    let effective_filename = sanitize_single_component(&raw_effective);
    if !ext.is_empty() {
        let suffix = format!(".{ext}");
        if let Some(s) = effective_filename.strip_suffix(&suffix) {
            if !s.is_empty() {
                stem = s.to_string();
            }
        }
    } else {
        stem = effective_filename.clone();
    }

    let names = metadata::Names::new(&candidate_stem, &effective_filename);
    let parsed =
        std::cell::LazyCell::new(|| template::media_for_sort(&names, cfg.enable_season_sorting));

    for rule in &cfg.sorting {
        // Disc layouts depend on their original directory and filenames.
        if skip_deobfuscate || !rule.enabled {
            continue;
        }
        if !rule.categories.is_empty()
            && !rule
                .categories
                .iter()
                .any(|c| c.trim() == "*" || c.trim().eq_ignore_ascii_case(category.trim()))
        {
            continue;
        }
        if let Some(rendered) = template::render(
            rule,
            parsed.as_ref(),
            &names,
            &stem,
            &ext,
            file_size >= rule.min_size_bytes && !is_auxiliary_stem(&stem),
        ) {
            let norm_path: PathBuf = rendered
                .split('/')
                .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
                .map(|seg| normalize_name(seg, cfg))
                .filter(|seg| !seg.is_empty() && seg != "." && seg != "..")
                .collect();
            let safe_path = if norm_path.as_os_str().is_empty() {
                PathBuf::from(normalize_name(&effective_filename, cfg))
            } else {
                let mut bounded = PathBuf::new();
                for folder in norm_path.parent().into_iter().flat_map(Path::iter) {
                    bounded.push(cfg.folder_component(&folder.to_string_lossy()));
                }
                bounded.push(norm_path.file_name().unwrap());
                bounded
            };
            return SortPlan {
                relative_output_path: safe_path,
                matched_rule: Some(rule.name.clone()),
                deobfuscated,
                recovered_extension,
            };
        }
    }

    let final_name = if skip_deobfuscate {
        effective_filename
    } else {
        normalize_name(&effective_filename, cfg)
    };
    let relative_output_path = if !cfg.flat_unpack {
        if let Some(parent_rel) = rel_parent_dir {
            if skip_deobfuscate {
                let safe_parent: PathBuf = parent_rel
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(s) => {
                            Some(sanitize_single_component(&s.to_string_lossy()))
                        }
                        _ => None,
                    })
                    .filter(|seg| !seg.is_empty() && seg != "." && seg != "..")
                    .collect();
                safe_parent.join(&final_name)
            } else {
                let norm_parent: PathBuf = parent_rel
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(s) => Some(
                            cfg.folder_component(&normalize_name(&s.to_string_lossy(), cfg))
                                .to_owned(),
                        ),
                        _ => None,
                    })
                    .filter(|seg| !seg.is_empty() && seg != "." && seg != "..")
                    .collect();
                norm_parent.join(&final_name)
            }
        } else {
            PathBuf::from(final_name)
        }
    } else {
        PathBuf::from(final_name)
    };

    SortPlan {
        relative_output_path,
        matched_rule: None,
        deobfuscated,
        recovered_extension,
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

    let extensions = crate::policy::extensions::ExtensionPolicy::new(cfg)?;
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
        if file.is_symlink() && assert_within_allowed_roots(&file, &allowed).is_err() {
            report.errors.push(format!(
                "Skipped symlink escaping root boundary: {}",
                file.display()
            ));
            continue;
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
        if extensions.blocks(&ext) {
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
    in_sample_dir
        || lower.contains("sample.")
        || lower.ends_with("-sample.mkv")
        || lower.ends_with(".sample")
}

fn matches_cleanup_patterns(
    rel_path: &str,
    filename: &str,
    ext: &str,
    patterns: &[String],
) -> bool {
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
        if fname_l == p
            || (!ext_l.is_empty() && ext_l == p_no_dot && !p.contains('.'))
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn folder_length_caps_nested_components_by_character_and_preserves_filename() {
        let mut cfg = Config::with_base_dir(Path::new("."));
        cfg.max_foldername_length = 4;
        assert_eq!(cfg.folder_component("....title"), "_");
        assert_eq!(cfg.folder_component("ab. cd"), "ab");
        cfg.sorting.push(crate::config::SortingRule {
            name: "sort".into(),
            enabled: true,
            sort_type: crate::config::SortType::Generic,
            categories: vec![],
            template: "第一二三四/Season/%fn".into(),
            min_size_bytes: 0,
            multipart_label: String::new(),
        });
        let plan = plan_file_sort("job", "", Path::new("Episode.mkv"), 50, &cfg);
        assert_eq!(
            plan.relative_output_path,
            Path::new("第一二三/Seas/Episode.mkv")
        );
    }

    #[test]
    fn extension_ignore_blocks_automatic_deobfuscation_but_not_explicit_sorting() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("abcdef0123456789.CUSTOM");
        std::fs::write(&file, b"test").unwrap();
        let inputs = [(dir.path().to_owned(), file.clone())];
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.deobfuscate_final_filenames = true;
        assert!(select_deobfuscation_target("Known.Name", &inputs, false, &cfg).is_some());
        cfg.ext_rename_ignore = vec![" .custom ".into()];
        assert!(select_deobfuscation_target("Known.Name", &inputs, false, &cfg).is_none());
        assert!(!plan_file_sort("Known.Name", "", &file, 4, &cfg).deobfuscated);
        cfg.sorting.push(crate::config::SortingRule {
            name: "test".into(),
            enabled: true,
            sort_type: crate::config::SortType::Generic,
            categories: vec![],
            template: "Sorted.%ext".into(),
            min_size_bytes: 0,
            multipart_label: String::new(),
        });
        assert_eq!(
            plan_file_sort("Known.Name", "", &file, 4, &cfg).relative_output_path,
            Path::new("Sorted.CUSTOM")
        );
    }
    #[test]
    fn test_single_file_deobfuscation_renaming_and_guards() {
        let dir = tempdir().unwrap();
        let cfg = Config::with_base_dir(dir.path());
        assert!(cfg.deobfuscate_final_filenames);

        // Single large payload with generic single-word stem -> renamed to <job_name>.<ext>
        let single_dir = dir.path().join("single_job");
        std::fs::create_dir_all(&single_dir).unwrap();
        let p1 = single_dir.join("payload1g.bin");
        std::fs::write(&p1, b"stub").unwrap();
        std::fs::write(single_dir.join("info.nfo"), b"nfo").unwrap();
        std::fs::write(single_dir.join("set.par2"), b"par2").unwrap();

        let plan = plan_file_sort("drar", "*", &p1, 1_000_000, &cfg);
        assert!(plan.deobfuscated);
        assert_eq!(plan.relative_output_path, PathBuf::from("drar.bin"));

        let refetch = single_dir.join("refetch.bin");
        let _ = std::fs::remove_file(&p1);
        std::fs::write(&refetch, b"stub").unwrap();
        let plan2 = plan_file_sort("r2", "*", &refetch, 3_000_000, &cfg);
        assert!(plan2.deobfuscated);
        assert_eq!(plan2.relative_output_path, PathBuf::from("r2.bin"));

        // Disabled config flag -> keep original name
        let mut cfg_off = cfg.clone();
        cfg_off.deobfuscate_final_filenames = false;
        let plan_off = plan_file_sort("r2", "*", &refetch, 3_000_000, &cfg_off);
        assert!(!plan_off.deobfuscated);
        assert_eq!(plan_off.relative_output_path, PathBuf::from("refetch.bin"));

        // Multi-file directory -> MUST NOT rename sibling payloads
        let multi_dir = dir.path().join("multi_job");
        std::fs::create_dir_all(&multi_dir).unwrap();
        let fa = multi_dir.join("A.bin");
        let fb = multi_dir.join("B.bin");
        std::fs::write(&fa, b"a").unwrap();
        std::fs::write(&fb, b"b").unwrap();
        let plan_a = plan_file_sort("dpar", "*", &fa, 384 * 1024 * 1024, &cfg);
        assert!(!plan_a.deobfuscated);
        assert_eq!(plan_a.relative_output_path, PathBuf::from("A.bin"));

        // Structured multi-word name -> preserved even as single file
        let structured_dir = dir.path().join("structured_job");
        std::fs::create_dir_all(&structured_dir).unwrap();
        let fs_path = structured_dir.join("My_Test_Download.bin");
        std::fs::write(&fs_path, b"x").unwrap();
        let plan_struct = plan_file_sort("otherjob", "*", &fs_path, 5_000_000, &cfg);
        assert!(!plan_struct.deobfuscated);
        assert_eq!(
            plan_struct.relative_output_path,
            PathBuf::from("My_Test_Download.bin")
        );

        // Stem already matches a word in job_name -> preserved
        let bench_dir = dir.path().join("bench_job");
        std::fs::create_dir_all(&bench_dir).unwrap();
        let bench_path = bench_dir.join("bench.bin");
        std::fs::write(&bench_path, b"x").unwrap();
        let plan_bench = plan_file_sort("bench-job", "*", &bench_path, 2 * 1024 * 1024, &cfg);
        assert!(!plan_bench.deobfuscated);
        assert_eq!(plan_bench.relative_output_path, PathBuf::from("bench.bin"));

        // Small non-obfuscated file (< 64 KiB) -> preserved; obfuscated hex (< 64 KiB) -> renamed
        let tiny_dir = dir.path().join("tiny_job");
        std::fs::create_dir_all(&tiny_dir).unwrap();
        let tiny_plain = tiny_dir.join("payload.bin");
        std::fs::write(&tiny_plain, b"x").unwrap();
        let plan_tiny = plan_file_sort("three-part-v1", "*", &tiny_plain, 2048, &cfg);
        assert!(!plan_tiny.deobfuscated);
        assert_eq!(plan_tiny.relative_output_path, PathBuf::from("payload.bin"));

        let _ = std::fs::remove_file(&tiny_plain);
        let tiny_hex = tiny_dir.join("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4.bin");
        std::fs::write(&tiny_hex, b"x").unwrap();
        let plan_hex = plan_file_sort("My.Show.S01E01", "*", &tiny_hex, 512, &cfg);
        assert!(plan_hex.deobfuscated);
        assert_eq!(
            plan_hex.relative_output_path,
            PathBuf::from("My.Show.S01E01.bin")
        );
    }

    #[test]
    fn test_auxiliary_subdirs_sample_proof_and_collision_guards() {
        let dir = tempdir().unwrap();
        let cfg = Config::with_base_dir(dir.path());

        // 1) Release.2026/main.mkv + Release.2026/Sample/sample.mkv:
        //    sample.mkv MUST NOT be renamed (no collision with Release.2026.mkv).
        let rel_dir = dir.path().join("Release.2026");
        let sample_dir = rel_dir.join("Sample");
        std::fs::create_dir_all(&sample_dir).unwrap();
        let main_mkv = rel_dir.join("main.mkv");
        let sample_mkv = sample_dir.join("sample.mkv");
        std::fs::write(&main_mkv, b"main").unwrap();
        std::fs::write(&sample_mkv, b"sample").unwrap();

        let plan_sample = plan_file_sort("Release.2026", "*", &sample_mkv, 5 * 1024 * 1024, &cfg);
        assert!(!plan_sample.deobfuscated);
        assert_eq!(
            plan_sample.relative_output_path,
            PathBuf::from("sample.mkv")
        );

        let plan_main = plan_file_sort("Release.2026", "*", &main_mkv, 500 * 1024 * 1024, &cfg);
        assert!(plan_main.deobfuscated);
        assert_eq!(
            plan_main.relative_output_path,
            PathBuf::from("Release.2026.mkv")
        );
        assert_ne!(
            plan_main.relative_output_path,
            plan_sample.relative_output_path
        );

        // 2) Auxiliary subdirectories (`Extras`, `Proof`, `Subtitles`, `Featurettes`) never rename
        //    even if the file inside has a generic or hex-obfuscated stem.
        for aux in [
            "Extras",
            "Proof",
            "Subtitles",
            "Featurettes",
            "samples",
            "subs",
        ] {
            let aux_dir = rel_dir.join(aux);
            std::fs::create_dir_all(&aux_dir).unwrap();
            let aux_clip = aux_dir.join("clip.mkv");
            std::fs::write(&aux_clip, b"aux").unwrap();
            let p_aux = plan_file_sort("Release.2026", "*", &aux_clip, 2 * 1024 * 1024, &cfg);
            assert!(!p_aux.deobfuscated, "aux dir {aux} must not be renamed");
            assert_eq!(p_aux.relative_output_path, PathBuf::from("clip.mkv"));

            let aux_hex = aux_dir.join("deadbeef01234567deadbeef01234567.mkv");
            std::fs::write(&aux_hex, b"aux").unwrap();
            let p_hex = plan_file_sort("Release.2026", "*", &aux_hex, 2 * 1024 * 1024, &cfg);
            assert!(
                !p_hex.deobfuscated,
                "hex file in aux dir {aux} must not collide"
            );
        }

        // 3) Top-level files whose stem contains sample/proof (token or prefix/suffix) are never renamed.
        let aux_stem_dir = dir.path().join("AuxStemJob");
        std::fs::create_dir_all(&aux_stem_dir).unwrap();
        for fname in [
            "sample01.mkv",
            "proof.mkv",
            "releaseproof.mkv",
            "mysample.mkv",
        ] {
            let fpath = aux_stem_dir.join(fname);
            std::fs::write(&fpath, b"data").unwrap();
            let p = plan_file_sort("Movie.2026", "*", &fpath, 2 * 1024 * 1024, &cfg);
            assert!(!p.deobfuscated, "stem '{fname}' must not be renamed");
            assert_eq!(p.relative_output_path, PathBuf::from(fname));
            let _ = std::fs::remove_file(&fpath);
        }

        // 4) Non-auxiliary subdirectory payload prevents single-file renaming across the tree.
        let tree_dir = dir.path().join("MultiSubdirJob");
        let sub_dir = tree_dir.join("Disc2");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let top_vid = tree_dir.join("movie.mkv");
        let sub_vid = sub_dir.join("part2.mkv");
        std::fs::write(&top_vid, b"v1").unwrap();
        std::fs::write(&sub_vid, b"v2").unwrap();
        let p_tree = plan_file_sort("Movie.2026", "*", &top_vid, 500 * 1024 * 1024, &cfg);
        assert!(!p_tree.deobfuscated);
        assert_eq!(p_tree.relative_output_path, PathBuf::from("movie.mkv"));

        // 5) Truly obfuscated hex file still renames cleanly, UNLESS destination already exists.
        let obf_dir = dir.path().join("Audit.Show.S01E02.1080p");
        std::fs::create_dir_all(&obf_dir).unwrap();
        let hex_bin = obf_dir.join("0123456789abcdef0123456789abcdef.bin");
        std::fs::write(&hex_bin, b"payload").unwrap();
        let p_obf = plan_file_sort(
            "Audit.Show.S01E02.1080p",
            "*",
            &hex_bin,
            2 * 1024 * 1024,
            &cfg,
        );
        assert!(p_obf.deobfuscated);
        assert_eq!(
            p_obf.relative_output_path,
            PathBuf::from("Audit.Show.S01E02.1080p.bin")
        );

        // Now create the destination file so collision guard prevents renaming.
        std::fs::write(obf_dir.join("Audit.Show.S01E02.1080p.bin"), b"existing").unwrap();
        let p_collide = plan_file_sort(
            "Audit.Show.S01E02.1080p",
            "*",
            &hex_bin,
            2 * 1024 * 1024,
            &cfg,
        );
        assert!(!p_collide.deobfuscated);
        assert_eq!(
            p_collide.relative_output_path,
            PathBuf::from("0123456789abcdef0123456789abcdef.bin")
        );
    }

    #[test]
    fn test_legacy_rar_rollover_extensions_are_archive_files_only_with_rar_signature() {
        let dir = tempdir().unwrap();
        let mut rar = b"Rar!\x1a\x07\x00".to_vec();
        rar.resize(64, 0);
        let other = vec![0x42u8; 64];

        // `.rNN` and named archive extensions count by name alone.
        for ext in ["r00", "r99", "R42", "rar", "RAR", "par2"] {
            let p = dir.path().join(format!("plain.{ext}"));
            std::fs::write(&p, &other).unwrap();
            assert!(is_archive_or_aux_file(&p, ext), "{ext} must count by name");
        }
        // Rolled-over volumes count only with a RAR signature.
        for ext in [
            "s00", "S00", "t99", "u81", "w64", "z80", "s19", "x86", "z99",
        ] {
            let p = dir.path().join(format!("vol.{ext}"));
            std::fs::write(&p, &rar).unwrap();
            assert!(is_archive_or_aux_file(&p, ext), "{ext} with RAR signature");
            std::fs::write(&p, &other).unwrap();
            assert!(
                !is_archive_or_aux_file(&p, ext),
                "{ext} without RAR signature"
            );
        }
        for ext in ["", "q99", "a00", "s0", "s000", "s0a", "001", "mkv"] {
            let p = dir.path().join(format!("misc.{ext}"));
            std::fs::write(&p, &rar).unwrap();
            assert!(
                !is_archive_or_aux_file(&p, ext),
                "{ext:?} is not an archive extension"
            );
        }
    }

    #[test]
    fn test_split_zip_7z_dedup_and_pkware_z01_are_auxiliary_not_deobf_payloads() {
        let dir = tempdir().unwrap();
        let cfg = Config::with_base_dir(dir.path());
        let job_dir = dir.path().join("unpack_keep_archives");
        std::fs::create_dir_all(&job_dir).unwrap();

        let big_payload = vec![0xAAu8; 128 * 1024];
        let real_ep = job_dir.join("0123456789abcdef0123456789abcdef.mkv");
        std::fs::write(&real_ep, &big_payload).unwrap();

        let archive_names = [
            "0123456789abcdef0123456789abcdef.zip.01",
            "0123456789abcdef0123456789abcdef.zip.02",
            "0123456789abcdef0123456789abcdef.zip.1.001",
            "0123456789abcdef0123456789abcdef.7z.001",
            "0123456789abcdef0123456789abcdef.7z.1.002",
            "0123456789abcdef0123456789abcdef.z01",
            "0123456789abcdef0123456789abcdef.z02",
            "0123456789abcdef0123456789abcdef.1.z01",
            "0123456789abcdef0123456789abcdef.zip",
        ];
        let mut candidates = vec![(job_dir.clone(), real_ep.clone())];
        for name in archive_names {
            let p = job_dir.join(name);
            let body: &[u8] = if name.ends_with(".z01") {
                b"PK\x07\x08split"
            } else {
                &big_payload
            };
            std::fs::write(&p, body).unwrap();
            assert!(
                !is_payload_file(&p),
                "split archive volume '{name}' must not be counted as a payload file"
            );
            candidates.push((job_dir.clone(), p));
        }

        let target = select_deobfuscation_target("Clean.Release.2026", &candidates, false, &cfg);
        assert_eq!(
            target.as_deref(),
            Some(real_ep.as_path()),
            "sole extracted payload must be chosen even when raw split ZIP/7z/.z01 volumes remain"
        );
    }

    #[test]
    fn test_job_name_and_normalize_name_path_traversal_separators_and_245_byte_utf8_cap() {
        let dir = tempdir().unwrap();
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.replace_illegal = false;

        // 1. `/`, `\`, and `\0` are replaced with `_` unconditionally, even when `replace_illegal == false`.
        assert_eq!(normalize_name("AC/DC\\Back\0In", &cfg), "AC_DC_Back_In");
        assert_eq!(normalize_name(".", &cfg), "_");
        assert_eq!(normalize_name("..", &cfg), "__");
        cfg.replace_underscores = true;
        assert_eq!(normalize_name("My_Show.mkv", &cfg), "My Show.mkv");
        cfg.replace_underscores = false;

        let hex_file = dir.path().join("deadbeef01234567deadbeef01234567.mkv");
        std::fs::write(&hex_file, vec![0x11u8; 80 * 1024]).unwrap();

        // 2. Traversal and slash-bearing job titles never escape or split unintended subdirectories.
        for dangerous_title in [
            "../../escaped",
            "..\\..\\escaped",
            "AC/DC - Live\0At\0River/Plate",
            "..",
            ".",
        ] {
            let plan = plan_file_sort(dangerous_title, "*", &hex_file, 80 * 1024, &cfg);
            let comps: Vec<_> = plan.relative_output_path.components().collect();
            assert_eq!(
                comps.len(),
                1,
                "title {dangerous_title:?} produced multi-segment path {:?}",
                plan.relative_output_path
            );
            let s = plan.relative_output_path.to_str().unwrap();
            assert!(!s.contains('/') && !s.contains('\\') && !s.contains('\0'));
            assert!(s != "." && s != "..");
        }

        // 3. Even with a sorting rule using `%dn`, `/` and `..` inside `job_name` cannot inject subdirectories.
        let mut rule_cfg = cfg.clone();
        rule_cfg.sorting.push(SortingRule {
            name: "generic_dn".into(),
            enabled: true,
            categories: vec!["*".into()],
            sort_type: SortType::Generic,
            template: "Movies/%dn/%fn%ext".into(),
            min_size_bytes: 0,
            multipart_label: String::new(),
        });
        let rule_plan = plan_file_sort("../../AC/DC", "*", &hex_file, 80 * 1024, &rule_cfg);
        assert_eq!(rule_plan.matched_rule.as_deref(), Some("generic_dn"));
        let segs: Vec<String> = rule_plan
            .relative_output_path
            .components()
            .map(|c| {
                assert!(matches!(c, std::path::Component::Normal(_)));
                c.as_os_str().to_string_lossy().into_owned()
            })
            .collect();
        assert_eq!(
            segs.len(),
            3,
            "expected Movies/<safe_dn>/<safe_fn>, got {segs:?}"
        );
        assert_eq!(segs[0], "Movies");
        assert!(!segs[1].contains('/') && segs[1] != ".." && segs[1] != ".");

        // 4. `> 255`-byte ASCII and multi-byte UTF-8 job titles cap every component to `<= 245` UTF-8
        //    bytes on a valid char boundary while preserving `.mkv`!
        let long_ascii = "A".repeat(320);
        let plan_ascii = plan_file_sort(&long_ascii, "*", &hex_file, 80 * 1024, &cfg);
        let out_ascii = plan_ascii.relative_output_path.to_str().unwrap();
        assert!(out_ascii.len() <= 245, "len={} > 245", out_ascii.len());
        assert!(out_ascii.ends_with(".mkv"), "lost extension: {out_ascii}");

        let long_utf8 = "日本語🎬".repeat(50); // 13 bytes * 50 = 650 UTF-8 bytes
        let plan_utf8 = plan_file_sort(&long_utf8, "*", &hex_file, 80 * 1024, &cfg);
        let out_utf8 = plan_utf8.relative_output_path.to_str().unwrap();
        assert!(
            out_utf8.len() <= 245,
            "UTF-8 component len={} > 245",
            out_utf8.len()
        );
        assert!(out_utf8.ends_with(".mkv"), "lost extension: {out_utf8}");
    }
}
