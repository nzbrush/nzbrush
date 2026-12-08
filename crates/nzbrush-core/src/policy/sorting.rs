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

/// Archive or auxiliary file by extension. Rolled-over RAR extensions share their shape with
/// real formats (`.w64` audio, `.z80` snapshots, `.s19` S-records), so those count only when
/// the file carries a RAR signature.
fn is_archive_or_aux_file(path: &Path, ext: &str) -> bool {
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
    if parse_media_name(stem).is_some() {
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

        if is_archive_or_aux_file(path, &ext) {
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
        Regex::new(
            r"(?i)^(.+?)[\.\s_-]+S(\d{1,2})E(\d{1,3})(?:[\.\s_-]+(.*?))?(?:\.(mkv|mp4|avi|bin))?$",
        )
        .unwrap()
    });
    if let Some(c) = tv_ep.captures(input) {
        let show = clean_title(&c[1]);
        let season = c[2].parse().unwrap_or(1);
        let episode = c[3].parse().ok();
        let ep_title = c
            .get(4)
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
    let candidate_stem = job_name.trim();
    let should_rename_file = match deobfuscate_override {
        Some(true) => {
            !is_in_auxiliary_dir(file_path)
                && !is_auxiliary_stem(&stem)
                && !is_archive_or_aux_file(file_path, &ext)
                && (is_obfuscated_filename(&stem)
                    || (file_size >= SINGLE_FILE_DEOBF_MIN_BYTES
                        && is_meaningless_single_word(&stem, job_name)))
        }
        Some(false) => false,
        None => {
            let is_in_nested_subdir = rel_parent_dir.is_some();
            let allow_single_file_deobf = !is_in_nested_subdir
                && should_deobfuscate_single_file(job_name, &stem, &ext, file_path, file_size);
            !is_in_auxiliary_dir(file_path)
                && (is_obfuscated_filename(&stem) || allow_single_file_deobf)
        }
    };

    if cfg.deobfuscate_final_filenames
        && !skip_deobfuscate
        && !candidate_stem.is_empty()
        && should_rename_file
    {
        let candidate_name = if ext.is_empty() {
            candidate_stem.to_string()
        } else {
            format!("{candidate_stem}.{ext}")
        };
        let dest_already_exists = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| {
                !candidate_name.eq_ignore_ascii_case(&orig_name) && p.join(&candidate_name).exists()
            })
            .unwrap_or(false);
        if !dest_already_exists {
            stem = candidate_stem.to_string();
            deobfuscated = true;
        }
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
        (
            p @ Some(ParsedMedia::Tv {
                episode: Some(_), ..
            }),
            _,
        ) => p,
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

    let final_name = if skip_deobfuscate {
        effective_filename
    } else {
        normalize_name(&effective_filename, cfg)
    };
    let relative_output_path = if !cfg.flat_unpack {
        if let Some(parent_rel) = rel_parent_dir {
            if skip_deobfuscate {
                parent_rel.join(&final_name)
            } else {
                let norm_parent: PathBuf = parent_rel
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(s) => {
                            Some(normalize_name(&s.to_string_lossy(), cfg))
                        }
                        _ => None,
                    })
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
}
