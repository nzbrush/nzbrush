use nzbrush_core::category::resolve_category_dir;
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::Par2VerifyReport;
use nzbrush_core::sorting::{assert_within_allowed_roots, collect_files_recursive};
use nzbrush_core::state::{JobFileRecord, SegmentState, StateStore};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[allow(dead_code)]
pub(crate) fn sanitize_error_paths(msg: &str) -> String {
    sanitize_error_paths_with_roots(msg, &[])
}

/// Sanitize local paths using configured NZBrush root directories plus system temp/home roots.
pub(crate) fn sanitize_error_paths_for_config(msg: &str, cfg: &Config) -> String {
    let mut roots: Vec<PathBuf> = vec![
        cfg.download_dir.clone(),
        cfg.complete_dir.clone(),
        cfg.admin_dir.clone(),
    ];
    roots.extend(cfg.effective_root_dirs());
    let refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
    sanitize_error_paths_with_roots(msg, &refs)
}

/// Sanitize local paths by first stripping any paths rooted under `extra_roots`, system `temp_dir`,
/// or `HOME` (plus canonicalized variants, sorted longest-first), then applying a space-safe heuristic.
pub(crate) fn sanitize_error_paths_with_roots(msg: &str, extra_roots: &[&Path]) -> String {
    let roots = collect_known_roots(extra_roots);
    let after_roots = strip_known_root_paths(msg, &roots);
    strip_heuristic_paths(&after_roots)
}

fn collect_known_roots(extra_roots: &[&Path]) -> Vec<String> {
    let mut candidates: Vec<PathBuf> = extra_roots.iter().map(|p| p.to_path_buf()).collect();
    candidates.push(std::env::temp_dir());
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if !home.is_empty() {
            candidates.push(PathBuf::from(home));
        }
    }

    let mut set: HashSet<String> = HashSet::new();
    for path in candidates {
        for variant in [Some(path.clone()), std::fs::canonicalize(&path).ok()]
            .into_iter()
            .flatten()
        {
            let s = variant.to_string_lossy();
            let norm = s.trim_end_matches(['/', '\\']);
            if norm.len() >= 2 && norm.starts_with('/') {
                set.insert(norm.to_string());
            }
        }
    }

    let mut roots: Vec<String> = set.into_iter().collect();
    roots.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    roots
}

fn find_hard_path_end(s: &str, quote: Option<char>) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if let Some(q) = quote {
            if ch == q || matches!(ch, '\n' | '\r') {
                return i;
            }
        } else {
            if matches!(ch, '\'' | '"' | '\n' | '\r' | ',' | ';' | ')' | ']') {
                return i;
            }
            if ch == ':' && s[i + 1..].starts_with(char::is_whitespace) {
                return i;
            }
        }
        i += ch.len_utf8();
    }
    s.len()
}

fn path_replacement(candidate: &str) -> &str {
    let trimmed = candidate.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    let base = trimmed.rsplit('/').next().unwrap_or("");
    if base.is_empty() {
        "<path>"
    } else {
        base
    }
}

fn strip_known_root_paths(msg: &str, roots: &[String]) -> String {
    let mut current = msg.to_string();
    for root in roots {
        if !current.contains(root.as_str()) {
            continue;
        }
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(idx) = rest.find(root.as_str()) {
            let before = &rest[..idx];
            let prev_char = before.chars().last().or_else(|| out.chars().last());
            let is_start = match prev_char {
                None => true,
                Some(c) => {
                    c.is_whitespace() || matches!(c, '\'' | '"' | '(' | '[' | ':' | '=' | ',' | ';')
                }
            };
            let tail = &rest[idx..];
            let after_root = &tail[root.len()..];
            let boundary_ok = after_root.is_empty()
                || after_root.starts_with('/')
                || after_root.starts_with(|c: char| {
                    c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | ',' | ';' | ':')
                });

            if is_start && boundary_ok && !(prev_char == Some(':') && tail.starts_with("//")) {
                let quote = match prev_char {
                    Some('\'') => Some('\''),
                    Some('"') => Some('"'),
                    _ => None,
                };
                let end = find_hard_path_end(tail, quote);
                let matched = &tail[..end];
                let trimmed_len = matched.trim_end_matches(|c: char| c.is_whitespace()).len();
                let candidate = &matched[..trimmed_len];
                out.push_str(before);
                out.push_str(path_replacement(candidate));
                rest = &tail[trimmed_len..];
            } else {
                let step = idx + 1;
                out.push_str(&rest[..step]);
                rest = &rest[step..];
            }
        }
        out.push_str(rest);
        current = out;
    }
    current
}

fn strip_heuristic_paths(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(idx) = rest.find('/') {
        let before = &rest[..idx];
        let prev_char = before.chars().last().or_else(|| out.chars().last());
        let tail = &rest[idx..];

        // Preserve URLs such as `http://host/path` or `https://host/path` verbatim
        if prev_char == Some(':') && tail.starts_with("//") {
            let end = tail
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | ',' | ';')
                })
                .unwrap_or(tail.len());
            out.push_str(before);
            out.push_str(&tail[..end]);
            rest = &tail[end..];
            continue;
        }

        let is_token_start = match prev_char {
            None => true,
            Some(c) => c.is_whitespace() || matches!(c, '\'' | '"' | '(' | '[' | ':' | '='),
        };
        if is_token_start {
            let quote = match prev_char {
                Some('\'') => Some('\''),
                Some('"') => Some('"'),
                _ => None,
            };
            let end = if let Some(q) = quote {
                find_hard_path_end(tail, Some(q))
            } else {
                // Unquoted: capture all directory segments (even with spaces) up to the last `/`
                // before the next hard delimiter, then capture the filename component cleanly.
                let hard_end = find_hard_path_end(tail, None);
                let span = &tail[..hard_end];
                if let Some(last_slash) = span.rfind('/') {
                    if last_slash > 0 {
                        let after_last = &span[last_slash + 1..];
                        // If the remainder up to hard_end is a filename (e.g. `part 01.rar`) without
                        // multi-word prose, include the entire filename; otherwise stop at first space.
                        let trimmed_after = after_last.trim_end();
                        let looks_like_spaced_filename = !trimmed_after.is_empty()
                            && trimmed_after.contains('.')
                            && trimmed_after.split_whitespace().count() <= 4;
                        if looks_like_spaced_filename {
                            last_slash + 1 + trimmed_after.len()
                        } else {
                            let fname_end = after_last
                                .find(char::is_whitespace)
                                .unwrap_or(after_last.len());
                            last_slash + 1 + fname_end
                        }
                    } else {
                        span.find(char::is_whitespace).unwrap_or(span.len())
                    }
                } else {
                    span.find(char::is_whitespace).unwrap_or(span.len())
                }
            };

            let candidate = &tail[..end];
            // Treat as a local absolute path when it has at least 2 path segments (`/dir/file`)
            if candidate.len() > 1 && candidate[1..].contains('/') {
                out.push_str(before);
                let trimmed = candidate.trim_end_matches('/');
                let basename = trimmed.rsplit('/').next().unwrap_or("");
                if !basename.is_empty() {
                    out.push_str(basename);
                } else {
                    out.push_str("<path>");
                }
                rest = &tail[end..];
                continue;
            }
        }
        out.push_str(&rest[..=idx]);
        rest = &rest[idx + 1..];
    }
    out.push_str(rest);
    out
}

pub(super) fn resolve_job_target_dir(cfg: &Config, category: &str) -> (PathBuf, bool) {
    if let Some(cat) = cfg
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(category))
    {
        resolve_category_dir(&cfg.complete_dir, &cat.dir)
    } else if let Some(def) = cfg.categories.iter().find(|c| c.name == "*") {
        resolve_category_dir(&cfg.complete_dir, &def.dir)
    } else {
        (cfg.complete_dir.clone(), false)
    }
}

/// Publish directory atomically on same FS, or copy-to-temp-then-rename across filesystems.
/// Checks `cancel` between 4 MiB copy chunks and right before final rename; cleans up the sibling
/// temporary directory on cancellation or error so `dest_dir` is never partially created.
pub(super) fn publish_directory(
    src_dir: &Path,
    dest_dir: &Path,
    force_cross_fs: bool,
    cancel: &AtomicBool,
) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    if !force_cross_fs && std::fs::rename(src_dir, dest_dir).is_ok() {
        return Ok(());
    }
    // Cross-volume fallback: copy into sibling temp dir, then atomic rename into final dest_dir
    let parent = dest_dir.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        "._nzbrush_tmp_{}",
        dest_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "pub".into())
    );
    let tmp_dest = parent.join(tmp_name);
    if tmp_dest.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dest);
    }
    if let Err(err) = copy_dir_recursive_cancellable(src_dir, &tmp_dest, cancel) {
        let _ = std::fs::remove_dir_all(&tmp_dest);
        return Err(err);
    }
    if cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_dir_all(&tmp_dest);
        return Err(NzbError::Cancelled);
    }
    if let Err(err) = std::fs::rename(&tmp_dest, dest_dir) {
        let _ = std::fs::remove_dir_all(&tmp_dest);
        return Err(err.into());
    }
    let _ = std::fs::remove_dir_all(src_dir);
    Ok(())
}

fn collect_empty_subdirs(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut has_entries = false;
    for entry in std::fs::read_dir(dir)? {
        has_entries = true;
        let p = entry?.path();
        if p.is_dir() && !p.is_symlink() {
            collect_empty_subdirs(root, &p, out)?;
        }
    }
    if !has_entries && dir != root {
        if let Ok(rel) = dir.strip_prefix(root) {
            out.push(rel.to_path_buf());
        }
    }
    Ok(())
}

pub(super) fn move_dir_contents(
    src_dir: &Path,
    dest_dir: &Path,
    nzo_id: &str,
    force_cross_fs: bool,
    cancel: &AtomicBool,
) -> Result<Vec<PathBuf>> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }

    let tmp_root = dest_dir.join(format!(
        "._nzbrush_tmp_flat_{}",
        nzbrush_core::nzb::sanitize_filename(nzo_id)
    ));
    if tmp_root.exists() {
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    let files = collect_files_recursive(src_dir)?;
    let mut empty_dirs = Vec::new();
    collect_empty_subdirs(src_dir, src_dir, &mut empty_dirs)?;

    let mut published: Vec<PathBuf> = Vec::with_capacity(files.len());
    let mut cross_fs_files: Vec<(PathBuf, PathBuf)> = Vec::new();

    for src in files {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        let rel = src.strip_prefix(src_dir).unwrap_or(&src).to_path_buf();
        if !force_cross_fs {
            let target = unique_file_path(&dest_dir.join(&rel));
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p)?;
            }
            if std::fs::rename(&src, &target).is_ok() {
                published.push(target);
                continue;
            }
        }
        cross_fs_files.push((src, rel));
    }

    if !cross_fs_files.is_empty() {
        // Stage all cross-volume files into a deterministic job-scoped hidden temp directory
        // inside `dest_dir` first so a mid-copy shutdown cleans up completely with zero partial
        // files in `dest_dir`, and any leftover temp dir from a hard crash is purged on retry.
        if tmp_root.exists() {
            let _ = std::fs::remove_dir_all(&tmp_root);
        }
        std::fs::create_dir_all(&tmp_root)?;
        let mut staged: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::with_capacity(cross_fs_files.len());
        for (src, rel) in cross_fs_files {
            let tmp_path = tmp_root.join(&rel);
            if let Some(p) = tmp_path.parent() {
                if let Err(e) = std::fs::create_dir_all(p) {
                    let _ = std::fs::remove_dir_all(&tmp_root);
                    return Err(e.into());
                }
            }
            if let Err(err) = copy_file_cancellable(&src, &tmp_path, cancel) {
                let _ = std::fs::remove_dir_all(&tmp_root);
                return Err(err);
            }
            staged.push((src, tmp_path, rel));
        }
        if cancel.load(Ordering::Relaxed) {
            let _ = std::fs::remove_dir_all(&tmp_root);
            return Err(NzbError::Cancelled);
        }
        for (src, tmp_path, rel) in staged {
            let target = unique_file_path(&dest_dir.join(&rel));
            if let Some(p) = target.parent() {
                if let Err(err) = std::fs::create_dir_all(p) {
                    let _ = std::fs::remove_dir_all(&tmp_root);
                    return Err(err.into());
                }
            }
            if let Err(err) = std::fs::rename(&tmp_path, &target) {
                let _ = std::fs::remove_dir_all(&tmp_root);
                return Err(err.into());
            }
            let _ = std::fs::remove_file(&src);
            published.push(target);
        }
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    for rel_dir in empty_dirs {
        let target_dir = dest_dir.join(&rel_dir);
        if !target_dir.exists() {
            std::fs::create_dir_all(&target_dir)?;
        }
    }

    published.sort();
    Ok(published)
}

pub(super) fn copy_file_cancellable(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<()> {
    use std::io::{Read, Write};

    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    let mut reader = std::fs::File::open(src)?;
    let src_meta = reader.metadata().ok();
    let mut writer = std::fs::File::create(dst)?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) {
            drop(writer);
            let _ = std::fs::remove_file(dst);
            return Err(NzbError::Cancelled);
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    if let Some(ref meta) = src_meta {
        let _ = writer.set_permissions(meta.permissions());
    }
    if let Some(mtime) = src_meta.as_ref().and_then(|m| m.modified().ok()) {
        let _ = writer.set_modified(mtime);
    }
    Ok(())
}

fn copy_dir_recursive_cancellable(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_dir_recursive_cancellable(&sp, &dp, cancel)?;
        } else {
            copy_file_cancellable(&sp, &dp, cancel)?;
        }
    }
    Ok(())
}

pub(super) fn unique_dir_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let name = base
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "job".into());
    for i in 1..10_000 {
        let cand = parent.join(format!("{name}.{i}"));
        if !cand.exists() {
            return cand;
        }
    }
    parent.join(format!("{name}.{}", uuid::Uuid::new_v4().simple()))
}

pub(super) fn unique_file_path(base: &Path) -> PathBuf {
    if !base.exists() {
        return base.to_path_buf();
    }
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let ext = base
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    for i in 1..10_000 {
        let cand = parent.join(format!("{stem}.{i}{ext}"));
        if !cand.exists() {
            return cand;
        }
    }
    base.to_path_buf()
}

/// Named extensions whose files are never sniffed for the PAR2 magic.
///
/// Numeric or split-volume style suffixes (`.001`, `.r00`, `.s00`, `.t00`, `.r41`, ...) are
/// deliberately absent: obfuscated posts reuse them for every file, including PAR2 volumes, and
/// sniffing costs only an `open` plus an 8-byte read.
fn has_known_non_par2_extension(lower_name: &str) -> bool {
    let Some((_, ext)) = lower_name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "rar"
            | "zip"
            | "7z"
            | "rev"
            | "sfv"
            | "nfo"
            | "nzb"
            | "mkv"
            | "mp4"
            | "avi"
            | "ts"
            | "m2ts"
            | "iso"
            | "img"
            | "mp3"
            | "flac"
            | "wav"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "srt"
            | "ass"
            | "sub"
            | "idx"
            | "txt"
            | "xml"
            | "json"
            | "exe"
            | "dll"
            | "tar"
            | "gz"
            | "bz2"
            | "xz"
    )
}

fn is_all_zero(slice: &[u8]) -> bool {
    let (chunks, remainder) = slice.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && remainder.iter().all(|&b| b == 0)
}

const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
const PAR2_HDR_LEN: usize = 64;
const MAX_PAR2_PKT_LEN: u64 = 512 * 1024 * 1024;
// 132 KiB covers max-size ZIP local file headers (30 + 65535 + 65535 = 131,100 bytes),
// max-size RAR4 `HEAD_FILE` headers (65,535 bytes), and long-path / large-extra-area
// RAR5 `HEAD_FILE` headers up to 132 KiB.
const CONTAINER_HDR_WINDOW_MAX: usize = 132 * 1024;
const KNOWN_PAR2_PACKET_TYPES: &[[u8; 16]] = &[
    *b"PAR 2.0\0Main\0\0\0\0",
    *b"PAR 2.0\0FileDesc",
    *b"PAR 2.0\0IFSC\0\0\0\0",
    *b"PAR 2.0\0RecvSlic",
    *b"PAR 2.0\0Creator\0",
    *b"PAR 2.0\0UniFileN",
    *b"PAR 2.0\0CommASCI",
    *b"PAR 2.0\0CommUni\0",
    *b"PAR 2.0\0InputFil",
    *b"PAR 2.0\0PackedMa",
    *b"PAR 2.0\0PackedRe",
];

fn is_known_par2_packet_type(t: &[u8]) -> bool {
    KNOWN_PAR2_PACKET_TYPES.iter().any(|k| k.as_slice() == t)
}

fn is_known_par2_packet_type_prefix(prefix: &[u8]) -> bool {
    KNOWN_PAR2_PACKET_TYPES
        .iter()
        .any(|k| k.starts_with(prefix))
}

fn is_truncated_par2_header_prefix(t: &[u8], expected_set_id: &[u8; 16]) -> bool {
    let rem = t.len();
    if rem == 0 || rem >= PAR2_HDR_LEN {
        return false;
    }
    if rem <= 8 {
        return t == &PAR2_MAGIC[..rem];
    }
    if &t[..8] != PAR2_MAGIC {
        return false;
    }
    if rem < 16 {
        // Low byte of little-endian `pkt_len` is present; all PAR2 packet lengths are 4-byte aligned.
        if (t[8] & 3) != 0 {
            return false;
        }
    } else {
        let pkt_len = u64::from_le_bytes(t[8..16].try_into().unwrap());
        if pkt_len < PAR2_HDR_LEN as u64 || !pkt_len.is_multiple_of(4) || pkt_len > MAX_PAR2_PKT_LEN
        {
            return false;
        }
    }
    if rem > 32 {
        let set_end = rem.min(48);
        if t[32..set_end] != expected_set_id[..set_end - 32] {
            return false;
        }
    }
    rem <= 48 || is_known_par2_packet_type_prefix(&t[48..rem])
}

fn leading_zero_masked_par2_pkt_len(hdr: &[u8; PAR2_HDR_LEN]) -> Option<u64> {
    if hdr[0] != 0 || !is_known_par2_packet_type(&hdr[48..64]) {
        return None;
    }
    let first_nz = hdr[..8].iter().position(|&b| b != 0)?;
    if hdr[first_nz..8] != PAR2_MAGIC[first_nz..8] {
        return None;
    }
    let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    if pkt_len < PAR2_HDR_LEN as u64 || !pkt_len.is_multiple_of(4) || pkt_len > MAX_PAR2_PKT_LEN {
        return None;
    }
    Some(pkt_len)
}

fn parse_tar_octal_checksum(field: &[u8; 8]) -> Option<i64> {
    let mut i = 0usize;
    while i < 8 && (field[i] == b' ' || field[i] == 0) {
        i += 1;
    }
    let mut val = 0i64;
    let mut digits = 0usize;
    while i < 8 && (b'0'..=b'7').contains(&field[i]) {
        val = val.checked_mul(8)?.checked_add((field[i] - b'0') as i64)?;
        digits += 1;
        i += 1;
    }
    if digits == 0 {
        return None;
    }
    if field[i..].iter().all(|&b| b == b' ' || b == 0) {
        Some(val)
    } else {
        None
    }
}

fn is_valid_tar_header(hdr: &[u8; 512]) -> bool {
    if is_all_zero(hdr) {
        return false;
    }
    let chk_field: &[u8; 8] = hdr[148..156].try_into().unwrap();
    if let Some(stored) = parse_tar_octal_checksum(chk_field) {
        let mut unsigned_sum = 8i64 * (b' ' as i64);
        let mut signed_sum = 8i64 * (b' ' as i64);
        for (idx, &b) in hdr.iter().enumerate() {
            if (148..156).contains(&idx) {
                continue;
            }
            unsigned_sum += b as i64;
            signed_sum += (b as i8) as i64;
        }
        if stored == unsigned_sum || stored == signed_sum {
            return true;
        }
    }
    // Fallback if a tiny missing segment 0 zeroed [0..256) (including the checksum field) while
    // leaving the POSIX ustar / GNU tar magic intact at [257..265).
    is_all_zero(&hdr[..256])
        && ((&hdr[257..263] == b"ustar\0" && &hdr[263..265] == b"00")
            || &hdr[257..265] == b"ustar  \0")
}

#[inline]
fn read_rar5_vint(data: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let limit = data.len().min(10);
    let mut i = 0usize;
    while i < limit {
        let b = data[i];
        val |= ((b & 0x7F) as u64) << shift;
        i += 1;
        if (b & 0x80) == 0 {
            return Some((val, i));
        }
        shift += 7;
    }
    None
}

/// Return `true` when `pkt_off` is immediately preceded by a TAR, RAR5 `HEAD_FILE`, RAR4
/// `HEAD_FILE`, or ZIP `PK\x03\x04` local file header, proving the `PAR2\0PKT` bytes belong to an
/// uncompressed `.par2` stored inside a container archive rather than a standalone PAR2 volume.
fn is_preceded_by_container_header(
    f: &mut std::fs::File,
    pkt_off: u64,
    win_buf: &mut Vec<u8>,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    let win_len = pkt_off.min(CONTAINER_HDR_WINDOW_MAX as u64) as usize;
    if win_len < 15 {
        return false;
    }
    let window_start = pkt_off - win_len as u64;
    win_buf.resize(win_len, 0);
    let win = &mut win_buf[..win_len];
    if f.seek(SeekFrom::Start(window_start)).is_err() || f.read_exact(win).is_err() {
        return false;
    }

    // 1) TAR 512-byte header immediately before a 512-byte-aligned payload offset.
    if pkt_off >= 512 && pkt_off.is_multiple_of(512) {
        let tar_hdr: &[u8; 512] = win[win_len - 512..win_len].try_into().unwrap();
        if is_valid_tar_header(tar_hdr) {
            return true;
        }
    }

    // 2) RAR5 `HEAD_FILE` (type 2, HFL_DATA set) ending at exact `pkt_off` with valid CRC32.
    for c in 0..=win_len.saturating_sub(15) {
        let rem = win_len - c - 4;
        // Fast rejection before decoding the header-size vint: a 1-byte vint encodes at most
        // 127 (total <= 128) and a 2-byte vint at most 16,383 (total <= 16,385).
        if rem > 128 && win[c + 4] < 0x80 {
            continue;
        }
        if rem > 16_385 && win[c + 5] < 0x80 {
            continue;
        }
        let Some((hdr_size, size_len)) = read_rar5_vint(&win[c + 4..]) else {
            continue;
        };
        if hdr_size < 2 || hdr_size > win_len as u64 {
            continue;
        }
        let body_start = c + 4 + size_len;
        if body_start + hdr_size as usize != win_len {
            continue;
        }
        let body = &win[body_start..];
        let Some((head_type, type_len)) = read_rar5_vint(body) else {
            continue;
        };
        if head_type != 2 {
            continue;
        }
        let Some((head_flags, _)) = read_rar5_vint(&body[type_len..]) else {
            continue;
        };
        if (head_flags & 0x0002) == 0 {
            continue;
        }
        let expected_crc = u32::from_le_bytes(win[c..c + 4].try_into().unwrap());
        if crc32fast::hash(&win[c + 4..]) == expected_crc {
            return true;
        }
    }

    // 3) RAR4 `HEAD_FILE` (type 0x74) ending at exact `pkt_off` with valid 16-bit CRC.
    if win_len >= 32 {
        let rar4_start = win_len.saturating_sub(u16::MAX as usize);
        for c in rar4_start..=win_len - 32 {
            if win[c + 2] != 0x74 {
                continue;
            }
            let head_size = u16::from_le_bytes([win[c + 5], win[c + 6]]) as usize;
            if head_size < 32 || c + head_size != win_len {
                continue;
            }
            let name_size = u16::from_le_bytes([win[c + 26], win[c + 27]]) as usize;
            if name_size == 0 || 32 + name_size > head_size {
                continue;
            }
            if !(0x30..=0x35).contains(&win[c + 25]) {
                continue;
            }
            let expected_crc = u16::from_le_bytes([win[c], win[c + 1]]);
            let actual_crc = (crc32fast::hash(&win[c + 2..]) & 0xFFFF) as u16;
            if actual_crc == expected_crc {
                return true;
            }
        }
    }

    // 4) ZIP local file header (`PK\x03\x04`) ending at exact `pkt_off`.
    if win_len >= 30 {
        let limit = win_len - 30;
        let mut rel = 0usize;
        while rel <= limit {
            let Some(off) = win[rel..=limit].iter().position(|&b| b == b'P') else {
                break;
            };
            let c = rel + off;
            if &win[c..c + 4] == b"PK\x03\x04" {
                let fname_len = u16::from_le_bytes([win[c + 26], win[c + 27]]) as usize;
                let extra_len = u16::from_le_bytes([win[c + 28], win[c + 29]]) as usize;
                if fname_len > 0 && 30 + fname_len + extra_len == win_len - c {
                    return true;
                }
            }
            rel = c + 1;
        }
    }

    false
}

/// Return `true` when a zero-prefixed file carries a known disk-image or filesystem superblock
/// signature:
/// - GPT header (`EFI PART` + revision 1.0) at `0x200` (512B LBA1) or `0x1000` (4096B LBA1),
/// - ext2/3/4 superblock (`0xEF53` + valid non-zero inode/block/group geometry) at `0x400`,
/// - ISO 9660 or UDF / ECMA-167 Volume Descriptor at standard 2048-byte (`0x8000`..=`0x9800`)
///   or raw 2352-byte CD (`0x9310`/`0x9318`) sector offsets,
/// - Btrfs primary superblock (`_BHRfS_M`) at `0x10040`.
///
/// Restores the file cursor to offset `8` when returning `false`.
fn has_disk_image_or_fs_signature(f: &mut std::fs::File, file_len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    // 1) GPT header at LBA 1 (512-byte or 4096-byte sectors).
    for off in [0x200u64, 0x1000u64] {
        if file_len < off + 12 {
            continue;
        }
        let mut g = [0u8; 12];
        if f.seek(SeekFrom::Start(off)).is_ok()
            && f.read_exact(&mut g).is_ok()
            && &g[..8] == b"EFI PART"
            && &g[8..12] == b"\x00\x00\x01\x00"
        {
            return true;
        }
    }

    // 2) ext2/3/4 superblock (magic 0xEF53 at +0x38) or HFS+/HFSX volume header (`H+`/`HX`
    //    with version 4/5 and valid power-of-two block size at +0x28) at byte offset 0x400.
    if file_len >= 0x460 {
        let mut sb = [0u8; 0x60];
        if f.seek(SeekFrom::Start(0x400)).is_ok() && f.read_exact(&mut sb).is_ok() {
            let hfs_ver = u16::from_be_bytes([sb[0x02], sb[0x03]]);
            let hfs_block_size = u32::from_be_bytes([sb[0x28], sb[0x29], sb[0x2A], sb[0x2B]]);
            let hfs_total_blocks = u32::from_be_bytes([sb[0x2C], sb[0x2D], sb[0x2E], sb[0x2F]]);
            if (&sb[0..2] == b"H+" || &sb[0..2] == b"HX")
                && matches!(hfs_ver, 4 | 5)
                && hfs_block_size >= 512
                && hfs_block_size.is_power_of_two()
                && hfs_total_blocks > 0
            {
                return true;
            }
            let s_magic = u16::from_le_bytes([sb[0x38], sb[0x39]]);
            let s_inodes_count = u32::from_le_bytes([sb[0x00], sb[0x01], sb[0x02], sb[0x03]]);
            let s_blocks_count_lo = u32::from_le_bytes([sb[0x04], sb[0x05], sb[0x06], sb[0x07]]);
            let s_log_block_size = u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1A], sb[0x1B]]);
            let s_blocks_per_group = u32::from_le_bytes([sb[0x20], sb[0x21], sb[0x22], sb[0x23]]);
            let s_inodes_per_group = u32::from_le_bytes([sb[0x28], sb[0x29], sb[0x2A], sb[0x2B]]);
            if s_magic == 0xEF53
                && s_inodes_count > 0
                && s_blocks_count_lo > 0
                && s_log_block_size <= 6
                && s_blocks_per_group > 0
                && s_inodes_per_group > 0
            {
                return true;
            }
        }
    }

    // 3) ISO 9660 & UDF / ECMA-167 volume descriptors.
    const OFFSETS: [u64; 6] = [0x8000, 0x8800, 0x9000, 0x9800, 0x9310, 0x9318];
    let mut d = [0u8; 7];
    for off in OFFSETS {
        if file_len < off + 7 {
            continue;
        }
        if f.seek(SeekFrom::Start(off)).is_err() || f.read_exact(&mut d).is_err() {
            continue;
        }
        let is_iso = &d[1..6] == b"CD001" && d[6] == 0x01 && (d[0] <= 2 || d[0] == 0xFF);
        let is_udf = d[0] == 0x00
            && d[6] == 0x01
            && matches!(
                &d[1..6],
                b"BEA01" | b"NSR02" | b"NSR03" | b"BOOT2" | b"TEA01"
            );
        if is_iso || is_udf {
            return true;
        }
    }

    // 4) Btrfs primary superblock magic at 0x10040 (64 KiB + 0x40).
    if file_len >= 0x10048 {
        let mut b = [0u8; 8];
        if f.seek(SeekFrom::Start(0x10040)).is_ok()
            && f.read_exact(&mut b).is_ok()
            && &b == b"_BHRfS_M"
        {
            return true;
        }
    }

    let _ = f.seek(SeekFrom::Start(8));
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainVerifyResult {
    Valid,
    Invalid,
    ContainerDetected,
    BudgetExhausted,
    SetIdMismatch,
}

struct Par2ScanState {
    remaining_wasted_resync_budget: u64,
    remaining_total_resync_budget: u64,
    remaining_container_probe_budget: u64,
    remaining_chain_steps: u64,
    dead_chain_offsets: HashSet<u64>,
    chain_buf: Vec<u8>,
    chain_win_start: u64,
    chain_win_len: usize,
    container_win_buf: Vec<u8>,
    hole_buf: Vec<u8>,
    hole_work: Vec<u8>,
}

/// Bounded checkpoint collector for failed packet chains. Uses power-of-2 thinning so even a
/// multi-million-packet chain never allocates more than `cap` entries while still preserving
/// uniformly spaced checkpoints spanning the entire chain plus the final visited offset.
struct VisitedCheckpoints {
    offsets: Vec<u64>,
    stride: usize,
    count: usize,
    last: Option<u64>,
    cap: usize,
}

impl VisitedCheckpoints {
    fn new(cap: usize) -> Self {
        Self {
            offsets: Vec::new(),
            stride: 1,
            count: 0,
            last: None,
            cap,
        }
    }

    fn record(&mut self, offset: u64) {
        self.last = Some(offset);
        if self.cap == 0 {
            self.count += 1;
            return;
        }
        if self.count.is_multiple_of(self.stride) {
            if self.offsets.len() >= self.cap {
                let mut write = 0usize;
                for read in (0..self.offsets.len()).step_by(2) {
                    self.offsets[write] = self.offsets[read];
                    write += 1;
                }
                self.offsets.truncate(write);
                self.stride = self.stride.saturating_mul(2);
            }
            if self.count.is_multiple_of(self.stride) {
                self.offsets.push(offset);
            }
        }
        self.count += 1;
    }

    fn commit_into(self, dead: &mut HashSet<u64>, max_entries: usize) {
        let avail = max_entries.saturating_sub(dead.len());
        if avail == 0 {
            return;
        }
        if self.offsets.len() < avail {
            dead.extend(self.offsets);
            if let Some(last) = self.last {
                dead.insert(last);
            }
        } else if avail == 1 {
            if let Some(last) = self.last.or_else(|| self.offsets.last().copied()) {
                dead.insert(last);
            }
        } else {
            let budget = avail - 1;
            let step = (self.offsets.len() / budget).max(1);
            for &off in self.offsets.iter().step_by(step).take(budget) {
                dead.insert(off);
            }
            if let Some(last) = self.last {
                dead.insert(last);
            }
        }
    }
}

/// Lightweight 64 KiB buffered sequential forward reader for packet headers and tiny EOF tails.
/// Persists its buffered window in `Par2ScanState` across candidate verifications so adjacent
/// candidates are served from memory with zero syscalls; any direct `File` access via `file_mut()`
/// invalidates the window and marks `touched_file = true`.
struct ChainReader<'a> {
    file: &'a mut std::fs::File,
    file_len: u64,
    buf: &'a mut Vec<u8>,
    win_start: &'a mut u64,
    win_len: &'a mut usize,
    touched_file: bool,
}

impl<'a> ChainReader<'a> {
    const BUF_LEN: usize = 64 * 1024;

    fn new(
        file: &'a mut std::fs::File,
        file_len: u64,
        buf: &'a mut Vec<u8>,
        win_start: &'a mut u64,
        win_len: &'a mut usize,
    ) -> Self {
        if buf.len() != Self::BUF_LEN {
            buf.resize(Self::BUF_LEN, 0);
            *win_start = 0;
            *win_len = 0;
        }
        Self {
            file,
            file_len,
            buf,
            win_start,
            win_len,
            touched_file: false,
        }
    }

    fn invalidate(&mut self) {
        *self.win_start = 0;
        *self.win_len = 0;
    }

    fn file_mut(&mut self) -> &mut std::fs::File {
        self.touched_file = true;
        self.invalidate();
        self.file
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> bool {
        use std::io::{Read, Seek, SeekFrom};

        if out.is_empty() {
            return true;
        }
        if out.len() > self.buf.len() {
            return false;
        }
        if offset >= *self.win_start {
            let rel = offset - *self.win_start;
            if rel <= *self.win_len as u64 {
                let rel = rel as usize;
                if *self.win_len - rel >= out.len() {
                    out.copy_from_slice(&self.buf[rel..rel + out.len()]);
                    return true;
                }
            }
        }
        self.invalidate();
        let want = self
            .file_len
            .saturating_sub(offset)
            .min(self.buf.len() as u64) as usize;
        if want < out.len() {
            return false;
        }
        self.touched_file = true;
        if self.file.seek(SeekFrom::Start(offset)).is_err() {
            return false;
        }
        let mut filled = 0usize;
        while filled < want {
            match self.file.read(&mut self.buf[filled..want]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if filled < out.len() {
            return false;
        }
        *self.win_start = offset;
        *self.win_len = filled;
        out.copy_from_slice(&self.buf[..out.len()]);
        true
    }
}

/// Verify that valid `PAR2\0PKT` packets starting at `start_off` chain contiguously all the way
/// to `file_len` with a consistent 16-byte `recovery_set_id` (tolerating interior/trailing
/// all-zero missing-segment holes and a truncated final packet or header when the final segment is
/// also missing before `set_len`). Rejects uncompressed `-m0` RAR/TAR/ZIP archives that happen to
/// contain an embedded `.par2` file.
///
/// Assumes the caller already handled container lookback for `start_off` (or will check on
/// `Valid`). Uses separated wasted-resync (256 MiB), total-resync (2 GiB), and total packet-step
/// (`max(file_len / 32, 262_144)`) budgets in `state`, and records strided failed-chain
/// checkpoints in `dead_chain_offsets` (bounded to 262,144 entries / ~4 MiB) so chained candidates
/// never cause quadratic blowups regardless of chain length.
///
/// Returns `(result, touched_file)` where `touched_file` is `true` iff the underlying `File`
/// cursor was moved (allowing callers to skip redundant re-seeks on cache hits).
fn verify_par2_packet_chain_to_eof(
    f: &mut std::fs::File,
    file_len: u64,
    start_off: u64,
    state: &mut Par2ScanState,
) -> (ChainVerifyResult, bool) {
    use std::io::{Read, Seek, SeekFrom};

    const HOLE_SCAN_CHUNK: usize = 64 * 1024;
    const MAX_PER_HOLE_RESYNC_NONZERO: u64 = 256 * 1024 * 1024;
    const MAX_DEAD_CHAIN_OFFSETS: usize = 262_144;

    let mut reader = ChainReader::new(
        f,
        file_len,
        &mut state.chain_buf,
        &mut state.chain_win_start,
        &mut state.chain_win_len,
    );
    let mut pos = start_off;
    let mut hdr = [0u8; PAR2_HDR_LEN];
    let mut packets_seen = 0usize;
    let mut expected_set_id = [0u8; 16];
    let mut visited = VisitedCheckpoints::new(MAX_DEAD_CHAIN_OFFSETS);

    let result = 'verify: {
        while pos < file_len {
            if state.dead_chain_offsets.contains(&pos) {
                break 'verify ChainVerifyResult::Invalid;
            }
            if state.remaining_chain_steps == 0 {
                break 'verify ChainVerifyResult::BudgetExhausted;
            }
            state.remaining_chain_steps -= 1;
            if file_len - pos < PAR2_HDR_LEN as u64 {
                if packets_seen == 0 {
                    break 'verify ChainVerifyResult::Invalid;
                }
                let rem = (file_len - pos) as usize;
                let mut tail = [0u8; PAR2_HDR_LEN];
                if !reader.read_at(pos, &mut tail[..rem]) {
                    break 'verify ChainVerifyResult::Invalid;
                }
                let t = &tail[..rem];
                break 'verify if is_all_zero(t)
                    || is_truncated_par2_header_prefix(t, &expected_set_id)
                {
                    ChainVerifyResult::Valid
                } else {
                    ChainVerifyResult::Invalid
                };
            }
            if !reader.read_at(pos, &mut hdr) {
                break 'verify ChainVerifyResult::Invalid;
            }
            if &hdr[0..8] == PAR2_MAGIC && is_known_par2_packet_type(&hdr[48..64]) {
                let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                let Some(next_pos) = pos.checked_add(pkt_len) else {
                    break 'verify ChainVerifyResult::Invalid;
                };
                if pkt_len < PAR2_HDR_LEN as u64
                    || !pkt_len.is_multiple_of(4)
                    || pkt_len > MAX_PAR2_PKT_LEN
                {
                    break 'verify ChainVerifyResult::Invalid;
                }
                if packets_seen == 0 {
                    expected_set_id.copy_from_slice(&hdr[32..48]);
                } else if hdr[32..48] != expected_set_id {
                    break 'verify ChainVerifyResult::SetIdMismatch;
                }
                if next_pos <= file_len {
                    visited.record(pos);
                    pos = next_pos;
                    packets_seen += 1;
                    continue;
                }
                // Truncated final packet at EOF (missing final segment before `set_len`).
                if packets_seen >= 1 {
                    break 'verify ChainVerifyResult::Valid;
                }
                // Very first surviving packet after missing seg 0 was also truncated by a missing
                // final segment: accept when it carries non-zero packet MD5 and recovery set ID,
                // rejecting synthetic/zeroed bogus headers.
                if hdr[16..32] != [0u8; 16] && hdr[32..48] != [0u8; 16] {
                    break 'verify ChainVerifyResult::Valid;
                }
                visited.record(pos);
                break 'verify ChainVerifyResult::Invalid;
            }
            // Tolerate an interior missing segment ending 1..=7 bytes into a PAR2 packet header once
            // at least one complete PAR2 packet has already been verified.
            if packets_seen >= 1 {
                if let Some(pkt_len) = leading_zero_masked_par2_pkt_len(&hdr) {
                    if hdr[32..48] != expected_set_id {
                        break 'verify ChainVerifyResult::SetIdMismatch;
                    }
                    let Some(next_pos) = pos.checked_add(pkt_len) else {
                        break 'verify ChainVerifyResult::Invalid;
                    };
                    if next_pos <= file_len {
                        visited.record(pos);
                        pos = next_pos;
                        packets_seen += 1;
                        continue;
                    }
                    // Truncated final packet at EOF (missing final segment before `set_len`).
                    break 'verify ChainVerifyResult::Valid;
                }
            }
            // Tolerate either a zero-filled missing-segment hole at `pos`, or a 64-byte packet header
            // split by a missing segment (valid truncated PAR2 header prefix zero-padded to byte 64)
            // once at least one complete PAR2 packet has already been verified.
            let hole_scan_start = if hdr[0..8] == [0u8; 8] {
                pos
            } else if packets_seen >= 1 {
                let nz_len = hdr.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                if nz_len > 0 && nz_len < PAR2_HDR_LEN {
                    if is_truncated_par2_header_prefix(&hdr[..nz_len], &expected_set_id) {
                        pos + PAR2_HDR_LEN as u64
                    } else if nz_len >= 48
                        && is_truncated_par2_header_prefix(
                            &hdr[..nz_len],
                            hdr[32..48].try_into().unwrap(),
                        )
                    {
                        break 'verify ChainVerifyResult::SetIdMismatch;
                    } else {
                        // Non-zero non-PAR2 data (e.g., RAR HEAD_ENDARC or next archive entry)
                        // immediately follows the embedded PAR2 packet: not a PAR2 volume.
                        break 'verify ChainVerifyResult::Invalid;
                    }
                } else {
                    break 'verify ChainVerifyResult::Invalid;
                }
            } else {
                break 'verify ChainVerifyResult::Invalid;
            };
            // Tolerate an interior or trailing zero-filled missing-segment hole: skip zeros and
            // confirm either EOF or another valid `PAR2\0PKT` packet matching `expected_set_id`
            // resuming after the hole.
            let hole_file = reader.file_mut();
            if hole_file.seek(SeekFrom::Start(hole_scan_start)).is_err() {
                break 'verify ChainVerifyResult::Invalid;
            }
            if state.hole_buf.len() != HOLE_SCAN_CHUNK {
                state.hole_buf.resize(HOLE_SCAN_CHUNK, 0);
            }
            let work_len = HOLE_SCAN_CHUNK + PAR2_HDR_LEN - 1;
            if state.hole_work.len() != work_len {
                state.hole_work.resize(work_len, 0);
            }
            let per_hole_cap =
                MAX_PER_HOLE_RESYNC_NONZERO.min(state.remaining_wasted_resync_budget);
            let mut hole_nonzero = 0u64;
            let mut scan_pos = hole_scan_start;
            let mut found_next_pkt: Option<u64> = None;
            let mut saw_nonzero_after_hole = false;
            let mut carry = 0usize;
            let mut work_start = scan_pos;

            while scan_pos < file_len {
                let to_read = (file_len - scan_pos).min(HOLE_SCAN_CHUNK as u64) as usize;
                let n = match hole_file.read(&mut state.hole_buf[..to_read]) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break 'verify ChainVerifyResult::Invalid,
                };
                let chunk_is_zero = is_all_zero(&state.hole_buf[..n]);
                if carry == 0 && chunk_is_zero {
                    scan_pos += n as u64;
                    work_start = scan_pos;
                    continue;
                }
                state.hole_work[carry..carry + n].copy_from_slice(&state.hole_buf[..n]);
                let valid = carry + n;
                if !chunk_is_zero {
                    saw_nonzero_after_hole = true;
                    if state.remaining_total_resync_budget == 0 || per_hole_cap == 0 {
                        break 'verify ChainVerifyResult::BudgetExhausted;
                    }
                    hole_nonzero = hole_nonzero.saturating_add(n as u64);
                    state.remaining_total_resync_budget =
                        state.remaining_total_resync_budget.saturating_sub(n as u64);
                }
                if valid >= PAR2_HDR_LEN {
                    let limit = valid - PAR2_HDR_LEN + 1;
                    let mut rel = 0usize;
                    while rel < limit {
                        let Some(off) = state.hole_work[rel..limit].iter().position(|&b| b == b'P')
                        else {
                            break;
                        };
                        let cand = rel + off;
                        let h = &state.hole_work[cand..cand + PAR2_HDR_LEN];
                        if &h[0..8] == PAR2_MAGIC && is_known_par2_packet_type(&h[48..64]) {
                            let plen = u64::from_le_bytes(h[8..16].try_into().unwrap());
                            let poff = work_start + cand as u64;
                            if poff.is_multiple_of(4)
                                && plen >= PAR2_HDR_LEN as u64
                                && plen.is_multiple_of(4)
                                && plen <= MAX_PAR2_PKT_LEN
                            {
                                if h[32..48] != expected_set_id {
                                    break 'verify ChainVerifyResult::SetIdMismatch;
                                }
                                found_next_pkt = Some(poff);
                                break;
                            }
                        }
                        rel = cand + 1;
                    }
                    if found_next_pkt.is_some() {
                        break;
                    }
                }
                if !chunk_is_zero {
                    if state.remaining_total_resync_budget == 0 {
                        break 'verify ChainVerifyResult::BudgetExhausted;
                    }
                    if hole_nonzero >= per_hole_cap {
                        state.remaining_wasted_resync_budget = state
                            .remaining_wasted_resync_budget
                            .saturating_sub(hole_nonzero);
                        if state.remaining_wasted_resync_budget == 0 {
                            break 'verify ChainVerifyResult::BudgetExhausted;
                        }
                        break 'verify ChainVerifyResult::Invalid;
                    }
                }
                let keep = valid.min(PAR2_HDR_LEN - 1);
                if is_all_zero(&state.hole_work[valid - keep..valid]) {
                    carry = 0;
                    work_start = scan_pos + n as u64;
                } else {
                    let advance = valid - keep;
                    if advance > 0 {
                        state.hole_work.copy_within(advance..valid, 0);
                        work_start += advance as u64;
                    }
                    carry = keep;
                }
                scan_pos += n as u64;
            }
            if let Some(next_pkt) = found_next_pkt {
                if state.dead_chain_offsets.contains(&next_pkt) {
                    state.remaining_wasted_resync_budget = state
                        .remaining_wasted_resync_budget
                        .saturating_sub(hole_nonzero);
                    if state.remaining_wasted_resync_budget == 0 {
                        break 'verify ChainVerifyResult::BudgetExhausted;
                    }
                    break 'verify ChainVerifyResult::Invalid;
                }
                let win_len = next_pkt.min(CONTAINER_HDR_WINDOW_MAX as u64);
                if win_len >= 15 && state.remaining_container_probe_budget >= win_len {
                    state.remaining_container_probe_budget -= win_len;
                    if is_preceded_by_container_header(
                        hole_file,
                        next_pkt,
                        &mut state.container_win_buf,
                    ) {
                        break 'verify ChainVerifyResult::ContainerDetected;
                    }
                }
                pos = next_pkt;
                continue;
            }
            // Reached EOF through pure zeros (missing trailing segment) after >= 1 valid PAR2 packet.
            if !saw_nonzero_after_hole && packets_seen > 0 {
                break 'verify ChainVerifyResult::Valid;
            }
            state.remaining_wasted_resync_budget = state
                .remaining_wasted_resync_budget
                .saturating_sub(hole_nonzero);
            if state.remaining_wasted_resync_budget == 0 {
                break 'verify ChainVerifyResult::BudgetExhausted;
            }
            break 'verify ChainVerifyResult::Invalid;
        }

        if packets_seen > 0 && pos == file_len {
            ChainVerifyResult::Valid
        } else {
            ChainVerifyResult::Invalid
        }
    };

    let touched_file = reader.touched_file;

    if result == ChainVerifyResult::Invalid {
        visited.commit_into(&mut state.dead_chain_offsets, MAX_DEAD_CHAIN_OFFSETS);
    }
    (result, touched_file)
}

/// Stream-scan a zero-prefixed file (starting at offset 8) in overlapping 64 KiB chunks for a
/// valid 4-byte-aligned 64-byte PAR2 packet header (`PAR2\0PKT`, known 16-byte PAR 2.0 packet
/// type, aligned bounded length) that chains contiguously to EOF with a consistent
/// `recovery_set_id`. All-zero chunks are skipped without scanning or copying. Budgets are
/// separated cleanly:
/// - Outer scan: 256 MiB non-zero bytes (finding the first surviving packet after missing seg 0).
/// - Wasted hole resyncs: 256 MiB non-zero bytes (only charged when a hole resync fails).
/// - Total hole resyncs: 2 GiB hard linear safety ceiling across all holes (including successful
///   multi-hole large-slice volumes).
/// - Total chain verification steps: `max(file_len / 32, 262_144)` (2x the theoretical maximum
///   number of 64-byte packets in `file_len`).
/// - Container header lookback: 16 MiB total lookback bytes with buffer reuse, plus a single
///   final guard before accepting any candidate whose pre-probe was skipped.
fn scan_zero_prefixed_par2_file(f: &mut std::fs::File, file_len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    const CHUNK_LEN: usize = 64 * 1024;
    const MAX_OUTER_NONZERO_SCAN: u64 = 256 * 1024 * 1024;
    const MAX_WASTED_RESYNC_NONZERO: u64 = 256 * 1024 * 1024;
    const MAX_TOTAL_RESYNC_NONZERO: u64 = 2 * 1024 * 1024 * 1024;
    const MAX_CONTAINER_PROBE_BYTES: u64 = 16 * 1024 * 1024;

    if file_len < 8 + PAR2_HDR_LEN as u64 {
        return false;
    }

    if has_disk_image_or_fs_signature(f, file_len) {
        return false;
    }
    if f.seek(SeekFrom::Start(8)).is_err() {
        return false;
    }

    let mut buf = vec![0u8; CHUNK_LEN + PAR2_HDR_LEN - 1];
    let mut buf_start = 8u64;
    let mut read_pos = 8u64;
    let mut carry = 0usize;
    let mut remaining_outer_nonzero = MAX_OUTER_NONZERO_SCAN;
    let mut state = Par2ScanState {
        remaining_wasted_resync_budget: MAX_WASTED_RESYNC_NONZERO,
        remaining_total_resync_budget: MAX_TOTAL_RESYNC_NONZERO,
        remaining_container_probe_budget: MAX_CONTAINER_PROBE_BYTES,
        remaining_chain_steps: (file_len / 32).max(262_144),
        dead_chain_offsets: HashSet::new(),
        chain_buf: Vec::new(),
        chain_win_start: 0,
        chain_win_len: 0,
        container_win_buf: Vec::new(),
        hole_buf: Vec::new(),
        hole_work: Vec::new(),
    };

    loop {
        let n = match f.read(&mut buf[carry..carry + CHUNK_LEN]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        read_pos += n as u64;
        let valid = carry + n;
        if is_all_zero(&buf[..valid]) {
            buf_start += valid as u64;
            carry = 0;
            continue;
        }
        if !is_all_zero(&buf[carry..valid]) {
            remaining_outer_nonzero = remaining_outer_nonzero.saturating_sub(n as u64);
        }
        if valid >= PAR2_HDR_LEN {
            let limit = valid - PAR2_HDR_LEN + 1;
            let mut rel = 0usize;
            while rel < limit {
                let Some(off) = buf[rel..limit].iter().position(|&b| b == b'P') else {
                    break;
                };
                let cand = rel + off;
                let hdr = &buf[cand..cand + PAR2_HDR_LEN];
                if &hdr[0..8] == PAR2_MAGIC && is_known_par2_packet_type(&hdr[48..64]) {
                    let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                    let pkt_off = buf_start + cand as u64;
                    if pkt_len >= PAR2_HDR_LEN as u64
                        && pkt_len.is_multiple_of(4)
                        && pkt_len <= MAX_PAR2_PKT_LEN
                    {
                        if state.dead_chain_offsets.contains(&pkt_off) {
                            rel = cand + 1;
                            continue;
                        }
                        let mut need_reseek = false;
                        let mut probed = false;
                        let win_len = pkt_off.min(CONTAINER_HDR_WINDOW_MAX as u64);
                        if win_len >= 15 && state.remaining_container_probe_budget >= win_len {
                            state.remaining_container_probe_budget -= win_len;
                            probed = true;
                            need_reseek = true;
                            if is_preceded_by_container_header(
                                f,
                                pkt_off,
                                &mut state.container_win_buf,
                            ) {
                                return false;
                            }
                        }
                        if pkt_off.is_multiple_of(4) {
                            let (verify_res, chain_touched_file) =
                                verify_par2_packet_chain_to_eof(f, file_len, pkt_off, &mut state);
                            if chain_touched_file {
                                need_reseek = true;
                            }
                            match verify_res {
                                ChainVerifyResult::Valid => {
                                    if !probed
                                        && win_len >= 15
                                        && is_preceded_by_container_header(
                                            f,
                                            pkt_off,
                                            &mut state.container_win_buf,
                                        )
                                    {
                                        return false;
                                    }
                                    return true;
                                }
                                ChainVerifyResult::ContainerDetected
                                | ChainVerifyResult::BudgetExhausted
                                | ChainVerifyResult::SetIdMismatch => return false,
                                ChainVerifyResult::Invalid => {}
                            }
                        }
                        if need_reseek && f.seek(SeekFrom::Start(read_pos)).is_err() {
                            return false;
                        }
                    }
                }
                rel = cand + 1;
            }
        }
        if remaining_outer_nonzero == 0 {
            return false;
        }
        let keep = valid.min(PAR2_HDR_LEN - 1);
        if is_all_zero(&buf[valid - keep..valid]) {
            buf_start += valid as u64;
            carry = 0;
        } else {
            let advance = valid - keep;
            if advance > 0 {
                buf.copy_within(advance..valid, 0);
                buf_start += advance as u64;
            }
            carry = keep;
        }
    }

    false
}

/// Returns `true` iff `path` is a primary PAR2 file: explicit `.par2` extension (case-insensitive)
/// OR a regular file (without a known non-PAR2 extension) whose leading 8 bytes at offset 0 match
/// exact `PAR2\0PKT`. Never runs zero-prefixed heuristic scanning.
pub(crate) fn is_primary_par2_file_path(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".par2") {
        return true;
    }
    if has_known_non_par2_extension(&lower) {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() < 64 {
        return false;
    }
    let mut magic = [0u8; 8];
    std::io::Read::read_exact(&mut f, &mut magic).is_ok() && &magic == PAR2_MAGIC
}

pub(crate) fn is_par2_file_path(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".par2") {
        return true;
    }
    if has_known_non_par2_extension(&lower) {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let file_len = meta.len();
    if file_len < 64 {
        return false;
    }
    let mut magic = [0u8; 8];
    if std::io::Read::read_exact(&mut f, &mut magic).is_err() {
        return false;
    }
    if &magic == PAR2_MAGIC {
        return true;
    }
    if magic == [0u8; 8] {
        return scan_zero_prefixed_par2_file(&mut f, file_len);
    }
    false
}

/// Collect paths of active job files in `work_dir` whose leading bytes `[0..8)` are known to be
/// authentically downloaded and intact on disk (either the file finalized completely with zero
/// missing segments, or — when `allow_partial_verified_prefix` is true after clean download flush
/// — a verified segment covering `[0..8)` was committed). A real Usenet PAR2 file with an intact
/// segment 0 always starts with `PAR2\0PKT`, never `[0u8; 8]`, so zero-prefixed heuristic PAR2
/// scanning must never run on these paths.
pub(crate) fn collect_intact_prefix_paths_for_files(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    files: &[JobFileRecord],
    allow_partial_verified_prefix: bool,
) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    for f in files {
        if f.deleted {
            continue;
        }
        let path = work_dir.join(&f.filename);
        if f.completed {
            if !allow_partial_verified_prefix {
                let expected_len = f.actual_total_size;
                let disk_ok = std::fs::metadata(&path)
                    .map(|m| m.is_file() && expected_len.map_or(m.len() > 0, |sz| m.len() == sz))
                    .unwrap_or(false);
                if !disk_ok {
                    continue;
                }
            }
            let segs_ok = match store.get_file_segments(nzo_id, f.file_index) {
                Ok(segs) if !segs.is_empty() => {
                    segs.iter().all(|s| s.state == SegmentState::Verified)
                        || segs.iter().any(|s| {
                            s.state == SegmentState::Verified
                                && s.offset == Some(0)
                                && s.decoded_len.is_some_and(|l| l >= 8)
                        })
                }
                _ => true,
            };
            if segs_ok {
                out.insert(path);
            }
        } else if allow_partial_verified_prefix {
            if let Ok(segs) = store.get_file_segments(nzo_id, f.file_index) {
                if segs.iter().any(|s| {
                    s.state == SegmentState::Verified
                        && s.offset == Some(0)
                        && s.decoded_len.is_some_and(|l| l >= 8)
                }) {
                    out.insert(path);
                }
            }
        }
    }
    out
}

pub(crate) fn collect_intact_prefix_paths(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    allow_partial_verified_prefix: bool,
) -> HashSet<PathBuf> {
    let Ok(files) = store.get_job_files(nzo_id) else {
        return HashSet::new();
    };
    collect_intact_prefix_paths_for_files(
        store,
        nzo_id,
        work_dir,
        &files,
        allow_partial_verified_prefix,
    )
}

pub(super) fn find_par2_files_with_intact(
    dir: &Path,
    intact_downloaded_paths: &HashSet<PathBuf>,
) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if !p.is_file() {
            continue;
        }
        let is_par2 = if intact_downloaded_paths.contains(&p) {
            is_primary_par2_file_path(&p)
        } else {
            is_par2_file_path(&p)
        };
        if is_par2 {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

#[allow(dead_code)]
pub(super) fn find_par2_files(dir: &Path) -> Result<Vec<PathBuf>> {
    find_par2_files_with_intact(dir, &HashSet::new())
}

pub(super) fn find_sfv_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_file() {
            let lower = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if lower.ends_with(".sfv") {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

const CP1252_80_9F: [char; 32] = [
    '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}', '\u{017D}', '\u{FFFD}',
    '\u{FFFD}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
];

pub(super) fn split_sfv_lines(raw: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'\n' => {
                lines.push(&raw[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                lines.push(&raw[start..i]);
                if i + 1 < raw.len() && raw[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
            }
            _ => {
                i += 1;
            }
        }
    }
    if start < raw.len() {
        lines.push(&raw[start..]);
    }
    lines
}

pub(super) fn decode_cp1252(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = match b {
            0x80..=0x9F => CP1252_80_9F[(b - 0x80) as usize],
            _ => char::from(b),
        };
        out.push(ch);
    }
    out
}

pub(super) fn has_unsafe_sfv_path(fname_norm: &str) -> bool {
    use std::path::Component;

    let bytes = fname_norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    Path::new(fname_norm).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn is_sfv_auxiliary_file(
    name: &str,
    path: &Path,
    has_non_aux_data_file: bool,
    quick_check_ext_ignore: &[String],
) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".sfv")
        || lower.ends_with(".par2")
        || nzbrush_core::rar_recovery::is_rar_rev_file(path)
        || (has_non_aux_data_file
            && nzbrush_core::par2::is_quick_check_ignored_file(name, quick_check_ext_ignore))
}

fn is_dedup_sibling_name(cand_name: &str, target_leaf: &str) -> bool {
    let cand_key = super::dedup_base_key(cand_name);
    let target_key = super::dedup_base_key(target_leaf);
    let target_lower = target_leaf.to_lowercase();
    let cand_lower = cand_name.to_lowercase();
    cand_key == target_key || cand_key == target_lower || cand_lower == target_key
}

fn crc32_file_cached(
    path: &Path,
    crc_cache: &mut HashMap<PathBuf, u32>,
    buf: &mut [u8],
) -> Result<u32> {
    use std::io::Read;

    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(&cached) = crc_cache.get(&key) {
        return Ok(cached);
    }
    let mut f = std::fs::File::open(path)?;
    let mut hasher = crc32fast::Hasher::new();
    loop {
        let n = f.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let crc = hasher.finalize();
    crc_cache.insert(key, crc);
    Ok(crc)
}

#[derive(Debug, Default)]
pub(super) struct SfvVerifyReport {
    pub(super) verified_count: usize,
    /// Maps lowercase canonical target leaf filename (e.g. `"x.bin"`, `"nr.part2.rar"`)
    /// to the intact on-disk dedup sibling path (e.g. `work_dir/x.1.bin`, `work_dir/nr.part2.1.rar`)
    /// that satisfied that SFV entry's exact CRC32.
    pub(super) verified_sibling_matches: HashMap<String, PathBuf>,
}

struct ParsedSfvEntry {
    fname: String,
    fname_norm: String,
    expected: u32,
}

pub(super) fn sfv_entry_subdir_lower(fname_norm: &str) -> Option<String> {
    let mut s = fname_norm;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    let (parent, _leaf) = s.rsplit_once('/')?;
    let parent = parent.trim_end_matches('/');
    if parent.is_empty() {
        None
    } else {
        Some(parent.to_lowercase())
    }
}

fn entry_subdir_exists_on_disk(dir: &Path, fname_norm: &str) -> bool {
    fname_norm.contains('/')
        && dir
            .join(fname_norm)
            .parent()
            .is_some_and(|p| p.is_dir() && !super::paths_refer_to_same_dir(p, dir))
}

#[derive(Default)]
struct FlatSubpathSfvIndex {
    /// Maps `(entry_leaf_lower, expected_crc)` to the verified on-disk path whenever a flat
    /// SFV entry (`subdir_lower.is_none()`) succeeds.
    flat_verified_targets: HashMap<(String, u32), PathBuf>,
    /// Maps `(entry_leaf_lower, expected_crc)` to `(subdir_lower, verified_path)` entries
    /// whenever a flattened subpath SFV entry (`subdir_lower == Some(sub)` and subdir absent
    /// on disk) succeeds.
    subpath_verified_targets: HashMap<(String, u32), Vec<(String, PathBuf)>>,
}

impl FlatSubpathSfvIndex {
    fn record(
        &mut self,
        dir: &Path,
        entry: &ParsedSfvEntry,
        entry_leaf_lower: &str,
        matched_path: &Path,
    ) {
        let key = (entry_leaf_lower.to_string(), entry.expected);
        match sfv_entry_subdir_lower(&entry.fname_norm) {
            None => {
                self.flat_verified_targets
                    .entry(key)
                    .or_insert_with(|| matched_path.to_path_buf());
            }
            Some(sub) if !entry_subdir_exists_on_disk(dir, &entry.fname_norm) => {
                let entries = self.subpath_verified_targets.entry(key).or_default();
                if !entries.iter().any(|(existing_sub, existing_path)| {
                    existing_sub == &sub
                        && (existing_path == matched_path
                            || super::paths_refer_to_same_file(existing_path, matched_path))
                }) {
                    entries.push((sub, matched_path.to_path_buf()));
                }
            }
            Some(_) => {}
        }
    }

    fn try_reuse(
        &mut self,
        dir: &Path,
        entry: &ParsedSfvEntry,
        entry_leaf: &str,
        entry_leaf_lower: &str,
        incomplete_job_paths: &HashSet<PathBuf>,
        verified_sibling_matches: &mut HashMap<String, PathBuf>,
    ) -> bool {
        if entry.fname_norm.is_empty() || entry.fname_norm.ends_with('/') {
            return false;
        }
        let key = (entry_leaf_lower.to_string(), entry.expected);
        match sfv_entry_subdir_lower(&entry.fname_norm) {
            None => {
                // Case A: flat entry (e.g. `x.bin`, `nr.part2.rar`) reusing a flattened subpath
                // target verified earlier for the same `(leaf_lower, expected_crc)`.
                let Some(sub_entries) = self.subpath_verified_targets.get(&key) else {
                    return false;
                };
                let Some((_, existing_path)) = sub_entries
                    .iter()
                    .find(|(_, p)| {
                        p.file_name()
                            .is_some_and(|n| n.to_string_lossy().to_lowercase() == entry_leaf_lower)
                    })
                    .or_else(|| sub_entries.first())
                else {
                    return false;
                };
                let existing_path = existing_path.clone();
                self.flat_verified_targets
                    .entry(key)
                    .or_insert_with(|| existing_path.clone());
                let existing_leaf = existing_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let existing_leaf_lower = existing_leaf.to_lowercase();
                if existing_leaf_lower != entry_leaf_lower
                    && is_dedup_sibling_name(&existing_leaf, entry_leaf)
                    && !super::path_matches_path_set(incomplete_job_paths, &existing_path)
                {
                    verified_sibling_matches
                        .entry(entry_leaf_lower.to_string())
                        .or_insert(existing_path);
                }
                true
            }
            Some(sub) if !entry_subdir_exists_on_disk(dir, &entry.fname_norm) => {
                // Case B: flattened subpath entry (e.g. `CD1\x.bin`, `sub\nr.part2.rar`) reusing
                // a flat target verified earlier for the same `(leaf_lower, expected_crc)`, as
                // long as that on-disk file is not already attached to a different subdir.
                let Some(flat_path) = self.flat_verified_targets.get(&key).cloned() else {
                    return false;
                };
                let attached_to_other_subdir =
                    self.subpath_verified_targets.get(&key).is_some_and(|list| {
                        list.iter().any(|(other_sub, other_path)| {
                            other_sub != &sub
                                && (other_path == &flat_path
                                    || super::paths_refer_to_same_file(other_path, &flat_path))
                        })
                    });
                if attached_to_other_subdir {
                    return false;
                }
                let list = self.subpath_verified_targets.entry(key).or_default();
                if !list.iter().any(|(other_sub, other_path)| {
                    other_sub == &sub
                        && (other_path == &flat_path
                            || super::paths_refer_to_same_file(other_path, &flat_path))
                }) {
                    list.push((sub, flat_path));
                }
                true
            }
            Some(_) => false,
        }
    }
}

pub(super) fn select_best_case_insensitive_match(
    candidates: &[PathBuf],
    expected_crc: u32,
    incomplete_job_paths: &HashSet<PathBuf>,
    crc_cache: &mut HashMap<PathBuf, u32>,
    buf: &mut [u8],
) -> Result<Option<PathBuf>> {
    if candidates.is_empty() {
        return Ok(None);
    }
    if candidates.len() == 1 {
        return Ok(Some(candidates[0].clone()));
    }
    for cand in candidates {
        if super::path_matches_path_set(incomplete_job_paths, cand) {
            continue;
        }
        if crc32_file_cached(cand, crc_cache, buf)? == expected_crc {
            return Ok(Some(cand.clone()));
        }
    }
    for cand in candidates {
        if crc32_file_cached(cand, crc_cache, buf)? == expected_crc {
            return Ok(Some(cand.clone()));
        }
    }
    Ok(Some(candidates[0].clone()))
}

#[allow(clippy::too_many_arguments)]
fn resolve_sfv_entry_by_name(
    dir: &Path,
    entry: &ParsedSfvEntry,
    dir_files: &[(String, PathBuf)],
    lower_index: &HashMap<String, Vec<PathBuf>>,
    claimed_paths: &HashSet<PathBuf>,
    incomplete_job_paths: &HashSet<PathBuf>,
    has_non_aux_data_file: bool,
    quick_check_ext_ignore: &[String],
    crc_cache: &mut HashMap<PathBuf, u32>,
    buf: &mut [u8],
) -> Result<Option<PathBuf>> {
    if entry.fname_norm.is_empty() || entry.fname_norm.ends_with('/') {
        return Err(NzbError::Integrity(format!(
            "SFV target missing: {}",
            entry.fname
        )));
    }

    // 1. Exact relative path inside `dir`.
    let exact = dir.join(&entry.fname_norm);
    if exact.is_file() {
        return Ok(Some(exact));
    }
    if exact.is_dir() {
        return Err(NzbError::Integrity(format!(
            "SFV target missing: {}",
            entry.fname
        )));
    }

    let Some(leaf_os) = Path::new(&entry.fname_norm).file_name() else {
        return Err(NzbError::Integrity(format!(
            "SFV target missing: {}",
            entry.fname
        )));
    };
    let leaf = leaf_os.to_string_lossy();
    let leaf_lower = leaf.to_lowercase();

    // 2. When the SFV entry includes a subdirectory, check case-insensitively inside that
    //    subdirectory (if present) and then fall back to flattened basename/dedup-sibling
    //    candidates in `dir` using CRC-guided selection over unclaimed files.
    if entry.fname_norm.contains('/') {
        if let Some(parent) = exact.parent() {
            if parent.is_dir() && !super::paths_refer_to_same_dir(parent, dir) {
                let mut sub_matches: Vec<PathBuf> = Vec::new();
                for dent in std::fs::read_dir(parent)? {
                    let dent = dent?;
                    let p = dent.path();
                    if p.is_file()
                        && dent.file_name().to_string_lossy().to_lowercase() == leaf_lower
                    {
                        sub_matches.push(p);
                    }
                }
                sub_matches.sort();
                if let Some(found) = select_best_case_insensitive_match(
                    &sub_matches,
                    entry.expected,
                    incomplete_job_paths,
                    crc_cache,
                    buf,
                )? {
                    return Ok(Some(found));
                }
            }
        }

        let mut flat_candidates: Vec<(&str, &PathBuf)> = dir_files
            .iter()
            .filter(|(cand_name, cand_path)| {
                (cand_name.to_lowercase() == leaf_lower || is_dedup_sibling_name(cand_name, &leaf))
                    && !is_sfv_auxiliary_file(
                        cand_name,
                        cand_path,
                        has_non_aux_data_file,
                        quick_check_ext_ignore,
                    )
            })
            .map(|(name, path)| (name.as_str(), path))
            .collect();
        // Prefer exact-leaf matches before dedup siblings when breaking ties with identical CRCs.
        flat_candidates.sort_by_key(|(cand_name, _)| cand_name.to_lowercase() != leaf_lower);

        // 2a. Prefer an unclaimed, non-incomplete candidate matching the expected CRC32.
        for (_, cand_path) in &flat_candidates {
            if super::path_matches_path_set(claimed_paths, cand_path)
                || super::path_matches_path_set(incomplete_job_paths, cand_path)
            {
                continue;
            }
            if crc32_file_cached(cand_path, crc_cache, buf)? == entry.expected {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2b. Else if any unclaimed incomplete candidate matches the expected CRC32, return it
        //     for Pass 1 handling.
        for (_, cand_path) in &flat_candidates {
            if super::path_matches_path_set(claimed_paths, cand_path)
                || !super::path_matches_path_set(incomplete_job_paths, cand_path)
            {
                continue;
            }
            if crc32_file_cached(cand_path, crc_cache, buf)? == entry.expected {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2c. Else prefer an unclaimed exact-leaf match (case-insensitive) so Pass 1 reports
        //     CRC mismatch or runs incomplete-sibling recovery.
        for (cand_name, cand_path) in &flat_candidates {
            if super::path_matches_path_set(claimed_paths, cand_path) {
                continue;
            }
            if cand_name.to_lowercase() == leaf_lower {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2d. Else return the first unclaimed candidate so Pass 1 fails with `SFV CRC mismatch`
        //     when a flattened sibling (e.g. `x.1.bin`) has wrong bytes.
        for (_, cand_path) in &flat_candidates {
            if !super::path_matches_path_set(claimed_paths, cand_path) {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2e. All flattened candidates were already claimed (or none exist); let Pass 2 handle
        //     obfuscated CRC fallback or fail cleanly with `SFV target missing`.
        return Ok(None);
    }

    // 3. Case-insensitive lookup in `dir`.
    if let Some(matches) = lower_index.get(&leaf_lower) {
        return select_best_case_insensitive_match(
            matches,
            entry.expected,
            incomplete_job_paths,
            crc_cache,
            buf,
        );
    }

    Ok(None)
}

/// Verify files listed in `.sfv` files.
pub(super) fn verify_sfv_files(
    dir: &Path,
    sfv_paths: &[PathBuf],
    quick_check_ext_ignore: &[String],
    has_non_aux_data_file: bool,
    incomplete_job_paths: &HashSet<PathBuf>,
) -> Result<SfvVerifyReport> {
    let mut dir_files: Vec<(String, PathBuf)> = Vec::new();
    if dir.exists() {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("__nzbrush_")
                || name.starts_with("._nzbrush_")
                || name.starts_with("_UNPACK_")
                || name.starts_with("_PUBLISH_")
            {
                continue;
            }
            dir_files.push((name, path));
        }
    }
    dir_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut lower_index: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (name, path) in &dir_files {
        lower_index
            .entry(name.to_lowercase())
            .or_default()
            .push(path.clone());
    }

    // Parse all SFV entries up front so Pass 1 claims all name-matched targets before Pass 2
    // performs unclaimed CRC fallback. Validate EVERY line's path safety and hex CRC across all
    // SFV files while deduplicating identical `(normalized_path_lower, expected_crc)` entries.
    let mut entries: Vec<ParsedSfvEntry> = Vec::new();
    let mut seen_entries: HashSet<(String, u32)> = HashSet::new();
    for sfv in sfv_paths {
        let raw = std::fs::read(sfv)?;
        for raw_line in split_sfv_lines(&raw) {
            if raw_line.contains(&0) {
                continue;
            }
            let raw_line = raw_line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw_line);
            let decoded = match std::str::from_utf8(raw_line) {
                Ok(s) => Cow::Borrowed(s),
                Err(_) => Cow::Owned(decode_cp1252(raw_line)),
            };
            let trimmed = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded).trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            let Some((fname_raw, hex_crc)) = trimmed.rsplit_once(|c: char| c.is_whitespace())
            else {
                continue;
            };
            let fname = fname_raw.trim();
            let fname_norm = fname.replace('\\', "/");
            if nzbrush_core::rar_recovery::is_rar_rev_file(Path::new(&fname_norm))
                || (has_non_aux_data_file
                    && nzbrush_core::par2::is_quick_check_ignored_file(
                        &fname_norm,
                        quick_check_ext_ignore,
                    ))
            {
                continue;
            }
            if has_unsafe_sfv_path(&fname_norm) {
                return Err(NzbError::Integrity(format!(
                    "Invalid SFV target path: {fname}"
                )));
            }
            let expected = u32::from_str_radix(hex_crc.trim(), 16)
                .map_err(|_| NzbError::Integrity(format!("Invalid SFV CRC line: {trimmed}")))?;
            let mut dedup_name = fname_norm.as_str();
            while let Some(rest) = dedup_name.strip_prefix("./") {
                dedup_name = rest;
            }
            if seen_entries.insert((dedup_name.to_lowercase(), expected)) {
                entries.push(ParsedSfvEntry {
                    fname: fname.to_string(),
                    fname_norm,
                    expected,
                });
            }
        }
    }

    let mut crc_cache: HashMap<PathBuf, u32> = HashMap::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut claimed_paths: HashSet<PathBuf> = HashSet::new();
    let mut verified_sibling_matches: HashMap<String, PathBuf> = HashMap::new();
    let mut flat_subpath_index = FlatSubpathSfvIndex::default();
    let mut verified = 0usize;
    let mut unmatched: Vec<ParsedSfvEntry> = Vec::new();

    // Pass 1: Name-matched entries (exact path, flattened basename, or case-insensitive match).
    for entry in entries {
        let entry_leaf = Path::new(&entry.fname_norm)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| entry.fname_norm.clone());
        let entry_leaf_lower = entry_leaf.to_lowercase();

        if flat_subpath_index.try_reuse(
            dir,
            &entry,
            &entry_leaf,
            &entry_leaf_lower,
            incomplete_job_paths,
            &mut verified_sibling_matches,
        ) {
            verified += 1;
            continue;
        }

        if let Some(resolved) = resolve_sfv_entry_by_name(
            dir,
            &entry,
            &dir_files,
            &lower_index,
            &claimed_paths,
            incomplete_job_paths,
            has_non_aux_data_file,
            quick_check_ext_ignore,
            &mut crc_cache,
            &mut buf,
        )? {
            let actual = crc32_file_cached(&resolved, &mut crc_cache, &mut buf)?;
            let resolved_incomplete = super::path_matches_path_set(incomplete_job_paths, &resolved);
            let resolved_leaf = resolved
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let resolved_leaf_lower = resolved_leaf.to_lowercase();

            if actual == entry.expected && !resolved_incomplete {
                // Case 1: Pass 1 flattened match directly resolved an intact dedup sibling
                // (e.g. `sub\nr.part2.rar` matched intact `nr.part2.1.rar`).
                flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &resolved);
                if resolved_leaf_lower != entry_leaf_lower
                    && is_dedup_sibling_name(&resolved_leaf, &entry_leaf)
                {
                    verified_sibling_matches.insert(entry_leaf_lower, resolved.clone());
                }
                super::insert_normalized_path(&mut claimed_paths, resolved);
                verified += 1;
            } else if resolved_incomplete {
                // Case 2: Incomplete primary on disk (including all-zero files whose sparse hole
                // happens to produce `actual == entry.expected`) — search for an intact unclaimed
                // dedup sibling with the exact expected CRC32.
                let mut sibling_found: Option<PathBuf> = None;
                if resolved
                    .parent()
                    .is_some_and(|p| super::paths_refer_to_same_dir(p, dir))
                {
                    for (cand_name, cand_path) in &dir_files {
                        if cand_path == &resolved
                            || super::paths_refer_to_same_file(&resolved, cand_path)
                            || super::path_matches_path_set(&claimed_paths, cand_path)
                            || super::path_matches_path_set(incomplete_job_paths, cand_path)
                            || is_sfv_auxiliary_file(
                                cand_name,
                                cand_path,
                                has_non_aux_data_file,
                                quick_check_ext_ignore,
                            )
                            || !is_dedup_sibling_name(cand_name, &resolved_leaf)
                        {
                            continue;
                        }
                        if crc32_file_cached(cand_path, &mut crc_cache, &mut buf)? == entry.expected
                        {
                            sibling_found = Some(cand_path.clone());
                            break;
                        }
                    }
                }
                if let Some(sibling) = sibling_found {
                    flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &sibling);
                    verified_sibling_matches.insert(resolved_leaf_lower.clone(), sibling.clone());
                    if entry_leaf_lower != resolved_leaf_lower {
                        verified_sibling_matches.insert(entry_leaf_lower, sibling.clone());
                    }
                    super::insert_normalized_path(&mut claimed_paths, sibling);
                    verified += 1;
                } else if actual == entry.expected {
                    // The on-disk bytes already match the SFV CRC32 (e.g. a RAR5 volume whose
                    // missing/omitted segment landed in an all-zero region so RR saw 0 corruption).
                    // Claim it for SFV and leave incompleteness gating to the Completeness Gate
                    // (which still rejects non-archive incomplete files without an intact sibling).
                    flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &resolved);
                    super::insert_normalized_path(&mut claimed_paths, resolved);
                    verified += 1;
                } else {
                    return Err(NzbError::Integrity(format!(
                        "SFV CRC mismatch for '{}': expected {:08x}, got {:08x}",
                        entry.fname, entry.expected, actual
                    )));
                }
            } else {
                return Err(NzbError::Integrity(format!(
                    "SFV CRC mismatch for '{}': expected {:08x}, got {:08x}",
                    entry.fname, entry.expected, actual
                )));
            }
        } else {
            unmatched.push(entry);
        }
    }

    // Pass 2: Name-unmatched entries — CRC fallback over unclaimed intact regular files.
    for entry in unmatched {
        let entry_leaf = Path::new(&entry.fname_norm)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| entry.fname_norm.clone());
        let entry_leaf_lower = entry_leaf.to_lowercase();

        if flat_subpath_index.try_reuse(
            dir,
            &entry,
            &entry_leaf,
            &entry_leaf_lower,
            incomplete_job_paths,
            &mut verified_sibling_matches,
        ) {
            verified += 1;
            continue;
        }

        let mut matched_path: Option<PathBuf> = None;
        let mut matched_via_dedup_sibling = false;
        // Prefer an intact unclaimed dedup sibling (e.g. absent `nr.part2.rar` + intact `nr.part2.1.rar`).
        for (cand_name, cand_path) in &dir_files {
            if super::path_matches_path_set(&claimed_paths, cand_path)
                || super::path_matches_path_set(incomplete_job_paths, cand_path)
                || is_sfv_auxiliary_file(
                    cand_name,
                    cand_path,
                    has_non_aux_data_file,
                    quick_check_ext_ignore,
                )
                || !is_dedup_sibling_name(cand_name, &entry_leaf)
            {
                continue;
            }
            if crc32_file_cached(cand_path, &mut crc_cache, &mut buf)? == entry.expected {
                matched_path = Some(cand_path.clone());
                matched_via_dedup_sibling = true;
                break;
            }
        }

        // Otherwise match any unclaimed intact non-auxiliary file by CRC (obfuscated filenames).
        if matched_path.is_none() {
            for (cand_name, cand_path) in &dir_files {
                if super::path_matches_path_set(&claimed_paths, cand_path)
                    || super::path_matches_path_set(incomplete_job_paths, cand_path)
                    || is_sfv_auxiliary_file(
                        cand_name,
                        cand_path,
                        has_non_aux_data_file,
                        quick_check_ext_ignore,
                    )
                {
                    continue;
                }
                if crc32_file_cached(cand_path, &mut crc_cache, &mut buf)? == entry.expected {
                    matched_path = Some(cand_path.clone());
                    break;
                }
            }
        }

        if let Some(found) = matched_path {
            flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &found);
            // Case 3: Pass 2 absent-primary dedup-sibling match.
            if matched_via_dedup_sibling {
                let found_leaf_lower = found
                    .file_name()
                    .map(|s| s.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if found_leaf_lower != entry_leaf_lower {
                    verified_sibling_matches.insert(entry_leaf_lower, found.clone());
                }
            }
            super::insert_normalized_path(&mut claimed_paths, found);
            verified += 1;
        } else {
            return Err(NzbError::Integrity(format!(
                "SFV target missing: {}",
                entry.fname
            )));
        }
    }

    Ok(SfvVerifyReport {
        verified_count: verified,
        verified_sibling_matches,
    })
}

pub(super) fn list_non_meta_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in std::fs::read_dir(&cur)? {
            let entry = entry?;
            let p = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue;
            }
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with("__nzbrush_")
                || name.starts_with("._nzbrush_")
                || name.starts_with("_UNPACK_")
                || name.starts_with("_PUBLISH_")
            {
                continue;
            }
            if ft.is_dir() {
                if !name.starts_with('.') {
                    stack.push(p);
                }
                continue;
            }
            if ft.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

pub(super) fn append_broken_suffix(rel: &Path) -> PathBuf {
    let mut s = rel.as_os_str().to_os_string();
    if !rel
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("broken"))
    {
        s.push(".broken");
    }
    PathBuf::from(s)
}

pub(super) fn collect_damaged_par2_paths(
    base_dir: &Path,
    vrep: &Par2VerifyReport,
    out: &mut HashSet<PathBuf>,
) {
    for f in &vrep.files {
        if f.unsafe_path {
            continue;
        }
        if f.valid_slices < f.total_slices {
            if let Some(ref src) = f.matched_source_path {
                if src.is_file() {
                    out.insert(src.clone());
                }
            }
            let normalized = f.filename.replace('\\', "/");
            let candidate = base_dir.join(&normalized);
            if candidate.is_file() {
                out.insert(candidate);
            }
        }
    }
}

/// Returns `true` when `a` and `b` both exist and reside on different filesystem devices.
/// Returns `false` if either path cannot be stat'd or on platforms without device IDs.
pub(super) fn paths_on_different_filesystems(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() != mb.dev(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Walk upward from `path` until an existing filesystem entry is found.
pub(super) fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if cur.exists() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

/// RAII guard that removes tracked hidden staging directories on drop unless explicitly disarmed.
/// Guarantees zero leaked `.nzbrush_unpack_*` / `.nzbrush_publish_*` directories in `target_base`
/// across all in-process early-return, pause, error, cancellation, and panic paths (hard-crash
/// leftovers after `SIGKILL`/power loss are swept by [`sweep_orphaned_target_fs_staging_dirs`]).
#[derive(Debug, Default)]
pub(super) struct StagingDirGuard {
    paths: Vec<PathBuf>,
}

impl StagingDirGuard {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn track(&mut self, path: PathBuf) {
        if !self.paths.iter().any(|p| p == &path) {
            self.paths.push(path);
        }
    }

    pub(super) fn disarm(&mut self, path: &Path) {
        self.paths.retain(|p| p != path);
    }

    #[allow(dead_code)]
    pub(super) fn disarm_all(&mut self) {
        self.paths.clear();
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        for p in self.paths.drain(..).rev() {
            let _ = std::fs::remove_dir_all(&p);
        }
    }
}

/// Stage a file into the publish staging directory.
///
/// Always tries `hard_link` first (0-copy, preserves `src`).
/// When `hard_link` fails and `allow_move_on_hardlink_unsupported` is `true` (ONLY for ephemeral
/// files inside remote `unpack_staging` on the target filesystem, NEVER for `work_dir` source
/// files), tries `rename` (still 0-copy on NFS/SMB/exFAT/FAT32 mounts lacking hardlink support).
/// Otherwise falls back to copying `src` to `dest`.
pub(super) fn stage_file_for_publish(
    src: &Path,
    dest: &Path,
    allow_move_on_hardlink_unsupported: bool,
) -> std::io::Result<()> {
    if std::fs::hard_link(src, dest).is_ok() {
        return Ok(());
    }
    if allow_move_on_hardlink_unsupported && std::fs::rename(src, dest).is_ok() {
        return Ok(());
    }
    std::fs::copy(src, dest)?;
    Ok(())
}

/// Stage a file via hard-link when on the same filesystem, falling back to a copy if hard-linking
/// is unsupported (e.g., exFAT/FAT32 or cross-device). Always preserves `src`.
pub(super) fn stage_file_hardlink_or_copy(src: &Path, dest: &Path) -> std::io::Result<()> {
    stage_file_for_publish(src, dest, false)
}

fn collect_allowed_target_dirs(cfg: &Config) -> Vec<PathBuf> {
    let allowed_roots = cfg.effective_root_dirs();
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut consider = |dir: PathBuf| {
        if !dir.is_dir() {
            return;
        }
        if assert_within_allowed_roots(&dir, &allowed_roots).is_err() {
            return;
        }
        let key = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if seen.insert(key) {
            dirs.push(dir);
        }
    };
    consider(cfg.complete_dir.clone());
    for cat in &cfg.categories {
        let (dir, _) = resolve_category_dir(&cfg.complete_dir, &cat.dir);
        consider(dir);
    }
    dirs
}

/// Sweep orphaned `.nzbrush_unpack_<id>`, `.nzbrush_publish_<id>`, and `.nzbrush_trash_<id>.__*`
/// staging directories left behind in configured target/category directories after a hard crash
/// (`SIGKILL` / power loss).
///
/// Safety guarantees:
/// - **Instance ownership**: Only sweeps staging directories whose sanitized job ID exists in
///   `known_job_ids` (`sanitized_nzo_id -> raw_nzo_id`) from this instance's `StateStore`.
///   Directories belonging to another NZBrush instance sharing the same NAS/target mount are
///   never touched.
/// - **Zero-TOCTOU**: For live `.nzbrush_unpack_*` / `.nzbrush_publish_*` directories, invokes
///   `claim_trash_if_not_busy(raw_nzo_id, src_path, trash_path)` which atomically re-checks
///   liveness under the engine's active-job locks and renames `src_path -> trash_path` before
///   releasing the locks; recursive deletion runs strictly outside all locks.
/// - Never follows symlinks and never deletes regular files or paths outside `allowed_root_dirs`.
pub(crate) fn sweep_orphaned_target_fs_staging_dirs<F>(
    cfg: &Config,
    known_job_ids: &HashMap<String, String>,
    mut claim_trash_if_not_busy: F,
) -> usize
where
    F: FnMut(&str, &Path, &Path) -> bool,
{
    use std::sync::atomic::AtomicU64;
    static SWEEP_NONCE: AtomicU64 = AtomicU64::new(1);

    if known_job_ids.is_empty() {
        return 0;
    }

    let mut removed = 0usize;
    for dir in collect_allowed_target_dirs(cfg) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let os_name = entry.file_name();
            let name = os_name.to_string_lossy();
            let (is_trash, suffix) = if let Some(s) = name
                .strip_prefix(".nzbrush_unpack_")
                .or_else(|| name.strip_prefix(".nzbrush_publish_"))
            {
                (false, s)
            } else if let Some(s) = name
                .strip_prefix(".nzbrush_trash_")
                .and_then(|rest| rest.split_once(".__").map(|(id, _)| id))
            {
                (true, s)
            } else {
                continue;
            };
            if suffix.is_empty() {
                continue;
            }
            let Some(raw_nzo_id) = known_job_ids.get(suffix) else {
                // Unknown job ID (e.g. owned by another NZBrush instance sharing this mount).
                continue;
            };
            let entry_path = entry.path();
            if is_trash {
                // Already isolated under a unique trash name; verify still a real dir and delete.
                if std::fs::symlink_metadata(&entry_path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                    && std::fs::remove_dir_all(&entry_path).is_ok()
                {
                    removed += 1;
                }
                continue;
            }
            let nonce = SWEEP_NONCE.fetch_add(1, Ordering::Relaxed);
            let trash_path = dir.join(format!(
                ".nzbrush_trash_{suffix}.__{}_{nonce}",
                std::process::id()
            ));
            if claim_trash_if_not_busy(raw_nzo_id, &entry_path, &trash_path)
                && std::fs::remove_dir_all(&trash_path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

/// Remove any leftover `.nzbrush_unpack_<id>` / `.nzbrush_publish_<id>` staging directory (plus
/// any `.nzbrush_trash_<id>.__*` leftovers) for a specific job across allowed target directories
/// (e.g., when a job or history item is deleted after a crash).
/// Never follows symlinks and never touches non-directory entries.
#[cfg(test)]
pub(crate) fn cleanup_target_fs_staging_dirs_for_job(cfg: &Config, nzo_id: &str) -> usize {
    let safe_id = nzbrush_core::nzb::sanitize_filename(nzo_id);
    if safe_id.is_empty() {
        return 0;
    }
    let exact_names = [
        format!(".nzbrush_unpack_{safe_id}"),
        format!(".nzbrush_publish_{safe_id}"),
    ];
    let trash_prefix = format!(".nzbrush_trash_{safe_id}.__");
    let mut removed = 0usize;
    for dir in collect_allowed_target_dirs(cfg) {
        for name in &exact_names {
            let candidate = dir.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if std::fs::remove_dir_all(&candidate).is_ok() {
                removed += 1;
            }
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&trash_prefix)
                    && std::fs::remove_dir_all(entry.path()).is_ok()
                {
                    removed += 1;
                }
            }
        }
    }
    removed
}
