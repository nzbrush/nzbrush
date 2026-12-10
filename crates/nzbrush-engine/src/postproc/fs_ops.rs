use nzbrush_core::category::resolve_category_dir;
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::Par2VerifyReport;
use nzbrush_core::sorting::collect_files_recursive;
use std::collections::HashSet;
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

/// Verify that valid `PAR2\0PKT` packets starting at `start_off` chain contiguously all the way
/// to `file_len` (tolerating interior/trailing all-zero missing-segment holes, where a resumed
/// `PAR2\0PKT` or exact EOF must follow). Rejects uncompressed `-m0` RAR/TAR/ZIP archives that
/// happen to contain an embedded `.par2` file followed by non-PAR2 archive headers/trailers.
fn verify_par2_packet_chain_to_eof(f: &mut std::fs::File, file_len: u64, start_off: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
    const PAR2_TYPE_PREFIX: &[u8; 8] = b"PAR 2.0\0";
    const PAR2_HDR_LEN: usize = 64;
    const HOLE_SCAN_CHUNK: usize = 64 * 1024;
    const MAX_CHAIN_PACKETS: usize = 131_072;

    let mut pos = start_off;
    let mut hdr = [0u8; PAR2_HDR_LEN];
    let mut packets_seen = 0usize;

    while pos < file_len && packets_seen < MAX_CHAIN_PACKETS {
        if file_len - pos < PAR2_HDR_LEN as u64 {
            // Only tolerate an all-zero trailing hole (missing final segment), never non-PAR2 tail.
            if f.seek(SeekFrom::Start(pos)).is_err() {
                return false;
            }
            let rem = (file_len - pos) as usize;
            let mut tail = [0u8; PAR2_HDR_LEN];
            return f.read_exact(&mut tail[..rem]).is_ok() && is_all_zero(&tail[..rem]);
        }
        if f.seek(SeekFrom::Start(pos)).is_err() || f.read_exact(&mut hdr).is_err() {
            return false;
        }
        if &hdr[0..8] == PAR2_MAGIC && &hdr[48..56] == PAR2_TYPE_PREFIX {
            let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            let Some(next_pos) = pos.checked_add(pkt_len) else {
                return false;
            };
            if pkt_len < PAR2_HDR_LEN as u64 || pkt_len % 4 != 0 || next_pos > file_len {
                return false;
            }
            pos = next_pos;
            packets_seen += 1;
            continue;
        }
        if hdr[0..8] != [0u8; 8] {
            // Non-zero non-PAR2 data (e.g., RAR HEAD_ENDARC or next archive entry) immediately
            // follows the embedded PAR2 packet: this file is a container, not a PAR2 volume.
            return false;
        }
        // Tolerate an interior or trailing zero-filled missing-segment hole: skip zeros and
        // confirm either EOF or another valid `PAR2\0PKT` packet resuming after the hole.
        if f.seek(SeekFrom::Start(pos)).is_err() {
            return false;
        }
        let mut scan_pos = pos;
        let mut buf = vec![0u8; HOLE_SCAN_CHUNK];
        let mut found_next_pkt: Option<u64> = None;
        let mut nonzero_after_hole = 0usize;
        const MAX_HOLE_RESYNC_NONZERO: usize = 4 * 1024 * 1024;
        let mut carry = 0usize;
        let mut work = vec![0u8; HOLE_SCAN_CHUNK + PAR2_HDR_LEN - 1];
        let mut work_start = scan_pos;

        while scan_pos < file_len {
            let to_read = ((file_len - scan_pos) as usize).min(HOLE_SCAN_CHUNK);
            let n = match f.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return false,
            };
            if carry == 0 && is_all_zero(&buf[..n]) {
                scan_pos += n as u64;
                work_start = scan_pos;
                continue;
            }
            work[carry..carry + n].copy_from_slice(&buf[..n]);
            let valid = carry + n;
            nonzero_after_hole += n;
            if valid >= PAR2_HDR_LEN {
                let limit = valid - PAR2_HDR_LEN + 1;
                let mut rel = 0usize;
                while rel < limit {
                    let Some(off) = work[rel..limit].iter().position(|&b| b == b'P') else {
                        break;
                    };
                    let cand = rel + off;
                    let h = &work[cand..cand + PAR2_HDR_LEN];
                    if &h[0..8] == PAR2_MAGIC && &h[48..56] == PAR2_TYPE_PREFIX {
                        let plen = u64::from_le_bytes(h[8..16].try_into().unwrap());
                        let poff = work_start + cand as u64;
                        if plen >= PAR2_HDR_LEN as u64
                            && plen % 4 == 0
                            && poff.checked_add(plen).is_some_and(|end| end <= file_len)
                        {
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
            if nonzero_after_hole >= MAX_HOLE_RESYNC_NONZERO {
                return false;
            }
            let keep = valid.min(PAR2_HDR_LEN - 1);
            let advance = valid - keep;
            if advance > 0 {
                work.copy_within(advance..valid, 0);
                work_start += advance as u64;
            }
            carry = keep;
            scan_pos += n as u64;
        }
        if let Some(next_pkt) = found_next_pkt {
            pos = next_pkt;
            continue;
        }
        // Reached EOF through pure zeros (missing trailing segment) after >= 1 valid PAR2 packet.
        return nonzero_after_hole == 0 && packets_seen > 0;
    }

    packets_seen > 0 && pos == file_len
}

/// Stream-scan a zero-prefixed file (starting at offset 8) in overlapping 64 KiB chunks for a
/// valid 64-byte PAR2 packet header (`PAR2\0PKT`, `PAR 2.0\0` type prefix, aligned in-bounds len)
/// that chains contiguously to EOF. All-zero chunks are skipped without scanning or copying, and
/// non-zero scanning is bounded to 32 MiB so huge damaged non-PAR2 files never incur full-file I/O.
fn scan_zero_prefixed_par2_file(f: &mut std::fs::File, file_len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
    const PAR2_TYPE_PREFIX: &[u8; 8] = b"PAR 2.0\0";
    const PAR2_HDR_LEN: usize = 64;
    const CHUNK_LEN: usize = 64 * 1024;
    const MAX_NONZERO_SCAN_BYTES: usize = 32 * 1024 * 1024;

    if file_len < 8 + PAR2_HDR_LEN as u64 {
        return false;
    }

    let mut buf = vec![0u8; CHUNK_LEN + PAR2_HDR_LEN - 1];
    let mut buf_start = 8u64;
    let mut read_pos = 8u64;
    let mut carry = 0usize;
    let mut nonzero_scanned = 0usize;

    loop {
        let n = match f.read(&mut buf[carry..carry + CHUNK_LEN]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return false,
        };
        read_pos += n as u64;
        let valid = carry + n;
        if is_all_zero(&buf[..valid]) {
            buf_start += valid as u64;
            carry = 0;
            continue;
        }
        nonzero_scanned += n;
        if valid >= PAR2_HDR_LEN {
            let limit = valid - PAR2_HDR_LEN + 1;
            let mut rel = 0usize;
            while rel < limit {
                let Some(off) = buf[rel..limit].iter().position(|&b| b == b'P') else {
                    break;
                };
                let cand = rel + off;
                let hdr = &buf[cand..cand + PAR2_HDR_LEN];
                if &hdr[0..8] == PAR2_MAGIC && &hdr[48..56] == PAR2_TYPE_PREFIX {
                    let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                    let pkt_off = buf_start + cand as u64;
                    if pkt_len >= 64
                        && pkt_len % 4 == 0
                        && pkt_off
                            .checked_add(pkt_len)
                            .is_some_and(|end| end <= file_len)
                    {
                        if verify_par2_packet_chain_to_eof(f, file_len, pkt_off) {
                            return true;
                        }
                        if f.seek(SeekFrom::Start(read_pos)).is_err() {
                            return false;
                        }
                    }
                }
                rel = cand + 1;
            }
        }
        if nonzero_scanned >= MAX_NONZERO_SCAN_BYTES {
            return false;
        }
        let keep = valid.min(PAR2_HDR_LEN - 1);
        let advance = valid - keep;
        if advance > 0 {
            buf.copy_within(advance..valid, 0);
            buf_start += advance as u64;
        }
        carry = keep;
    }

    false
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
    if &magic == b"PAR2\0PKT" {
        return true;
    }
    if magic == [0u8; 8] {
        return scan_zero_prefixed_par2_file(&mut f, file_len);
    }
    false
}

pub(super) fn find_par2_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_file() && is_par2_file_path(&p) {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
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

/// Verify files listed in `.sfv` files.
pub(super) fn verify_sfv_files(dir: &Path, sfv_paths: &[PathBuf]) -> Result<usize> {
    let mut verified = 0usize;
    for sfv in sfv_paths {
        let text = std::fs::read_to_string(sfv)?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            if let Some((fname, hex_crc)) = trimmed.rsplit_once(|c: char| c.is_whitespace()) {
                let expected = u32::from_str_radix(hex_crc.trim(), 16)
                    .map_err(|_| NzbError::Integrity(format!("Invalid SFV CRC line: {trimmed}")))?;
                let fpath = dir.join(fname.trim());
                if !fpath.exists() {
                    return Err(NzbError::Integrity(format!(
                        "SFV target missing: {}",
                        fname.trim()
                    )));
                }
                let bytes = std::fs::read(&fpath)?;
                let actual = crc32fast::hash(&bytes);
                if actual != expected {
                    return Err(NzbError::Integrity(format!(
                        "SFV CRC mismatch for '{}': expected {expected:08x}, got {actual:08x}",
                        fname.trim()
                    )));
                }
                verified += 1;
            }
        }
    }
    Ok(verified)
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

/// linking is unsupported (e.g., exFAT/FAT32 or cross-device).
pub(super) fn stage_file_hardlink_or_copy(src: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(src, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            std::fs::copy(src, dest)?;
            Ok(())
        }
    }
}
