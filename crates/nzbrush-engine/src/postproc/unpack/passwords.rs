use super::super::fs_ops::extract_braced_password_after_cat_prefix;
use nzbrush_core::archive::{
    detect_archive_format, parse_7z_volume_path, parse_rar_volume_name, ArchiveFormat,
    PasswordCandidate,
};
use nzbrush_core::state::{JobRecord, StateStore};
use std::path::{Path, PathBuf};

/// Summarize password candidate sources WITHOUT ever logging plaintext passwords.
pub(super) fn summarize_password_sources(passwords: &[PasswordCandidate]) -> String {
    if passwords.is_empty() {
        return "none".to_string();
    }
    let mut out: Vec<String> = Vec::new();
    let mut pw_file_count = 0usize;
    for cand in passwords {
        if cand.source.starts_with("password_file:") {
            pw_file_count += 1;
        } else if !out.iter().any(|s| s == &cand.source) {
            out.push(cand.source.clone());
        }
    }
    if pw_file_count > 0 {
        out.push(format!("password_file({pw_file_count})"));
    }
    out.join(",")
}

// A history rerun already carries the resolved password. Braces in an
// edited display title are literal, even when the job has no password.
pub(crate) fn unpack_filename_password(job: &JobRecord) -> Option<String> {
    if job.source.kind == "history" {
        return None;
    }
    extract_braced_password_after_cat_prefix(&job.name).or_else(|| {
        job.source
            .original_filename
            .as_deref()
            .and_then(extract_braced_password_after_cat_prefix)
    })
}

/// Load all NZB `<meta type="password">` and `<meta type="retry_password*">` values for `job`,
/// checking the stored NZB XML in SQLite first and falling back to `__nzbrush_job.nzb` in
/// `job.work_dir`.
pub(crate) fn load_job_nzb_meta_passwords(store: &StateStore, job: &JobRecord) -> Vec<String> {
    if let Ok(Some(xml)) = store.get_job_nzb_xml(&job.nzo_id) {
        let pws = nzbrush_core::nzb::extract_nzb_meta_passwords(&xml);
        if !pws.is_empty() {
            return pws;
        }
    }
    if let Ok(xml) = std::fs::read_to_string(job.work_dir.join("__nzbrush_job.nzb")) {
        return nzbrush_core::nzb::extract_nzb_meta_passwords(&xml);
    }
    Vec::new()
}

/// Insert supplemental retry NZB `<meta type="retry_password*">` candidates immediately before
/// any `password_file:*` candidates (or at the end if none exist), assigning unique 1-based
/// `nzb_meta:retry:<idx>` tags and deduplicating against higher-priority candidates.
pub(crate) fn append_extra_nzb_meta_passwords(
    candidates: &mut Vec<PasswordCandidate>,
    extra_pws: &[String],
) {
    let insert_at = candidates
        .iter()
        .position(|c| c.source.starts_with("password_file:"))
        .unwrap_or(candidates.len());
    let mut to_insert: Vec<PasswordCandidate> = Vec::new();
    let mut retry_idx = 0usize;
    for raw in extra_pws {
        if raw.is_empty() {
            continue;
        }
        let next_idx = retry_idx + 1;
        let mut added_for_entry = false;
        let already_higher = |val: &str, cands: &[PasswordCandidate], ins: &[PasswordCandidate]| {
            cands[..insert_at].iter().any(|c| c.value == val) || ins.iter().any(|c| c.value == val)
        };
        if !already_higher(raw, candidates, &to_insert) {
            to_insert.push(PasswordCandidate {
                source: format!("nzb_meta:retry:{next_idx}"),
                value: raw.clone(),
            });
            added_for_entry = true;
        }
        let trimmed = raw.trim();
        if trimmed != raw && !trimmed.is_empty() && !already_higher(trimmed, candidates, &to_insert)
        {
            to_insert.push(PasswordCandidate {
                source: format!("nzb_meta:retry:{next_idx}:trimmed"),
                value: trimmed.to_string(),
            });
            added_for_entry = true;
        }
        if added_for_entry {
            retry_idx = next_idx;
        }
    }
    if to_insert.is_empty() {
        return;
    }
    let mut idx = insert_at;
    while idx < candidates.len() {
        if to_insert.iter().any(|n| n.value == candidates[idx].value) {
            candidates.remove(idx);
        } else {
            idx += 1;
        }
    }
    candidates.splice(insert_at..insert_at, to_insert);
}

pub(super) fn archive_format_label(fmt: Option<ArchiveFormat>) -> &'static str {
    match fmt {
        Some(ArchiveFormat::Rar4) => "RAR4",
        Some(ArchiveFormat::Rar5) => "RAR5",
        Some(ArchiveFormat::SevenZ) => "7Z",
        Some(ArchiveFormat::Zip) => "ZIP",
        Some(ArchiveFormat::Tar) => "TAR",
        Some(ArchiveFormat::TarGz) => "TAR.GZ",
        Some(ArchiveFormat::TarBz2) => "TAR.BZ2",
        None => "UNKNOWN",
    }
}

pub(super) fn file_len_or_zero(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn count_matching_volume_bytes(
    ep: &Path,
    all_files: &[PathBuf],
    matches_set: impl Fn(&Path) -> bool,
) -> (usize, u64) {
    let parent = ep.parent();
    let mut count = 0usize;
    let mut total_b = 0u64;
    for f in all_files {
        if f.parent() == parent && matches_set(f) {
            count += 1;
            total_b = total_b.saturating_add(file_len_or_zero(f));
        }
    }
    if count > 0 {
        (count, total_b)
    } else {
        (1, file_len_or_zero(ep))
    }
}

pub(super) fn summarize_archive_sets(entrypoints: &[PathBuf], all_files: &[PathBuf]) -> String {
    const LIMIT: usize = 15;
    let mut parts: Vec<String> = Vec::with_capacity(entrypoints.len().min(LIMIT) + 1);
    for ep in entrypoints.iter().take(LIMIT) {
        let fmt = detect_archive_format(ep);
        let fmt_label = archive_format_label(fmt);
        let fname = ep
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| ep.display().to_string());
        let (vols, bytes) = match fmt {
            Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5) => {
                if let Some(first) = parse_rar_volume_name(&fname) {
                    count_matching_volume_bytes(ep, all_files, |f| {
                        let cname = f
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        parse_rar_volume_name(&cname).is_some_and(|cand| {
                            cand.scheme == first.scheme
                                && cand.stem.eq_ignore_ascii_case(first.stem)
                        })
                    })
                } else {
                    (1, file_len_or_zero(ep))
                }
            }
            Some(ArchiveFormat::SevenZ) => {
                if let Some(first) = parse_7z_volume_path(ep) {
                    count_matching_volume_bytes(ep, all_files, |f| {
                        parse_7z_volume_path(f)
                            .is_some_and(|cand| cand.stem.eq_ignore_ascii_case(first.stem))
                    })
                } else {
                    (1, file_len_or_zero(ep))
                }
            }
            _ => (1, file_len_or_zero(ep)),
        };
        parts.push(format!("{fmt_label}:{fname}(vols={vols},bytes={bytes})"));
    }
    if entrypoints.len() > LIMIT {
        parts.push(format!("(+{} more)", entrypoints.len() - LIMIT));
    }
    format!("[{}]", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::{append_extra_nzb_meta_passwords, summarize_password_sources};
    use nzbrush_core::archive::resolve_password_candidates;

    #[test]
    fn p3_3_extra_retry_passwords_get_unique_tags_before_password_file() {
        let tmp = tempfile::tempdir().unwrap();
        let pw_file = tmp.path().join("passwords.txt");
        std::fs::write(&pw_file, "file_pw_1\nretry_two\nfile_pw_3\n").unwrap();

        let mut candidates = resolve_password_candidates(
            Some("primary_pw"),
            None,
            Some("primary_pw"),
            None,
            Some(&pw_file),
        );
        append_extra_nzb_meta_passwords(
            &mut candidates,
            &[
                "primary_pw".to_string(), // already higher-priority -> deduped
                " retry_one ".to_string(),
                "retry_two".to_string(), // supersedes password_file:2
            ],
        );

        let pairs: Vec<(&str, &str)> = candidates
            .iter()
            .map(|c| (c.source.as_str(), c.value.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("manual", "primary_pw"),
                ("nzb_meta:retry:1", " retry_one "),
                ("nzb_meta:retry:1:trimmed", "retry_one"),
                ("nzb_meta:retry:2", "retry_two"),
                ("password_file:1", "file_pw_1"),
                ("password_file:3", "file_pw_3"),
            ]
        );
        assert_eq!(
            summarize_password_sources(&candidates),
            "manual,nzb_meta:retry:1,nzb_meta:retry:1:trimmed,nzb_meta:retry:2,password_file(2)"
        );
    }
}
