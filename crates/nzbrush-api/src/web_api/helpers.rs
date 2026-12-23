use nzbrush_core::config::{redact_url_secrets, IpVersion, SECRET_MASK};
use nzbrush_core::state::{HistoryFilter, JobRecord};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Supports `cat:a,b` / `category:a,b`, `status:a,b`, `priority:a,b`, plus plain name substrings.
pub(crate) fn matches_queue_search(j: &JobRecord, raw_query: &str) -> bool {
    let mut text_terms: Vec<String> = Vec::new();
    let mut cats: Vec<String> = Vec::new();
    let mut statuses: Vec<String> = Vec::new();
    let mut priorities: Vec<String> = Vec::new();

    for token in raw_query.split_whitespace() {
        let tl = token.to_ascii_lowercase();
        if let Some(rest) = tl
            .strip_prefix("cat:")
            .or_else(|| tl.strip_prefix("category:"))
        {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                cats.push(v.to_string());
            }
        } else if let Some(rest) = tl.strip_prefix("status:") {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                statuses.push(v.to_string());
            }
        } else if let Some(rest) = tl
            .strip_prefix("priority:")
            .or_else(|| tl.strip_prefix("prio:"))
        {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                priorities.push(v.to_string());
            }
        } else if !tl.is_empty() {
            text_terms.push(tl);
        }
    }

    if !cats.is_empty() {
        let jcat = j.category.to_ascii_lowercase();
        if !cats.iter().any(|c| c == &jcat) {
            return false;
        }
    }
    if !statuses.is_empty() {
        let js = j.status.as_str().to_ascii_lowercase();
        let api_s = match j.status {
            nzbrush_core::state::JobStatus::Fetching => "grabbing",
            nzbrush_core::state::JobStatus::Unpacking => "extracting",
            nzbrush_core::state::JobStatus::RunningScript => "running",
            _ => js.as_str(),
        };
        if !statuses.iter().any(|s| s == &js || s == api_s) {
            return false;
        }
    }
    if !priorities.is_empty() {
        let jp_label = j.priority.label().to_ascii_lowercase();
        let jp_num = j.priority.as_i32().to_string();
        if !priorities.iter().any(|p| p == &jp_label || p == &jp_num) {
            return false;
        }
    }
    let name_l = j.name.to_ascii_lowercase();
    for term in &text_terms {
        if !name_l.contains(term) {
            return false;
        }
    }
    true
}

/// Structured search matcher for history records.
/// Supports `cat:a,b` / `category:a,b`, `status:completed,failed`, plus plain name/fail-message substrings.
pub(crate) fn refine_history_search(filter: &mut HistoryFilter, raw_query: &str) {
    let mut text_terms: Vec<String> = Vec::new();
    let mut cats: Vec<String> = Vec::new();
    let mut statuses: Vec<String> = Vec::new();

    for token in raw_query.split_whitespace() {
        let tl = token.to_ascii_lowercase();
        if let Some(rest) = tl
            .strip_prefix("cat:")
            .or_else(|| tl.strip_prefix("category:"))
        {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                cats.push(v.to_string());
            }
        } else if let Some(rest) = tl.strip_prefix("status:") {
            for v in rest.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                statuses.push(v.to_string());
            }
        } else if !tl.is_empty() {
            text_terms.push(tl);
        }
    }

    fn intersect(target: &mut Option<Vec<String>>, terms: Vec<String>) {
        if terms.is_empty() {
            return;
        }
        if let Some(values) = target {
            values.retain(|v| terms.iter().any(|t| t.eq_ignore_ascii_case(v)));
        } else {
            *target = Some(terms);
        }
    }
    intersect(&mut filter.categories, cats);
    intersect(&mut filter.statuses, statuses);
    filter.terms = text_terms;
}

/// changed the destination away from a previously stored endpoint.
pub(super) fn url_target_identity(raw: &str) -> String {
    if let Ok(u) = url::Url::parse(raw.trim()) {
        let scheme = u.scheme().to_ascii_lowercase();
        let host = u.host_str().unwrap_or("").to_ascii_lowercase();
        let port = u.port_or_known_default().unwrap_or(0);
        let path = u.path().trim_end_matches('/');
        format!("{scheme}://{host}:{port}{path}")
    } else {
        raw.trim().to_ascii_lowercase()
    }
}

/// Rehydrate masked secret placeholders (`SECRET_MASK`) inside a submitted URL using the
/// previously stored URL's userinfo password and/or sensitive query parameter values.
///
/// When `for_test` is true, refuses to rehydrate secrets into a URL targeting a different
/// scheme/host/port/path than `existing` (preventing credential exfiltration during draft tests).
pub(crate) fn rehydrate_masked_url(
    submitted: &str,
    existing: Option<&str>,
    for_test: bool,
) -> std::result::Result<String, String> {
    let sub = submitted.trim();
    if !sub.contains(SECRET_MASK) {
        return Ok(sub.to_string());
    }
    let Some(ex) = existing.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return Err(
            "Masked secret placeholder cannot be used without an existing stored URL; enter the full URL"
                .into(),
        );
    };
    if sub == SECRET_MASK {
        return Ok(ex.to_string());
    }
    if redact_url_secrets(ex) == sub {
        return Ok(ex.to_string());
    }

    let mut sub_url = url::Url::parse(sub).map_err(|_| {
        "Invalid URL containing masked secret placeholder; enter the full URL".to_string()
    })?;
    let ex_url = url::Url::parse(ex).map_err(|_| {
        "Stored URL cannot be parsed to restore masked secret; enter the full URL".to_string()
    })?;

    if for_test && url_target_identity(sub) != url_target_identity(ex) {
        return Err(
            "Cannot reuse stored URL credentials when testing a different host, port, or path; provide the full URL"
                .into(),
        );
    }

    if sub_url.password() == Some(SECRET_MASK) {
        match ex_url.password() {
            Some(real_pw) if !real_pw.is_empty() => {
                let _ = sub_url.set_password(Some(real_pw));
            }
            _ => {
                return Err("No stored password available to restore masked URL password".into());
            }
        }
    }

    if sub_url
        .query()
        .map(|q| q.contains(SECRET_MASK))
        .unwrap_or(false)
    {
        let mut stored_q: HashMap<String, Vec<String>> = HashMap::new();
        for (k, v) in ex_url.query_pairs() {
            stored_q
                .entry(k.to_ascii_lowercase())
                .or_default()
                .push(v.into_owned());
        }
        let mut used_idx: HashMap<String, usize> = HashMap::new();
        let pairs: Vec<(String, String)> = sub_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut rebuilt: Vec<(String, String)> = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            if v == SECRET_MASK {
                let kl = k.to_ascii_lowercase();
                let idx = used_idx.entry(kl.clone()).or_insert(0);
                let real_val = stored_q
                    .get(&kl)
                    .and_then(|vals| vals.get(*idx).or_else(|| vals.first()))
                    .cloned();
                *idx += 1;
                match real_val {
                    Some(rv) => rebuilt.push((k, rv)),
                    None => {
                        return Err(format!(
                            "No stored secret found for query parameter '{k}'; enter the full URL"
                        ));
                    }
                }
            } else {
                rebuilt.push((k, v));
            }
        }
        {
            let mut qp = sub_url.query_pairs_mut();
            qp.clear();
            for (k, v) in &rebuilt {
                qp.append_pair(k, v);
            }
        }
    }

    let result = sub_url.to_string();
    if result.contains(SECRET_MASK) {
        return Err(
            "Unable to resolve masked secret placeholder in URL; enter the full URL without masks"
                .into(),
        );
    }
    Ok(result)
}

/// Rehydrate a list of submitted URLs line-by-line against previously stored URLs so users can
/// append new URLs or edit non-secret parts without losing stored secrets or silently dropping lines.
pub(super) fn rehydrate_masked_url_list(
    submitted: &[String],
    existing: &[String],
    for_test: bool,
) -> std::result::Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(submitted.len());
    for (idx, line) in submitted.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.contains(SECRET_MASK) {
            out.push(trimmed.to_string());
            continue;
        }
        if let Some(exact) = existing.iter().find(|ex| redact_url_secrets(ex) == trimmed) {
            out.push(exact.clone());
            continue;
        }
        if let Some(same_pos) = existing.get(idx) {
            if let Ok(rehydrated) = rehydrate_masked_url(trimmed, Some(same_pos), for_test) {
                out.push(rehydrated);
                continue;
            }
        }
        let mut matched = None;
        for ex in existing {
            if let Ok(rehydrated) = rehydrate_masked_url(trimmed, Some(ex), for_test) {
                matched = Some(rehydrated);
                break;
            }
        }
        match matched {
            Some(m) => out.push(m),
            None => {
                return Err(format!(
                    "Unable to restore masked secret for URL on line {}; enter the full URL",
                    idx + 1
                ));
            }
        }
    }
    Ok(out)
}

/// Strictly rehydrate submitted RSS feed URLs against previously saved URLs.
///
/// Unlike [`rehydrate_masked_url_list`] (used by Apprise), RSS URLs never fall back to
/// positional indexing, cross-target matching, or partial/similar-path matching:
/// - Non-masked URLs pass through trimmed (rejecting internal `sec:` refs).
/// - Masked URLs (containing [`SECRET_MASK`]) must match EXACTLY ONE previously saved URL's
///   redacted representation (`redact_url_secrets(ex) == trimmed`).
/// - `0` matches or `>= 2` matches return an error requiring the user to enter the full URL.
pub(super) fn rehydrate_rss_urls_strict(
    submitted: &[String],
    prev_uris: &[String],
) -> std::result::Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(submitted.len());
    for line in submitted {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if nzbrush_core::is_secret_ref(trimmed) {
            return Err(
                "RSS URL cannot contain an internal secret reference; please enter the full URL"
                    .into(),
            );
        }
        if !trimmed.contains(SECRET_MASK) {
            out.push(trimmed.to_string());
            continue;
        }
        let matches: Vec<&String> = prev_uris
            .iter()
            .filter(|ex| redact_url_secrets(ex) == trimmed)
            .collect();
        match matches.len() {
            0 => {
                return Err(
                    "Masked RSS URL does not match any saved feed URL; please enter the full URL"
                        .into(),
                );
            }
            1 => out.push(matches[0].clone()),
            _ => {
                return Err(
                    "Ambiguous masked RSS URL matches multiple saved URLs; please re-enter the full URL"
                        .into(),
                );
            }
        }
    }
    Ok(out)
}

/// Resolve and validate that `raw_path` resides strictly within one of `roots`.
/// Rejects `..` components, symlink escapes, and paths outside the allowed roots.
pub(super) fn resolve_path_within_roots(
    raw_path: &Path,
    roots: &[PathBuf],
    must_exist: bool,
) -> std::result::Result<PathBuf, String> {
    use std::path::Component;
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Path traversal ('..') is not allowed".into());
    }
    let canon_roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    if canon_roots.is_empty() {
        return Err("No valid allowed root directories configured".into());
    }

    if must_exist {
        let canon = std::fs::canonicalize(raw_path)
            .map_err(|_| format!("Path '{}' does not exist", raw_path.display()))?;
        if canon_roots.iter().any(|r| canon.starts_with(r)) {
            Ok(canon)
        } else {
            Err(format!(
                "Path '{}' is outside allowed root directories",
                raw_path.display()
            ))
        }
    } else {
        let fname = raw_path
            .file_name()
            .filter(|n| *n != "." && *n != "..")
            .ok_or_else(|| "Target path must include a valid file name".to_string())?;
        let parent = raw_path
            .parent()
            .ok_or_else(|| "Target path must include a parent directory".to_string())?;
        let canon_parent = std::fs::canonicalize(parent)
            .map_err(|_| format!("Parent directory '{}' does not exist", parent.display()))?;
        if !canon_roots.iter().any(|r| canon_parent.starts_with(r)) {
            return Err(format!(
                "Path '{}' is outside allowed root directories",
                raw_path.display()
            ));
        }
        let target = canon_parent.join(fname);
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err("Refusing to write through a symbolic link".into());
            }
        }
        Ok(target)
    }
}

pub(crate) fn parse_bool_opt<S: AsRef<str>>(val: Option<S>) -> Option<bool> {
    match val?.as_ref().trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub(crate) fn parse_bool_param<S: AsRef<str>>(val: Option<S>, default: bool) -> bool {
    parse_bool_opt(val).unwrap_or(default)
}

pub(crate) fn parse_ip_version(val: &str) -> IpVersion {
    match val.trim().to_ascii_lowercase().as_str() {
        "v4" | "v4_only" | "ipv4" => IpVersion::V4Only,
        "v6" | "v6_only" | "ipv6" => IpVersion::V6Only,
        _ => IpVersion::Auto,
    }
}

const BYTE_UNIT_MULTIPLIERS: [(&str, u64); 9] = [
    ("GIB", 1024 * 1024 * 1024),
    ("GB", 1024 * 1024 * 1024),
    ("G", 1024 * 1024 * 1024),
    ("MIB", 1024 * 1024),
    ("MB", 1024 * 1024),
    ("M", 1024 * 1024),
    ("KIB", 1024),
    ("KB", 1024),
    ("K", 1024),
];

/// Parse a non-negative integer or unit-suffixed byte count (`K`/`KB`/`KiB`/`M`/`MB`/`MiB`/`G`/`GB`/`GiB`,
/// plus optional trailing `B`). Rejects empty, negative, or `%` inputs.
pub(crate) fn parse_byte_size_with_units(raw: &str, allow_b_suffix: bool) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.ends_with('%') {
        return None;
    }
    if let Ok(bytes) = s.parse::<u64>() {
        return Some(bytes);
    }
    let up = s.to_ascii_uppercase();
    for (suffix, mult) in BYTE_UNIT_MULTIPLIERS {
        if let Some(num) = up.strip_suffix(suffix) {
            let v: f64 = num.trim().parse().ok()?;
            if !v.is_finite() || v < 0.0 {
                return None;
            }
            let scaled = (v * mult as f64).round();
            return Some(if scaled >= u64::MAX as f64 {
                u64::MAX
            } else {
                scaled as u64
            });
        }
    }
    if allow_b_suffix {
        if let Some(num) = up.strip_suffix('B') {
            return num.trim().parse::<u64>().ok();
        }
    }
    None
}
