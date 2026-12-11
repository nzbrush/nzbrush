use super::super::*;

/// (`<base>.vol<start>+<count>.par2` or `<base>.vol<start>-<end>.par2`, case-insensitive).
pub(in crate::engine) fn parse_par2_volume_slice_count(filename: &str) -> Option<usize> {
    nzbrush_core::nzb::par2_volume_slice_count(filename)
}

/// Choose the minimal batch of undownloaded recovery volumes covering `target_slices`.
///
/// When volumes carry standard `.vol<start>+<count>.par2` names, selects the smallest-overshoot
/// subset so all required volumes can be streamed concurrently in one high-priority pass.
/// Falls back to one smallest unknown volume per pass when filenames do not declare counts.
pub(in crate::engine) fn select_recovery_volume_batch(
    remaining_vols: &mut Vec<JobFileRecord>,
    target_slices: usize,
) -> Vec<JobFileRecord> {
    if remaining_vols.is_empty() {
        return Vec::new();
    }
    let want = target_slices.max(1);
    let mut known: Vec<(usize, usize, u64)> = Vec::new();
    for (idx, vol) in remaining_vols.iter().enumerate() {
        if let Some(count) = parse_par2_volume_slice_count(&vol.filename) {
            known.push((idx, count, vol.declared_bytes));
        }
    }

    let mut chosen_indices: Vec<usize> = Vec::new();
    if !known.is_empty() {
        known.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
        let mut suffix_sum = vec![0usize; known.len()];
        let mut acc = 0usize;
        for i in (0..known.len()).rev() {
            suffix_sum[i] = acc;
            acc = acc.saturating_add(known[i].1);
        }

        let mut rem = want;
        for (i, &(idx, count, _)) in known.iter().enumerate() {
            if rem == 0 {
                break;
            }
            if count <= rem || suffix_sum[i] < rem {
                chosen_indices.push(idx);
                rem = rem.saturating_sub(count);
            }
        }
        if chosen_indices.is_empty() {
            chosen_indices.push(known.last().unwrap().0);
        }
    } else if let Some((min_idx, _)) = remaining_vols
        .iter()
        .enumerate()
        .min_by_key(|(_, v)| v.declared_bytes)
    {
        chosen_indices.push(min_idx);
    }

    chosen_indices.sort_unstable();
    let chosen_set: HashSet<usize> = chosen_indices.into_iter().collect();
    let mut selected = Vec::with_capacity(chosen_set.len());
    let mut kept = Vec::with_capacity(remaining_vols.len().saturating_sub(chosen_set.len()));
    for (idx, vol) in remaining_vols.drain(..).enumerate() {
        if chosen_set.contains(&idx) {
            selected.push(vol);
        } else {
            kept.push(vol);
        }
    }
    *remaining_vols = kept;
    selected.sort_by_key(|v| v.declared_bytes);
    selected
}

pub(super) enum Par2FetchPause {
    TemporaryLimit(TemporaryProviderUnavailable),
    AuthFailure(ProviderAuthFailure),
    RequiredServer(RequiredServerFailure),
}

/// Extract normalized base stem of a PAR2 filename (stripping `.par2` and optional
/// `.vol<start>+<count>` / `.vol<start>-<end>`).
pub(super) fn par2_base_stem(filename: &str) -> Option<String> {
    nzbrush_core::nzb::par2_base_stem(filename)
}

/// Inspect the first 48 bytes of `.par2` files in `work_dir` to count distinct PAR2 set IDs.
pub(super) fn count_par2_sets_in_dir(work_dir: &Path) -> usize {
    use std::io::Read;
    let mut set_ids: HashSet<[u8; 16]> = HashSet::new();
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return 0;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let is_par2 = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
        if !is_par2 {
            continue;
        }
        if let Ok(mut f) = std::fs::File::open(&p) {
            let mut hdr = [0u8; 48];
            if f.read_exact(&mut hdr).is_ok() && &hdr[0..8] == b"PAR2\0PKT" {
                let mut sid = [0u8; 16];
                sid.copy_from_slice(&hdr[32..48]);
                set_ids.insert(sid);
            }
        }
    }
    set_ids.len()
}

/// Inspect already-downloaded `.par2` files in `work_dir` to find all base stems belonging to
/// any set ID in `target_set_ids` (enabling targeted multi-set recovery & missing-index fetches).
pub(super) struct DiscoveredPar2Coverage {
    pub(super) stems: HashSet<String>,
    pub(super) obfuscated_par2_names: HashSet<String>,
    pub(super) protected_filenames_lower: HashSet<String>,
}

pub(super) fn inspect_discovered_par2_coverage(
    work_dir: &Path,
    target_set_ids: &HashSet<[u8; 16]>,
    collect_protected_names: bool,
) -> DiscoveredPar2Coverage {
    use std::io::Read;
    let mut out = DiscoveredPar2Coverage {
        stems: HashSet::new(),
        obfuscated_par2_names: HashSet::new(),
        protected_filenames_lower: HashSet::new(),
    };
    if target_set_ids.is_empty() {
        return out;
    }
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let stem = par2_base_stem(fname);
        if let Ok(mut f) = std::fs::File::open(&p) {
            let mut hdr = [0u8; 48];
            if f.read_exact(&mut hdr).is_ok() {
                let mut matched_via_header = false;
                if &hdr[0..8] == b"PAR2\0PKT" {
                    let sid: [u8; 16] = hdr[32..48].try_into().unwrap();
                    if target_set_ids.contains(&sid) {
                        matched_via_header = true;
                        if let Some(ref s) = stem {
                            out.stems.insert(s.clone());
                        } else {
                            out.obfuscated_par2_names.insert(fname.to_ascii_lowercase());
                        }
                    }
                } else if hdr[0..8] == [0u8; 8] && stem.is_some() {
                    if let Ok(sets) = load_par2_metadata_files(std::slice::from_ref(&p)) {
                        for (sid, set) in sets {
                            if target_set_ids.contains(&sid) {
                                if let Some(ref s) = stem {
                                    out.stems.insert(s.clone());
                                }
                                if collect_protected_names {
                                    for desc in set.files.values() {
                                        out.protected_filenames_lower
                                            .insert(desc.filename.to_ascii_lowercase());
                                    }
                                }
                            }
                        }
                    }
                }
                if matched_via_header && collect_protected_names {
                    if let Ok(sets) = load_par2_metadata_files(std::slice::from_ref(&p)) {
                        for (sid, set) in sets {
                            if target_set_ids.contains(&sid) {
                                for desc in set.files.values() {
                                    out.protected_filenames_lower
                                        .insert(desc.filename.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

pub(super) fn find_par2_stems_for_sets(
    work_dir: &Path,
    target_set_ids: &HashSet<[u8; 16]>,
) -> HashSet<String> {
    inspect_discovered_par2_coverage(work_dir, target_set_ids, false).stems
}

/// Inspect already-downloaded `.par2` files in `work_dir` to find the base stem(s) belonging to
/// `target_set_id` (enabling targeted multi-set recovery fetches).
pub(super) fn find_par2_stems_for_set(work_dir: &Path, target_set_id: [u8; 16]) -> HashSet<String> {
    find_par2_stems_for_sets(work_dir, &HashSet::from([target_set_id]))
}

/// Return any existing `.par2` files in `work_dir` whose normalized `par2_base_stem` matches `stem`.
pub(super) fn find_existing_par2_files_for_stem(work_dir: &Path, stem: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let key = par2_base_stem(fname).unwrap_or_else(|| fname.trim().to_ascii_lowercase());
        if key == stem {
            out.push(p);
        }
    }
    out.sort();
    out
}

#[derive(Default, Clone)]
pub(super) struct Par2ServerSegCounts {
    pub(super) ok: usize,
    pub(super) missing: usize,
    pub(super) err: usize,
    pub(super) wire_bytes: u64,
}

pub(super) fn format_par2_server_counts(counts: &BTreeMap<String, Par2ServerSegCounts>) -> String {
    if counts.is_empty() {
        return "[]".to_string();
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(srv, c)| format!("{srv}:ok={}/missing={}/err={}", c.ok, c.missing, c.err))
        .collect();
    format!("[{}]", parts.join(", "))
}

pub(super) fn format_selected_par2_vols(vols: &[JobFileRecord]) -> String {
    const LIMIT: usize = 15;
    let mut parts: Vec<String> = vols
        .iter()
        .take(LIMIT)
        .map(|v| match parse_par2_volume_slice_count(&v.filename) {
            Some(c) => format!("{}(slices={c})", v.filename),
            None => format!("{}(slices=?)", v.filename),
        })
        .collect();
    if vols.len() > LIMIT {
        parts.push(format!("(+{} more)", vols.len() - LIMIT));
    }
    format!("[{}]", parts.join(", "))
}

pub(super) fn describe_par2_pause(pause: &Par2FetchPause) -> String {
    match pause {
        Par2FetchPause::TemporaryLimit(tu) => format!(
            "temporary_limit(server={}, backoff_secs={}, scope={:?}): {}",
            tu.server_name, tu.retry_after_secs, tu.scope, tu.reason
        ),
        Par2FetchPause::AuthFailure(af) => {
            format!("auth_failure(server={}): {}", af.server_name, af.reason)
        }
        Par2FetchPause::RequiredServer(rf) => {
            format!("required_server(server={}): {}", rf.server_name, rf.reason)
        }
    }
}
