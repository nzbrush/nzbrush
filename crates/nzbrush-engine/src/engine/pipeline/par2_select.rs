use super::super::*;

/// (`<base>.vol<start>+<count>.par2` or `<base>.vol<start>-<end>.par2`, case-insensitive).
pub(in crate::engine) fn parse_par2_volume_slice_count(filename: &str) -> Option<usize> {
    nzbrush_core::nzb::par2_volume_slice_count(filename)
}

/// Bounded 0/1 covering knapsack. Saturate at the requested count, not at
/// the (untrusted) volume size. A bit mask keeps the reconstruction immutable.
fn cheapest_cover(known: &[(usize, usize, u64)], want: usize, setup: u64) -> Option<Vec<usize>> {
    if want == 0 || want > 8192 || known.len() > 64 {
        return None;
    }
    let mut dp = vec![(u128::MAX, 0u64); want + 1];
    dp[0] = (0, 0);
    for (bit, &(_, count, bytes)) in known.iter().enumerate() {
        if bytes == 0 {
            continue;
        }
        for i in (0..want).rev() {
            let (cost, mask) = dp[i];
            if cost == u128::MAX {
                continue;
            }
            let j = i.saturating_add(count).min(want);
            let next = cost + bytes as u128 + setup as u128;
            if next < dp[j].0 {
                dp[j] = (next, mask | (1u64 << bit));
            }
        }
    }
    let mask = dp[want].1;
    (mask != 0).then(|| {
        known
            .iter()
            .enumerate()
            .filter_map(|(bit, v)| (mask & (1 << bit) != 0).then_some(v.0))
            .collect()
    })
}

#[test]
fn non_binary_volumes_choose_lower_wire_cost() {
    let vols = [(0, 6, 600), (1, 5, 500), (2, 5, 500), (3, 10, 1020)];
    assert_eq!(cheapest_cover(&vols, 10, 1).unwrap(), [1, 2]);
    assert_eq!(cheapest_cover(&vols, 10, 30).unwrap(), [3]);
    assert!(cheapest_cover(&vols, usize::MAX, 1).is_none());
    assert!(cheapest_cover(&vols, 27, 0).is_none());
    assert_eq!(
        cheapest_cover(&[(0, 10, 0), (1, 10, 500)], 10, 1).unwrap(),
        [1]
    );
}

#[test]
fn fully_covered_volumes_cannot_enter_unknown_fallback() {
    let make = |name: &str| JobFileRecord {
        nzo_id: "j1".into(),
        file_index: 0,
        subject: name.into(),
        filename: name.into(),
        poster: String::new(),
        post_date: 0,
        groups: vec![],
        declared_bytes: 1,
        actual_total_size: None,
        declared_crc32: None,
        is_par2: true,
        is_par2_recovery: true,
        completed: false,
        deleted: false,
    };
    let mut vols = vec![make("set.vol00+02.par2"), make("mixed.par2")];
    let seen = HashSet::from([0, 1]);
    let selected = select_costed_batch(&mut vols, 2, 500, &seen);
    assert_eq!(selected[0].filename, "mixed.par2");
    assert!(vols.is_empty());
    vols.push(make("set.vol00+02.par2"));
    assert!(select_costed_batch(&mut vols, 2, 500, &seen).is_empty());
    assert!(vols.is_empty());
}

#[cfg(test)]
pub(in crate::engine) fn select_recovery_volume_batch(
    vols: &mut Vec<JobFileRecord>,
    want: usize,
) -> Vec<JobFileRecord> {
    select_costed_batch(vols, want, 0, &HashSet::new())
}

/// Choose the minimal batch of undownloaded recovery volumes covering `target_slices`.
///
/// When volumes carry standard `.vol<start>+<count>.par2` names, selects the smallest-overshoot
/// subset so all required volumes can be streamed concurrently in one high-priority pass.
/// Falls back to one smallest unknown volume per pass when filenames do not declare counts.
pub(super) fn select_costed_batch(
    remaining_vols: &mut Vec<JobFileRecord>,
    target_slices: usize,
    setup_bytes: u64,
    seen: &HashSet<u32>,
) -> Vec<JobFileRecord> {
    if remaining_vols.is_empty() {
        return Vec::new();
    }
    let want = target_slices.max(1);
    let mut known: Vec<(usize, usize, u64)> = Vec::new();
    let mut exponents: Vec<_> = seen.iter().map(|&v| v as usize).collect();
    exponents.sort_unstable();
    let mut retained = 0;
    remaining_vols.retain(|vol| {
        if let Some(count) = parse_par2_volume_slice_count(&vol.filename) {
            let overlap =
                nzbrush_core::par2::parse_par2_volume_spec(&vol.filename).map_or(0, |spec| {
                    exponents.partition_point(|&v| v < spec.start_slice.saturating_add(count))
                        - exponents.partition_point(|&v| v < spec.start_slice)
                });
            if count <= overlap {
                return false;
            }
            known.push((retained, count - overlap, vol.declared_bytes));
        }
        retained += 1;
        true
    });

    let mut chosen_indices: Vec<usize> = Vec::new();
    if let Some(best) = cheapest_cover(&known, want, setup_bytes) {
        chosen_indices = best;
    } else if !known.is_empty() {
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
        let is_par2 = nzbrush_core::par2::has_par2_name(&p);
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
    required_stems: Option<&HashSet<String>>,
) -> DiscoveredPar2Coverage {
    use std::io::Read;
    let collect_protected_names = required_stems.is_some();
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
    // Resolve ordinary complete indexes first. Only probe arbitrary data
    // files for disguised indexes when some recovery stem is still unknown.
    let mut candidates = Vec::new();
    let mut named = HashSet::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if let Some(stem) = p
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(par2_base_stem)
        {
            if !named.contains(&stem) && required_stems.is_some_and(|wanted| wanted.contains(&stem))
            {
                let mut hdr = [0u8; 48];
                if std::fs::File::open(&p)
                    .and_then(|mut f| f.read_exact(&mut hdr))
                    .is_ok()
                    && &hdr[..8] == b"PAR2\0PKT"
                    && target_set_ids.contains(&<[u8; 16]>::try_from(&hdr[32..48]).unwrap())
                {
                    named.insert(stem);
                    if required_stems.is_some_and(|wanted| named.len() == wanted.len()) {
                        out.stems = named;
                        return out;
                    }
                }
            }
        }
        candidates.push(p);
    }
    for p in candidates {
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
    inspect_discovered_par2_coverage(work_dir, target_set_ids, None).stems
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

#[test]
fn named_coverage_requires_every_stem_and_matching_set() {
    let dir = tempfile::tempdir().unwrap();
    let mut header = [0u8; 48];
    header[..8].copy_from_slice(b"PAR2\0PKT");
    header[32..].fill(1);
    for name in ["video.par2", "hidden.r01"] {
        std::fs::write(dir.path().join(name), header).unwrap();
    }
    let scan = |wanted: &[&str], id| {
        inspect_discovered_par2_coverage(
            dir.path(),
            &HashSet::from([[id; 16]]),
            Some(&wanted.iter().map(|s| s.to_string()).collect()),
        )
    };
    let hit = scan(&["video"], 1);
    assert!(hit.stems.contains("video"));
    assert!(hit.obfuscated_par2_names.is_empty());
    assert!(scan(&["video", "another"], 1)
        .obfuscated_par2_names
        .contains("hidden.r01"));
    assert!(scan(&["video"], 2).stems.is_empty());
}
