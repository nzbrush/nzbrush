use super::fs_ops::{
    collect_damaged_par2_paths, insert_normalized_path, is_primary_par2_file_path,
    path_rel_forward_slash, paths_refer_to_same_file,
};
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, disambiguate_par2_target_filenames, is_quick_check_ignored_file,
    load_par2_files, par2_report_owned_paths, safe_par2_target_path, Par2RecoverySliceData,
    Par2RepairReport, Par2Set, Par2VerifyReport,
};
use nzbrush_core::rar_recovery::RarRecoveryReport;
use nzbrush_core::state::{StageLogEntry, StateStore};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) fn format_capped_list<S: AsRef<str>>(items: &[S], limit: usize) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut parts: Vec<String> = items
        .iter()
        .take(limit)
        .map(|s| s.as_ref().to_string())
        .collect();
    if items.len() > limit {
        parts.push(format!("(+{} more)", items.len() - limit));
    }
    format!("[{}]", parts.join(", "))
}

pub(super) fn map_par2_index_files(par2_paths: &[PathBuf]) -> HashMap<[u8; 16], String> {
    use std::io::Read;
    let mut map: HashMap<[u8; 16], String> = HashMap::new();
    for p in par2_paths {
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(mut f) = std::fs::File::open(p) else {
            continue;
        };
        let mut hdr = [0u8; 48];
        if f.read_exact(&mut hdr).is_ok() && &hdr[0..8] == b"PAR2\0PKT" {
            let mut sid = [0u8; 16];
            sid.copy_from_slice(&hdr[32..48]);
            let is_vol = fname.to_ascii_lowercase().contains(".vol");
            match map.get(&sid) {
                None => {
                    map.insert(sid, fname.to_string());
                }
                Some(prev) => {
                    let prev_is_vol = prev.to_ascii_lowercase().contains(".vol");
                    if (prev_is_vol && !is_vol)
                        || (prev_is_vol == is_vol && fname.len() < prev.len())
                    {
                        map.insert(sid, fname.to_string());
                    }
                }
            }
        }
    }
    map
}

fn merge_par2_sets(target: &mut HashMap<[u8; 16], Par2Set>, incoming: HashMap<[u8; 16], Par2Set>) {
    for (sid, h_set) in incoming {
        match target.get_mut(&sid) {
            None => {
                target.insert(sid, h_set);
            }
            Some(existing) => {
                if existing.slice_size == 0 && h_set.slice_size > 0 {
                    existing.slice_size = h_set.slice_size;
                }
                if existing.recovery_file_ids.is_empty() && !h_set.recovery_file_ids.is_empty() {
                    existing.recovery_file_ids = h_set.recovery_file_ids;
                }
                if existing.non_recovery_file_ids.is_empty()
                    && !h_set.non_recovery_file_ids.is_empty()
                {
                    existing.non_recovery_file_ids = h_set.non_recovery_file_ids;
                }
                for (fid, desc) in h_set.files {
                    existing.files.entry(fid).or_insert(desc);
                }
                for (fid, csums) in h_set.checksums {
                    match existing.checksums.get_mut(&fid) {
                        Some(prev) if prev.len() < csums.len() => *prev = csums,
                        None => {
                            existing.checksums.insert(fid, csums);
                        }
                        Some(_) => {}
                    }
                }
                for (exp, slice_data) in h_set.recovery_slices {
                    existing.recovery_slices.entry(exp).or_insert(slice_data);
                }
                if existing.creator.is_none() {
                    existing.creator = h_set.creator;
                }
            }
        }
    }
}

/// Returns `true` when `set` contains usable PAR2 index metadata (`Main` packet with non-zero
/// `slice_size`, at least one recovery file ID, `FileDesc` packets for all recovery files, and
/// complete `IFSC` slice checksums for every non-empty recovery file).
pub(crate) fn par2_set_has_complete_index(set: &Par2Set) -> bool {
    set.slice_size > 0
        && !set.recovery_file_ids.is_empty()
        && set.recovery_file_ids.iter().all(|fid| {
            let Some(desc) = set.files.get(fid) else {
                return false;
            };
            desc.length == 0
                || set.checksums.get(fid).is_some_and(|csums| {
                    csums.len() == desc.length.div_ceil(set.slice_size) as usize
                })
        })
}

pub(super) fn count_par2_ifsc_slices(set: &Par2Set) -> usize {
    set.recovery_file_ids
        .iter()
        .filter_map(|fid| set.checksums.get(fid).map(Vec::len))
        .sum()
}

pub(super) fn merge_single_par2_set_update(set: &mut Par2Set, incoming: Par2Set) -> (usize, bool) {
    let before_rec = set.recovery_slices.len();
    let before_ifsc = count_par2_ifsc_slices(set);
    let was_incomplete = !par2_set_has_complete_index(set);

    if set.slice_size == 0 && incoming.slice_size > 0 {
        set.slice_size = incoming.slice_size;
    }
    if set.recovery_file_ids.is_empty() && !incoming.recovery_file_ids.is_empty() {
        set.recovery_file_ids = incoming.recovery_file_ids;
    }
    if set.non_recovery_file_ids.is_empty() && !incoming.non_recovery_file_ids.is_empty() {
        set.non_recovery_file_ids = incoming.non_recovery_file_ids;
    }
    for (fid, desc) in incoming.files {
        set.files.entry(fid).or_insert(desc);
    }
    for (fid, csums) in incoming.checksums {
        match set.checksums.get_mut(&fid) {
            Some(prev) if prev.len() < csums.len() => *prev = csums,
            None => {
                set.checksums.insert(fid, csums);
            }
            Some(_) => {}
        }
    }
    for (exp, slice_data) in incoming.recovery_slices {
        set.recovery_slices.entry(exp).or_insert(slice_data);
    }
    if set.creator.is_none() {
        set.creator = incoming.creator;
    }

    let added_rec = set.recovery_slices.len().saturating_sub(before_rec);
    let after_ifsc = count_par2_ifsc_slices(set);
    let gained_ifsc = was_incomplete && after_ifsc > before_ifsc;
    (added_rec, gained_ifsc)
}

pub(super) fn snapshot_work_dir_file_sizes(work_dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(work_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    out.push((p, meta.len()));
                }
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[derive(Debug, Clone)]
pub(super) struct ObfuscatedPar2SetAllowance {
    pub(super) max_recovery_vol_bytes: u64,
    pub(super) source_stems_lower: HashSet<String>,
}

pub(super) fn record_rar_repaired_paths(
    work_dir: &Path,
    rrep: &RarRecoveryReport,
    repaired_paths: &mut HashSet<PathBuf>,
) {
    for p in rrep
        .repaired_volumes
        .iter()
        .chain(rrep.reconstructed_volumes.iter())
    {
        let resolved = if p.is_absolute() {
            p.clone()
        } else {
            work_dir.join(p)
        };
        insert_normalized_path(repaired_paths, resolved);
    }
}

pub(super) fn append_repair_stage_actions(stages: &mut Vec<StageLogEntry>, actions: Vec<String>) {
    if actions.is_empty() {
        return;
    }
    if let Some(stage) = stages.iter_mut().rev().find(|s| s.name == "Repair") {
        stage.actions.extend(actions);
    } else {
        stages.push(StageLogEntry {
            name: "Repair".into(),
            actions,
        });
    }
}

/// Record every source and canonical target path verified or repaired by `vrep` / `rrep` so the
/// pre-publish completeness gate recognizes PAR2-remediated files (both before and after rename)
/// as well as missing obfuscated companions skipped via `quick_check_ext_ignore`.
pub(super) fn record_par2_covered_paths(
    work_dir: &Path,
    set: &Par2Set,
    vrep: &Par2VerifyReport,
    rrep: Option<&Par2RepairReport>,
    covered: &mut HashSet<PathBuf>,
    reconstructed_from_scratch: &mut Vec<(String, u64)>,
    ignored_missing_specs: &mut Vec<(String, u64)>,
) {
    for f in &vrep.files {
        if let Some(ref src) = f.matched_source_path {
            insert_normalized_path(covered, src.clone());
        }
        if !f.unsafe_path {
            let target_path = safe_par2_target_path(work_dir, &f.filename).ok();
            if let Some(ref tp) = target_path {
                insert_normalized_path(covered, tp.clone());
            }
            if !f.present && f.matched_source_path.is_none() {
                let expected_len = set
                    .files
                    .values()
                    .find(|d| d.filename == f.filename)
                    .map(|d| d.length)
                    .or_else(|| {
                        target_path
                            .as_ref()
                            .and_then(|p| std::fs::metadata(p).ok())
                            .map(|m| m.len())
                    })
                    .unwrap_or(0);
                if f.ignored {
                    ignored_missing_specs.push((f.filename.clone(), expected_len));
                } else if rrep.is_some_and(|rep| rep.verified_after_repair) {
                    reconstructed_from_scratch.push((f.filename.clone(), expected_len));
                }
            }
        }
    }
    if let Some(rep) = rrep {
        for repaired_name in &rep.repaired_files {
            if let Ok(target_path) = safe_par2_target_path(work_dir, repaired_name) {
                insert_normalized_path(covered, target_path);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Par2SourceFileInfo {
    pub(super) path: PathBuf,
    pub(super) has_metadata: bool,
    pub(super) has_recovery_slices: bool,
}

#[derive(Default)]
pub(super) struct LoadedPar2Sets {
    pub(super) sets: HashMap<[u8; 16], Par2Set>,
    pub(super) primary_set_ids: HashSet<[u8; 16]>,
    pub(super) heuristic_sources_by_set: HashMap<[u8; 16], Vec<PathBuf>>,
    pub(super) sources_by_set: HashMap<[u8; 16], Vec<Par2SourceFileInfo>>,
}

pub(super) async fn load_discovered_par2_sets(par2_paths: Vec<PathBuf>) -> Result<LoadedPar2Sets> {
    let span = tracing::Span::current();
    crate::postproc::priority::spawn_blocking(move || {
        let _enter = span.enter();
        let mut primary_par2_paths = Vec::with_capacity(par2_paths.len());
        let mut heuristic_par2_paths = Vec::new();
        let mut has_any_non_par2_ext = false;
        for p in &par2_paths {
            if !nzbrush_core::par2::has_par2_name(p) {
                has_any_non_par2_ext = true;
            }
            if is_primary_par2_file_path(p) {
                primary_par2_paths.push(p.clone());
            } else {
                heuristic_par2_paths.push(p.clone());
            }
        }

        if heuristic_par2_paths.is_empty() && !has_any_non_par2_ext {
            let sets = load_par2_files(&par2_paths)?;
            let primary_set_ids: HashSet<[u8; 16]> = sets.keys().copied().collect();
            return Ok::<_, NzbError>(LoadedPar2Sets {
                sets,
                primary_set_ids,
                heuristic_sources_by_set: HashMap::new(),
                sources_by_set: HashMap::new(),
            });
        }

        let mut sources_by_set: HashMap<[u8; 16], Vec<Par2SourceFileInfo>> = HashMap::new();
        let mut sets: HashMap<[u8; 16], Par2Set> = if primary_par2_paths.is_empty() {
            HashMap::new()
        } else if !has_any_non_par2_ext {
            load_par2_files(&primary_par2_paths)?
        } else {
            let mut merged = HashMap::new();
            for pp in &primary_par2_paths {
                let p_sets = load_par2_files(std::slice::from_ref(pp))?;
                for (&sid, p_set) in &p_sets {
                    sources_by_set
                        .entry(sid)
                        .or_default()
                        .push(Par2SourceFileInfo {
                            path: pp.clone(),
                            has_metadata: p_set.slice_size > 0 || !p_set.files.is_empty(),
                            has_recovery_slices: !p_set.recovery_slices.is_empty(),
                        });
                }
                merge_par2_sets(&mut merged, p_sets);
            }
            merged
        };
        let primary_set_ids: HashSet<[u8; 16]> = sets.keys().copied().collect();
        let mut heuristic_sources_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();
        for hp in &heuristic_par2_paths {
            let h_sets = load_par2_files(std::slice::from_ref(hp))?;
            for (&sid, h_set) in &h_sets {
                heuristic_sources_by_set
                    .entry(sid)
                    .or_default()
                    .push(hp.clone());
                if has_any_non_par2_ext {
                    sources_by_set
                        .entry(sid)
                        .or_default()
                        .push(Par2SourceFileInfo {
                            path: hp.clone(),
                            has_metadata: h_set.slice_size > 0 || !h_set.files.is_empty(),
                            has_recovery_slices: !h_set.recovery_slices.is_empty(),
                        });
                }
            }
            merge_par2_sets(&mut sets, h_sets);
        }
        Ok::<_, NzbError>(LoadedPar2Sets {
            sets,
            primary_set_ids,
            heuristic_sources_by_set,
            sources_by_set,
        })
    })
    .await
    .map_err(|je| NzbError::Par2(format!("PAR2 loader worker panicked: {je}")))?
}

/// Remove file-backed recovery slices pointing to a path already claimed as a protected target
/// file or no longer present on disk (e.g., an obfuscated container renamed by an outer PAR2 set).
pub(super) fn prune_stale_recovery_slices(
    set: &mut Par2Set,
    claimed_protected_paths: &HashSet<PathBuf>,
) -> usize {
    let before = set.recovery_slices.len();
    set.recovery_slices.retain(|_, data| match data {
        Par2RecoverySliceData::Inline(_) => true,
        Par2RecoverySliceData::File { path, .. } => {
            !claimed_protected_paths.contains(path) && path.is_file()
        }
    });
    before - set.recovery_slices.len()
}

/// Record every on-disk source path and canonical target path claimed by `vrep` / `rrep` so later
/// heuristic-only PAR2 sets and Step 3 publish never treat a protected target file as a PAR2 file.
pub(super) fn record_claimed_protected_paths(
    work_dir: &Path,
    vrep: &Par2VerifyReport,
    rrep: Option<&Par2RepairReport>,
    claimed: &mut HashSet<PathBuf>,
) {
    for f in &vrep.files {
        let matched_on_disk = f.valid_slices > 0 || f.present || f.matched_source_path.is_some();
        if let Some(ref src) = f.matched_source_path {
            claimed.insert(src.clone());
        }
        if !f.unsafe_path {
            if let Ok(target_path) = safe_par2_target_path(work_dir, &f.filename) {
                if matched_on_disk || target_path.is_file() {
                    claimed.insert(target_path);
                }
            }
        }
    }
    if let Some(rep) = rrep {
        for repaired_name in &rep.repaired_files {
            if let Ok(target_path) = safe_par2_target_path(work_dir, repaired_name) {
                claimed.insert(target_path);
            }
        }
    }
}

/// Return normalized lowercase target filenames declared more than once across or within PAR2
/// sets in `sets`, so per-set disambiguation protects colliding canonical paths on disk (including
/// intra-set case-only collisions like `Readme.txt` and `readme.txt` on APFS/NTFS).
pub(super) fn collect_colliding_par2_targets(
    work_dir: &Path,
    sets: &HashMap<[u8; 16], Par2Set>,
) -> HashSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for set in sets.values() {
        for fid in &set.recovery_file_ids {
            if let Some(desc) = set.files.get(fid) {
                let norm = safe_par2_target_path(work_dir, &desc.filename)
                    .ok()
                    .and_then(|p| path_rel_forward_slash(work_dir, &p))
                    .unwrap_or_else(|| desc.filename.replace('\\', "/"))
                    .to_lowercase();
                *counts.entry(norm).or_insert(0) += 1;
            }
        }
    }
    counts
        .into_iter()
        .filter_map(|(name, cnt)| (cnt >= 2).then_some(name))
        .collect()
}

/// Build the per-set Phase 1 canonical ownership map for a multi-set batch.
///
/// Only files present on disk with at least one valid slice (`par2_report_owned_paths`) qualify.
/// When multiple sets declare the same colliding canonical path and more than one reports valid
/// slices (e.g. an accidental shared zero slice), ownership is granted solely to the set with the
/// strongest Phase 1 match `(intact, valid_bytes, valid_slices)` so a weaker set never excludes
/// the true owner's canonical file.
pub(super) fn resolve_multi_set_owned_paths(
    work_dir: &Path,
    prepared_sets: &[([u8; 16], Par2Set, Par2VerifyReport, u64)],
) -> HashMap<[u8; 16], Vec<PathBuf>> {
    struct OwnedPathClaim {
        sid: [u8; 16],
        pub(super) path: PathBuf,
        score: (bool, u64, usize),
    }

    let mut best_by_norm_path: HashMap<String, OwnedPathClaim> = HashMap::new();
    for (sid, set, vrep, _) in prepared_sets {
        let eligible: HashSet<PathBuf> = par2_report_owned_paths(work_dir, vrep)
            .into_iter()
            .collect();
        if eligible.is_empty() {
            continue;
        }
        for st in &vrep.files {
            if st.unsafe_path || !st.present || st.valid_slices == 0 {
                continue;
            }
            let Ok(path) = safe_par2_target_path(work_dir, &st.filename) else {
                continue;
            };
            if !eligible.contains(&path) {
                continue;
            }
            let norm_key = path_rel_forward_slash(work_dir, &path)
                .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"))
                .to_lowercase();
            let is_intact = st.damaged_slices.is_empty() && st.valid_slices == st.total_slices;
            let valid_bytes = (st.valid_slices as u64).saturating_mul(set.slice_size);
            let score = (is_intact, valid_bytes, st.valid_slices);
            match best_by_norm_path.get(&norm_key) {
                Some(prev) if score <= prev.score => {}
                _ => {
                    best_by_norm_path.insert(
                        norm_key,
                        OwnedPathClaim {
                            sid: *sid,
                            path,
                            score,
                        },
                    );
                }
            }
        }
    }

    let mut owned_by_set: HashMap<[u8; 16], Vec<PathBuf>> = HashMap::new();
    for claim in best_by_norm_path.into_values() {
        owned_by_set.entry(claim.sid).or_default().push(claim.path);
    }
    owned_by_set
}

#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_disambiguate_par2_set(
    nzo_id: &str,
    index_file: &str,
    work_dir: &Path,
    sid: [u8; 16],
    set: &mut Par2Set,
    vrep: &mut Par2VerifyReport,
    colliding_targets_lower: &HashSet<String>,
    claimed_protected_paths: &HashSet<PathBuf>,
    owned_by_set: &HashMap<[u8; 16], Vec<PathBuf>>,
    verify_actions: &mut Vec<String>,
) {
    if !vrep.needs_repair {
        return;
    }
    let has_other_owned = owned_by_set
        .iter()
        .any(|(other_sid, paths)| *other_sid != sid && !paths.is_empty());
    if colliding_targets_lower.is_empty() && claimed_protected_paths.is_empty() && !has_other_owned
    {
        return;
    }
    let mut effective_claimed = claimed_protected_paths.clone();
    for (other_sid, paths) in owned_by_set {
        if *other_sid != sid {
            effective_claimed.extend(paths.iter().cloned());
        }
    }
    let disambiguated = disambiguate_par2_target_filenames(
        set,
        vrep,
        work_dir,
        colliding_targets_lower,
        &effective_claimed,
    );
    if !disambiguated.is_empty() {
        let pairs: Vec<String> = disambiguated
            .iter()
            .map(|(old, new)| format!("{old} -> {new}"))
            .collect();
        let set_short = &vrep.set_id[..vrep.set_id.len().min(8)];
        tracing::info!(
            component = "par2",
            nzo_id = %nzo_id,
            set_id = %set_short,
            index_file = %index_file,
            renames = %format_capped_list(&pairs, 15),
            needs_repair = vrep.needs_repair,
            "Disambiguated colliding PAR2 target filename(s)"
        );
        verify_actions.push(format!(
            "PAR2 set {set_short}: disambiguated colliding target(s): {}",
            pairs.join(", ")
        ));
    }
}

pub(super) fn should_skip_heuristic_set(
    sid: &[u8; 16],
    heuristic_sources_by_set: &HashMap<[u8; 16], Vec<PathBuf>>,
    claimed_protected_paths: &HashSet<PathBuf>,
) -> Option<Vec<String>> {
    let sources = heuristic_sources_by_set.get(sid)?;
    if sources.is_empty()
        || !sources
            .iter()
            .all(|p| claimed_protected_paths.contains(p) || !p.is_file())
    {
        return None;
    }
    Some(
        sources
            .iter()
            .map(|p| {
                p.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.display().to_string())
            })
            .collect(),
    )
}

pub(super) struct Par2SetVerifySummary {
    pub protected_files: usize,
    pub intact_files: usize,
    pub renamed_files: usize,
    pub damaged_files: usize,
    pub missing_files: usize,
    pub quick_check_ignored_files: usize,
    pub streaming_hit_files: usize,
    pub abnormal_details: Vec<String>,
    pub has_unignored_damage_or_missing: bool,
}

pub(super) fn summarize_par2_verify(
    set: &Par2Set,
    vrep: &Par2VerifyReport,
    base_dir: &Path,
    ignore_exts: &[String],
) -> Par2SetVerifySummary {
    let expected_len_by_name: HashMap<&str, u64> = set
        .files
        .values()
        .map(|d| (d.filename.as_str(), d.length))
        .collect();
    let mut summary = Par2SetVerifySummary {
        protected_files: vrep.files.len(),
        intact_files: 0,
        renamed_files: 0,
        damaged_files: 0,
        missing_files: 0,
        quick_check_ignored_files: 0,
        streaming_hit_files: 0,
        abnormal_details: Vec::new(),
        has_unignored_damage_or_missing: false,
    };
    for f in &vrep.files {
        if f.ignored {
            summary.quick_check_ignored_files += 1;
        }
        if f.verified_without_reread {
            summary.streaming_hit_files += 1;
        }
        let expected_bytes = expected_len_by_name
            .get(f.filename.as_str())
            .copied()
            .unwrap_or(0);
        let canonical_path = safe_par2_target_path(base_dir, &f.filename).ok();
        let actual_path = f
            .matched_source_path
            .as_deref()
            .or(canonical_path.as_deref());
        let actual_bytes = actual_path
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);
        let is_missing = !f.present && f.matched_source_path.is_none();
        let dmg_slices = if is_missing {
            f.total_slices
        } else {
            f.damaged_slices
                .len()
                .max(f.total_slices.saturating_sub(f.valid_slices))
        };
        let is_damaged = !is_missing && (dmg_slices > 0 || f.unsafe_path);
        let is_renamed = !is_missing
            && !is_damaged
            && (f.needs_reconstruction
                || f.matched_source_path
                    .as_ref()
                    .is_some_and(|src| canonical_path.as_ref().is_some_and(|c| src != c)));
        let ext_ignored = f.ignored || is_quick_check_ignored_file(&f.filename, ignore_exts);

        if is_missing {
            summary.missing_files += 1;
            if !f.ignored {
                summary.has_unignored_damage_or_missing = true;
            }
            summary.abnormal_details.push(format!(
                "{}(status=missing,actual_bytes=0,expected_bytes={},damaged_slices={}/{},ext_ignored={})",
                f.filename, expected_bytes, dmg_slices, f.total_slices, ext_ignored
            ));
        } else if is_damaged {
            summary.damaged_files += 1;
            if !f.ignored {
                summary.has_unignored_damage_or_missing = true;
            }
            summary.abnormal_details.push(format!(
                "{}(status=damaged,actual_bytes={},expected_bytes={},damaged_slices={}/{},ext_ignored={})",
                f.filename, actual_bytes, expected_bytes, dmg_slices, f.total_slices, ext_ignored
            ));
        } else if is_renamed {
            summary.renamed_files += 1;
            let from_name = f
                .matched_source_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "?".to_string());
            summary.abnormal_details.push(format!(
                "{}(status=renamed,from={},actual_bytes={},expected_bytes={},damaged_slices=0/{},ext_ignored={})",
                f.filename, from_name, actual_bytes, expected_bytes, f.total_slices, ext_ignored
            ));
        } else {
            summary.intact_files += 1;
        }
    }
    summary
}

#[allow(clippy::too_many_arguments)]
pub(super) fn log_par2_set_verification(
    nzo_id: &str,
    scope: &str,
    index_file: &str,
    set: &Par2Set,
    vrep: &Par2VerifyReport,
    base_dir: &Path,
    ignore_exts: &[String],
    elapsed_ms: u64,
) {
    let summary = summarize_par2_verify(set, vrep, base_dir, ignore_exts);
    let set_short = &vrep.set_id[..vrep.set_id.len().min(8)];
    tracing::info!(
        component = "par2",
        nzo_id = %nzo_id,
        scope,
        set_id = %set_short,
        index_file = %index_file,
        protected_files = summary.protected_files,
        intact_files = summary.intact_files,
        renamed_files = summary.renamed_files,
        damaged_files = summary.damaged_files,
        missing_files = summary.missing_files,
        needed_slices = vrep.missing_or_damaged_slices,
        available_slices = vrep.available_recovery_slices,
        quick_check_ignored_files = summary.quick_check_ignored_files,
        streaming_hit_files = summary.streaming_hit_files,
        disk_reread_bytes = vrep.disk_reread_bytes,
        needs_repair = vrep.needs_repair,
        repairable = vrep.repairable,
        elapsed_ms,
        "PAR2 set verified"
    );
    if !summary.abnormal_details.is_empty() {
        let files_fmt = format_capped_list(&summary.abnormal_details, 15);
        if summary.has_unignored_damage_or_missing {
            tracing::warn!(
                component = "par2",
                nzo_id = %nzo_id,
                scope,
                set_id = %set_short,
                index_file = %index_file,
                files = %files_fmt,
                "PAR2 set has missing or damaged files"
            );
        } else {
            tracing::info!(
                component = "par2",
                nzo_id = %nzo_id,
                scope,
                set_id = %set_short,
                index_file = %index_file,
                files = %files_fmt,
                "PAR2 set has renamed or ignored companion files"
            );
        }
    }
}

pub(super) fn log_quick_check_ext_ignore_not_applied(
    nzo_id: &str,
    scope: &str,
    vrep: &Par2VerifyReport,
    ignore_exts: &[String],
) {
    if !vrep.needs_repair || ignore_exts.is_empty() {
        return;
    }
    let mut ignored_cands = Vec::new();
    let mut blocking_files = Vec::new();
    for f in &vrep.files {
        let missing_or_damaged =
            !f.damaged_slices.is_empty() || (!f.present && f.matched_source_path.is_none());
        if !missing_or_damaged {
            continue;
        }
        if is_quick_check_ignored_file(&f.filename, ignore_exts) {
            ignored_cands.push(f.filename.clone());
        } else {
            blocking_files.push(f.filename.clone());
        }
    }
    if !ignored_cands.is_empty() {
        let set_short = &vrep.set_id[..vrep.set_id.len().min(8)];
        tracing::debug!(
            component = "par2",
            nzo_id = %nzo_id,
            scope,
            set_id = %set_short,
            ignored_candidates = %format_capped_list(&ignored_cands, 15),
            blocking_files = %format_capped_list(&blocking_files, 15),
            "PAR2 quick_check_ext_ignore not skipped because non-ignored files are also missing or damaged"
        );
    }
}

pub(super) fn sync_par2_renamed_job_files(
    store: &Arc<StateStore>,
    nzo_id: &str,
    work_dir: &Path,
    vrep: &Par2VerifyReport,
) {
    let mut synced_renames: Vec<String> = Vec::new();
    for f in &vrep.files {
        if f.unsafe_path {
            continue;
        }
        let Some(ref src_path) = f.matched_source_path else {
            continue;
        };
        let Ok(target_path) = safe_par2_target_path(work_dir, &f.filename) else {
            continue;
        };
        if *src_path == target_path || !target_path.is_file() {
            continue;
        }
        let (Some(old_rel), Some(new_rel)) = (
            path_rel_forward_slash(work_dir, src_path),
            path_rel_forward_slash(work_dir, &target_path),
        ) else {
            continue;
        };
        if old_rel == new_rel {
            continue;
        }
        if src_path.exists() && !paths_refer_to_same_file(src_path, &target_path) {
            continue;
        }
        if store.rename_job_file(nzo_id, &old_rel, &new_rel).is_ok() {
            synced_renames.push(format!("{old_rel}->{new_rel}"));
        }
    }
    if !synced_renames.is_empty() {
        tracing::debug!(
            component = "postproc",
            nzo_id = %nzo_id,
            count = synced_renames.len(),
            renames = %format_capped_list(&synced_renames, 15),
            "Synced PAR2 renamed job files"
        );
    }
}

pub(super) fn collect_other_set_exclusions(
    sid: [u8; 16],
    base_exclusions: Option<&HashSet<PathBuf>>,
    owned_by_set: &HashMap<[u8; 16], Vec<PathBuf>>,
) -> HashSet<PathBuf> {
    let mut exclude_extra = base_exclusions.cloned().unwrap_or_default();
    for (other_sid, paths) in owned_by_set {
        if *other_sid != sid {
            exclude_extra.extend(paths.iter().cloned());
        }
    }
    exclude_extra
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_and_record_quick_check_ext_ignore(
    nzo_id: &str,
    scope: &str,
    set_label: &str,
    index_file: &str,
    vrep: &mut Par2VerifyReport,
    ignore_exts: &[String],
    log_not_applied: bool,
    actions: &mut Vec<String>,
) {
    if let Some(ignored_res) = apply_quick_check_ext_ignore(vrep, ignore_exts) {
        let decision = if ignored_res.non_ignored_needs_reconstruction {
            "realign_only"
        } else {
            "skip_repair"
        };
        tracing::info!(
            component = "par2",
            nzo_id = %nzo_id,
            scope,
            set_id = %&vrep.set_id[..8],
            index_file = %index_file,
            skipped_files = %format_capped_list(&ignored_res.skipped_files, 15),
            decision,
            "PAR2 quick_check_ext_ignore skipped missing/damaged ignored extensions"
        );
        let suffix = if ignored_res.non_ignored_needs_reconstruction {
            "renaming/realigning intact non-ignored files"
        } else {
            "all non-ignored files intact, skipping repair"
        };
        actions.push(format!(
            "{set_label} {}: skipped {} missing/damaged ignored file(s) ({}) via quick_check_ext_ignore; {suffix}",
            &vrep.set_id[..8],
            ignored_res.skipped_files.len(),
            ignored_res.skipped_files.join(", "),
        ));
    } else if log_not_applied {
        log_quick_check_ext_ignore_not_applied(nzo_id, scope, vrep, ignore_exts);
    }
}

pub(super) enum UnrepairablePar2Decision {
    ContinueKeepBroken,
    Abort(String),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_unrepairable_par2_set(
    cfg: &Config,
    store: &Arc<StateStore>,
    nzo_id: &str,
    scope: &str,
    dir_rel: Option<&str>,
    base_dir: &Path,
    index_file: &str,
    vrep: &Par2VerifyReport,
    check_unsafe_paths: bool,
    timed_out: bool,
    set_label: &str,
    actions: &mut Vec<String>,
    stages: &mut Vec<StageLogEntry>,
    partial_broken_reasons: &mut Vec<String>,
    partial_broken_pp_status: &mut i32,
    broken_output_files: &mut HashSet<PathBuf>,
) -> UnrepairablePar2Decision {
    let unsafe_names: Vec<&str> = if check_unsafe_paths {
        vrep.files
            .iter()
            .filter(|f| f.unsafe_path)
            .map(|f| f.filename.as_str())
            .collect()
    } else {
        Vec::new()
    };
    let shortfall_slices = vrep
        .missing_or_damaged_slices
        .saturating_sub(vrep.available_recovery_slices);
    let dir_field = dir_rel.unwrap_or(".");
    if cfg.keep_broken_archives {
        tracing::warn!(
            component = "par2",
            nzo_id = %nzo_id,
            scope,
            dir = %dir_field,
            set_id = %&vrep.set_id[..8],
            index_file = %index_file,
            needed_slices = vrep.missing_or_damaged_slices,
            available_slices = vrep.available_recovery_slices,
            shortfall_slices,
            unsafe_paths = !unsafe_names.is_empty(),
            keep_broken_archives = cfg.keep_broken_archives,
            "PAR2 set unrepairable; continuing due to keep_broken_archives"
        );
    } else {
        tracing::error!(
            component = "par2",
            nzo_id = %nzo_id,
            scope,
            dir = %dir_field,
            set_id = %&vrep.set_id[..8],
            index_file = %index_file,
            needed_slices = vrep.missing_or_damaged_slices,
            available_slices = vrep.available_recovery_slices,
            shortfall_slices,
            unsafe_paths = !unsafe_names.is_empty(),
            keep_broken_archives = cfg.keep_broken_archives,
            "PAR2 set unrepairable"
        );
    }
    let msg = if timed_out {
        format!(
            "{set_label} repair exceeded time limit ({} s) for set {}",
            cfg.par2_time_limit_secs,
            &vrep.set_id[..8]
        )
    } else if !unsafe_names.is_empty() {
        format!(
            "{set_label} verification failed for set {}: unrepresentable filename(s): {:?}",
            &vrep.set_id[..8],
            unsafe_names
        )
    } else {
        format!(
            "{set_label} repair failed for set {}: need {} blocks, only {} available",
            &vrep.set_id[..8],
            vrep.missing_or_damaged_slices,
            vrep.available_recovery_slices
        )
    };
    if cfg.keep_broken_archives {
        let warn_msg = format!("{msg}; continuing due to keep_broken_archives");
        actions.push(warn_msg.clone());
        let _ = store.record_warning("WARNING", &warn_msg);
        partial_broken_reasons.push(msg);
        *partial_broken_pp_status |= 1;
        collect_damaged_par2_paths(base_dir, vrep, broken_output_files);
        return UnrepairablePar2Decision::ContinueKeepBroken;
    }
    actions.push(msg.clone());
    stages.push(StageLogEntry {
        name: "Repair".into(),
        actions: std::mem::take(actions),
    });
    UnrepairablePar2Decision::Abort(msg)
}

pub(super) fn format_par2_repair_action(
    reconstruct_prefix: &str,
    repair_prefix: &str,
    vrep: &Par2VerifyReport,
    rrep: &Par2RepairReport,
) -> String {
    let total_read_bytes = vrep.disk_reread_bytes.saturating_add(rrep.disk_read_bytes);
    if rrep.repaired_slices == 0 && !rrep.repaired_files.is_empty() {
        format!(
            "{reconstruct_prefix} {:?} (0 recovery slices needed, repair_read={}B, total_reread={}B)",
            rrep.repaired_files, rrep.disk_read_bytes, total_read_bytes
        )
    } else {
        format!(
            "{repair_prefix} {} slice(s) in-place={} across {:?} (repair_read={}B, total_reread={}B)",
            rrep.repaired_slices, rrep.in_place, rrep.repaired_files, rrep.disk_read_bytes, total_read_bytes
        )
    }
}

/// Only a cooperative deadline expiration yields Ok(None). User cancellation,
/// disk and worker errors must retain their separate recovery paths.
/// A private cancellation flag lets a timeout stop only the repair. Joining
/// before returning ensures no writer outlives the repair's staging guards.
pub(super) fn timed_repair<T>(
    limit: std::time::Duration,
    user: &std::sync::atomic::AtomicBool,
    run: impl FnOnce(&std::sync::atomic::AtomicBool) -> nzbrush_core::error::Result<T>,
) -> nzbrush_core::error::Result<Option<T>> {
    use nzbrush_core::error::NzbError;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    if limit.is_zero() || user.load(Ordering::Acquire) {
        return run(user).map(Some);
    }
    let stop = AtomicBool::new(false);
    let expired = AtomicBool::new(false);
    let start = Instant::now();
    let result = std::thread::scope(|scope| {
        let (done, rx) = std::sync::mpsc::channel::<()>();
        let (stop, expired) = (&stop, &expired);
        std::thread::Builder::new()
            .name("par2-deadline".into())
            .spawn_scoped(scope, move || loop {
                let left = limit.saturating_sub(start.elapsed());
                if left.is_zero() || user.load(Ordering::Acquire) {
                    expired.store(left.is_zero(), Ordering::Release);
                    stop.store(true, Ordering::Release);
                    break;
                }
                if !matches!(
                    rx.recv_timeout(left.min(Duration::from_millis(50))),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            })?;
        let result = run(stop);
        drop(done);
        result
    });
    match result {
        Err(NzbError::Cancelled)
            if expired.load(Ordering::Acquire) && !user.load(Ordering::Acquire) =>
        {
            Ok(None)
        }
        other => other.map(Some),
    }
}

#[test]
fn deadline_does_not_cancel_job_or_discard_completed_repair() {
    use nzbrush_core::error::NzbError;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    let user = AtomicBool::new(false);
    let res = timed_repair(Duration::from_millis(5), &user, |stop| {
        while !stop.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        Err::<(), _>(NzbError::Cancelled)
    });
    assert!(matches!(res, Ok(None)));
    assert!(!user.load(Ordering::Acquire));
    assert_eq!(
        timed_repair(Duration::from_secs(10), &user, |_| Ok(42)).unwrap(),
        Some(42)
    );
    user.store(true, Ordering::Release);
    assert!(matches!(
        timed_repair(Duration::from_secs(10), &user, |_| Err::<(), _>(
            NzbError::Cancelled
        )),
        Err(NzbError::Cancelled)
    ));
}

#[test]
fn expired_repairs_follow_broken_archive_policy_in_both_scopes() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(StateStore::open(tmp.path().join("state.sqlite")).unwrap());
    let report = Par2VerifyReport {
        set_id: "123456789abcdef0".into(),
        total_slices: 2,
        valid_slices: 1,
        missing_or_damaged_slices: 1,
        available_recovery_slices: 1,
        repairable: true,
        needs_repair: true,
        disk_reread_bytes: 0,
        files: vec![],
        full_md5_verified: false,
    };
    for (scope, label, dir) in [
        ("outer", "PAR2", None),
        ("nested", "Nested PAR2", Some("sub")),
    ] {
        for keep in [false, true] {
            let cfg = Config {
                keep_broken_archives: keep,
                par2_time_limit_secs: 7,
                ..Default::default()
            };
            let mut stages = Vec::new();
            let mut reasons = Vec::new();
            let mut status = 0;
            let decision = handle_unrepairable_par2_set(
                &cfg,
                &store,
                "job",
                scope,
                dir,
                tmp.path(),
                "index.par2",
                &report,
                dir.is_none(),
                true,
                label,
                &mut Vec::new(),
                &mut stages,
                &mut reasons,
                &mut status,
                &mut HashSet::new(),
            );
            let reason = format!("{label} repair exceeded time limit (7 s) for set 12345678");
            if keep {
                assert!(matches!(
                    decision,
                    UnrepairablePar2Decision::ContinueKeepBroken
                ));
                assert_eq!(reasons, [reason]);
                assert_eq!(status, 1);
            } else {
                assert!(matches!(decision,UnrepairablePar2Decision::Abort(msg) if msg==reason));
                assert_eq!(stages[0].actions, [reason]);
            }
        }
    }
}
