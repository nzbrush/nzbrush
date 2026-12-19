use super::super::fs_ops::{
    find_par2_files_with_intact, insert_normalized_path, path_matches_path_set,
};
use super::super::par2_helpers::{
    collect_other_set_exclusions, load_discovered_par2_sets, maybe_disambiguate_par2_set,
    merge_single_par2_set_update, par2_set_has_complete_index, prune_stale_recovery_slices,
    snapshot_work_dir_file_sizes, LoadedPar2Sets, ObfuscatedPar2SetAllowance, Par2SourceFileInfo,
};
use super::super::snapshot::JobFileSnapshot;
use super::super::types::{
    duration_us, format_par2_bootstrap_action, format_par2_recovery_fetch_action, Par2VolumeFetcher,
};
use crate::scripts::PostProcScriptContext;
use nzbrush_core::config::Config;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::par2::{
    apply_quick_check_ext_ignore, refresh_recovery_slices, update_report_recovery_slices,
    verify_par2_set_with_exclusions_and_threads_cancellable, Par2Set, Par2VerifyReport,
};
use nzbrush_core::state::JobRecord;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub(super) enum Par2BootstrapOutcome {
    Ready {
        par2_paths: Vec<PathBuf>,
        loaded: LoadedPar2Sets,
    },
    DeferToStandardLane {
        reason: String,
    },
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn discover_and_bootstrap_par2_sets<F: Par2VolumeFetcher>(
    job: &mut JobRecord,
    consumed_volumes: &[PathBuf],
    fetcher: &F,
    cancel: &Arc<AtomicBool>,
    fast_lane: bool,
    file_snapshot: &mut JobFileSnapshot<'_>,
    script_ctx: &mut PostProcScriptContext,
    verify_actions: &mut Vec<String>,
    par2_detected_paths: &mut HashSet<PathBuf>,
    completeness_us: &mut u64,
) -> Result<Par2BootstrapOutcome> {
    let t_intact = Instant::now();
    let mut intact_downloaded_paths =
        file_snapshot.collect_intact_prefix_paths(&job.work_dir, true);
    *completeness_us = completeness_us.saturating_add(duration_us(t_intact.elapsed()));
    let prefix_ms = t_intact.elapsed().as_millis() as u64;
    let scan_start = Instant::now();
    // The DirectUnpack report contains only volumes from successful sets. Use
    // this hint just for the first scan, never after repair or bootstrap.
    let (mut par2_paths, reused_volumes) = super::super::fs_ops::scan_par2_candidates(
        &job.work_dir,
        &intact_downloaded_paths,
        consumed_volumes,
    )?;

    let scan_ms = scan_start.elapsed().as_millis() as u64;
    let load_start = Instant::now();
    let mut loaded = if par2_paths.is_empty() {
        LoadedPar2Sets::default()
    } else {
        load_discovered_par2_sets(par2_paths.clone()).await?
    };

    if cancel.load(Ordering::Relaxed) {
        return Err(NzbError::Cancelled);
    }

    // Bootstrap the smallest deferred `.volNN+MM.par2` volume for any PAR2 stem that has
    // no complete primary PAR2 index on disk (e.g. when the base `.par2` index file was
    // missing/430 on the server or absent from the NZB).
    let initial_discovered_set_ids: HashSet<[u8; 16]> = loaded
        .sets
        .iter()
        .filter(|(sid, set)| {
            loaded.primary_set_ids.contains(*sid) && par2_set_has_complete_index(set)
        })
        .map(|(sid, _)| *sid)
        .collect();
    let load_ms = load_start.elapsed().as_millis() as u64;
    let bootstrap_start = Instant::now();
    if fast_lane
        && fetcher
            .has_missing_index_volumes(&initial_discovered_set_ids)
            .await?
    {
        return Ok(Par2BootstrapOutcome::DeferToStandardLane {
            reason: "par2_missing_index_bootstrap_needed".into(),
        });
    }
    let bootstrap_report = fetcher
        .fetch_missing_index_volumes(&initial_discovered_set_ids)
        .await?;
    if bootstrap_report.bytes_downloaded > 0 {
        job.bytes_downloaded = job
            .bytes_downloaded
            .saturating_add(bootstrap_report.bytes_downloaded);
        script_ctx.bytes_tried = script_ctx
            .bytes_tried
            .saturating_add(bootstrap_report.bytes_downloaded);
    }
    if bootstrap_report.attempted_volumes() > 0 || bootstrap_report.has_disk_volumes() {
        file_snapshot.invalidate();
    }
    if bootstrap_report.attempted_volumes() > 0 {
        verify_actions.push(format_par2_bootstrap_action(&bootstrap_report));
    }
    if bootstrap_report.has_disk_volumes() {
        let t_intact = Instant::now();
        intact_downloaded_paths = file_snapshot.collect_intact_prefix_paths(&job.work_dir, true);
        *completeness_us = completeness_us.saturating_add(duration_us(t_intact.elapsed()));
        par2_paths = find_par2_files_with_intact(&job.work_dir, &intact_downloaded_paths)?;
        if !par2_paths.is_empty() {
            loaded = load_discovered_par2_sets(par2_paths.clone()).await?;
        }
    }

    tracing::info!(component="par2", nzo_id=%job.nzo_id, reused_volumes, prefix_ms, scan_ms, load_ms,
        bootstrap_ms=bootstrap_start.elapsed().as_millis() as u64,
        discovery_ms=t_intact.elapsed().as_millis() as u64, "PAR2 discovery finished");
    for p in &par2_paths {
        insert_normalized_path(par2_detected_paths, p.clone());
    }

    Ok(Par2BootstrapOutcome::Ready { par2_paths, loaded })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_par2_recovery_volumes<F: Par2VolumeFetcher>(
    cfg: &Config,
    job: &mut JobRecord,
    fetcher: &F,
    cancel: &Arc<AtomicBool>,
    sid: [u8; 16],
    index_file: &str,
    mut set: Par2Set,
    mut vrep: Par2VerifyReport,
    has_heuristic_files: bool,
    full_md5: bool,
    par2_verify_threads: usize,
    colliding_targets_lower: &HashSet<String>,
    claimed_protected_paths: &HashSet<PathBuf>,
    owned_by_set: &HashMap<[u8; 16], Vec<PathBuf>>,
    any_recovery_fetched: &mut bool,
    file_snapshot: &mut JobFileSnapshot<'_>,
    par2_sources_by_set: &mut HashMap<[u8; 16], Vec<Par2SourceFileInfo>>,
    par2_detected_paths: &mut HashSet<PathBuf>,
    script_ctx: &mut PostProcScriptContext,
    verify_actions: &mut Vec<String>,
    par2_verify_us: &mut u64,
    completeness_us: &mut u64,
) -> Result<(Par2Set, Par2VerifyReport)> {
    let has_unsafe_entries = vrep.files.iter().any(|f| f.unsafe_path);
    // If an earlier set in this multi-set job already fetched extra `.par2` volumes
    // into `work_dir`, merge any recovery slices for `sid` on disk BEFORE fetching more.
    if !vrep.repairable && !has_unsafe_entries && *any_recovery_fetched {
        let work_dir_r = job.work_dir.clone();
        let span = tracing::Span::current();
        let (refreshed_set, refreshed_vrep) =
            crate::postproc::priority::spawn_blocking(move || {
                let _enter = span.enter();
                let _ = refresh_recovery_slices(&mut set, &mut vrep, &work_dir_r)?;
                Ok::<_, NzbError>((set, vrep))
            })
            .await
            .map_err(|je| NzbError::Par2(format!("PAR2 refresh worker panicked: {je}")))??;
        set = refreshed_set;
        vrep = refreshed_vrep;
        if (has_heuristic_files || !claimed_protected_paths.is_empty())
            && prune_stale_recovery_slices(&mut set, claimed_protected_paths) > 0
        {
            update_report_recovery_slices(&set, &mut vrep);
        }
    }

    // Bounded iterative on-demand recovery volume fetch (and missing-IFSC
    // metadata reload) until repairable or no further progress is possible.
    const MAX_PAR2_RECOVERY_FETCH_ROUNDS: usize = 32;
    let mut fetch_rounds = 0usize;
    while vrep.needs_repair
        && !vrep.repairable
        && !has_unsafe_entries
        && fetch_rounds < MAX_PAR2_RECOVERY_FETCH_ROUNDS
    {
        if cancel.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        fetch_rounds += 1;
        let missing_ifsc_before = !par2_set_has_complete_index(&set);
        let shortage = vrep
            .missing_or_damaged_slices
            .saturating_sub(vrep.available_recovery_slices)
            .max(usize::from(missing_ifsc_before));
        if shortage == 0 {
            break;
        }
        let before_disk_par2 = snapshot_work_dir_file_sizes(&job.work_dir);
        let fetch_report = fetcher.fetch_recovery_volumes(sid, shortage).await?;
        if fetch_report.attempted_volumes() == 0 {
            break;
        }
        if fetch_report.bytes_downloaded > 0 {
            job.bytes_downloaded = job
                .bytes_downloaded
                .saturating_add(fetch_report.bytes_downloaded);
            script_ctx.bytes_tried = script_ctx
                .bytes_tried
                .saturating_add(fetch_report.bytes_downloaded);
        }
        let after_disk_par2 = snapshot_work_dir_file_sizes(&job.work_dir);
        let disk_par2_changed = after_disk_par2 != before_disk_par2;
        if fetch_report.attempted_volumes() > 0
            || fetch_report.has_disk_volumes()
            || disk_par2_changed
        {
            file_snapshot.invalidate();
        }
        let mut added_recovery_blocks = 0usize;
        let mut gained_ifsc = false;
        if fetch_report.has_disk_volumes() || disk_par2_changed {
            *any_recovery_fetched = true;
            let t_intact = Instant::now();
            let intact_dl = file_snapshot.collect_intact_prefix_paths(&job.work_dir, true);
            *completeness_us = completeness_us.saturating_add(duration_us(t_intact.elapsed()));
            let disk_par2_paths = find_par2_files_with_intact(&job.work_dir, &intact_dl)?;
            for p in &disk_par2_paths {
                insert_normalized_path(par2_detected_paths, p.clone());
            }
            let has_non_ext_par2 = disk_par2_paths
                .iter()
                .any(|p| !nzbrush_core::par2::has_par2_name(p));
            if missing_ifsc_before || has_non_ext_par2 {
                let reloaded = load_discovered_par2_sets(disk_par2_paths).await?;
                if let Some(fresh_set) = reloaded.sets.get(&sid).cloned() {
                    let (added_m, gained_m) = merge_single_par2_set_update(&mut set, fresh_set);
                    added_recovery_blocks = added_recovery_blocks.saturating_add(added_m);
                    gained_ifsc = gained_m;
                }
                if let Some(srcs) = reloaded.sources_by_set.get(&sid) {
                    par2_sources_by_set.insert(sid, srcs.clone());
                }
                update_report_recovery_slices(&set, &mut vrep);
            } else {
                let work_dir_r = job.work_dir.clone();
                let span = tracing::Span::current();
                let (refreshed_set, refreshed_vrep, added) =
                    crate::postproc::priority::spawn_blocking(move || {
                        let _enter = span.enter();
                        let added = refresh_recovery_slices(&mut set, &mut vrep, &work_dir_r)?;
                        Ok::<_, NzbError>((set, vrep, added))
                    })
                    .await
                    .map_err(|je| {
                        NzbError::Par2(format!("PAR2 refresh worker panicked: {je}"))
                    })??;
                set = refreshed_set;
                vrep = refreshed_vrep;
                added_recovery_blocks = added;
            }
            if (has_heuristic_files || !claimed_protected_paths.is_empty())
                && prune_stale_recovery_slices(&mut set, claimed_protected_paths) > 0
            {
                update_report_recovery_slices(&set, &mut vrep);
            }
            if gained_ifsc {
                let exclude_extra =
                    collect_other_set_exclusions(sid, Some(claimed_protected_paths), owned_by_set);
                let work_dir_iv = job.work_dir.clone();
                let cancel_iv = Arc::clone(cancel);
                let ifsc_verify_start = Instant::now();
                let span = tracing::Span::current();
                let (re_set, re_vrep) = crate::postproc::priority::spawn_blocking(move || {
                    let _enter = span.enter();
                    let rv = verify_par2_set_with_exclusions_and_threads_cancellable(
                        &set,
                        &work_dir_iv,
                        None,
                        full_md5,
                        &exclude_extra,
                        par2_verify_threads,
                        Some(&cancel_iv),
                    )?;
                    Ok::<_, NzbError>((set, rv))
                })
                .await
                .map_err(|je| {
                    NzbError::Par2(format!("PAR2 IFSC re-verify worker panicked: {je}"))
                })??;
                *par2_verify_us =
                    par2_verify_us.saturating_add(duration_us(ifsc_verify_start.elapsed()));
                set = re_set;
                vrep = re_vrep;
                if (has_heuristic_files || !claimed_protected_paths.is_empty())
                    && prune_stale_recovery_slices(&mut set, claimed_protected_paths) > 0
                {
                    update_report_recovery_slices(&set, &mut vrep);
                }
                maybe_disambiguate_par2_set(
                    &job.nzo_id,
                    index_file,
                    &job.work_dir,
                    sid,
                    &mut set,
                    &mut vrep,
                    colliding_targets_lower,
                    claimed_protected_paths,
                    owned_by_set,
                    verify_actions,
                );
                let _ = apply_quick_check_ext_ignore(&mut vrep, &cfg.quick_check_ext_ignore);
            }
            tracing::info!(
                component = "par2",
                nzo_id = %job.nzo_id,
                set_id = %&vrep.set_id[..8],
                added_recovery_slices = added_recovery_blocks,
                gained_ifsc,
                needed_slices = vrep.missing_or_damaged_slices,
                available_slices = vrep.available_recovery_slices,
                repairable = vrep.repairable,
                "Merged fetched PAR2 recovery slices"
            );
        }
        verify_actions.push(format_par2_recovery_fetch_action(
            &fetch_report,
            added_recovery_blocks,
        ));
        if added_recovery_blocks == 0
            && !gained_ifsc
            && (fetch_report.bytes_downloaded == 0 || !disk_par2_changed)
        {
            break;
        }
    }

    Ok((set, vrep))
}

pub(super) fn collect_obfuscated_par2_allowances(
    processed_par2_set_stats: &[([u8; 16], usize, usize, u64)],
    par2_sources_by_set: &HashMap<[u8; 16], Vec<Par2SourceFileInfo>>,
    claimed_protected_paths: &HashSet<PathBuf>,
    obfuscated_par2_allowances: &mut Vec<ObfuscatedPar2SetAllowance>,
    missing_obf_index_max_bytes: &mut Vec<u64>,
) {
    for &(sid, file_count, total_slices, slice_size) in processed_par2_set_stats {
        let Some(sources) = par2_sources_by_set.get(&sid) else {
            continue;
        };
        let active_sources: Vec<&Par2SourceFileInfo> = sources
            .iter()
            .filter(|src| !path_matches_path_set(claimed_protected_paths, &src.path))
            .collect();
        let obf_sources: Vec<&&Par2SourceFileInfo> = active_sources
            .iter()
            .filter(|src| !nzbrush_core::par2::has_par2_name(&src.path))
            .collect();
        if obf_sources.is_empty() {
            continue;
        }
        let protected_bytes = (total_slices as u64).saturating_mul(slice_size);
        let max_recovery_vol_bytes = protected_bytes
            .saturating_mul(2)
            .saturating_add(1024 * 1024)
            .max(2 * 1024 * 1024);
        let source_stems_lower: HashSet<String> = obf_sources
            .iter()
            .filter_map(|src| {
                src.path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
            })
            .filter(|s| !s.is_empty())
            .collect();
        obfuscated_par2_allowances.push(ObfuscatedPar2SetAllowance {
            max_recovery_vol_bytes,
            source_stems_lower,
        });
        let has_index_only_source = active_sources
            .iter()
            .any(|src| src.has_metadata && !src.has_recovery_slices);
        if !has_index_only_source {
            let est_index = 4096u64
                .saturating_add((file_count as u64).saturating_mul(256))
                .saturating_add((total_slices as u64).saturating_mul(24));
            let max_allowed_bytes = est_index.saturating_mul(4).max(262_144);
            missing_obf_index_max_bytes.push(max_allowed_bytes);
        }
    }
}
