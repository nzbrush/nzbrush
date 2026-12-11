use super::super::*;

const MAX_LOGGED_MISMATCHES: usize = 10;

fn fmt_hex16(bytes: &[u8; 16]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(super) struct PostProcCheckpointVerification {
    pub(super) valid: bool,
    pub(super) stage: String,
    pub(super) reason: &'static str,
    pub(super) files_total: usize,
    pub(super) intact_count: usize,
    pub(super) failed_count: usize,
    pub(super) mismatches: Vec<String>,
}

pub(super) fn verify_postproc_checkpoint_detailed(
    work_dir: &Path,
    cp: &nzbrush_core::state::PostProcCheckpoint,
) -> PostProcCheckpointVerification {
    if !matches!(cp.stage.as_str(), "unpack" | "cleanup" | "unwanted_ext") {
        return PostProcCheckpointVerification {
            valid: false,
            stage: cp.stage.clone(),
            reason: "unsupported_stage",
            files_total: cp.files.len(),
            intact_count: 0,
            failed_count: cp.files.len(),
            mismatches: Vec::new(),
        };
    }
    if cp.files.is_empty() {
        return PostProcCheckpointVerification {
            valid: false,
            stage: cp.stage.clone(),
            reason: "empty_file_list",
            files_total: 0,
            intact_count: 0,
            failed_count: 0,
            mismatches: Vec::new(),
        };
    }
    if !work_dir.is_dir() {
        return PostProcCheckpointVerification {
            valid: false,
            stage: cp.stage.clone(),
            reason: "missing_work_dir",
            files_total: cp.files.len(),
            intact_count: 0,
            failed_count: cp.files.len(),
            mismatches: Vec::new(),
        };
    }

    let mut intact_count = 0usize;
    let mut failed_count = 0usize;
    let mut mismatches = Vec::new();

    for entry in &cp.files {
        let target = match nzbrush_core::archive::safe_join_extract_path(
            work_dir,
            &entry.relative_path,
            false,
        ) {
            Ok(p) => p,
            Err(_) => {
                failed_count += 1;
                if mismatches.len() < MAX_LOGGED_MISMATCHES {
                    mismatches.push(format!("{}: unsafe_path", entry.relative_path));
                }
                continue;
            }
        };
        match nzbrush_core::par2::compute_file_prefix_16k_md5(&target) {
            Ok((len, digest)) => {
                if len != entry.file_len {
                    failed_count += 1;
                    if mismatches.len() < MAX_LOGGED_MISMATCHES {
                        mismatches.push(format!(
                            "{}: len_mismatch(expected={},actual={})",
                            entry.relative_path, entry.file_len, len
                        ));
                    }
                } else if digest != entry.prefix_16k_md5 {
                    failed_count += 1;
                    if mismatches.len() < MAX_LOGGED_MISMATCHES {
                        mismatches.push(format!(
                            "{}: prefix_16k_md5_mismatch(len={},expected={},actual={})",
                            entry.relative_path,
                            len,
                            fmt_hex16(&entry.prefix_16k_md5),
                            fmt_hex16(&digest)
                        ));
                    }
                } else {
                    intact_count += 1;
                }
            }
            Err(e) => {
                failed_count += 1;
                if mismatches.len() < MAX_LOGGED_MISMATCHES {
                    mismatches.push(format!("{}: unreadable({})", entry.relative_path, e));
                }
            }
        }
    }

    PostProcCheckpointVerification {
        valid: failed_count == 0,
        stage: cp.stage.clone(),
        reason: if failed_count == 0 {
            "ok"
        } else {
            "file_mismatch"
        },
        files_total: cp.files.len(),
        intact_count,
        failed_count,
        mismatches,
    }
}

#[cfg(test)]
pub(in crate::engine) fn verify_postproc_checkpoint(
    work_dir: &Path,
    cp: &nzbrush_core::state::PostProcCheckpoint,
) -> bool {
    verify_postproc_checkpoint_detailed(work_dir, cp).valid
}

fn path_rel_forward_slash(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    (!rel_str.is_empty()).then_some(rel_str)
}

fn file_dev_ino(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn compute_file_len_and_crc32(path: &Path) -> std::io::Result<(u64, u32)> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total_len = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_len = total_len.saturating_add(n as u64);
    }
    Ok((total_len, hasher.finalize()))
}

fn expected_job_file_len_and_crc32(
    store: &StateStore,
    nzo_id: &str,
    jf: &JobFileRecord,
) -> Option<(u64, u32)> {
    if let Ok(mut segs) = store.get_verified_segments_for_file(nzo_id, jf.file_index) {
        if !segs.is_empty() {
            segs.sort_by_key(|s| (s.offset, s.seg_number));
            let mut cursor = 0u64;
            let mut acc = 0u32;
            let mut contiguous = true;
            for seg in &segs {
                if seg.len == 0 || seg.offset != cursor {
                    contiguous = false;
                    break;
                }
                let Some(next_cursor) = cursor.checked_add(seg.len) else {
                    contiguous = false;
                    break;
                };
                acc = if cursor == 0 {
                    seg.crc32
                } else {
                    nzbrush_core::checksum::crc32_combine(acc, seg.crc32, seg.len)
                };
                cursor = next_cursor;
            }
            if contiguous && cursor > 0 && jf.actual_total_size.is_none_or(|sz| cursor == sz) {
                return Some((cursor, acc));
            }
        }
    }
    if let (Some(sz), Some(crc)) = (jf.actual_total_size, jf.declared_crc32) {
        if sz > 0 {
            return Some((sz, crc));
        }
    }
    None
}

struct VerifiedPar2DiskFile {
    path: PathBuf,
    canonical_rel: String,
    len: u64,
    dev_ino: Option<(u64, u64)>,
    crc32: Option<u32>,
    claimed: bool,
}

impl VerifiedPar2DiskFile {
    fn matches_path(&self, other_path: &Path, other_dev_ino: Option<(u64, u64)>) -> bool {
        self.path == other_path || (other_dev_ino.is_some() && self.dev_ino == other_dev_ino)
    }

    fn lazy_crc32(&mut self) -> Option<u32> {
        if let Some(crc) = self.crc32 {
            return Some(crc);
        }
        let (actual_len, crc) = compute_file_len_and_crc32(&self.path).ok()?;
        if actual_len != self.len {
            return None;
        }
        self.crc32 = Some(crc);
        Some(crc)
    }
}

fn collect_par2_files_in_dir(
    work_dir: &Path,
    intact_downloaded_paths: &HashSet<PathBuf>,
) -> Vec<PathBuf> {
    let mut par2_paths = Vec::new();
    let mut stack = vec![work_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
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
            } else if ft.is_file()
                && if intact_downloaded_paths.contains(&p) {
                    crate::postproc::is_primary_par2_file_path(&p)
                } else {
                    crate::postproc::is_par2_file_path(&p)
                }
            {
                par2_paths.push(p);
            }
        }
    }
    par2_paths.sort();
    par2_paths
}

fn par2_set_has_complete_metadata(set: &nzbrush_core::par2::Par2Set) -> bool {
    !set.recovery_file_ids.is_empty()
        && set.recovery_file_ids.iter().all(|fid| {
            let Some(desc) = set.files.get(fid) else {
                return false;
            };
            desc.length == 0 || set.checksums.contains_key(fid)
        })
}

pub(super) fn verify_legacy_par2_postproc_resumable(
    store: &StateStore,
    work_dir: &Path,
    job: &JobRecord,
    job_files: &[JobFileRecord],
) -> bool {
    if job.published || !work_dir.is_dir() {
        tracing::debug!(
            component = "checkpoint",
            nzo_id = %job.nzo_id,
            decision = "redownload",
            source = "legacy_par2",
            reason = if job.published { "already_published" } else { "missing_work_dir" },
            "Legacy postproc resume check skipped"
        );
        return false;
    }
    let has_postproc_stage = job
        .stage_log
        .iter()
        .any(|s| matches!(s.name.as_str(), "Verify" | "Repair" | "Unpack" | "Cleanup"));
    let non_recovery_files: Vec<&JobFileRecord> = job_files
        .iter()
        .filter(|f| !f.deleted && !f.is_par2_recovery)
        .collect();
    let completed_non_recovery = non_recovery_files.iter().filter(|f| f.completed).count();
    let all_non_recovery_completed =
        !non_recovery_files.is_empty() && completed_non_recovery == non_recovery_files.len();
    if !all_non_recovery_completed {
        tracing::debug!(
            component = "checkpoint",
            nzo_id = %job.nzo_id,
            decision = "redownload",
            source = "legacy_par2",
            reason = "non_recovery_files_incomplete",
            completed_files = completed_non_recovery,
            non_recovery_total = non_recovery_files.len(),
            "Cannot resume directly in postproc: non-recovery files not all completed"
        );
        return false;
    }

    let required_par2_files: Vec<&JobFileRecord> = non_recovery_files
        .iter()
        .copied()
        .filter(|f| f.is_par2)
        .collect();
    let intact_paths = crate::postproc::collect_intact_prefix_paths_for_files(
        store,
        &job.nzo_id,
        work_dir,
        job_files,
        false,
    );
    let par2_paths = collect_par2_files_in_dir(work_dir, &intact_paths);

    if !required_par2_files.is_empty() && par2_paths.is_empty() {
        let missing_par2: Vec<&str> = required_par2_files
            .iter()
            .take(MAX_LOGGED_MISMATCHES)
            .map(|f| f.filename.as_str())
            .collect();
        tracing::info!(
            component = "checkpoint",
            nzo_id = %job.nzo_id,
            decision = "redownload",
            source = "legacy_par2",
            reason = "missing_par2_files_on_disk",
            required_par2_count = required_par2_files.len(),
            required_par2_files = ?missing_par2,
            "Falling back to download: required PAR2 index files missing on disk"
        );
        return false;
    }

    if !par2_paths.is_empty() {
        let sets = match load_par2_metadata_files(&par2_paths) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                tracing::info!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "redownload",
                    source = "legacy_par2",
                    reason = "empty_par2_metadata",
                    par2_files_found = par2_paths.len(),
                    "Falling back to download: on-disk PAR2 files yielded no valid sets"
                );
                return false;
            }
            Err(e) => {
                tracing::info!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "redownload",
                    source = "legacy_par2",
                    reason = "par2_metadata_load_failed",
                    par2_files_found = par2_paths.len(),
                    error = %e,
                    "Falling back to download: failed loading on-disk PAR2 metadata"
                );
                return false;
            }
        };

        struct DiskPar2Index {
            path: PathBuf,
            set_ids: Vec<[u8; 16]>,
            cached_crc: Option<Option<(u64, u32)>>,
        }

        // Load per-file set IDs so we can verify every required PAR2 index file is either intact
        // on disk or validly substituted by complete metadata from another volume of the same set.
        let mut per_file_par2: Vec<DiskPar2Index> = Vec::with_capacity(par2_paths.len());
        for p in &par2_paths {
            let set_ids: Vec<[u8; 16]> = load_par2_metadata_files(std::slice::from_ref(p))
                .map(|m| m.keys().copied().collect())
                .unwrap_or_default();
            per_file_par2.push(DiskPar2Index {
                path: p.clone(),
                set_ids,
                cached_crc: None,
            });
        }

        for pf in &required_par2_files {
            let expected_path = work_dir.join(&pf.filename);
            let expected_crc = expected_job_file_len_and_crc32(store, &job.nzo_id, pf);
            let mut present_ok = false;
            let mut failure_detail = String::from("missing_on_disk");

            if let Ok(meta) = std::fs::metadata(&expected_path) {
                if !meta.is_file() {
                    failure_detail = "not_regular_file".into();
                } else {
                    let bytes_ok = if let Some((exp_len, exp_crc)) = expected_crc {
                        match compute_file_len_and_crc32(&expected_path) {
                            Ok((act_len, act_crc)) if act_len == exp_len && act_crc == exp_crc => {
                                true
                            }
                            Ok((act_len, act_crc)) => {
                                failure_detail = format!(
                                    "crc_or_len_mismatch(expected_len={exp_len},actual_len={act_len},expected_crc={exp_crc:#010x},actual_crc={act_crc:#010x})"
                                );
                                false
                            }
                            Err(e) => {
                                failure_detail = format!("unreadable({e})");
                                false
                            }
                        }
                    } else if let Some(sz) = pf.actual_total_size {
                        if meta.len() == sz {
                            true
                        } else {
                            failure_detail =
                                format!("len_mismatch(expected={sz},actual={})", meta.len());
                            false
                        }
                    } else if meta.len() > 0 {
                        true
                    } else {
                        failure_detail = "empty_file".into();
                        false
                    };
                    if bytes_ok {
                        let parsed_item =
                            per_file_par2.iter().find(|item| item.path == expected_path);
                        let parsed_ok = parsed_item.is_some_and(|item| {
                            !item.set_ids.is_empty()
                                && item.set_ids.iter().all(|sid| {
                                    sets.get(sid).is_some_and(par2_set_has_complete_metadata)
                                })
                        });
                        if parsed_ok {
                            present_ok = true;
                        } else {
                            let set_ids_str: Vec<String> = parsed_item
                                .map(|item| item.set_ids.iter().map(fmt_hex16).collect())
                                .unwrap_or_default();
                            failure_detail =
                                format!("incomplete_par2_index_metadata(set_ids={set_ids_str:?})");
                        }
                    }
                }
            }

            if !present_ok {
                // Allow substitution ONLY if another on-disk `.par2` file either has the exact
                // `(len, full_crc32)` of this index file (renamed copy) OR belongs to the same
                // PAR2 base stem in the same directory and supplies complete metadata for its set.
                let req_stem = nzbrush_core::nzb::par2_base_stem(&pf.filename);
                let req_parent = expected_path.parent();
                let mut substituted_by: Option<String> = None;
                for alt in &mut per_file_par2 {
                    if alt.path == expected_path {
                        continue;
                    }
                    let alt_complete = !alt.set_ids.is_empty()
                        && alt
                            .set_ids
                            .iter()
                            .all(|sid| sets.get(sid).is_some_and(par2_set_has_complete_metadata));
                    if !alt_complete {
                        continue;
                    }
                    if let Some((exp_len, exp_crc)) = expected_crc {
                        let actual = *alt
                            .cached_crc
                            .get_or_insert_with(|| compute_file_len_and_crc32(&alt.path).ok());
                        if actual == Some((exp_len, exp_crc)) {
                            substituted_by = alt
                                .path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned());
                            break;
                        }
                    }
                    let alt_stem = alt
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(nzbrush_core::nzb::par2_base_stem);
                    if req_stem.is_some() && alt_stem == req_stem && alt.path.parent() == req_parent
                    {
                        substituted_by = alt
                            .path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned());
                        break;
                    }
                }
                if let Some(sub) = substituted_by {
                    tracing::debug!(
                        component = "checkpoint",
                        nzo_id = %job.nzo_id,
                        par2_filename = %pf.filename,
                        substituted_by = %sub,
                        prior_detail = %failure_detail,
                        "Required PAR2 index file satisfied by sibling/renamed PAR2 file"
                    );
                } else {
                    tracing::info!(
                        component = "checkpoint",
                        nzo_id = %job.nzo_id,
                        decision = "redownload",
                        source = "legacy_par2",
                        reason = "missing_or_corrupt_required_par2_index",
                        par2_filename = %pf.filename,
                        detail = %failure_detail,
                        par2_files_checked = per_file_par2.len(),
                        "Falling back to download: required PAR2 index file missing or corrupt"
                    );
                    return false;
                }
            }
        }

        let mut verified_par2_files: Vec<VerifiedPar2DiskFile> = Vec::new();
        let mut total_specs = 0usize;
        let mut intact_specs = 0usize;
        let mut bad_specs = 0usize;
        let mut spec_mismatches: Vec<String> = Vec::new();
        for (set_id, set) in &sets {
            if !par2_set_has_complete_metadata(set) {
                tracing::info!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "redownload",
                    source = "legacy_par2",
                    reason = "incomplete_par2_set_metadata",
                    set_id = %fmt_hex16(set_id),
                    recovery_files = set.recovery_file_ids.len(),
                    described_files = set.files.len(),
                    checksum_files = set.checksums.len(),
                    "Falling back to download: PAR2 set metadata is incomplete"
                );
                return false;
            }
            for fid in &set.recovery_file_ids {
                let Some(desc) = set.files.get(fid) else {
                    bad_specs += 1;
                    if spec_mismatches.len() < MAX_LOGGED_MISMATCHES {
                        spec_mismatches.push(format!(
                            "set={}: missing_file_desc({})",
                            fmt_hex16(set_id),
                            fmt_hex16(fid)
                        ));
                    }
                    continue;
                };
                total_specs += 1;
                let Ok(target) =
                    nzbrush_core::par2::safe_par2_target_path(work_dir, &desc.filename)
                else {
                    bad_specs += 1;
                    if spec_mismatches.len() < MAX_LOGGED_MISMATCHES {
                        spec_mismatches.push(format!("{}: unsafe_par2_path", desc.filename));
                    }
                    continue;
                };
                let (len, digest) = match nzbrush_core::par2::compute_file_prefix_16k_md5(&target) {
                    Ok(v) => v,
                    Err(e) => {
                        bad_specs += 1;
                        if spec_mismatches.len() < MAX_LOGGED_MISMATCHES {
                            spec_mismatches.push(format!("{}: unreadable({})", desc.filename, e));
                        }
                        continue;
                    }
                };
                if len != desc.length {
                    bad_specs += 1;
                    if spec_mismatches.len() < MAX_LOGGED_MISMATCHES {
                        spec_mismatches.push(format!(
                            "{}: len_mismatch(expected={},actual={})",
                            desc.filename, desc.length, len
                        ));
                    }
                    continue;
                }
                if digest != desc.hash_16k {
                    bad_specs += 1;
                    if spec_mismatches.len() < MAX_LOGGED_MISMATCHES {
                        spec_mismatches.push(format!(
                            "{}: hash_16k_mismatch(len={},expected={},actual={})",
                            desc.filename,
                            len,
                            fmt_hex16(&desc.hash_16k),
                            fmt_hex16(&digest)
                        ));
                    }
                    continue;
                }
                let Some(canonical_rel) = path_rel_forward_slash(work_dir, &target) else {
                    bad_specs += 1;
                    if spec_mismatches.len() < MAX_LOGGED_MISMATCHES {
                        spec_mismatches.push(format!("{}: non_relative_path", desc.filename));
                    }
                    continue;
                };
                intact_specs += 1;
                let dev_ino = std::fs::metadata(&target)
                    .ok()
                    .and_then(|m| file_dev_ino(&m));
                if !verified_par2_files
                    .iter()
                    .any(|existing| existing.matches_path(&target, dev_ino))
                {
                    verified_par2_files.push(VerifiedPar2DiskFile {
                        path: target,
                        canonical_rel,
                        len,
                        dev_ino,
                        crc32: None,
                        claimed: false,
                    });
                }
            }
        }
        if bad_specs > 0 {
            tracing::info!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                source = "legacy_par2",
                reason = "par2_target_mismatch",
                par2_sets = sets.len(),
                intact_files = intact_specs,
                bad_files = bad_specs,
                total_specs,
                mismatches = ?spec_mismatches,
                "Falling back to download: PAR2-listed files missing or mismatched on disk"
            );
            return false;
        }
        if total_specs == 0 {
            tracing::info!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                source = "legacy_par2",
                reason = "zero_par2_file_specs",
                par2_sets = sets.len(),
                "Falling back to download: PAR2 sets declared zero files"
            );
            return false;
        }

        // Claim any PAR2-listed file that is already accounted for by an on-disk `.par2` file row
        // (e.g. a second PAR2 set protecting another `.par2` file) so it can never cover a missing
        // data file.
        for pf in &required_par2_files {
            let p = work_dir.join(&pf.filename);
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.is_file() {
                    let p_dev_ino = file_dev_ino(&meta);
                    for entry in &mut verified_par2_files {
                        if entry.matches_path(&p, p_dev_ino) {
                            entry.claimed = true;
                        }
                    }
                }
            }
        }

        let data_job_files: Vec<&JobFileRecord> = non_recovery_files
            .iter()
            .copied()
            .filter(|f| !f.is_par2)
            .collect();

        // Pass 1: account for every data file still present at its DB path and claim any matching
        // verified PAR2 disk file 1-to-1 so it cannot also cover a different missing DB file.
        let mut unaccounted: Vec<(&JobFileRecord, String)> = Vec::new();
        for jf in &data_job_files {
            let p = work_dir.join(&jf.filename);
            match std::fs::metadata(&p) {
                Ok(meta) if meta.is_file() => {
                    let len_ok = jf
                        .actual_total_size
                        .map(|sz| meta.len() == sz)
                        .unwrap_or(meta.len() > 0);
                    if len_ok {
                        let p_dev_ino = file_dev_ino(&meta);
                        for entry in &mut verified_par2_files {
                            if entry.matches_path(&p, p_dev_ino) {
                                entry.claimed = true;
                            }
                        }
                        continue;
                    }
                    let exp_sz = jf.actual_total_size.unwrap_or(0);
                    unaccounted.push((
                        jf,
                        format!("len_mismatch(expected={exp_sz},actual={})", meta.len()),
                    ));
                }
                Ok(_) => {
                    unaccounted.push((jf, "not_regular_file".into()));
                }
                Err(_) => {
                    unaccounted.push((jf, "missing_at_db_path".into()));
                }
            }
        }
        let intact_db_files = data_job_files.len().saturating_sub(unaccounted.len());

        // Pass 2: every missing DB data file must match a distinct unclaimed verified PAR2 disk
        // file by exact `(len, full_crc32)` — never guess by counts or lengths alone.
        let mut matched_renamed = 0usize;
        let mut unmatched_count = 0usize;
        let mut unmatched_details: Vec<String> = Vec::new();
        for (jf, disk_note) in unaccounted {
            let Some((expected_len, expected_crc32)) =
                expected_job_file_len_and_crc32(store, &job.nzo_id, jf)
            else {
                unmatched_count += 1;
                if unmatched_details.len() < MAX_LOGGED_MISMATCHES {
                    unmatched_details.push(format!(
                        "{}: {disk_note},no_expected_crc32_in_db",
                        jf.filename
                    ));
                }
                continue;
            };
            let mut matched = false;
            for entry in &mut verified_par2_files {
                if entry.claimed || entry.len != expected_len {
                    continue;
                }
                if entry.lazy_crc32() == Some(expected_crc32) {
                    entry.claimed = true;
                    matched = true;
                    matched_renamed += 1;
                    break;
                }
            }
            if !matched {
                unmatched_count += 1;
                if unmatched_details.len() < MAX_LOGGED_MISMATCHES {
                    unmatched_details.push(format!(
                        "{}: {disk_note},unmatched_crc32(expected_len={expected_len},expected_crc={expected_crc32:#010x})",
                        jf.filename
                    ));
                }
            }
        }
        if unmatched_count > 0 {
            tracing::info!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                source = "legacy_par2",
                reason = "unaccounted_data_files",
                intact_db_files,
                matched_renamed,
                unmatched_files = unmatched_count,
                mismatches = ?unmatched_details,
                "Falling back to download: missing/changed DB data files did not match verified PAR2 disk files"
            );
            return false;
        }
        tracing::info!(
            component = "checkpoint",
            nzo_id = %job.nzo_id,
            decision = "resume_in_postproc",
            source = "legacy_par2",
            par2_sets = sets.len(),
            verified_par2_files = verified_par2_files.len(),
            intact_db_files,
            matched_renamed,
            "Verified legacy PAR2 files on disk; resuming directly into post-processing"
        );
        return true;
    }

    if !has_postproc_stage {
        tracing::debug!(
            component = "checkpoint",
            nzo_id = %job.nzo_id,
            decision = "redownload",
            source = "legacy_no_par2",
            reason = "no_prior_postproc_stage",
            non_recovery_files = non_recovery_files.len(),
            "Skipping direct postproc resume: no PAR2 and no prior postproc stage"
        );
        return false;
    }
    let mut intact_count = 0usize;
    let mut bad_count = 0usize;
    let mut bad_details = Vec::new();
    for jf in &non_recovery_files {
        let p = work_dir.join(&jf.filename);
        match std::fs::metadata(&p) {
            Ok(m) if m.is_file() => {
                let len_ok = jf
                    .actual_total_size
                    .map(|sz| m.len() == sz)
                    .unwrap_or(m.len() > 0);
                if len_ok {
                    intact_count += 1;
                } else {
                    bad_count += 1;
                    if bad_details.len() < MAX_LOGGED_MISMATCHES {
                        bad_details.push(format!(
                            "{}: len_mismatch(expected={},actual={})",
                            jf.filename,
                            jf.actual_total_size.unwrap_or(0),
                            m.len()
                        ));
                    }
                }
            }
            Ok(_) => {
                bad_count += 1;
                if bad_details.len() < MAX_LOGGED_MISMATCHES {
                    bad_details.push(format!("{}: not_regular_file", jf.filename));
                }
            }
            Err(_) => {
                bad_count += 1;
                if bad_details.len() < MAX_LOGGED_MISMATCHES {
                    bad_details.push(format!("{}: missing", jf.filename));
                }
            }
        }
    }
    if bad_count == 0 {
        tracing::info!(
            component = "checkpoint",
            nzo_id = %job.nzo_id,
            decision = "resume_in_postproc",
            source = "legacy_no_par2",
            intact_files = intact_count,
            "Verified non-PAR2 postproc files on disk; resuming directly into post-processing"
        );
        true
    } else {
        tracing::info!(
            component = "checkpoint",
            nzo_id = %job.nzo_id,
            decision = "redownload",
            source = "legacy_no_par2",
            reason = "file_missing_or_len_mismatch",
            intact_files = intact_count,
            bad_files = bad_count,
            mismatches = ?bad_details,
            "Falling back to download: non-PAR2 files missing or size-mismatched on disk"
        );
        false
    }
}

/// Blocking pre-download reconciliation for legacy jobs paused after PAR2 renamed obfuscated files
/// on disk while `job_files` still holds the old names. Matches each missing completed non-PAR2 DB
/// file 1-to-1 against intact `(len, hash_16k)`-verified canonical PAR2 files on disk by exact
/// `(len, full_crc32)`, returning `(file_index, old_filename, new_canonical_rel)`.
pub(in crate::engine) fn reconcile_legacy_par2_renamed_files(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    ordered_files: &[JobFileRecord],
    active_filenames: &HashSet<String>,
) -> Vec<(usize, String, String)> {
    if !work_dir.is_dir() {
        return Vec::new();
    }
    let intact_paths = crate::postproc::collect_intact_prefix_paths_for_files(
        store,
        nzo_id,
        work_dir,
        ordered_files,
        false,
    );
    let par2_paths = collect_par2_files_in_dir(work_dir, &intact_paths);
    if par2_paths.is_empty() {
        return Vec::new();
    }
    let Ok(sets) = load_par2_metadata_files(&par2_paths) else {
        return Vec::new();
    };
    if sets.is_empty() {
        return Vec::new();
    }

    let present_dev_inos: HashSet<(u64, u64)> = ordered_files
        .iter()
        .filter_map(|f| std::fs::metadata(work_dir.join(&f.filename)).ok())
        .filter(|m| m.is_file())
        .filter_map(|m| file_dev_ino(&m))
        .collect();

    let mut candidates: Vec<VerifiedPar2DiskFile> = Vec::new();
    for set in sets.values() {
        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            let Ok(target) = nzbrush_core::par2::safe_par2_target_path(work_dir, &desc.filename)
            else {
                continue;
            };
            let Some(canonical_rel) = path_rel_forward_slash(work_dir, &target) else {
                continue;
            };
            if active_filenames.contains(&canonical_rel) {
                continue;
            }
            let Ok((len, digest)) = nzbrush_core::par2::compute_file_prefix_16k_md5(&target) else {
                continue;
            };
            if len != desc.length || digest != desc.hash_16k {
                continue;
            }
            let dev_ino = std::fs::metadata(&target)
                .ok()
                .and_then(|m| file_dev_ino(&m));
            if dev_ino.is_some_and(|di| present_dev_inos.contains(&di)) {
                continue;
            }
            if !candidates.iter().any(|existing| {
                existing.canonical_rel == canonical_rel || existing.matches_path(&target, dev_ino)
            }) {
                candidates.push(VerifiedPar2DiskFile {
                    path: target,
                    canonical_rel,
                    len,
                    dev_ino,
                    crc32: None,
                    claimed: false,
                });
            }
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let mut renames = Vec::new();
    for jf in ordered_files {
        if !jf.completed || jf.is_par2 || work_dir.join(&jf.filename).is_file() {
            continue;
        }
        let Some((expected_len, expected_crc32)) =
            expected_job_file_len_and_crc32(store, nzo_id, jf)
        else {
            continue;
        };
        for cand in &mut candidates {
            if cand.claimed || cand.len != expected_len {
                continue;
            }
            if cand.lazy_crc32() == Some(expected_crc32) {
                cand.claimed = true;
                renames.push((
                    jf.file_index,
                    jf.filename.clone(),
                    cand.canonical_rel.clone(),
                ));
                break;
            }
        }
    }
    if !renames.is_empty() {
        let sample: Vec<String> = renames
            .iter()
            .take(MAX_LOGGED_MISMATCHES)
            .map(|(_, old, new)| format!("{old}->{new}"))
            .collect();
        tracing::info!(
            component = "checkpoint",
            nzo_id = %nzo_id,
            reconciled_count = renames.len(),
            renames = ?sample,
            "Reconciled legacy PAR2-renamed files on disk"
        );
    }
    renames
}
