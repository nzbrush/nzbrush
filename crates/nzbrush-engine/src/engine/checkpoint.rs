use super::*;
use nzbrush_core::storage::FileAssembler;

pub(super) struct ActiveFileState {
    pub(super) order_idx: usize,
    pub(super) file: JobFileRecord,
    pub(super) fpath: PathBuf,
    pub(super) assembler: FileAssembler,
    pub(super) _handle_permit: tokio::sync::OwnedSemaphorePermit,
    pub(super) remaining_segments: usize,
    pub(super) deferred_segments: usize,
    pub(super) verified_segment_count: usize,
    pub(super) total_segments: u64,
    pub(super) pending_db_verified: Vec<(u32, u64, u64, u32)>,
    pub(super) pending_db_states: Vec<(u32, SegmentState, u32)>,
    pub(super) pending_delta_bytes: u64,
    pub(super) last_total_size: Option<u64>,
    pub(super) last_declared_crc32: Option<u32>,
    pub(super) last_has_unverified_part_crc: bool,
    pub(super) last_declared_file_crc_conflicted: bool,
    pub(super) file_meta_dirty: bool,
    /// Cached MD5 of the verified leading 16,384 bytes (computed at most once per file).
    pub(super) cached_prefix_16k_md5: Option<[u8; 16]>,
    /// Last `(StreamingPar2Verifier::registration_generation(), consistent_declared_size)`
    /// tested against this file's prefix.
    pub(super) last_bind_attempt_key: Option<(u64, Option<u64>)>,
    /// Set once leading bytes confirm this file itself begins with `PAR2\0PKT`.
    pub(super) detected_par2_payload: bool,
    /// Number of missing/failed segments of this file added to `missing_data_segments`
    /// (refunded if on-disk inspection later identifies this obfuscated file as PAR2).
    pub(super) counted_missing_data_segs: usize,
    /// Number of segments rejected due to overlapping byte ranges (resolved at file finalization).
    pub(super) overlap_reject_count: usize,
}

/// Completed-segment file held without open file handles while waiting for a late-arriving
/// PAR2 descriptor in the same job to resolve tentative yEnc size conflicts.
pub(super) struct DeferredTentativeFile {
    pub(super) order_idx: usize,
    pub(super) file: JobFileRecord,
    pub(super) fpath: PathBuf,
    pub(super) assembler: FileAssembler,
    pub(super) verified_segment_count: usize,
    pub(super) total_segments: u64,
    pub(super) last_total_size: Option<u64>,
    pub(super) last_declared_crc32: Option<u32>,
    pub(super) cached_prefix_16k_md5: Option<[u8; 16]>,
    pub(super) last_bind_attempt_key: Option<(u64, Option<u64>)>,
    pub(super) overlap_reject_count: usize,
}

pub(super) fn is_par2_file_on_disk(
    declared_is_par2: bool,
    path: &Path,
    has_verified_prefix: bool,
) -> bool {
    declared_is_par2
        || if has_verified_prefix {
            crate::postproc::is_primary_par2_file_path(path)
        } else {
            crate::postproc::is_par2_file_path(path)
        }
}

fn assembler_has_flushed_verified_prefix(assembler: &FileAssembler) -> bool {
    assembler.contiguous_verified_prefix() >= 8
        && assembler
            .resume_checkpoint()
            .and_then(|cp| cp.ranges.first().copied())
            .is_some_and(|(start, len)| start == 0 && len >= 8)
}

const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
const PAR2_TYPE_RECV_SLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";

/// Fast check whether `path` contains at least one PAR2 recovery slice (`RecvSlic`) packet.
///
/// Walks 64-byte packet headers using `seek` (skipping multi-MB slice bodies), returning `true`
/// on the first in-bounds `RecvSlic` header (`pkt_len >= 68`). Falls back to `load_par2_files`
/// only when a partial/damaged PAR2 file needs interior magic rescanning.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn file_has_par2_recovery_slices(path: &Path) -> bool {
    file_has_par2_recovery_slices_intact(path, false)
}

/// Same as `file_has_par2_recovery_slices`, except when `is_intact` is `true` (segment 0 was
/// verified and flushed on disk), zero-prefixed files are never rescanned via `load_par2_files`.
pub(super) fn file_has_par2_recovery_slices_intact(path: &Path, is_intact: bool) -> bool {
    let has_par2_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
    file_has_par2_recovery_slices_with_scan(path, has_par2_ext, !is_intact)
}

fn file_has_par2_recovery_slices_with_scan(
    path: &Path,
    allow_interior_scan: bool,
    allow_zero_prefix_scan: bool,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};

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
    if file_len < 68 {
        return false;
    }

    let mut pos = 0u64;
    let mut hdr = [0u8; 64];
    let mut saw_par2_magic = false;
    let mut needs_fallback = false;

    while file_len.saturating_sub(pos) >= 64 {
        if f.seek(SeekFrom::Start(pos)).is_err() || f.read_exact(&mut hdr).is_err() {
            needs_fallback = saw_par2_magic || allow_interior_scan;
            break;
        }
        if &hdr[0..8] != PAR2_MAGIC {
            // An obfuscated/extensionless PAR2 recovery volume whose first segment was missing
            // (430) starts with zero-filled bytes at offset 0 while later segments still hold
            // intact `PAR2\0PKT` + `RecvSlic` packets; allow interior scanning in that case only
            // when segment 0 is NOT known to be intact.
            needs_fallback = saw_par2_magic
                || allow_interior_scan
                || (allow_zero_prefix_scan && pos == 0 && hdr[0..8] == [0u8; 8]);
            break;
        }
        saw_par2_magic = true;
        let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let Some(next_pos) = pos.checked_add(pkt_len) else {
            needs_fallback = true;
            break;
        };
        if pkt_len < 64 || next_pos > file_len {
            needs_fallback = true;
            break;
        }
        if &hdr[48..64] == PAR2_TYPE_RECV_SLIC && pkt_len >= 68 {
            return true;
        }
        pos = next_pos;
    }

    if needs_fallback {
        return nzbrush_core::par2::load_par2_files(std::slice::from_ref(&path.to_path_buf()))
            .map(|sets| sets.values().any(|s| !s.recovery_slices.is_empty()))
            .unwrap_or(false);
    }
    false
}

/// Returns `true` if `f` (when non-deleted) could turn out to be a PAR2 or RAR recovery volume
/// once downloaded and inspected on disk.
///
/// Covers explicit recovery volumes (`.volNN+MM.par2`, `.rev`), obfuscated `.par2` recovery
/// volumes lacking a `.vol` suffix (`<random>.par2`), extensionless obfuscated files, and files
/// with unknown extensions — while excluding clearly recognized non-PAR2 archive/media/metadata
/// extensions so ordinary non-repairable jobs still fail fast on missing articles.
pub(super) fn may_hide_obfuscated_recovery(f: &JobFileRecord) -> bool {
    if f.deleted {
        return false;
    }
    let path = Path::new(&f.filename);
    if f.is_par2_recovery || nzbrush_core::rar_recovery::is_rar_rev_file(path) || f.is_par2 {
        return true;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&f.filename);
    if nzbrush_core::archive::parse_rar_volume_name(fname).is_some()
        || nzbrush_core::archive::parse_7z_volume_name(fname).is_some()
    {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return true;
    };
    if ext.is_empty() {
        return true;
    }
    let ext_lower = ext.to_ascii_lowercase();
    !matches!(
        ext_lower.as_str(),
        "7z" | "zip"
            | "tar"
            | "gz"
            | "tgz"
            | "bz2"
            | "tbz2"
            | "xz"
            | "mkv"
            | "mp4"
            | "avi"
            | "mov"
            | "wmv"
            | "m4v"
            | "ts"
            | "m2ts"
            | "vob"
            | "ifo"
            | "bup"
            | "iso"
            | "img"
            | "mp3"
            | "flac"
            | "aac"
            | "ogg"
            | "wav"
            | "m4a"
            | "nfo"
            | "sfv"
            | "srr"
            | "srs"
            | "nzb"
            | "txt"
            | "srt"
            | "sub"
            | "idx"
            | "ass"
            | "sup"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "pdf"
            | "epub"
            | "exe"
            | "dll"
            | "msi"
            | "dmg"
            | "pkg"
            | "deb"
            | "rpm"
            | "bin"
            | "dat"
            | "part"
    )
}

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
pub(super) fn verify_postproc_checkpoint(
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

pub(super) fn compute_file_len_and_crc32(path: &Path) -> std::io::Result<(u64, u32)> {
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

pub(super) fn expected_job_file_len_and_crc32(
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

fn verify_legacy_par2_postproc_resumable(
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
pub(super) fn reconcile_legacy_par2_renamed_files(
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

pub(super) async fn register_existing_par2_in_dir_async(
    nzo_id: &str,
    work_dir: PathBuf,
    intact_downloaded_paths: HashSet<PathBuf>,
    streaming_par2: &mut StreamingPar2Verifier,
) {
    let span = tracing::error_span!("checkpoint", nzo_id = %nzo_id);
    let loaded = tokio::task::spawn_blocking(move || {
        let _enter = span.enter();
        let Ok(entries) = std::fs::read_dir(&work_dir) else {
            return None;
        };
        let mut par2_paths = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            let is_par2 = p.is_file()
                && if intact_downloaded_paths.contains(&p) {
                    crate::postproc::is_primary_par2_file_path(&p)
                } else {
                    crate::postproc::is_par2_file_path(&p)
                };
            if is_par2 {
                par2_paths.push(p);
            }
        }
        if par2_paths.is_empty() {
            return None;
        }
        let par2_files = par2_paths.len();
        par2_paths.sort();
        load_par2_metadata_files(&par2_paths)
            .ok()
            .map(|sets| (par2_files, sets))
    })
    .await
    .ok()
    .flatten();

    if let Some((par2_files, sets)) = loaded {
        for set in sets.values() {
            streaming_par2.register_set(set);
        }
        if !sets.is_empty() {
            tracing::debug!(
                component = "checkpoint",
                nzo_id = %nzo_id,
                par2_files,
                par2_sets = sets.len(),
                "Registered existing on-disk PAR2 metadata sets"
            );
        }
    }
}

/// Leading bytes of a completed on-disk data file, read off the async worker so phase start never
/// blocks a Tokio thread on per-file disk I/O or MD5 hashing.
pub(super) struct DiskPrefixProbe {
    file_len: u64,
    starts_with_par2_magic: bool,
    /// MD5 of the first 16,384 bytes when the file is at least that long.
    digest_16k: Option<[u8; 16]>,
    /// Entire file contents when it is shorter than 16,384 bytes.
    short_prefix: Vec<u8>,
}

/// Blocking: read up to 16 KiB from `fpath` and hash it. Returns `None` if the file is unreadable.
pub(super) fn probe_disk_prefix(fpath: &Path) -> Option<DiskPrefixProbe> {
    let mut f = std::fs::File::open(fpath).ok()?;
    let file_len = f.metadata().ok()?.len();
    let to_read = file_len.min(16384) as usize;
    let mut buf = vec![0u8; to_read];
    if to_read > 0 {
        std::io::Read::read_exact(&mut f, &mut buf).ok()?;
    }
    let starts_with_par2_magic = buf.len() >= 8 && &buf[..8] == b"PAR2\0PKT";
    let digest_16k = StreamingPar2Verifier::compute_prefix_16k_md5(&buf);
    if digest_16k.is_some() {
        buf = Vec::new();
    }
    Some(DiskPrefixProbe {
        file_len,
        starts_with_par2_magic,
        digest_16k,
        short_prefix: buf,
    })
}

/// Resolve the PAR2 descriptor of a completed on-disk file from a [`probe_disk_prefix`] result,
/// binding obfuscated names by `hash_16k` (or the exact short-file MD5 and length) only when
/// `probe.file_len` matches the PAR2 descriptor length.
pub(super) fn resolve_par2_spec_from_probe(
    streaming_par2: &mut StreamingPar2Verifier,
    filename: &str,
    probe: Option<&DiskPrefixProbe>,
) -> Option<Arc<Par2FileSpec>> {
    if let Some(spec) = streaming_par2.file_spec(filename) {
        return Some(spec);
    }
    let probe = probe?;
    if probe.starts_with_par2_magic || !streaming_par2.has_registered_specs() {
        return None;
    }
    match probe.digest_16k {
        Some(digest) => streaming_par2.try_bind_by_digest_16k_with_size_hint(
            filename,
            digest,
            Some(probe.file_len),
            Some(probe.file_len),
        ),
        None => streaming_par2.try_bind_by_prefix_with_size_hint(
            filename,
            &probe.short_prefix,
            Some(probe.file_len),
            Some(probe.file_len),
            Some(probe.file_len),
        ),
    }
}

/// Compute `(consistent_declared_size, non_conflicting_max_end)` for safe PAR2 prefix-alias
/// binding of an in-progress [`FileAssembler`].
///
/// Returns `(None, None)` when yEnc segment headers already exhibit a tentative size conflict
/// or segment overlap conflict so genuine obfuscated PAR2-covered files with bogus/conflicting
/// `=ybegin size` values still bind by `hash_16k` and apply the authoritative PAR2 length.
/// Otherwise, returns a trustworthy `consistent_declared_size` when the assembler's observed
/// `=ybegin size` agrees with both verified ranges and the NZB declared wire size (when known).
pub(super) fn alias_size_hint_for_assembler(
    assembler: &FileAssembler,
    nzb_declared_bytes: u64,
    total_segments: u64,
    single_part_exact_len: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    if assembler.has_tentative_size_conflict() || assembler.overlap_conflict().is_some() {
        return (None, None);
    }

    let observed_max_end = assembler
        .verified_segments()
        .values()
        .map(|s| s.offset.saturating_add(s.len))
        .max()
        .unwrap_or(0)
        .max(assembler.contiguous_verified_prefix());
    let non_conflicting_max_end = (observed_max_end > 0).then_some(observed_max_end);

    if total_segments <= 1 {
        if let Some(exact_len) = single_part_exact_len {
            if exact_len > 0 {
                return (Some(exact_len), non_conflicting_max_end.or(Some(exact_len)));
            }
        }
    }

    let Some(ys) = assembler.total_size() else {
        return (None, non_conflicting_max_end);
    };
    if ys == 0 || observed_max_end > ys {
        return (None, non_conflicting_max_end);
    }

    if nzb_declared_bytes > 0 {
        let segs = total_segments.max(1);
        // Worst-case yEnc wire expansion is ~2.03x (all bytes escaped + CRLF/128) plus
        // per-segment yEnc/NNTP framing overhead. Conversely, yEnc never compresses, so a
        // complete NZB wire size cannot sit far below `ys` (allow small per-segment slack for
        // synthetic or rounded NZB `bytes` attributes).
        let max_plausible_wire = ys
            .saturating_mul(2)
            .saturating_add(ys / 8)
            .saturating_add(segs.saturating_mul(4096));
        let min_plausible_wire = ys.saturating_sub(segs.saturating_mul(2048));
        if nzb_declared_bytes > max_plausible_wire || nzb_declared_bytes < min_plausible_wire {
            return (None, non_conflicting_max_end);
        }
    }

    (Some(ys), non_conflicting_max_end)
}

pub(super) fn resolve_par2_spec_for_assembler(
    streaming_par2: &mut StreamingPar2Verifier,
    filename: &str,
    assembler: &mut FileAssembler,
    nzb_declared_bytes: u64,
    total_segments: u64,
    exact_len_if_short: Option<u64>,
) -> Option<Arc<Par2FileSpec>> {
    let mut cached_md5 = None;
    let mut last_key = None;
    let mut detected_par2 = false;
    resolve_par2_spec_with_gen_cache(
        streaming_par2,
        filename,
        assembler,
        nzb_declared_bytes,
        total_segments,
        exact_len_if_short,
        None,
        &mut cached_md5,
        &mut last_key,
        &mut detected_par2,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_par2_spec_with_gen_cache(
    streaming_par2: &mut StreamingPar2Verifier,
    filename: &str,
    assembler: &mut FileAssembler,
    nzb_declared_bytes: u64,
    total_segments: u64,
    exact_len_if_short: Option<u64>,
    single_part_exact_len: Option<u64>,
    cached_prefix_16k_md5: &mut Option<[u8; 16]>,
    last_bind_attempt_key: &mut Option<(u64, Option<u64>)>,
    detected_par2_payload: &mut bool,
) -> Option<Arc<Par2FileSpec>> {
    if *detected_par2_payload {
        return None;
    }
    if let Some(spec) = streaming_par2.file_spec(filename) {
        return Some(spec);
    }
    if !streaming_par2.has_registered_specs() {
        return None;
    }
    let cur_gen = streaming_par2.registration_generation();
    let (consistent_declared_size, non_conflicting_max_end) = alias_size_hint_for_assembler(
        assembler,
        nzb_declared_bytes,
        total_segments,
        single_part_exact_len,
    );
    let attempt_key = (cur_gen, consistent_declared_size);
    if let Some(digest) = *cached_prefix_16k_md5 {
        if *last_bind_attempt_key == Some(attempt_key) {
            return None;
        }
        *last_bind_attempt_key = Some(attempt_key);
        return streaming_par2.try_bind_by_digest_16k_with_size_hint(
            filename,
            digest,
            consistent_declared_size,
            non_conflicting_max_end,
        );
    }

    let contig = assembler.contiguous_verified_prefix();
    let can_hash_16k = contig >= 16384;
    let can_hash_short = exact_len_if_short.is_some_and(|len| len < 16384 && contig >= len);
    if !can_hash_16k && !can_hash_short {
        return None;
    }
    if !can_hash_16k && *last_bind_attempt_key == Some(attempt_key) {
        return None;
    }

    let Ok(Some(prefix)) = assembler.read_verified_prefix(16384) else {
        return None;
    };
    if prefix.len() >= 8 && &prefix[..8] == b"PAR2\0PKT" {
        *detected_par2_payload = true;
        return None;
    }
    if let Some(digest) = StreamingPar2Verifier::compute_prefix_16k_md5(&prefix) {
        *cached_prefix_16k_md5 = Some(digest);
        *last_bind_attempt_key = Some(attempt_key);
        return streaming_par2.try_bind_by_digest_16k_with_size_hint(
            filename,
            digest,
            consistent_declared_size,
            non_conflicting_max_end,
        );
    }
    *last_bind_attempt_key = Some(attempt_key);
    streaming_par2.try_bind_by_prefix_with_size_hint(
        filename,
        &prefix,
        exact_len_if_short,
        consistent_declared_size,
        non_conflicting_max_end,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn backfill_par2_for_assembler_async(
    nzo_id: &str,
    assembler: &FileAssembler,
    fpath: &Path,
    spec: &Arc<Par2FileSpec>,
    filename: &str,
    streaming_par2: &mut StreamingPar2Verifier,
    full_md5_verify: bool,
    metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
) -> Result<()> {
    let disk_reads =
        assembler.prepare_backfill_par2(spec, filename, streaming_par2, full_md5_verify);
    if disk_reads.is_empty() {
        return Ok(());
    }
    let path_owned = fpath.to_path_buf();
    let spec_owned = Arc::clone(spec);
    let metrics_owned = Arc::clone(metrics);
    let span = tracing::error_span!("checkpoint", nzo_id = %nzo_id);
    type Par2BackfillScan = (Vec<(usize, bool)>, Vec<Par2SliceCrcFragment>);
    let (hits, frags) = tokio::task::spawn_blocking(move || -> Result<Par2BackfillScan> {
        let _enter = span.enter();
        use std::io::{Read, Seek, SeekFrom};
        let mut out_hits = Vec::new();
        let mut out_frags = Vec::new();
        let Ok(mut f) = std::fs::File::open(&path_owned) else {
            return Ok((out_hits, out_frags));
        };
        let mut scratch = Vec::new();
        for (start, len, pre_crc) in disk_reads {
            if scratch.len() < len {
                scratch.resize(len, 0);
            }
            if f.seek(SeekFrom::Start(start)).is_err() || f.read_exact(&mut scratch[..len]).is_err()
            {
                continue;
            }
            metrics_owned.record_read(len as u64);
            if full_md5_verify {
                out_hits.extend(verify_par2_range_fast(
                    &spec_owned,
                    start,
                    &scratch[..len],
                    spec_owned.length,
                    pre_crc,
                    true,
                ));
            } else {
                out_frags.extend(compute_par2_range_crc_fragments(
                    &spec_owned,
                    start,
                    &scratch[..len],
                    spec_owned.length,
                    pre_crc,
                ));
            }
        }
        Ok((out_hits, out_frags))
    })
    .await
    .map_err(|je| NzbError::Storage(format!("PAR2 backfill worker panicked: {je}")))??;

    if !hits.is_empty() {
        streaming_par2.record_verified_slices(filename, &hits);
    }
    if !frags.is_empty() {
        streaming_par2.record_slice_crc_fragments(filename, &frags);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_par2_spec_to_active_file(
    store: &StateStore,
    job: &mut JobRecord,
    cfg: &Config,
    af: &mut ActiveFileState,
    spec: &Arc<Par2FileSpec>,
    streaming_par2: &mut StreamingPar2Verifier,
    missing_data_segments: &mut usize,
    metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
) -> Result<()> {
    flush_segment_db_batches(
        store,
        &job.nzo_id,
        af.file.file_index,
        &mut af.pending_db_verified,
        &mut af.pending_delta_bytes,
        &mut af.pending_db_states,
        &mut af.file_meta_dirty,
        af.last_total_size,
        af.last_declared_crc32,
        af.last_has_unverified_part_crc,
        af.last_declared_file_crc_conflicted,
    )?;

    let already_auth = af.assembler.authoritative_size() == Some(spec.length);
    let rep = af.assembler.apply_authoritative_size(spec.length)?;

    if !rep.evicted_segments.is_empty() {
        af.verified_segment_count = af
            .verified_segment_count
            .saturating_sub(rep.evicted_segments.len());
        // Roll back valid file assembly progress only; do NOT refund `quota_bytes_used` because
        // evicted out-of-bounds articles genuinely consumed network bandwidth.
        job.bytes_downloaded = job.bytes_downloaded.saturating_sub(rep.evicted_bytes);
        *missing_data_segments += rep.evicted_segments.len();

        // Mid-download evicted segments already passed yEnc CRC32 with an out-of-bounds `=ypart`,
        // so they are marked `Failed` here (whereas crash/restart disk reconciliation resets
        // truncated/invalid disk segments to `Pending` so incomplete disk flushes are re-fetched).
        let bad_batch: Vec<(u32, SegmentState, u32)> = rep
            .evicted_segments
            .iter()
            .map(|&seg_num| (seg_num, SegmentState::Failed, 1))
            .collect();
        store.mark_segments_state_batch(&job.nzo_id, af.file.file_index, &bad_batch)?;
        for seg_num in &rep.evicted_segments {
            job.warnings.push(format!(
                "Segment {seg_num} of '{}' exceeded authoritative PAR2 file size ({}) and was invalidated",
                af.file.filename, spec.length
            ));
        }
        store.update_job(job)?;
        streaming_par2.clear_file_state(&af.file.filename);
    }

    let effective_crc = af.assembler.declared_file_crc32();
    if af.last_total_size != Some(spec.length) || af.last_declared_crc32 != effective_crc {
        af.last_total_size = Some(spec.length);
        af.last_declared_crc32 = effective_crc;
        store.update_job_file_meta(
            &job.nzo_id,
            af.file.file_index,
            af.last_total_size,
            af.last_declared_crc32,
            false,
        )?;
        af.file_meta_dirty = false;
    }

    if cfg.par2_streaming_verify && (!already_auth || !rep.evicted_segments.is_empty()) {
        backfill_par2_for_assembler_async(
            &job.nzo_id,
            &af.assembler,
            &af.fpath,
            spec,
            &af.file.filename,
            streaming_par2,
            cfg.par2_full_md5_verify,
            metrics,
        )
        .await?;
    }
    Ok(())
}

/// In-process snapshot of a cleanly flushed partial file for zero-reread pause/resume.
pub(super) struct CleanFileResumeState {
    pub(super) filename: String,
    pub(super) assembler: Option<FileAssembler>,
    pub(super) ranges: Vec<(u64, u64)>,
    pub(super) verified_segment_count: usize,
    pub(super) file_len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ctime: Option<(i64, u32)>,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
    pub(super) total_size: Option<u64>,
    pub(super) declared_crc32: Option<u32>,
    pub(super) has_unverified_part_crc: bool,
    pub(super) declared_file_crc_conflicted: bool,
    pub(super) direct_write: bool,
    pub(super) cache_limit_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct DiskFileSignature {
    pub(super) file_len: u64,
    pub(super) mtime_sec: Option<i64>,
    pub(super) mtime_nsec: Option<u32>,
    pub(super) ctime_sec: Option<i64>,
    pub(super) ctime_nsec: Option<u32>,
    dev: Option<i64>,
    ino: Option<i64>,
}

fn system_time_to_unix_parts(st: Option<SystemTime>) -> (Option<i64>, Option<u32>) {
    let Some(t) = st else {
        return (None, None);
    };
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (Some(d.as_secs() as i64), Some(d.subsec_nanos())),
        Err(_) => (None, None),
    }
}

fn capture_disk_file_signature(path: &Path) -> Option<DiskFileSignature> {
    let meta = std::fs::metadata(path).ok()?;
    let (mtime_sec, mtime_nsec) = system_time_to_unix_parts(meta.modified().ok());
    #[cfg(unix)]
    let (ctime_sec, ctime_nsec, dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(meta.ctime()),
            u32::try_from(meta.ctime_nsec()).ok(),
            Some(meta.dev() as i64),
            Some(meta.ino() as i64),
        )
    };
    #[cfg(not(unix))]
    let (ctime_sec, ctime_nsec, dev, ino) = (None, None, None, None);
    Some(DiskFileSignature {
        file_len: meta.len(),
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        dev,
        ino,
    })
}

pub(super) fn disk_signature_matches(path: &Path, rec: &CleanRestartFileRecord) -> bool {
    let Some(sig) = capture_disk_file_signature(path) else {
        tracing::debug!(
            component = "checkpoint",
            file = %rec.filename,
            expected_len = rec.file_len,
            reason = "missing_on_disk",
            "Clean-restart checkpoint file signature mismatch"
        );
        return false;
    };
    let ctime_ok = match (rec.ctime_sec, rec.ctime_nsec) {
        (Some(cs), Some(cn)) => sig.ctime_sec == Some(cs) && sig.ctime_nsec == Some(cn),
        (Some(cs), None) => sig.ctime_sec == Some(cs),
        (None, _) => true,
    };
    let len_ok = sig.file_len == rec.file_len;
    let mtime_ok = sig.mtime_sec == rec.mtime_sec && sig.mtime_nsec == rec.mtime_nsec;
    let dev_ino_ok = sig.dev == rec.dev && sig.ino == rec.ino;
    if len_ok && mtime_ok && ctime_ok && dev_ino_ok {
        return true;
    }
    let reason = if !len_ok {
        "len_mismatch"
    } else if !dev_ino_ok {
        "dev_ino_mismatch"
    } else if !mtime_ok {
        "mtime_mismatch"
    } else {
        "ctime_mismatch"
    };
    tracing::debug!(
        component = "checkpoint",
        file = %rec.filename,
        expected_len = rec.file_len,
        actual_len = sig.file_len,
        reason,
        "Clean-restart checkpoint file signature mismatch"
    );
    false
}

pub(super) fn cached_resume_matches_disk(path: &Path, cached: &CleanFileResumeState) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        tracing::debug!(
            component = "checkpoint",
            file = %cached.filename,
            expected_len = cached.file_len,
            reason = "missing_on_disk",
            "In-memory clean-resume file signature mismatch"
        );
        return false;
    };
    let len_ok = meta.len() == cached.file_len;
    let mtime_ok = meta.modified().ok() == cached.modified;
    #[cfg(unix)]
    let (ino_ok, ctime_ok) = {
        use std::os::unix::fs::MetadataExt;
        let ino_ok = cached.dev_ino == Some((meta.dev(), meta.ino()));
        let ctime_ok = u32::try_from(meta.ctime_nsec())
            .ok()
            .map(|ns| cached.ctime == Some((meta.ctime(), ns)))
            .unwrap_or(false);
        (ino_ok, ctime_ok)
    };
    #[cfg(not(unix))]
    let (ino_ok, ctime_ok) = (true, true);

    if len_ok && mtime_ok && ino_ok && ctime_ok {
        return true;
    }
    let reason = if !len_ok {
        "len_mismatch"
    } else if !ino_ok {
        "dev_ino_mismatch"
    } else if !mtime_ok {
        "mtime_mismatch"
    } else {
        "ctime_mismatch"
    };
    tracing::debug!(
        component = "checkpoint",
        file = %cached.filename,
        expected_len = cached.file_len,
        actual_len = meta.len(),
        reason,
        "In-memory clean-resume file signature mismatch"
    );
    false
}

impl NzbEngine {
    pub(super) fn clear_clean_resume_cache_for_job(&self, nzo_id: &str) {
        self.clean_resume_cache
            .lock()
            .retain(|(id, _), _| id != nzo_id);
        self.clean_par2_cache.lock().remove(nzo_id);
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
        let _ = self.store.clear_clean_restart_state(nzo_id);
    }

    /// Check whether a paused/resumed job already has its verified post-processing inputs
    /// intact on disk (either via a persisted `PostProcCheckpoint` or, for legacy jobs paused
    /// prior to checkpoints, via on-disk PAR2 metadata verification) so it can resume directly
    /// at `JobStatus::Verifying` without re-downloading articles.
    pub(super) fn can_resume_in_postproc(&self, job: &JobRecord) -> Result<bool> {
        if job.published || !job.work_dir.is_dir() {
            tracing::debug!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                published = job.published,
                work_dir_exists = job.work_dir.is_dir(),
                "Skipping postproc resume check"
            );
            return Ok(false);
        }
        if let Some(cp) = self.store.get_postproc_checkpoint(&job.nzo_id)? {
            let rep = verify_postproc_checkpoint_detailed(&job.work_dir, &cp);
            if rep.valid {
                tracing::info!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "resume_in_postproc",
                    source = "postproc_checkpoint",
                    stage = %rep.stage,
                    intact_files = rep.intact_count,
                    files_total = rep.files_total,
                    "Post-processing checkpoint verified; resuming directly into post-processing"
                );
                return Ok(true);
            }
            tracing::info!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                source = "postproc_checkpoint",
                stage = %rep.stage,
                reason = rep.reason,
                intact_files = rep.intact_count,
                failed_files = rep.failed_count,
                files_total = rep.files_total,
                mismatches = ?rep.mismatches,
                "Post-processing checkpoint invalid; clearing stale checkpoint and falling back to download"
            );
            // Local files drifted or were deleted since checkpointing; drop the stale
            // checkpoint so the normal download/repair flow can recover missing files.
            let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
            return Ok(false);
        }
        let job_files = self.store.get_job_files(&job.nzo_id)?;
        Ok(verify_legacy_par2_postproc_resumable(
            &self.store,
            &job.work_dir,
            job,
            &job_files,
        ))
    }

    /// Async wrapper running on-disk post-processing checkpoint / PAR2 verification off the
    /// Tokio worker thread (used by `download_job_files`, `resume_job_async`, and `retry_job_async`).
    pub(super) async fn can_resume_in_postproc_async(&self, job: &JobRecord) -> Result<bool> {
        if job.published || !job.work_dir.is_dir() {
            tracing::debug!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                published = job.published,
                work_dir_exists = job.work_dir.is_dir(),
                "Skipping postproc resume check"
            );
            return Ok(false);
        }
        if let Some(cp) = self.store.get_postproc_checkpoint(&job.nzo_id)? {
            let work_dir = job.work_dir.clone();
            let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
            let rep = tokio::task::spawn_blocking(move || {
                let _enter = span.enter();
                verify_postproc_checkpoint_detailed(&work_dir, &cp)
            })
            .await
            .ok();
            if let Some(rep) = rep {
                if rep.valid {
                    tracing::info!(
                        component = "checkpoint",
                        nzo_id = %job.nzo_id,
                        decision = "resume_in_postproc",
                        source = "postproc_checkpoint",
                        stage = %rep.stage,
                        intact_files = rep.intact_count,
                        files_total = rep.files_total,
                        "Post-processing checkpoint verified; resuming directly into post-processing"
                    );
                    return Ok(true);
                }
                tracing::info!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "redownload",
                    source = "postproc_checkpoint",
                    stage = %rep.stage,
                    reason = rep.reason,
                    intact_files = rep.intact_count,
                    failed_files = rep.failed_count,
                    files_total = rep.files_total,
                    mismatches = ?rep.mismatches,
                    "Post-processing checkpoint invalid; clearing stale checkpoint and falling back to download"
                );
            } else {
                tracing::warn!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "redownload",
                    source = "postproc_checkpoint",
                    reason = "verify_task_failed",
                    "Post-processing checkpoint verification task failed; falling back to download"
                );
            }
            let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
            return Ok(false);
        }
        let job_files = self.store.get_job_files(&job.nzo_id)?;
        let store = Arc::clone(&self.store);
        let work_dir = job.work_dir.clone();
        let job_snap = job.clone();
        let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
        let valid = tokio::task::spawn_blocking(move || {
            let _enter = span.enter();
            verify_legacy_par2_postproc_resumable(&store, &work_dir, &job_snap, &job_files)
        })
        .await
        .unwrap_or(false);
        Ok(valid)
    }

    pub(super) fn save_paused_direct_unpack(
        &self,
        nzo_id: &str,
        direct_unpacker: &mut Option<DirectUnpacker>,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        flat_unpack: bool,
    ) {
        if self.is_shutdown_requested() || self.cancelled_jobs.lock().contains(nzo_id) {
            drop(direct_unpacker.take());
            return;
        }
        if let Some(mut du) = direct_unpacker.take() {
            if !du.is_aborted() && du.is_started() {
                du.flush_active_files();
                let unpack_dir = du.unpack_dir().to_path_buf();
                let replaced = {
                    let mut guard = self.paused_direct_unpack_cache.lock();
                    guard
                        .insert(
                            nzo_id.to_string(),
                            PausedDirectUnpackState {
                                unpacker: du,
                                next_du_order,
                                completed_for_du,
                                flat_unpack,
                                unpack_dir,
                            },
                        )
                        .map(|mut st| {
                            st.unpacker.detach_unpack_dir();
                            st
                        })
                };
                drop(replaced);
                // Re-check after insert so a concurrent shutdown or job delete never leaves a
                // paused DirectUnpacker behind (avoiding nested mutex acquisition).
                if self.is_shutdown_requested() || self.cancelled_jobs.lock().contains(nzo_id) {
                    let dropped = {
                        let mut guard = self.paused_direct_unpack_cache.lock();
                        guard.remove(nzo_id).map(|mut st| {
                            st.unpacker.detach_unpack_dir();
                            st
                        })
                    };
                    drop(dropped);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn persist_clean_restart_checkpoint(
        &self,
        job: &JobRecord,
        cfg: &Config,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        mut leftover_clean_files: HashMap<usize, CleanRestartFileRecord>,
        mut leftover_clean_crc_flags: HashMap<usize, (bool, bool)>,
        streaming_par2: &mut StreamingPar2Verifier,
    ) {
        let nzo_id = &job.nzo_id;
        let work_dir = &job.work_dir;
        let mut records_by_idx: HashMap<usize, CleanRestartFileRecord> = HashMap::new();
        let mut crc_flags_by_idx: HashMap<usize, (bool, bool)> = HashMap::new();

        // 1. Flush and close every active partial file, capturing exact post-flush disk signatures.
        let keys: Vec<usize> = active_files.keys().copied().collect();
        let mut flush_failures = 0usize;
        for file_idx in keys {
            if let Some(mut af) = active_files.remove(&file_idx) {
                leftover_clean_files.remove(&file_idx);
                leftover_clean_crc_flags.remove(&file_idx);
                let has_unverified_part_crc =
                    af.assembler.has_unverified_part_crc() || af.last_has_unverified_part_crc;
                let declared_file_crc_conflicted = af.assembler.declared_file_crc_conflicted()
                    || af.last_declared_file_crc_conflicted;
                if has_unverified_part_crc || declared_file_crc_conflicted {
                    let _ = self.store.update_job_file_crc_flags(
                        nzo_id,
                        file_idx,
                        has_unverified_part_crc,
                        declared_file_crc_conflicted,
                    );
                }
                let flush_ok = af.assembler.flush_all().is_ok() && af.assembler.cached_bytes() == 0;
                af.assembler.close_open_file();
                if !flush_ok {
                    flush_failures += 1;
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %af.file.filename,
                        file_index = file_idx,
                        "Failed flushing active file while saving clean-restart checkpoint"
                    );
                    streaming_par2.clear_file_state(&af.file.filename);
                    continue;
                }
                if af.verified_segment_count == 0 {
                    continue;
                }
                let Some(checkpoint) = af.assembler.resume_checkpoint() else {
                    continue;
                };
                let Some(sig) = capture_disk_file_signature(&af.fpath) else {
                    flush_failures += 1;
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %af.file.filename,
                        file_index = file_idx,
                        "Failed capturing disk signature while saving clean-restart checkpoint"
                    );
                    streaming_par2.clear_file_state(&af.file.filename);
                    continue;
                };
                let total_size = checkpoint.total_size.or(af.last_total_size);
                let declared_crc32 = checkpoint.declared_crc32.or(af.last_declared_crc32);
                let cp_unverified = checkpoint.has_unverified_part_crc || has_unverified_part_crc;
                let cp_conflicted =
                    checkpoint.declared_file_crc_conflicted || declared_file_crc_conflicted;
                if cp_unverified || cp_conflicted {
                    crc_flags_by_idx.insert(file_idx, (cp_unverified, cp_conflicted));
                }
                records_by_idx.insert(
                    file_idx,
                    CleanRestartFileRecord {
                        file_index: file_idx,
                        filename: af.file.filename.clone(),
                        completed: false,
                        file_len: sig.file_len,
                        mtime_sec: sig.mtime_sec,
                        mtime_nsec: sig.mtime_nsec,
                        ctime_sec: sig.ctime_sec,
                        ctime_nsec: sig.ctime_nsec,
                        dev: sig.dev,
                        ino: sig.ino,
                        verified_segment_count: af.verified_segment_count,
                        total_size,
                        declared_crc32,
                        ranges: checkpoint.ranges,
                    },
                );
            }
        }

        for mut df in deferred_tentative.drain(..) {
            let file_idx = df.file.file_index;
            leftover_clean_files.remove(&file_idx);
            leftover_clean_crc_flags.remove(&file_idx);
            let has_unverified_part_crc = df.assembler.has_unverified_part_crc();
            let declared_file_crc_conflicted = df.assembler.declared_file_crc_conflicted();
            if has_unverified_part_crc || declared_file_crc_conflicted {
                let _ = self.store.update_job_file_crc_flags(
                    nzo_id,
                    file_idx,
                    has_unverified_part_crc,
                    declared_file_crc_conflicted,
                );
            }
            let flush_ok = df.assembler.flush_all().is_ok() && df.assembler.cached_bytes() == 0;
            df.assembler.close_open_file();
            if !flush_ok || df.verified_segment_count == 0 {
                if !flush_ok {
                    flush_failures += 1;
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %df.file.filename,
                        file_index = file_idx,
                        "Failed flushing deferred file while saving clean-restart checkpoint"
                    );
                }
                streaming_par2.clear_file_state(&df.file.filename);
                continue;
            }
            let Some(checkpoint) = df.assembler.resume_checkpoint() else {
                continue;
            };
            let Some(sig) = capture_disk_file_signature(&df.fpath) else {
                flush_failures += 1;
                tracing::warn!(
                    component = "checkpoint",
                    nzo_id = %nzo_id,
                    file = %df.file.filename,
                    file_index = file_idx,
                    "Failed capturing disk signature for deferred file in clean-restart checkpoint"
                );
                streaming_par2.clear_file_state(&df.file.filename);
                continue;
            };
            let cp_unverified = checkpoint.has_unverified_part_crc || has_unverified_part_crc;
            let cp_conflicted =
                checkpoint.declared_file_crc_conflicted || declared_file_crc_conflicted;
            if cp_unverified || cp_conflicted {
                crc_flags_by_idx.insert(file_idx, (cp_unverified, cp_conflicted));
            }
            records_by_idx.insert(
                file_idx,
                CleanRestartFileRecord {
                    file_index: file_idx,
                    filename: df.file.filename,
                    completed: false,
                    file_len: sig.file_len,
                    mtime_sec: sig.mtime_sec,
                    mtime_nsec: sig.mtime_nsec,
                    ctime_sec: sig.ctime_sec,
                    ctime_nsec: sig.ctime_nsec,
                    dev: sig.dev,
                    ino: sig.ino,
                    verified_segment_count: df.verified_segment_count,
                    total_size: checkpoint.total_size.or(df.last_total_size),
                    declared_crc32: checkpoint.declared_crc32.or(df.last_declared_crc32),
                    ranges: checkpoint.ranges,
                },
            );
        }

        // 2. Preserve any unadmitted clean partial file checkpoints from an earlier clean shutdown.
        for (file_idx, rec) in leftover_clean_files {
            if !rec.completed {
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    records_by_idx.entry(file_idx)
                {
                    entry.insert(rec);
                    if let Some(flags) = leftover_clean_crc_flags.remove(&file_idx) {
                        if flags.0 || flags.1 {
                            crc_flags_by_idx.insert(file_idx, flags);
                        }
                    }
                }
            }
        }

        // 3. Record disk signatures for already-completed data files so restart trusts their
        //    persisted PAR2 slice conclusions only if untouched on disk.
        if let Ok(job_files) = self.store.get_job_files(nzo_id) {
            for f in job_files {
                if f.deleted || !f.completed || f.is_par2 || f.is_par2_recovery {
                    continue;
                }
                if records_by_idx.contains_key(&f.file_index) {
                    continue;
                }
                let fpath = work_dir.join(&f.filename);
                if let Some(sig) = capture_disk_file_signature(&fpath) {
                    records_by_idx.insert(
                        f.file_index,
                        CleanRestartFileRecord {
                            file_index: f.file_index,
                            filename: f.filename,
                            completed: true,
                            file_len: sig.file_len,
                            mtime_sec: sig.mtime_sec,
                            mtime_nsec: sig.mtime_nsec,
                            ctime_sec: sig.ctime_sec,
                            ctime_nsec: sig.ctime_nsec,
                            dev: sig.dev,
                            ino: sig.ino,
                            verified_segment_count: 0,
                            total_size: f.actual_total_size,
                            declared_crc32: f.declared_crc32,
                            ranges: Vec::new(),
                        },
                    );
                } else {
                    streaming_par2.clear_file_state(&f.filename);
                }
            }
        }

        let records: Vec<CleanRestartFileRecord> = records_by_idx.into_values().collect();
        let snap_json = if cfg.par2_streaming_verify {
            let snap = streaming_par2.export_snapshot(cfg.par2_full_md5_verify);
            if snap.is_empty() {
                None
            } else {
                serde_json::to_string(&snap).ok()
            }
        } else {
            None
        };

        if !records.is_empty() || snap_json.is_some() {
            let partial_files = records.iter().filter(|r| !r.completed).count();
            let completed_files = records.len().saturating_sub(partial_files);
            match self.store.save_clean_restart_state_with_crc_flags(
                nzo_id,
                &records,
                &crc_flags_by_idx,
                snap_json.as_deref(),
            ) {
                Ok(()) => {
                    tracing::debug!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file_records = records.len(),
                        partial_files,
                        completed_files,
                        flush_failures,
                        has_par2_snapshot = snap_json.is_some(),
                        "Saved clean-restart checkpoint"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file_records = records.len(),
                        has_par2_snapshot = snap_json.is_some(),
                        error = %e,
                        "Failed saving clean-restart checkpoint"
                    );
                }
            }
        }
    }

    pub(super) fn save_clean_resume_state_for_file(
        &self,
        nzo_id: &str,
        file_idx: usize,
        mut af: ActiveFileState,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        const MAX_CACHED_ASSEMBLERS: usize = 16;
        if af.assembler.flush_all().is_err() || af.assembler.cached_bytes() != 0 {
            tracing::warn!(
                component = "checkpoint",
                nzo_id = %nzo_id,
                file = %af.file.filename,
                file_index = file_idx,
                "Failed flushing active file for in-memory clean-resume cache"
            );
            return;
        }
        if af.verified_segment_count == 0 {
            return;
        }
        let Some(checkpoint) = af.assembler.resume_checkpoint() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&af.fpath) else {
            return;
        };
        let total_size = checkpoint.total_size.or(af.last_total_size);
        let declared_crc32 = checkpoint.declared_crc32.or(af.last_declared_crc32);
        let has_unverified_part_crc =
            checkpoint.has_unverified_part_crc || af.last_has_unverified_part_crc;
        let declared_file_crc_conflicted =
            checkpoint.declared_file_crc_conflicted || af.last_declared_file_crc_conflicted;
        let mut cache = self.clean_resume_cache.lock();
        let open_assemblers = cache.values().filter(|v| v.assembler.is_some()).count();
        let keep_assembler = if open_assemblers < MAX_CACHED_ASSEMBLERS {
            Some(af.assembler)
        } else {
            None
        };
        cache.insert(
            (nzo_id.to_string(), file_idx),
            CleanFileResumeState {
                filename: af.file.filename.clone(),
                assembler: keep_assembler,
                ranges: checkpoint.ranges,
                verified_segment_count: af.verified_segment_count,
                file_len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                ctime: {
                    use std::os::unix::fs::MetadataExt;
                    u32::try_from(meta.ctime_nsec())
                        .ok()
                        .map(|ns| (meta.ctime(), ns))
                },
                #[cfg(unix)]
                dev_ino: {
                    use std::os::unix::fs::MetadataExt;
                    Some((meta.dev(), meta.ino()))
                },
                total_size,
                declared_crc32,
                has_unverified_part_crc,
                declared_file_crc_conflicted,
                direct_write,
                cache_limit_bytes,
            },
        );
    }

    pub(super) fn save_clean_resume_state_for_deferred(
        &self,
        nzo_id: &str,
        mut df: DeferredTentativeFile,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        if df.assembler.flush_all().is_err() || df.assembler.cached_bytes() != 0 {
            tracing::warn!(
                component = "checkpoint",
                nzo_id = %nzo_id,
                file = %df.file.filename,
                file_index = df.file.file_index,
                "Failed flushing deferred file for in-memory clean-resume cache"
            );
            return;
        }
        df.assembler.close_open_file();
        if df.verified_segment_count == 0 {
            return;
        }
        let Some(checkpoint) = df.assembler.resume_checkpoint() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&df.fpath) else {
            return;
        };
        let total_size = checkpoint.total_size.or(df.last_total_size);
        let declared_crc32 = checkpoint.declared_crc32.or(df.last_declared_crc32);
        self.clean_resume_cache.lock().insert(
            (nzo_id.to_string(), df.file.file_index),
            CleanFileResumeState {
                filename: df.file.filename,
                assembler: None,
                ranges: checkpoint.ranges,
                verified_segment_count: df.verified_segment_count,
                file_len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                ctime: {
                    use std::os::unix::fs::MetadataExt;
                    u32::try_from(meta.ctime_nsec())
                        .ok()
                        .map(|ns| (meta.ctime(), ns))
                },
                #[cfg(unix)]
                dev_ino: {
                    use std::os::unix::fs::MetadataExt;
                    Some((meta.dev(), meta.ino()))
                },
                total_size,
                declared_crc32,
                has_unverified_part_crc: checkpoint.has_unverified_part_crc,
                declared_file_crc_conflicted: checkpoint.declared_file_crc_conflicted,
                direct_write,
                cache_limit_bytes,
            },
        );
    }

    pub(super) fn save_clean_resume_state(
        &self,
        nzo_id: &str,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: StreamingPar2Verifier,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        let keys: Vec<usize> = active_files.keys().copied().collect();
        let active_count = keys.len();
        let deferred_count = deferred_tentative.len();
        for file_idx in keys {
            if let Some(af) = active_files.remove(&file_idx) {
                self.save_clean_resume_state_for_file(
                    nzo_id,
                    file_idx,
                    af,
                    direct_write,
                    cache_limit_bytes,
                );
            }
        }
        for df in deferred_tentative.drain(..) {
            self.save_clean_resume_state_for_deferred(nzo_id, df, direct_write, cache_limit_bytes);
        }
        self.clean_par2_cache
            .lock()
            .insert(nzo_id.to_string(), streaming_par2);
        tracing::debug!(
            component = "checkpoint",
            nzo_id = %nzo_id,
            active_files = active_count,
            deferred_files = deferred_count,
            "Saved in-memory clean-resume state for paused job"
        );
    }

    /// Persist in-memory clean-resume caches and pending/in-flight pre-publish post-processing
    /// streaming PAR2 state to SQLite during graceful shutdown so restarts avoid full-job disk re-reads.
    pub(super) fn persist_in_memory_clean_caches(&self) {
        // Detach and drop any paused in-process DirectUnpacker instances outside the cache lock
        // during graceful shutdown so their `Drop` impl deletes unfinished `_UNPACK_` staging
        // directories without blocking or racing with other operations.
        let paused_du: HashMap<String, PausedDirectUnpackState> = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            let mut taken = std::mem::take(&mut *guard);
            for st in taken.values_mut() {
                st.unpacker.detach_unpack_dir();
            }
            taken
        };
        drop(paused_du);
        let paused_files = std::mem::take(&mut *self.clean_resume_cache.lock());
        let mut paused_par2: HashMap<String, Arc<StreamingPar2Verifier>> =
            std::mem::take(&mut *self.clean_par2_cache.lock())
                .into_iter()
                .map(|(k, v)| (k, Arc::new(v)))
                .collect();
        for (nzo_id, pending) in std::mem::take(&mut *self.pending_postproc.lock()) {
            paused_par2.entry(nzo_id).or_insert(pending.streaming_par2);
        }
        for (nzo_id, sv) in self.active_postproc_par2.lock().iter() {
            paused_par2
                .entry(nzo_id.clone())
                .or_insert_with(|| Arc::clone(sv));
        }
        if paused_files.is_empty() && paused_par2.is_empty() {
            return;
        }
        let (par2_streaming_verify, full_md5_verify) = {
            let cfg = self.config.lock();
            (cfg.par2_streaming_verify, cfg.par2_full_md5_verify)
        };
        let mut per_job: HashMap<String, Vec<(usize, CleanFileResumeState)>> = HashMap::new();
        for ((nzo_id, file_idx), st) in paused_files {
            per_job.entry(nzo_id).or_default().push((file_idx, st));
        }
        for nzo_id in paused_par2.keys().cloned().collect::<Vec<_>>() {
            per_job.entry(nzo_id).or_default();
        }
        for (nzo_id, entries) in per_job {
            let Ok(Some(job)) = self.store.get_job(&nzo_id) else {
                continue;
            };
            if job.published {
                continue;
            }
            let sv_opt = paused_par2.remove(&nzo_id);
            let mut cleared_files: HashSet<String> = HashSet::new();
            let mut records_by_idx: HashMap<usize, CleanRestartFileRecord> = HashMap::new();
            let mut crc_flags_by_idx: HashMap<usize, (bool, bool)> = HashMap::new();
            for (file_idx, mut st) in entries {
                let mut has_unverified_part_crc = st.has_unverified_part_crc;
                let mut declared_file_crc_conflicted = st.declared_file_crc_conflicted;
                if let Some(mut asm) = st.assembler.take() {
                    has_unverified_part_crc |= asm.has_unverified_part_crc();
                    declared_file_crc_conflicted |= asm.declared_file_crc_conflicted();
                    let _ = asm.flush_all();
                    asm.close_open_file();
                }
                let fpath = job.work_dir.join(&st.filename);
                // Verify file was not modified on disk while paused before trusting cached state.
                if !cached_resume_matches_disk(&fpath, &st) {
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %st.filename,
                        expected_len = st.file_len,
                        "Discarding in-memory clean-resume entry: file changed on disk while paused"
                    );
                    cleared_files.insert(st.filename);
                    continue;
                }
                let Some(sig) = capture_disk_file_signature(&fpath) else {
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %st.filename,
                        "Discarding in-memory clean-resume entry: failed reading file metadata"
                    );
                    cleared_files.insert(st.filename);
                    continue;
                };
                if has_unverified_part_crc || declared_file_crc_conflicted {
                    crc_flags_by_idx.insert(
                        file_idx,
                        (has_unverified_part_crc, declared_file_crc_conflicted),
                    );
                    let _ = self.store.update_job_file_crc_flags(
                        &nzo_id,
                        file_idx,
                        has_unverified_part_crc,
                        declared_file_crc_conflicted,
                    );
                }
                records_by_idx.insert(
                    file_idx,
                    CleanRestartFileRecord {
                        file_index: file_idx,
                        filename: st.filename,
                        completed: false,
                        file_len: sig.file_len,
                        mtime_sec: sig.mtime_sec,
                        mtime_nsec: sig.mtime_nsec,
                        ctime_sec: sig.ctime_sec,
                        ctime_nsec: sig.ctime_nsec,
                        dev: sig.dev,
                        ino: sig.ino,
                        verified_segment_count: st.verified_segment_count,
                        total_size: st.total_size,
                        declared_crc32: st.declared_crc32,
                        ranges: st.ranges,
                    },
                );
            }
            if let Ok(job_files) = self.store.get_job_files(&nzo_id) {
                for f in job_files {
                    if f.deleted || !f.completed || f.is_par2 || f.is_par2_recovery {
                        continue;
                    }
                    if records_by_idx.contains_key(&f.file_index) {
                        continue;
                    }
                    let fpath = job.work_dir.join(&f.filename);
                    if let Some(sig) = capture_disk_file_signature(&fpath) {
                        records_by_idx.insert(
                            f.file_index,
                            CleanRestartFileRecord {
                                file_index: f.file_index,
                                filename: f.filename,
                                completed: true,
                                file_len: sig.file_len,
                                mtime_sec: sig.mtime_sec,
                                mtime_nsec: sig.mtime_nsec,
                                ctime_sec: sig.ctime_sec,
                                ctime_nsec: sig.ctime_nsec,
                                dev: sig.dev,
                                ino: sig.ino,
                                verified_segment_count: 0,
                                total_size: f.actual_total_size,
                                declared_crc32: f.declared_crc32,
                                ranges: Vec::new(),
                            },
                        );
                    } else {
                        cleared_files.insert(f.filename);
                    }
                }
            }
            let records: Vec<CleanRestartFileRecord> = records_by_idx.into_values().collect();
            let snap_json = if par2_streaming_verify {
                sv_opt.and_then(|sv| {
                    let mut snap = sv.export_snapshot(full_md5_verify);
                    for fname in &cleared_files {
                        snap.verified.remove(fname);
                        snap.partial_runs.remove(fname);
                        snap.uncombinable.remove(fname);
                    }
                    if snap.is_empty() {
                        None
                    } else {
                        serde_json::to_string(&snap).ok()
                    }
                })
            } else {
                None
            };
            if !records.is_empty() || snap_json.is_some() {
                match self.store.save_clean_restart_state_with_crc_flags(
                    &nzo_id,
                    &records,
                    &crc_flags_by_idx,
                    snap_json.as_deref(),
                ) {
                    Ok(()) => {
                        tracing::debug!(
                            component = "checkpoint",
                            nzo_id = %nzo_id,
                            file_records = records.len(),
                            cleared_files = cleared_files.len(),
                            has_par2_snapshot = snap_json.is_some(),
                            "Persisted in-memory clean-resume caches for shutdown"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            component = "checkpoint",
                            nzo_id = %nzo_id,
                            file_records = records.len(),
                            has_par2_snapshot = snap_json.is_some(),
                            error = %e,
                            "Failed persisting in-memory clean-resume caches for shutdown"
                        );
                    }
                }
            }
        }
    }
}

pub(super) enum StreamingPar2Work {
    None,
    Verified(Vec<(usize, bool)>),
    Fragments(Vec<Par2SliceCrcFragment>),
}

pub(super) fn compute_streaming_par2_slice_work(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    actual_crc32: u32,
    full_md5: bool,
) -> StreamingPar2Work {
    let Some(end) = offset.checked_add(data.len() as u64) else {
        return StreamingPar2Work::None;
    };
    if end > spec.length {
        return StreamingPar2Work::None;
    }
    if full_md5 {
        let hits =
            verify_par2_range_fast(spec, offset, data, spec.length, Some(actual_crc32), true);
        if hits.is_empty() {
            StreamingPar2Work::None
        } else {
            StreamingPar2Work::Verified(hits)
        }
    } else {
        let frags =
            compute_par2_range_crc_fragments(spec, offset, data, spec.length, Some(actual_crc32));
        if frags.is_empty() {
            StreamingPar2Work::None
        } else {
            StreamingPar2Work::Fragments(frags)
        }
    }
}

pub(super) fn compute_streaming_par2_work(
    decoded: &Result<YencFrame>,
    spec: Option<&Par2FileSpec>,
    full_md5: bool,
) -> StreamingPar2Work {
    let (Ok(frame), Some(spec)) = (decoded, spec) else {
        return StreamingPar2Work::None;
    };
    compute_streaming_par2_slice_work(
        spec,
        frame.offset,
        &frame.data,
        frame.actual_crc32,
        full_md5,
    )
}

pub(super) fn validate_frame_against_spec(
    decoded: Result<YencFrame>,
    spec: Option<&Par2FileSpec>,
) -> Result<YencFrame> {
    match (decoded, spec) {
        (Ok(frame), Some(spec)) => {
            let len = frame.data.len() as u64;
            if frame
                .offset
                .checked_add(len)
                .is_none_or(|end| end > spec.length)
            {
                let end = frame.offset.saturating_add(len);
                nzbrush_core::storage::release_article_buf(frame.data);
                Err(NzbError::Integrity(format!(
                    "Segment range [{}, {end}) exceeds authoritative PAR2 file size {}",
                    frame.offset, spec.length
                )))
            } else {
                Ok(frame)
            }
        }
        (other, _) => other,
    }
}

pub(super) enum DownloadPhaseOutcome {
    Cancelled,
    PausedByUser,
    PausedByShutdown,
    PausedByRequiredServer(RequiredServerFailure),
    PausedByTemporaryProviderLimit(TemporaryProviderUnavailable),
    PausedByProviderAuth(ProviderAuthFailure),
    PausedByQuota(String),
    PausedByDiskFull(String),
    InterruptedForRecovery(String),
    Failed(String),
    ReadyForPostProc {
        streaming_par2: Box<StreamingPar2Verifier>,
        direct_unpack_report: Option<Box<nzbrush_core::archive::ExtractReport>>,
        bytes_tried: u64,
    },
}

#[allow(clippy::too_many_arguments)]
pub(super) fn flush_segment_db_batches(
    store: &StateStore,
    nzo_id: &str,
    file_index: usize,
    pending_verified: &mut Vec<(u32, u64, u64, u32)>,
    pending_delta_bytes: &mut u64,
    pending_states: &mut Vec<(u32, SegmentState, u32)>,
    file_meta_dirty: &mut bool,
    last_total_size: Option<u64>,
    last_declared_crc32: Option<u32>,
    has_unverified_part_crc: bool,
    declared_file_crc_conflicted: bool,
) -> Result<()> {
    if *file_meta_dirty {
        store.update_job_file_meta(
            nzo_id,
            file_index,
            last_total_size,
            last_declared_crc32,
            false,
        )?;
        if has_unverified_part_crc || declared_file_crc_conflicted {
            store.update_job_file_crc_flags(
                nzo_id,
                file_index,
                has_unverified_part_crc,
                declared_file_crc_conflicted,
            )?;
        }
        *file_meta_dirty = false;
    }
    if !pending_verified.is_empty() || *pending_delta_bytes > 0 {
        store.mark_segments_verified_batch(
            nzo_id,
            file_index,
            pending_verified,
            *pending_delta_bytes,
        )?;
        pending_verified.clear();
        *pending_delta_bytes = 0;
    }
    if !pending_states.is_empty() {
        store.mark_segments_state_batch(nzo_id, file_index, pending_states)?;
        pending_states.clear();
    }
    Ok(())
}

pub(super) fn drain_direct_unpack_ordered(
    direct_unpacker: &mut Option<DirectUnpacker>,
    completed_for_du: &mut BTreeMap<usize, Option<PathBuf>>,
    next_du_order: &mut usize,
    feed: impl Fn(&mut DirectUnpacker, &Path) -> Result<bool>,
) {
    while let Some(entry) = completed_for_du.remove(next_du_order) {
        *next_du_order += 1;
        if let (Some(fpath), Some(du)) = (entry, direct_unpacker.as_mut()) {
            let is_rar = nzbrush_core::archive::detect_archive_format(&fpath)
                .map(|f| {
                    matches!(
                        f,
                        nzbrush_core::archive::ArchiveFormat::Rar4
                            | nzbrush_core::archive::ArchiveFormat::Rar5
                    )
                })
                .unwrap_or(false);
            if is_rar && !du.is_aborted() && (du.is_started() || is_first_rar_volume(&fpath)) {
                let _ = feed(du, &fpath);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn reconcile_newly_registered_par2(
    store: &StateStore,
    job: &mut JobRecord,
    cfg: &Config,
    active_files: &mut HashMap<usize, ActiveFileState>,
    deferred_tentative: &mut Vec<DeferredTentativeFile>,
    streaming_par2: &mut StreamingPar2Verifier,
    direct_unpacker: &mut Option<DirectUnpacker>,
    completed_for_du: &mut BTreeMap<usize, Option<PathBuf>>,
    next_du_order: &mut usize,
    missing_data_segments: &mut usize,
    metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
    has_par2_recovery: bool,
) -> Result<Option<DownloadPhaseOutcome>> {
    for af in active_files.values_mut() {
        if af.file.is_par2 || af.detected_par2_payload {
            continue;
        }
        let exact_short = (af.total_segments == 1
            && af.verified_segment_count == 1
            && af.remaining_segments == 0)
            .then(|| af.assembler.contiguous_verified_prefix());
        if let Some(spec) = resolve_par2_spec_with_gen_cache(
            streaming_par2,
            &af.file.filename,
            &mut af.assembler,
            af.file.declared_bytes,
            af.total_segments,
            exact_short,
            None,
            &mut af.cached_prefix_16k_md5,
            &mut af.last_bind_attempt_key,
            &mut af.detected_par2_payload,
        ) {
            if af.assembler.authoritative_size() != Some(spec.length) {
                apply_par2_spec_to_active_file(
                    store,
                    job,
                    cfg,
                    af,
                    &spec,
                    streaming_par2,
                    missing_data_segments,
                    metrics,
                )
                .await?;
            }
        }
    }

    let mut drained = std::mem::take(deferred_tentative).into_iter();
    let mut still_deferred = Vec::new();
    while let Some(mut df) = drained.next() {
        let exact_short = (df.total_segments == 1 && df.verified_segment_count == 1)
            .then(|| df.assembler.contiguous_verified_prefix());
        let mut detected_par2 = false;
        let Some(spec) = resolve_par2_spec_with_gen_cache(
            streaming_par2,
            &df.file.filename,
            &mut df.assembler,
            df.file.declared_bytes,
            df.total_segments,
            exact_short,
            None,
            &mut df.cached_prefix_16k_md5,
            &mut df.last_bind_attempt_key,
            &mut detected_par2,
        ) else {
            still_deferred.push(df);
            continue;
        };

        let rep = df.assembler.apply_authoritative_size(spec.length)?;
        if !rep.evicted_segments.is_empty() {
            df.verified_segment_count = df
                .verified_segment_count
                .saturating_sub(rep.evicted_segments.len());
            job.bytes_downloaded = job.bytes_downloaded.saturating_sub(rep.evicted_bytes);
            *missing_data_segments += rep.evicted_segments.len();
            let bad_batch: Vec<(u32, SegmentState, u32)> = rep
                .evicted_segments
                .iter()
                .map(|&seg_num| (seg_num, SegmentState::Failed, 1))
                .collect();
            store.mark_segments_state_batch(&job.nzo_id, df.file.file_index, &bad_batch)?;
            for seg_num in &rep.evicted_segments {
                job.warnings.push(format!(
                    "Segment {seg_num} of '{}' exceeded authoritative PAR2 file size ({}) and was invalidated",
                    df.file.filename, spec.length
                ));
            }
            store.update_job(job)?;
            streaming_par2.clear_file_state(&df.file.filename);
        }
        if cfg.par2_streaming_verify {
            backfill_par2_for_assembler_async(
                &job.nzo_id,
                &df.assembler,
                &df.fpath,
                &spec,
                &df.file.filename,
                streaming_par2,
                cfg.par2_full_md5_verify,
                metrics,
            )
            .await?;
        }
        match df.assembler.finalize() {
            Ok(_fin) => {
                store.update_job_file_meta(
                    &job.nzo_id,
                    df.file.file_index,
                    df.assembler.total_size(),
                    df.assembler.declared_file_crc32(),
                    true,
                )?;
                streaming_par2.record_file_disk_signature(&df.file.filename, &df.fpath);
                completed_for_du.insert(df.order_idx, Some(df.fpath));
                drain_direct_unpack_ordered(
                    direct_unpacker,
                    completed_for_du,
                    next_du_order,
                    DirectUnpacker::feed_volume,
                );
            }
            Err(NzbError::DiskFull(msg)) => {
                still_deferred.extend(drained);
                *deferred_tentative = still_deferred;
                return Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg)));
            }
            Err(_e) => {
                let _ = df.assembler.flush_available();
                df.assembler.close_open_file();
                let par2_verify_enabled =
                    job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
                let had_overlap = df.assembler.overlap_conflict().is_some();
                let full_auth_verify =
                    par2_verify_enabled && df.assembler.has_complete_written_coverage(spec.length);
                if df.overlap_reject_count > 0 && !full_auth_verify {
                    *missing_data_segments += df.overlap_reject_count;
                }
                store.update_job_file_meta(
                    &job.nzo_id,
                    df.file.file_index,
                    Some(spec.length),
                    df.assembler.declared_file_crc32(),
                    false,
                )?;
                if df.fpath.exists() {
                    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&df.fpath) {
                        let _ = f.set_len(spec.length);
                    }
                    streaming_par2.record_file_disk_signature(&df.file.filename, &df.fpath);
                }
                if let Some(ref mut du) = direct_unpacker {
                    du.abort("Incomplete/corrupt volume requires PAR2 repair");
                }
                completed_for_du.insert(df.order_idx, None);
                drain_direct_unpack_ordered(
                    direct_unpacker,
                    completed_for_du,
                    next_du_order,
                    DirectUnpacker::feed_volume,
                );
                if !(par2_verify_enabled && has_par2_recovery) && !(had_overlap && full_auth_verify)
                {
                    still_deferred.extend(drained);
                    *deferred_tentative = still_deferred;
                    return Ok(Some(DownloadPhaseOutcome::Failed(
                        "Download failed - Not on your server(s)".to_string(),
                    )));
                }
            }
        }
    }
    *deferred_tentative = still_deferred;
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn finalize_or_defer_active_file(
    store: &StateStore,
    job: &mut JobRecord,
    cfg: &Config,
    mut af: ActiveFileState,
    active_files: &mut HashMap<usize, ActiveFileState>,
    deferred_tentative: &mut Vec<DeferredTentativeFile>,
    streaming_par2: &mut StreamingPar2Verifier,
    direct_unpacker: &mut Option<DirectUnpacker>,
    completed_for_du: &mut BTreeMap<usize, Option<PathBuf>>,
    next_du_order: &mut usize,
    missing_data_segments: &mut usize,
    metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
    has_confirmed_recovery: &mut bool,
    uninspected_recovery_candidates: &mut HashSet<usize>,
    has_more_files: bool,
    has_dedup_sibling: bool,
    is_ignorable_aux: bool,
) -> Result<Option<DownloadPhaseOutcome>> {
    flush_segment_db_batches(
        store,
        &job.nzo_id,
        af.file.file_index,
        &mut af.pending_db_verified,
        &mut af.pending_delta_bytes,
        &mut af.pending_db_states,
        &mut af.file_meta_dirty,
        af.last_total_size,
        af.last_declared_crc32,
        af.last_has_unverified_part_crc,
        af.last_declared_file_crc_conflicted,
    )?;

    // Flush pending bytes so we can detect obfuscated PAR2 magic or perform a final `hash_16k` check.
    let pre_flush_ok = match af.assembler.flush_all() {
        Ok(()) => true,
        Err(NzbError::DiskFull(msg)) => {
            return Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg)));
        }
        Err(_) => false,
    };
    let pre_check_file_len = af
        .fpath
        .metadata()
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len());

    // Detect PAR2 files (including zero-prefixed obfuscated PAR2 files missing segment 0) and
    // parse PAR2 metadata packets AT MOST ONCE off the async worker thread (skipping multi-MB
    // `RecvSlic` bodies via `seek`), reusing `loaded_par2_sets` for both conflict resolution and
    // registration, and simultaneously detecting whether this file contains PAR2 recovery slices
    // (critical for obfuscated `<random>.par2` or extensionless PAR2 recovery volumes).
    let (mut is_par2_on_disk, mut loaded_par2_sets, file_has_recovery_slices) =
        if af.detected_par2_payload || af.file.is_par2 {
            if pre_check_file_len.is_some() {
                let p = af.fpath.clone();
                let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
                let (sets, has_recovery) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    let sets = load_par2_metadata_files(std::slice::from_ref(&p)).ok();
                    let has_recovery = sets
                        .as_ref()
                        .is_some_and(|s| s.values().any(|set| !set.recovery_slices.is_empty()))
                        || file_has_par2_recovery_slices_with_scan(&p, true, true);
                    (sets, has_recovery)
                })
                .await
                .unwrap_or((None, false));
                (true, sets, has_recovery)
            } else {
                (true, None, false)
            }
        } else if pre_check_file_len.is_some() {
            let p = af.fpath.clone();
            let has_verified_prefix = assembler_has_flushed_verified_prefix(&af.assembler);
            let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
            tokio::task::spawn_blocking(move || {
                let _enter = span.enter();
                if !is_par2_file_on_disk(false, &p, has_verified_prefix) {
                    return (false, None, false);
                }
                let sets = load_par2_metadata_files(std::slice::from_ref(&p)).ok();
                let has_recovery = sets
                    .as_ref()
                    .is_some_and(|s| s.values().any(|set| !set.recovery_slices.is_empty()))
                    || file_has_par2_recovery_slices_with_scan(&p, true, !has_verified_prefix);
                (true, sets, has_recovery)
            })
            .await
            .unwrap_or((false, None, false))
        } else {
            (false, None, false)
        };
    let par2_verify_enabled = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
    if is_par2_on_disk && af.counted_missing_data_segs > 0 {
        *missing_data_segments = missing_data_segments.saturating_sub(af.counted_missing_data_segs);
        af.counted_missing_data_segs = 0;
    }
    if par2_verify_enabled && file_has_recovery_slices {
        *has_confirmed_recovery = true;
    }
    uninspected_recovery_candidates.remove(&af.file.file_index);
    let mut effective_has_recovery = par2_verify_enabled
        && (*has_confirmed_recovery || !uninspected_recovery_candidates.is_empty());

    if is_par2_on_disk
        && af.assembler.has_tentative_size_conflict()
        && af.assembler.overlap_conflict().is_none()
    {
        if let Some(contig) = af.assembler.contiguous_complete_len() {
            if loaded_par2_sets
                .as_ref()
                .is_some_and(|sets| !sets.is_empty())
            {
                let _ = af.assembler.apply_authoritative_size(contig)?;
            }
        }
    } else if !is_par2_on_disk && af.assembler.authoritative_size().is_none() {
        let exact_short = (af.total_segments == 1 && af.verified_segment_count == 1)
            .then(|| af.assembler.contiguous_verified_prefix());
        if let Some(spec) = resolve_par2_spec_with_gen_cache(
            streaming_par2,
            &af.file.filename,
            &mut af.assembler,
            af.file.declared_bytes,
            af.total_segments,
            exact_short,
            None,
            &mut af.cached_prefix_16k_md5,
            &mut af.last_bind_attempt_key,
            &mut af.detected_par2_payload,
        ) {
            apply_par2_spec_to_active_file(
                store,
                job,
                cfg,
                &mut af,
                &spec,
                streaming_par2,
                missing_data_segments,
                metrics,
            )
            .await?;
        }
    }

    if !is_par2_on_disk
        && !is_ignorable_aux
        && af.assembler.authoritative_size().is_none()
        && (af.assembler.has_tentative_size_conflict() || af.assembler.overlap_conflict().is_some())
        && has_more_files
    {
        af.assembler.close_open_file();
        deferred_tentative.push(DeferredTentativeFile {
            order_idx: af.order_idx,
            file: af.file,
            fpath: af.fpath,
            assembler: af.assembler,
            verified_segment_count: af.verified_segment_count,
            total_segments: af.total_segments,
            last_total_size: af.last_total_size,
            last_declared_crc32: af.last_declared_crc32,
            cached_prefix_16k_md5: af.cached_prefix_16k_md5,
            last_bind_attempt_key: af.last_bind_attempt_key,
            overlap_reject_count: af.overlap_reject_count,
        });
        return Ok(None);
    }

    // Even if a `.par2` volume had a missing middle segment (gap) or tentative size conflict,
    // register any valid MD5-authenticated metadata packets present on disk!
    let register_loaded_par2 =
        async |sets_opt: Option<&HashMap<[u8; 16], nzbrush_core::par2::Par2Set>>,
               effective_has_recovery: bool,
               streaming_par2: &mut StreamingPar2Verifier,
               job: &mut JobRecord,
               active_files: &mut HashMap<usize, ActiveFileState>,
               deferred_tentative: &mut Vec<DeferredTentativeFile>,
               direct_unpacker: &mut Option<DirectUnpacker>,
               completed_for_du: &mut BTreeMap<usize, Option<PathBuf>>,
               next_du_order: &mut usize,
               missing_data_segments: &mut usize|
               -> Result<Option<DownloadPhaseOutcome>> {
            if let Some(sets) = sets_opt {
                let mut registered_any = false;
                for set in sets.values() {
                    streaming_par2.register_set(set);
                    registered_any = true;
                }
                if registered_any {
                    return reconcile_newly_registered_par2(
                        store,
                        job,
                        cfg,
                        active_files,
                        deferred_tentative,
                        streaming_par2,
                        direct_unpacker,
                        completed_for_du,
                        next_du_order,
                        missing_data_segments,
                        metrics,
                        effective_has_recovery,
                    )
                    .await;
                }
            }
            Ok(None)
        };

    match af.assembler.finalize() {
        Ok(_fin) => {
            store.update_job_file_meta(
                &job.nzo_id,
                af.file.file_index,
                af.assembler.total_size(),
                af.assembler.declared_file_crc32(),
                true,
            )?;
            if is_par2_on_disk {
                if let Some(fail_out) = register_loaded_par2(
                    loaded_par2_sets.as_ref(),
                    effective_has_recovery,
                    streaming_par2,
                    job,
                    active_files,
                    deferred_tentative,
                    direct_unpacker,
                    completed_for_du,
                    next_du_order,
                    missing_data_segments,
                )
                .await?
                {
                    return Ok(Some(fail_out));
                }
            }
            if !is_par2_on_disk {
                streaming_par2.record_file_disk_signature(&af.file.filename, &af.fpath);
            }
            completed_for_du.insert(af.order_idx, Some(af.fpath));
            drain_direct_unpack_ordered(
                direct_unpacker,
                completed_for_du,
                next_du_order,
                DirectUnpacker::feed_volume,
            );
            Ok(None)
        }
        Err(NzbError::DiskFull(msg)) => Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg))),
        Err(e) => {
            let had_tentative_conflict = af.assembler.has_tentative_size_conflict();
            let had_overlap_conflict = af.assembler.overlap_conflict().is_some();
            let had_pending_before_err_flush = af.assembler.cached_bytes() > 0;
            let _ = af.assembler.flush_all();
            let _ = af.assembler.flush_available();
            af.assembler.close_open_file();

            let post_flush_file_len = af
                .fpath
                .metadata()
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len());
            if !is_par2_on_disk
                && post_flush_file_len.is_some()
                && (!pre_flush_ok
                    || had_pending_before_err_flush
                    || post_flush_file_len != pre_check_file_len)
            {
                let p = af.fpath.clone();
                let declared_is_par2 = af.file.is_par2;
                let has_verified_prefix = assembler_has_flushed_verified_prefix(&af.assembler);
                let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
                let (detected_now, sets_now, has_rec_now) =
                    tokio::task::spawn_blocking(move || {
                        let _enter = span.enter();
                        if !is_par2_file_on_disk(declared_is_par2, &p, has_verified_prefix) {
                            return (false, None, false);
                        }
                        let sets = load_par2_metadata_files(std::slice::from_ref(&p)).ok();
                        let has_recovery = sets
                            .as_ref()
                            .is_some_and(|s| s.values().any(|set| !set.recovery_slices.is_empty()))
                            || file_has_par2_recovery_slices_with_scan(
                                &p,
                                true,
                                !has_verified_prefix,
                            );
                        (true, sets, has_recovery)
                    })
                    .await
                    .unwrap_or((false, None, false));
                if detected_now {
                    is_par2_on_disk = true;
                    loaded_par2_sets = sets_now;
                    if par2_verify_enabled && has_rec_now {
                        *has_confirmed_recovery = true;
                        effective_has_recovery = true;
                    }
                    if af.counted_missing_data_segs > 0 {
                        *missing_data_segments =
                            missing_data_segments.saturating_sub(af.counted_missing_data_segs);
                        af.counted_missing_data_segs = 0;
                    }
                }
            }

            if (had_tentative_conflict || had_overlap_conflict) && !is_par2_on_disk {
                job.warnings.push(format!(
                    "File '{}' failed assembly verification: {e}",
                    af.file.filename
                ));
            }

            if is_par2_on_disk {
                if let Some(fail_out) = register_loaded_par2(
                    loaded_par2_sets.as_ref(),
                    effective_has_recovery,
                    streaming_par2,
                    job,
                    active_files,
                    deferred_tentative,
                    direct_unpacker,
                    completed_for_du,
                    next_du_order,
                    missing_data_segments,
                )
                .await?
                {
                    return Ok(Some(fail_out));
                }
            }

            let auth_size = af.assembler.authoritative_size();
            let full_auth_verify = par2_verify_enabled
                && auth_size.is_some_and(|len| af.assembler.has_complete_written_coverage(len));
            if af.overlap_reject_count > 0
                && !(is_par2_on_disk || is_ignorable_aux || full_auth_verify)
            {
                *missing_data_segments += af.overlap_reject_count;
            }

            if !is_par2_on_disk {
                if let Some(auth_total) = auth_size {
                    if af.fpath.exists() {
                        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&af.fpath) {
                            let _ = f.set_len(auth_total);
                        }
                    }
                } else if !had_tentative_conflict {
                    if let Some(total) = af.assembler.total_size() {
                        if af.fpath.exists() {
                            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&af.fpath) {
                                if f.metadata().map(|m| m.len() < total).unwrap_or(false) {
                                    let _ = f.set_len(total);
                                }
                            }
                        }
                    }
                }
                streaming_par2.record_file_disk_signature(&af.file.filename, &af.fpath);
            }
            if !is_par2_on_disk
                && (!is_ignorable_aux
                    || nzbrush_core::archive::parse_rar_volume_name(&af.file.filename).is_some())
            {
                if let Some(ref mut du) = direct_unpacker {
                    du.abort("Incomplete/corrupt volume requires PAR2 repair");
                }
            }
            completed_for_du.insert(af.order_idx, None);
            drain_direct_unpack_ordered(
                direct_unpacker,
                completed_for_du,
                next_du_order,
                DirectUnpacker::feed_volume,
            );

            // Per-file check: an unprotected file with conflicting yEnc sizes or conflicting
            // overlapping segments fails immediately unless THIS file itself is missing its
            // leading 16 KiB prefix (preventing `hash_16k` identification during download) AND
            // PAR2 recovery blocks exist for Phase 2 rescue.
            let file_missing_hash16k_prefix =
                af.assembler.contiguous_verified_prefix() < 16384 && af.verified_segment_count > 0;
            let can_attempt_par2_rolling_rescue = file_missing_hash16k_prefix
                && effective_has_recovery
                && streaming_par2.has_registered_specs();
            if !is_par2_on_disk
                && !is_ignorable_aux
                && auth_size.is_none()
                && (had_tentative_conflict || had_overlap_conflict)
                && !can_attempt_par2_rolling_rescue
            {
                return Ok(Some(DownloadPhaseOutcome::Failed(format!(
                    "Download failed - {e}"
                ))));
            }
            if is_par2_on_disk
                || af.file.is_par2_recovery
                || is_ignorable_aux
                || effective_has_recovery
                || (had_overlap_conflict && full_auth_verify)
                || (par2_verify_enabled && has_dedup_sibling)
            {
                Ok(None)
            } else {
                // Cold-path check: if this incomplete file itself carries an embedded RAR4/RAR5
                // recovery record (`{RB}`, `RR5\0`, or `Protect+`), defer failure to PostProc so
                // `attempt_rar_recovery` can repair it even when no PAR2/`.rev` files exist —
                // only when PostProc repair is enabled (`pp >= Repair`), because `pp=Download`
                // skips Step 1 Repair and would otherwise publish a damaged archive.
                let has_file_embedded_rr = if par2_verify_enabled && af.fpath.is_file() {
                    let p = af.fpath.clone();
                    let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
                    tokio::task::spawn_blocking(move || {
                        let _enter = span.enter();
                        nzbrush_core::rar_recovery::file_has_embedded_rar_recovery_record(&p)
                    })
                    .await
                    .unwrap_or(false)
                } else {
                    false
                };
                if has_file_embedded_rr {
                    Ok(None)
                } else {
                    Ok(Some(DownloadPhaseOutcome::Failed(
                        "Download failed - Not on your server(s)".to_string(),
                    )))
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_unmatched_deferred_files(
    job: &mut JobRecord,
    deferred_tentative: &mut Vec<DeferredTentativeFile>,
    streaming_par2: &StreamingPar2Verifier,
    direct_unpacker: &mut Option<DirectUnpacker>,
    completed_for_du: &mut BTreeMap<usize, Option<PathBuf>>,
    next_du_order: &mut usize,
    missing_data_segments: &mut usize,
    has_par2_recovery: bool,
) -> Option<DownloadPhaseOutcome> {
    for mut df in deferred_tentative.drain(..) {
        let reason = df
            .assembler
            .tentative_size_conflict()
            .or_else(|| df.assembler.overlap_conflict())
            .unwrap_or("Conflicting yEnc segment layout without matching PAR2 descriptor")
            .to_string();
        let _ = df.assembler.flush_available();
        df.assembler.close_open_file();
        if df.overlap_reject_count > 0 {
            *missing_data_segments += df.overlap_reject_count;
        }
        job.warnings.push(format!(
            "File '{}' verification failed without matching PAR2: {reason}",
            df.file.filename
        ));
        if let Some(ref mut du) = direct_unpacker {
            du.abort("Conflicting yEnc file assembly without matching PAR2");
        }
        completed_for_du.insert(df.order_idx, None);
        drain_direct_unpack_ordered(
            direct_unpacker,
            completed_for_du,
            next_du_order,
            DirectUnpacker::feed_volume,
        );
        let par2_verify_enabled = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
        let file_missing_hash16k_prefix =
            df.assembler.contiguous_verified_prefix() < 16384 && df.verified_segment_count > 0;
        let can_attempt_par2_rolling_rescue = par2_verify_enabled
            && file_missing_hash16k_prefix
            && has_par2_recovery
            && streaming_par2.has_registered_specs();
        if !can_attempt_par2_rolling_rescue {
            return Some(DownloadPhaseOutcome::Failed(format!(
                "Download failed - {reason}"
            )));
        }
    }
    None
}
