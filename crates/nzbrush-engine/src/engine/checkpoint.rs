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
    pub(super) pending_db_verified: Vec<(u32, u64, u64, u32)>,
    pub(super) pending_db_states: Vec<(u32, SegmentState, u32)>,
    pub(super) pending_delta_bytes: u64,
    pub(super) last_total_size: Option<u64>,
    pub(super) last_declared_crc32: Option<u32>,
    pub(super) file_meta_dirty: bool,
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
        return false;
    };
    let ctime_ok = match (rec.ctime_sec, rec.ctime_nsec) {
        (Some(cs), Some(cn)) => sig.ctime_sec == Some(cs) && sig.ctime_nsec == Some(cn),
        (Some(cs), None) => sig.ctime_sec == Some(cs),
        (None, _) => true,
    };
    sig.file_len == rec.file_len
        && sig.mtime_sec == rec.mtime_sec
        && sig.mtime_nsec == rec.mtime_nsec
        && ctime_ok
        && sig.dev == rec.dev
        && sig.ino == rec.ino
}

pub(super) fn cached_resume_matches_disk(path: &Path, cached: &CleanFileResumeState) -> bool {
    std::fs::metadata(path)
        .map(|meta| {
            let base_ok = meta.len() == cached.file_len && meta.modified().ok() == cached.modified;
            #[cfg(unix)]
            let unix_ok = {
                use std::os::unix::fs::MetadataExt;
                let ino_ok = cached.dev_ino == Some((meta.dev(), meta.ino()));
                let ctime_ok = u32::try_from(meta.ctime_nsec())
                    .ok()
                    .map(|ns| cached.ctime == Some((meta.ctime(), ns)))
                    .unwrap_or(false);
                ino_ok && ctime_ok
            };
            #[cfg(not(unix))]
            let unix_ok = true;
            base_ok && unix_ok
        })
        .unwrap_or(false)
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

    pub(super) fn persist_clean_restart_checkpoint(
        &self,
        job: &JobRecord,
        cfg: &Config,
        active_files: &mut HashMap<usize, ActiveFileState>,
        mut leftover_clean_files: HashMap<usize, CleanRestartFileRecord>,
        streaming_par2: &mut StreamingPar2Verifier,
    ) {
        let nzo_id = &job.nzo_id;
        let work_dir = &job.work_dir;
        let mut records_by_idx: HashMap<usize, CleanRestartFileRecord> = HashMap::new();

        // 1. Flush and close every active partial file, capturing exact post-flush disk signatures.
        let keys: Vec<usize> = active_files.keys().copied().collect();
        for file_idx in keys {
            if let Some(mut af) = active_files.remove(&file_idx) {
                leftover_clean_files.remove(&file_idx);
                let flush_ok =
                    af.assembler.flush_all().is_ok() && af.assembler.cached_bytes() == 0;
                af.assembler.close_open_file();
                if !flush_ok {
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
                    streaming_par2.clear_file_state(&af.file.filename);
                    continue;
                };
                let total_size = checkpoint.total_size.or(af.last_total_size);
                let declared_crc32 = checkpoint.declared_crc32.or(af.last_declared_crc32);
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

        // 2. Preserve any unadmitted clean partial file checkpoints from an earlier clean shutdown.
        for (file_idx, rec) in leftover_clean_files {
            if !rec.completed {
                records_by_idx.entry(file_idx).or_insert(rec);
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
            let _ = self
                .store
                .save_clean_restart_state(nzo_id, &records, snap_json.as_deref());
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
                direct_write,
                cache_limit_bytes,
            },
        );
    }

    pub(super) fn save_clean_resume_state(
        &self,
        nzo_id: &str,
        active_files: &mut HashMap<usize, ActiveFileState>,
        streaming_par2: StreamingPar2Verifier,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        let keys: Vec<usize> = active_files.keys().copied().collect();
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
        self.clean_par2_cache
            .lock()
            .insert(nzo_id.to_string(), streaming_par2);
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
            for (file_idx, mut st) in entries {
                if let Some(mut asm) = st.assembler.take() {
                    let _ = asm.flush_all();
                    asm.close_open_file();
                }
                let fpath = job.work_dir.join(&st.filename);
                // Verify file was not modified on disk while paused before trusting cached state.
                if !cached_resume_matches_disk(&fpath, &st) {
                    cleared_files.insert(st.filename);
                    continue;
                }
                let Some(sig) = capture_disk_file_signature(&fpath) else {
                    cleared_files.insert(st.filename);
                    continue;
                };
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
                let _ = self
                    .store
                    .save_clean_restart_state(&nzo_id, &records, snap_json.as_deref());
            }
        }
    }

}
