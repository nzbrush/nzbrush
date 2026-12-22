//! Live [`NestedPar2Cache`] stream verification and bounded late-PAR2 backfill retention for
//! [`DirectUnpacker`].

use super::super::rar::RarDecodeWriteObserver;
use crate::par2::{
    is_par2_filename, normalize_lexical_path, NestedPar2Cache, SequentialPar2SliceVerifier,
    VerifiedDiskFileGuard,
};
use md5::{Digest, Md5};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Maximum `.par2` index/recovery member size parsed directly from RAM during `DirectUnpacker`
/// before falling back to seek-based on-disk metadata packet scanning.
pub(super) const MAX_DU_AUTO_PAR2_BYTES: usize = 32 * 1024 * 1024;

/// Strict session-wide RAM cap (`8 MiB`) across all retained non-`.par2` files extracted before
/// their inner `.par2` index arrives in the `DirectUnpacker` stream (`DU ON + PAR2 后`).
pub(in crate::archive) const MAX_DU_LATE_PAR2_RETENTION_BYTES: usize = 8 * 1024 * 1024;

/// Strict session-wide live entry cap (`256` files) on [`LatePar2BackfillBuffer`] so multi-thousand
/// small-file archives bound retained file count and metadata overhead in O(1) amortized time.
pub(in crate::archive) const MAX_DU_LATE_PAR2_RETENTION_ENTRIES: usize = 256;

pub(in crate::archive) struct RetainedDirectUnpackFile {
    pub(in crate::archive) actual_path: PathBuf,
    pub(in crate::archive) logical_path: PathBuf,
    pub(in crate::archive) prefix_16k_md5: [u8; 16],
    pub(in crate::archive) guard: VerifiedDiskFileGuard,
    pub(in crate::archive) bytes: Vec<u8>,
}

/// Bounded O(1)-amortized FIFO retention buffer (`<= 8 MiB` and `<= 256` entries across all
/// retained files) enabling zero-disk-reread nested PAR2 verification when an archive packs
/// payload members (`<= 8 MiB`) before `*.par2` during streaming Direct Unpack.
#[derive(Default)]
pub(in crate::archive) struct LatePar2BackfillBuffer {
    by_path: HashMap<PathBuf, (u64, RetainedDirectUnpackFile)>,
    fifo: VecDeque<(u64, PathBuf)>,
    next_gen: u64,
    total_bytes: usize,
}

impl LatePar2BackfillBuffer {
    pub(in crate::archive) fn clear(&mut self) {
        self.by_path.clear();
        self.by_path.shrink_to_fit();
        self.fifo.clear();
        self.fifo.shrink_to_fit();
        self.total_bytes = 0;
    }

    fn maybe_compact_fifo(&mut self) {
        if self.fifo.len() > self.by_path.len().saturating_mul(2).saturating_add(64) {
            let by_path = &self.by_path;
            self.fifo.retain(|(gen_id, key)| {
                by_path
                    .get(key)
                    .is_some_and(|(live_gen, _)| *live_gen == *gen_id)
            });
        }
    }

    fn pop_oldest_live(&mut self) -> Option<RetainedDirectUnpackFile> {
        while let Some((gen_id, key)) = self.fifo.pop_front() {
            let is_live = self
                .by_path
                .get(&key)
                .is_some_and(|(live_gen, _)| *live_gen == gen_id);
            if is_live {
                if let Some((_, evicted)) = self.by_path.remove(&key) {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes.len());
                    return Some(evicted);
                }
            }
        }
        debug_assert!(self.by_path.is_empty());
        self.total_bytes = 0;
        None
    }

    pub(in crate::archive) fn remove_norm_path(&mut self, norm_actual_path: &Path) {
        if let Some((_, removed)) = self.by_path.remove(norm_actual_path) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
            self.maybe_compact_fifo();
        }
    }

    pub(in crate::archive) fn remove_actual_path(&mut self, actual_path: &Path) {
        if self.by_path.is_empty() {
            return;
        }
        let norm = normalize_lexical_path(actual_path);
        self.remove_norm_path(&norm);
    }

    pub(in crate::archive) fn retain_file(
        &mut self,
        norm_actual_path: PathBuf,
        file: RetainedDirectUnpackFile,
    ) {
        let len = file.bytes.len();
        self.remove_norm_path(&norm_actual_path);
        if len > MAX_DU_LATE_PAR2_RETENTION_BYTES || MAX_DU_LATE_PAR2_RETENTION_ENTRIES == 0 {
            return;
        }
        while self.by_path.len() >= MAX_DU_LATE_PAR2_RETENTION_ENTRIES
            || self.total_bytes.saturating_add(len) > MAX_DU_LATE_PAR2_RETENTION_BYTES
        {
            if self.pop_oldest_live().is_none() {
                break;
            }
        }
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.total_bytes += len;
        self.fifo.push_back((gen_id, norm_actual_path.clone()));
        self.by_path.insert(norm_actual_path, (gen_id, file));
        self.maybe_compact_fifo();
        debug_assert!(self.total_bytes <= MAX_DU_LATE_PAR2_RETENTION_BYTES);
        debug_assert!(self.by_path.len() <= MAX_DU_LATE_PAR2_RETENTION_ENTRIES);
    }

    pub(in crate::archive) fn backfill_against_cache(&mut self, cache: &mut NestedPar2Cache) {
        if self.by_path.is_empty() {
            return;
        }
        let old_fifo = std::mem::take(&mut self.fifo);
        let mut old_by_path = std::mem::take(&mut self.by_path);
        self.total_bytes = 0;
        for (gen_id, norm_key) in old_fifo {
            let is_live = old_by_path
                .get(&norm_key)
                .is_some_and(|(live_gen, _)| *live_gen == gen_id);
            if !is_live {
                continue;
            }
            let Some((_, item)) = old_by_path.remove(&norm_key) else {
                continue;
            };
            let file_len = item.bytes.len();
            let prefix_len = file_len.min(16_384);
            let exact_short = (file_len < 16_384).then_some(file_len as u64);
            let mut matchers = cache.match_stream_targets(
                &item.logical_path,
                &item.bytes[..prefix_len],
                item.prefix_16k_md5,
                exact_short,
            );
            if matchers.is_empty() {
                self.total_bytes += file_len;
                self.fifo.push_back((gen_id, norm_key.clone()));
                self.by_path.insert(norm_key, (gen_id, item));
                continue;
            }
            if !item.guard.validate_on_disk(&item.actual_path) {
                cache.invalidate_norm_path(&norm_key);
                continue;
            }
            for m in &mut matchers {
                m.feed(&item.bytes);
            }
            let completed: Vec<_> = matchers
                .into_iter()
                .map(SequentialPar2SliceVerifier::into_completed)
                .collect();
            cache.commit_streamed_file(
                &item.actual_path,
                &item.logical_path,
                &item.bytes[..prefix_len],
                item.prefix_16k_md5,
                file_len as u64,
                item.guard,
                completed,
            );
            // `item` drops here, immediately freeing its retained plaintext bytes.
        }
        debug_assert!(old_by_path.is_empty());
    }

    #[cfg(test)]
    pub(in crate::archive) fn len(&self) -> usize {
        self.by_path.len()
    }

    #[cfg(test)]
    pub(in crate::archive) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[cfg(test)]
    pub(in crate::archive) fn fifo_len(&self) -> usize {
        self.fifo.len()
    }

    #[cfg(test)]
    pub(in crate::archive) fn contains_actual_path(&self, actual_path: &Path) -> bool {
        self.by_path
            .contains_key(&normalize_lexical_path(actual_path))
    }
}

/// Per-active-member streaming PAR2 observer for `DirectUnpacker`.
pub(super) struct DirectUnpackMemberPar2Observer {
    actual_path: PathBuf,
    norm_actual_path: PathBuf,
    logical_path: PathBuf,
    is_par2_ext: bool,
    par2_too_large: bool,
    par2_buf: Vec<u8>,
    retain_eligible: bool,
    retain_buf: Vec<u8>,
    prefix_scratch: Vec<u8>,
    prefix_16k_md5: Option<[u8; 16]>,
    bound: bool,
    total_bytes: u64,
    matchers: Vec<SequentialPar2SliceVerifier>,
}

impl DirectUnpackMemberPar2Observer {
    pub(super) fn new(
        actual_path: &Path,
        slot_dir: &Path,
        unpack_root: &Path,
        inline_root_mode: bool,
        expected_size_hint: Option<u64>,
    ) -> Self {
        let norm_actual = normalize_lexical_path(actual_path);
        let logical_path = if !inline_root_mode {
            let norm_slot = normalize_lexical_path(slot_dir);
            let norm_root = normalize_lexical_path(unpack_root);
            norm_actual
                .strip_prefix(&norm_slot)
                .map(|rel| norm_root.join(rel))
                .unwrap_or_else(|_| norm_actual.clone())
        } else {
            norm_actual.clone()
        };
        let is_par2_ext = logical_path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(is_par2_filename);
        let retain_eligible = !is_par2_ext
            && expected_size_hint.is_none_or(|sz| sz <= MAX_DU_LATE_PAR2_RETENTION_BYTES as u64);
        let init_retain_cap = if retain_eligible {
            expected_size_hint
                .map(|sz| (sz as usize).min(64 * 1024))
                .unwrap_or(0)
        } else {
            0
        };
        let init_prefix_cap = expected_size_hint
            .map(|sz| (sz as usize).min(16_384))
            .unwrap_or(16_384);
        Self {
            actual_path: actual_path.to_path_buf(),
            norm_actual_path: norm_actual,
            logical_path,
            is_par2_ext,
            par2_too_large: false,
            par2_buf: Vec::new(),
            retain_eligible,
            retain_buf: Vec::with_capacity(init_retain_cap),
            prefix_scratch: Vec::with_capacity(init_prefix_cap),
            prefix_16k_md5: None,
            bound: false,
            total_bytes: 0,
            matchers: Vec::new(),
        }
    }

    pub(super) fn reset_and_invalidate(
        &mut self,
        cache: &Mutex<NestedPar2Cache>,
        late_buf: &Mutex<LatePar2BackfillBuffer>,
    ) {
        self.par2_too_large = false;
        self.par2_buf.clear();
        self.retain_buf.clear();
        self.retain_eligible = !self.is_par2_ext;
        self.prefix_scratch.clear();
        self.prefix_16k_md5 = None;
        self.bound = false;
        self.total_bytes = 0;
        self.matchers.clear();
        late_buf
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_norm_path(&self.norm_actual_path);
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate_norm_path(&self.norm_actual_path);
    }

    pub(super) fn on_chunk(&mut self, chunk: &[u8], cache: &Mutex<NestedPar2Cache>) {
        if chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        if self.is_par2_ext && !self.par2_too_large {
            if self.par2_buf.len().saturating_add(chunk.len()) <= MAX_DU_AUTO_PAR2_BYTES {
                self.par2_buf.extend_from_slice(chunk);
            } else {
                self.par2_buf.clear();
                self.par2_buf.shrink_to_fit();
                self.par2_too_large = true;
            }
        }

        if !self.bound {
            let need = 16_384usize.saturating_sub(self.prefix_scratch.len());
            let take = chunk.len().min(need);
            if take > 0 {
                self.prefix_scratch.extend_from_slice(&chunk[..take]);
            }
            if self.prefix_scratch.len() == 16_384 {
                let digest_16k: [u8; 16] = Md5::digest(&self.prefix_scratch).into();
                self.prefix_16k_md5 = Some(digest_16k);
                let matchers = cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .match_stream_targets(
                        &self.logical_path,
                        &self.prefix_scratch,
                        digest_16k,
                        None,
                    );
                self.matchers = matchers;
                if !self.matchers.is_empty() {
                    self.retain_eligible = false;
                    self.retain_buf.clear();
                    self.retain_buf.shrink_to_fit();
                    for m in &mut self.matchers {
                        m.feed(&self.prefix_scratch);
                        if take < chunk.len() {
                            m.feed(&chunk[take..]);
                        }
                    }
                }
                self.bound = true;
            }
        } else {
            for m in &mut self.matchers {
                m.feed(chunk);
            }
        }

        if self.retain_eligible {
            if self.retain_buf.len().saturating_add(chunk.len()) <= MAX_DU_LATE_PAR2_RETENTION_BYTES
            {
                self.retain_buf.extend_from_slice(chunk);
            } else {
                self.retain_eligible = false;
                self.retain_buf.clear();
                self.retain_buf.shrink_to_fit();
            }
        }
    }

    /// Commit verified member verdicts, `.par2` metadata registration (+ late-PAR2 backfill), or
    /// bounded (`<= 8 MiB`, `<= 256` entries) late-PAR2 retention strictly AFTER output flush and
    /// RAR integrity checks (`unpacked_size`, `CRC32`, `BLAKE2sp`) have all succeeded.
    pub(super) fn finalize_verified(
        &mut self,
        cache: &Mutex<NestedPar2Cache>,
        late_buf: &Mutex<LatePar2BackfillBuffer>,
    ) {
        if self.bound && !self.is_par2_ext && self.matchers.is_empty() && !self.retain_eligible {
            return;
        }
        let Ok(meta) = std::fs::metadata(&self.actual_path) else {
            return;
        };
        if !meta.is_file() || meta.len() != self.total_bytes {
            return;
        }

        let was_bound_before_finalize = self.bound;
        if !self.bound {
            let digest: [u8; 16] = Md5::digest(&self.prefix_scratch).into();
            self.prefix_16k_md5 = Some(digest);
            let matchers = {
                let cache_guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                if cache_guard.is_empty() {
                    Vec::new()
                } else {
                    cache_guard.match_stream_targets(
                        &self.logical_path,
                        &self.prefix_scratch,
                        digest,
                        Some(self.total_bytes),
                    )
                }
            };
            self.matchers = matchers;
            if !self.matchers.is_empty() {
                self.retain_eligible = false;
                self.retain_buf.clear();
                for m in &mut self.matchers {
                    m.feed(&self.prefix_scratch);
                }
            }
            self.bound = true;
        }

        let Some(prefix_md5) = self.prefix_16k_md5 else {
            return;
        };
        let Some(guard) = VerifiedDiskFileGuard::for_stream(&self.actual_path, &meta, prefix_md5)
        else {
            return;
        };

        if self.is_par2_ext {
            let Some(par2_dir) = self.logical_path.parent().map(Path::to_path_buf) else {
                return;
            };
            let mut late_guard = late_buf.lock().unwrap_or_else(|e| e.into_inner());
            let mut cache_guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            let added = if !self.par2_too_large && self.par2_buf.len() as u64 == meta.len() {
                cache_guard.register_par2_index_bytes(&par2_dir, &self.par2_buf)
            } else {
                cache_guard.register_par2_index_path(&par2_dir, &self.actual_path)
            };
            self.par2_buf.clear();
            self.par2_buf.shrink_to_fit();
            if added > 0 {
                late_guard.backfill_against_cache(&mut cache_guard);
            }
            return;
        }

        if !self.matchers.is_empty() {
            let completed: Vec<_> = std::mem::take(&mut self.matchers)
                .into_iter()
                .map(SequentialPar2SliceVerifier::into_completed)
                .collect();
            cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .commit_streamed_file(
                    &self.actual_path,
                    &self.logical_path,
                    &self.prefix_scratch,
                    prefix_md5,
                    self.total_bytes,
                    guard,
                    completed,
                );
            return;
        }

        if self.retain_eligible && self.retain_buf.len() as u64 == self.total_bytes {
            let bytes = std::mem::take(&mut self.retain_buf);
            if was_bound_before_finalize {
                let exact_short = (self.total_bytes < 16_384).then_some(self.total_bytes);
                let mut late_matchers = {
                    let cache_guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                    if cache_guard.is_empty() {
                        Vec::new()
                    } else {
                        cache_guard.match_stream_targets(
                            &self.logical_path,
                            &self.prefix_scratch,
                            prefix_md5,
                            exact_short,
                        )
                    }
                };
                if !late_matchers.is_empty() {
                    for m in &mut late_matchers {
                        m.feed(&bytes);
                    }
                    let completed: Vec<_> = late_matchers
                        .into_iter()
                        .map(SequentialPar2SliceVerifier::into_completed)
                        .collect();
                    cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .commit_streamed_file(
                            &self.actual_path,
                            &self.logical_path,
                            &self.prefix_scratch,
                            prefix_md5,
                            self.total_bytes,
                            guard,
                            completed,
                        );
                    return;
                }
            }
            late_buf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain_file(
                    self.norm_actual_path.clone(),
                    RetainedDirectUnpackFile {
                        actual_path: self.actual_path.clone(),
                        logical_path: self.logical_path.clone(),
                        prefix_16k_md5: prefix_md5,
                        guard,
                        bytes,
                    },
                );
        }
    }
}

/// [`RarDecodeWriteObserver`] adapter hooking `decode_rar_file_to_file_observed` fallback inside
/// `DirectUnpacker` (`finalize_rar4_from_disk_chunks`) into the member's live PAR2 observer.
pub(super) struct DirectUnpackFallbackObserver<'a> {
    pub(super) obs: &'a mut DirectUnpackMemberPar2Observer,
    pub(super) cache: &'a Mutex<NestedPar2Cache>,
    pub(super) late_buf: &'a Mutex<LatePar2BackfillBuffer>,
}

impl RarDecodeWriteObserver for DirectUnpackFallbackObserver<'_> {
    fn on_attempt_start(&mut self, _target: &Path) {
        self.obs.reset_and_invalidate(self.cache, self.late_buf);
    }

    fn on_write_chunk(&mut self, chunk: &[u8]) {
        self.obs.on_chunk(chunk, self.cache);
    }

    fn on_verified_complete(&mut self, _target: &Path) {
        self.obs.finalize_verified(self.cache, self.late_buf);
    }

    fn on_abort(&mut self, _target: &Path) {
        self.obs.reset_and_invalidate(self.cache, self.late_buf);
    }
}
