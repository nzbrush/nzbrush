//! Multi-archive-set streaming Direct Unpack coordinator for RAR4 and RAR5 downloads.
//!
//! Routes incoming RAR volumes to isolated per-set staging slots (`_UNPACK_<id>/` for slot 0 and
//! `_UNPACK_<id>/.du_set_<k>/` for sets `k >= 1`), shares PBKDF2/SHA-1 key derivation caches across
//! sibling sets in the same job, scopes mid-download volume failures to only the affected RAR set,
//! and preserves completed set slots for selective post-processing reuse.

use super::super::io_helpers::{
    ArchiveFormat, DirectUnpackCompletedSet, DirectUnpackMultiSetMeta, ExtractReport,
    PasswordCandidate,
};
use super::direct_unpack::{SharedDirectUnpackCrypto, SingleSetDirectUnpacker};
use super::naming::{
    is_first_rar_volume, parse_rar_volume_name, path_basename, strip_dedup_numeric_suffix,
    RarVolumeScheme,
};
use crate::error::Result;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type NamedSetRouteKey = (Option<PathBuf>, RarVolumeScheme, String);
type PoisonedNamedSetKey = (RarVolumeScheme, String);

/// Compute the canonical `(RarVolumeScheme, lowercase_stem)` routing key for a RAR volume leaf
/// filename. Normalizes dedup-suffixed `.partN.<dedup>.rar` volumes (e.g. `show.part2.1.rar`) back
/// to `(NewPart, "show")` while preserving distinct numeric legacy stems (`Episode.1.rar` vs
/// `Episode.2.rar`, `pack.rar` vs `pack.1.rar`).
pub fn effective_rar_set_key(leaf: &str) -> Option<(RarVolumeScheme, String)> {
    if let Some((base_name, _)) = strip_dedup_numeric_suffix(leaf) {
        if let Some(base_p) = parse_rar_volume_name(&base_name) {
            if base_p.scheme == RarVolumeScheme::NewPart {
                return Some((RarVolumeScheme::NewPart, base_p.stem.to_ascii_lowercase()));
            }
        }
    }
    parse_rar_volume_name(leaf).map(|p| (p.scheme, p.stem.to_ascii_lowercase()))
}

struct ManagedSetSlot {
    named_key: Option<PoisonedNamedSetKey>,
    unpacker: SingleSetDirectUnpacker,
}

/// Streaming Direct Unpack coordinator supporting one or many independent RAR4/RAR5 archive sets
/// during download with per-set slot isolation, shared AES key cache, and file-scoped aborts.
pub struct DirectUnpacker {
    unpack_dir: PathBuf,
    unpack_dir_initialized: bool,
    preserve_rar_mtime: bool,
    flat: bool,
    crypto: SharedDirectUnpackCrypto,
    sets: Vec<ManagedSetSlot>,
    named_set_indices: HashMap<NamedSetRouteKey, usize>,
    poisoned_named_sets: HashMap<PoisonedNamedSetKey, String>,
    unnamed_active_set_idx: Option<usize>,
    unnamed_poisoned: bool,
    any_started: bool,
    globally_aborted: bool,
    aborted_sets_count: usize,
    last_abort_reason: Option<String>,
    total_consumed_volumes: usize,
    progress: Arc<AtomicUsize>,
    committed: bool,
}

impl DirectUnpacker {
    pub fn new(unpack_dir: PathBuf, flat: bool) -> Self {
        Self::with_passwords(unpack_dir, flat, Vec::new())
    }

    /// Construct a `DirectUnpacker` with ordered password candidates for `-p` and `-hp` RAR archives.
    pub fn with_passwords(
        unpack_dir: PathBuf,
        flat: bool,
        passwords: Vec<PasswordCandidate>,
    ) -> Self {
        Self {
            unpack_dir,
            unpack_dir_initialized: false,
            preserve_rar_mtime: false,
            flat,
            crypto: SharedDirectUnpackCrypto::new(passwords),
            sets: Vec::new(),
            named_set_indices: HashMap::new(),
            poisoned_named_sets: HashMap::new(),
            unnamed_active_set_idx: None,
            unnamed_poisoned: false,
            any_started: false,
            globally_aborted: false,
            aborted_sets_count: 0,
            last_abort_reason: None,
            total_consumed_volumes: 0,
            progress: Arc::new(AtomicUsize::new(0)),
            committed: false,
        }
    }

    pub fn preserving_mtime(mut self, preserve: bool) -> Self {
        self.preserve_rar_mtime = preserve;
        self
    }

    pub fn preserves_mtime(&self) -> bool {
        self.preserve_rar_mtime
    }

    /// Convenience constructor accepting raw password strings.
    pub fn with_password_strings(unpack_dir: PathBuf, flat: bool, passwords: Vec<String>) -> Self {
        let candidates = passwords
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(|value| PasswordCandidate {
                source: "direct_unpack".to_string(),
                value,
            })
            .collect();
        Self::with_passwords(unpack_dir, flat, candidates)
    }

    fn has_completed_or_active_set(&self) -> bool {
        self.sets
            .iter()
            .any(|s| s.unpacker.is_started() && !s.unpacker.is_aborted())
    }

    fn refresh_progress(&self) {
        if self.is_aborted() {
            self.progress.store(0, Ordering::Relaxed);
        } else {
            let live_consumed: usize = self
                .sets
                .iter()
                .filter(|s| !s.unpacker.is_aborted())
                .map(|s| s.unpacker.consumed_volume_count())
                .sum();
            self.progress.store(live_consumed, Ordering::Relaxed);
        }
    }

    /// Validate that a paused [`DirectUnpacker`] can resume with the current unpack directory and
    /// `flat` setting, refreshing its candidate passwords in place when compatible.
    pub fn prepare_for_resume(
        &mut self,
        unpack_dir: &Path,
        flat: bool,
        passwords: Vec<PasswordCandidate>,
    ) -> bool {
        if self.flat != flat
            || self.unpack_dir != unpack_dir
            || self.globally_aborted
            || (self.has_completed_or_active_set() && !unpack_dir.is_dir())
        {
            return false;
        }
        self.crypto.passwords = passwords;
        true
    }

    /// Convenience setter accepting raw password strings.
    pub fn set_password_strings(&mut self, passwords: Vec<String>) {
        self.crypto.passwords = passwords
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(|value| PasswordCandidate {
                source: "direct_unpack".to_string(),
                value,
            })
            .collect();
    }

    pub fn is_started(&self) -> bool {
        self.any_started
    }

    pub fn is_globally_aborted(&self) -> bool {
        self.globally_aborted
    }

    /// Returns `true` when the entire session is globally aborted OR when at least one set has
    /// aborted and zero completed or in-progress sets remain alive.
    pub fn is_aborted(&self) -> bool {
        self.globally_aborted
            || ((self.aborted_sets_count > 0
                || self.unnamed_poisoned
                || !self.poisoned_named_sets.is_empty())
                && !self.has_completed_or_active_set())
    }

    pub fn abort_reason(&self) -> Option<&str> {
        self.last_abort_reason.as_deref()
    }

    pub fn unpack_dir(&self) -> &Path {
        &self.unpack_dir
    }

    /// Cumulative number of RAR volumes consumed into this Direct Unpack session so far.
    pub fn consumed_volume_count(&self) -> usize {
        self.total_consumed_volumes
    }

    /// Shared count of live volumes this session has consumed, for progress display.
    pub fn progress_handle(&self) -> Arc<AtomicUsize> {
        self.progress.clone()
    }

    /// Returns `true` when `volume_path` belongs to an already-started, non-aborted active RAR set
    /// (or is a potential dedup-suffixed duplicate of an already-consumed volume in a non-aborted set).
    pub fn can_accept_active_volume(&self, volume_path: &Path) -> bool {
        if self.globally_aborted || super::super::rar_recovery::is_rar_rev_file(volume_path) {
            return false;
        }
        let vol_name = path_basename(volume_path);
        if let Some((base_name, _)) = strip_dedup_numeric_suffix(&vol_name) {
            if self.sets.iter().any(|s| {
                !s.unpacker.is_aborted()
                    && s.unpacker
                        .find_consumed_basename(volume_path.parent(), &base_name)
                        .is_some()
            }) {
                return true;
            }
        }
        if let Some((scheme, stem_lower)) = effective_rar_set_key(&vol_name) {
            if self
                .poisoned_named_sets
                .contains_key(&(scheme, stem_lower.clone()))
            {
                return false;
            }
            let route_key = (
                volume_path.parent().map(Path::to_path_buf),
                scheme,
                stem_lower,
            );
            if let Some(&idx) = self.named_set_indices.get(&route_key) {
                let u = &self.sets[idx].unpacker;
                return u.is_started() && !u.is_aborted() && !u.is_complete();
            }
            return false;
        }
        if self.unnamed_poisoned {
            return false;
        }
        if let Some(idx) = self.unnamed_active_set_idx {
            let u = &self.sets[idx].unpacker;
            return u.is_started() && !u.is_aborted() && !u.is_complete();
        }
        false
    }

    /// Returns `true` when `volume_path` is eligible to start a new independent RAR set if its
    /// header/name identifies it as a first volume.
    pub fn can_start_new_set_for(&self, volume_path: &Path) -> bool {
        if self.globally_aborted || super::super::rar_recovery::is_rar_rev_file(volume_path) {
            return false;
        }
        let vol_name = path_basename(volume_path);
        if let Some((scheme, stem_lower)) = effective_rar_set_key(&vol_name) {
            if self
                .poisoned_named_sets
                .contains_key(&(scheme, stem_lower.clone()))
            {
                return false;
            }
            let route_key = (
                volume_path.parent().map(Path::to_path_buf),
                scheme,
                stem_lower,
            );
            if let Some(&idx) = self.named_set_indices.get(&route_key) {
                let u = &self.sets[idx].unpacker;
                return u.is_complete() && !u.is_aborted();
            }
            return true;
        }
        !self.unnamed_poisoned && self.unnamed_active_set_idx.is_none()
    }

    /// Returns `true` if `volume_path` should be fed to [`Self::feed_volume`] (either as a
    /// continuation/duplicate of an active non-poisoned set or as the first volume of a new set).
    pub fn can_accept_volume(&self, volume_path: &Path) -> bool {
        self.can_accept_active_volume(volume_path)
            || (self.can_start_new_set_for(volume_path) && is_first_rar_volume(volume_path))
    }

    /// Flush buffered output bytes of all active in-flight files across sets to disk.
    pub fn flush_active_files(&mut self) {
        // Paused sessions can outlive the worker indefinitely. Keep decoder state,
        // but let the next feed lazily recreate its scratch space.
        self.crypto.release_read_buffer();
        for set in &mut self.sets {
            set.unpacker.flush_active_files();
        }
    }

    /// Atomically move `self.unpack_dir` to a unique sibling path before releasing an external
    /// cache lock, so `Drop` can run `remove_dir_all` outside the lock without racing with a
    /// concurrent resume creating a fresh `_UNPACK_<nzo_id>`.
    pub fn detach_unpack_dir(&mut self) {
        self.crypto
            .late_par2_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if self.committed || (!self.any_started && !self.unpack_dir_initialized) {
            return;
        }
        for set in &mut self.sets {
            set.unpacker.clear_active_handles();
        }
        if !self.unpack_dir.exists() {
            return;
        }
        if let Some(parent) = self.unpack_dir.parent() {
            let dead = parent.join(format!("_UNPACK_DEAD_{}", uuid::Uuid::new_v4().simple()));
            if std::fs::rename(&self.unpack_dir, &dead).is_ok() {
                self.unpack_dir = dead;
            }
        }
    }

    fn maybe_remove_empty_unpack_dir(&mut self) {
        if !self.has_completed_or_active_set() && self.unpack_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.unpack_dir);
            self.unpack_dir_initialized = false;
        }
    }

    fn allocate_slot(&mut self, named_key: Option<PoisonedNamedSetKey>) -> usize {
        let slot_idx = self.sets.len();
        let inline_root_mode = slot_idx == 0;
        let slot_dir = if inline_root_mode {
            self.unpack_dir.clone()
        } else {
            self.unpack_dir.join(format!(".du_set_{slot_idx}"))
        };
        self.sets.push(ManagedSetSlot {
            named_key,
            unpacker: SingleSetDirectUnpacker::new_slot(
                slot_dir,
                self.unpack_dir.clone(),
                inline_root_mode,
                self.flat,
                self.preserve_rar_mtime,
                Arc::clone(&self.crypto.nested_par2_cache),
                Arc::clone(&self.crypto.late_par2_buffer),
            ),
        });
        slot_idx
    }

    /// Feed the next completed RAR4 or RAR5 volume into its corresponding archive set slot.
    pub fn feed_volume(&mut self, volume_path: &Path) -> Result<bool> {
        if self.globally_aborted {
            return Ok(false);
        }

        let vol_name = path_basename(volume_path).into_owned();

        // 1. Check across all non-aborted sets for a confirmed dedup-suffixed duplicate of an
        //    already-consumed volume (including single-volume `pack.1.rar` after `pack.rar`).
        if let Some((base_name, _)) = strip_dedup_numeric_suffix(&vol_name) {
            let parent = volume_path.parent();
            let mut matched_slot_prev: Option<(usize, PathBuf)> = None;
            for (idx, set) in self.sets.iter().enumerate() {
                if !set.unpacker.is_aborted() {
                    if let Some(prev) = set.unpacker.find_consumed_basename(parent, &base_name) {
                        matched_slot_prev = Some((idx, prev));
                        break;
                    }
                }
            }
            if let Some((idx, prev)) = matched_slot_prev {
                if self.sets[idx].unpacker.try_record_confirmed_duplicate(
                    &prev,
                    volume_path,
                    &base_name,
                    &mut self.crypto,
                ) {
                    return Ok(true);
                }
            }
        }

        // 2. Route named RAR volume to its isolated archive set.
        if let Some((scheme, stem_lower)) = effective_rar_set_key(&vol_name) {
            let poison_key = (scheme, stem_lower.clone());
            if self.poisoned_named_sets.contains_key(&poison_key) {
                return Ok(false);
            }
            let route_key = (
                volume_path.parent().map(Path::to_path_buf),
                scheme,
                stem_lower,
            );
            let slot_idx = match self.named_set_indices.get(&route_key).copied() {
                Some(existing_idx) => {
                    if self.sets[existing_idx].unpacker.is_aborted() {
                        return Ok(false);
                    }
                    if self.sets[existing_idx].unpacker.is_complete() {
                        if is_first_rar_volume(volume_path) {
                            let new_idx = self.allocate_slot(Some(poison_key.clone()));
                            self.named_set_indices.insert(route_key, new_idx);
                            new_idx
                        } else {
                            // Unexpected trailing volume sharing the stem of an already-closed set:
                            // invalidate that set so post-processing unpacks the full group safely.
                            let reason = "Unexpected trailing volume after completed RAR set";
                            self.sets[existing_idx]
                                .unpacker
                                .abort_set(&vol_name, reason);
                            self.poisoned_named_sets
                                .insert(poison_key, reason.to_string());
                            self.aborted_sets_count += 1;
                            self.last_abort_reason = Some(reason.to_string());
                            self.maybe_remove_empty_unpack_dir();
                            self.refresh_progress();
                            return Ok(false);
                        }
                    } else {
                        existing_idx
                    }
                }
                None => {
                    let new_idx = self.allocate_slot(Some(poison_key.clone()));
                    self.named_set_indices.insert(route_key, new_idx);
                    new_idx
                }
            };

            let prev_consumed = self.sets[slot_idx].unpacker.consumed_volume_count();
            let res = self.sets[slot_idx].unpacker.feed_volume(
                volume_path,
                &self.unpack_dir,
                &mut self.unpack_dir_initialized,
                &mut self.crypto,
            );
            if self.sets[slot_idx].unpacker.is_started() {
                self.any_started = true;
            }
            let new_consumed = self.sets[slot_idx].unpacker.consumed_volume_count();
            if new_consumed > prev_consumed {
                self.total_consumed_volumes += new_consumed - prev_consumed;
            }
            match res {
                Ok(true) => {
                    self.refresh_progress();
                    Ok(true)
                }
                Ok(false) => {
                    let reason = self.sets[slot_idx]
                        .unpacker
                        .abort_reason()
                        .unwrap_or("Direct Unpack set aborted")
                        .to_string();
                    self.poisoned_named_sets.insert(poison_key, reason.clone());
                    self.aborted_sets_count += 1;
                    self.last_abort_reason = Some(reason);
                    self.maybe_remove_empty_unpack_dir();
                    self.refresh_progress();
                    Ok(false)
                }
                Err(e) => {
                    let reason = self.sets[slot_idx]
                        .unpacker
                        .abort_reason()
                        .map(str::to_string)
                        .unwrap_or_else(|| e.to_string());
                    self.poisoned_named_sets.insert(poison_key, reason.clone());
                    self.aborted_sets_count += 1;
                    self.last_abort_reason = Some(reason);
                    self.maybe_remove_empty_unpack_dir();
                    self.refresh_progress();
                    Err(e)
                }
            }
        } else {
            // 3. Route unnamed / obfuscated RAR volume.
            if self.unnamed_poisoned {
                return Ok(false);
            }
            let slot_idx = match self.unnamed_active_set_idx {
                Some(idx)
                    if !self.sets[idx].unpacker.is_aborted()
                        && !self.sets[idx].unpacker.is_complete() =>
                {
                    idx
                }
                _ => {
                    let new_idx = self.allocate_slot(None);
                    self.unnamed_active_set_idx = Some(new_idx);
                    new_idx
                }
            };

            let prev_consumed = self.sets[slot_idx].unpacker.consumed_volume_count();
            let res = self.sets[slot_idx].unpacker.feed_volume(
                volume_path,
                &self.unpack_dir,
                &mut self.unpack_dir_initialized,
                &mut self.crypto,
            );
            if self.sets[slot_idx].unpacker.is_started() {
                self.any_started = true;
            }
            let new_consumed = self.sets[slot_idx].unpacker.consumed_volume_count();
            if new_consumed > prev_consumed {
                self.total_consumed_volumes += new_consumed - prev_consumed;
            }
            match res {
                Ok(true) => {
                    if self.sets[slot_idx].unpacker.is_complete() {
                        self.unnamed_active_set_idx = None;
                    }
                    self.refresh_progress();
                    Ok(true)
                }
                Ok(false) => {
                    let reason = self.sets[slot_idx]
                        .unpacker
                        .abort_reason()
                        .unwrap_or("Direct Unpack unnamed set aborted")
                        .to_string();
                    self.unnamed_poisoned = true;
                    self.unnamed_active_set_idx = None;
                    self.aborted_sets_count += 1;
                    self.last_abort_reason = Some(reason);
                    self.maybe_remove_empty_unpack_dir();
                    self.refresh_progress();
                    Ok(false)
                }
                Err(e) => {
                    let reason = self.sets[slot_idx]
                        .unpacker
                        .abort_reason()
                        .map(str::to_string)
                        .unwrap_or_else(|| e.to_string());
                    self.unnamed_poisoned = true;
                    self.unnamed_active_set_idx = None;
                    self.aborted_sets_count += 1;
                    self.last_abort_reason = Some(reason);
                    self.maybe_remove_empty_unpack_dir();
                    self.refresh_progress();
                    Err(e)
                }
            }
        }
    }

    /// Scope an external file assembly failure (`trigger_filename`) to only the affected RAR set:
    /// - Named RAR volume (`S01E02.part2.rar`, `Subs.rar`, etc.): poisons and cleans up ONLY that
    ///   named RAR set while preserving all other completed or active RAR sets in the job.
    /// - Unnamed / obfuscated filename: poisons unnamed RAR routing and aborts any currently open
    ///   unnamed set while leaving independent named RAR sets untouched.
    pub fn abort_for_file(&mut self, reason: &str, trigger_filename: &str) {
        if self.globally_aborted {
            return;
        }
        let leaf = path_basename(Path::new(trigger_filename)).into_owned();
        if let Some(poison_key) = effective_rar_set_key(&leaf) {
            self.poisoned_named_sets
                .entry(poison_key.clone())
                .or_insert_with(|| reason.to_string());
            let mut aborted_any = false;
            for set in &mut self.sets {
                if set.named_key.as_ref() == Some(&poison_key) && !set.unpacker.is_aborted() {
                    set.unpacker.abort_set(&leaf, reason);
                    aborted_any = true;
                }
            }
            if aborted_any {
                self.aborted_sets_count += 1;
            }
            self.last_abort_reason = Some(reason.to_string());
            self.maybe_remove_empty_unpack_dir();
            self.refresh_progress();
        } else {
            self.unnamed_poisoned = true;
            if let Some(idx) = self.unnamed_active_set_idx.take() {
                if !self.sets[idx].unpacker.is_aborted() {
                    self.sets[idx].unpacker.abort_set(&leaf, reason);
                    self.aborted_sets_count += 1;
                }
            }
            if !self.has_completed_or_active_set() {
                self.last_abort_reason = Some(reason.to_string());
            }
            self.maybe_remove_empty_unpack_dir();
            self.refresh_progress();
        }
    }

    /// Global session abort (tearing down all sets and deleting `self.unpack_dir`).
    pub fn abort(&mut self, reason: &str) {
        self.globally_aborted = true;
        self.last_abort_reason = Some(reason.to_string());
        self.progress.store(0, Ordering::Relaxed);
        self.crypto
            .late_par2_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for set in &mut self.sets {
            if !set.unpacker.is_aborted() {
                set.unpacker.abort_set("<external>", reason);
            } else {
                set.unpacker.clear_active_handles();
            }
        }
        self.aborted_sets_count = self.aborted_sets_count.max(1);
        if self.unpack_dir.exists() {
            let _ = std::fs::remove_dir_all(&self.unpack_dir);
        }
        self.unpack_dir_initialized = false;
    }

    /// Finalize the session while keeping each completed RAR set isolated in its per-set staging
    /// slot (`unpack_dir` for slot 0, `unpack_dir/.du_set_<k>` for `k >= 1`) and attaching
    /// [`DirectUnpackMultiSetMeta`] and [`NestedPar2Cache`] directly to the returned
    /// [`ExtractReport`] for post-processing `FullReuse` / `PartialReuse` evaluation.
    ///
    /// Discards and deletes any incomplete or aborted set slots; returns `Some(ExtractReport)`
    /// whenever at least one RAR set completed cleanly.
    pub fn finish_preserving_set_slots(mut self) -> Option<ExtractReport> {
        self.progress.store(0, Ordering::Relaxed);
        self.crypto
            .late_par2_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if self.globally_aborted || !self.any_started {
            for set in &mut self.sets {
                set.unpacker.clear_active_handles();
            }
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            return None;
        }

        let mut completed_sets: Vec<DirectUnpackCompletedSet> = Vec::new();
        for set in std::mem::take(&mut self.sets) {
            if set.unpacker.is_aborted() {
                continue;
            }
            match set.unpacker.into_completed_set() {
                Some(done) => completed_sets.push(done),
                None => {
                    self.aborted_sets_count += 1;
                }
            }
        }

        if completed_sets.is_empty() {
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            return None;
        }

        self.committed = true;
        let mut summary = build_summary_report(&completed_sets);
        let had_partial_set_abort = self.aborted_sets_count > 0
            || !self.poisoned_named_sets.is_empty()
            || self.unnamed_poisoned;
        summary.direct_unpack_multiset = Some(DirectUnpackMultiSetMeta {
            unpack_dir: self.unpack_dir.clone(),
            completed_sets,
            aborted_sets_count: self.aborted_sets_count,
            had_partial_set_abort,
        });
        summary.nested_par2_cache = Some(Arc::clone(&self.crypto.nested_par2_cache));
        Some(summary)
    }

    /// Standalone completion entry point: succeeds only when every started RAR set in the session
    /// completed without aborts, merging all `.du_set_<k>` slots directly into `self.unpack_dir`
    /// with deterministic RAR collision naming.
    pub fn finish(mut self) -> Option<ExtractReport> {
        self.progress.store(0, Ordering::Relaxed);
        self.crypto
            .late_par2_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let has_incomplete_or_aborted = !self.any_started
            || self.globally_aborted
            || self.aborted_sets_count > 0
            || !self.poisoned_named_sets.is_empty()
            || self.unnamed_poisoned
            || self.sets.iter().any(|s| !s.unpacker.is_complete());
        if has_incomplete_or_aborted {
            for set in &mut self.sets {
                if set.unpacker.is_started()
                    && !set.unpacker.is_aborted()
                    && !set.unpacker.is_complete()
                {
                    set.unpacker.discard_incomplete_at_finish();
                } else {
                    set.unpacker.clear_active_handles();
                }
            }
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            return None;
        }

        let mut merged_files: Vec<PathBuf> = Vec::new();
        let mut merged_sources: Vec<PathBuf> = Vec::new();
        let mut total_collisions = 0usize;
        let mut first_format = ArchiveFormat::Rar4;
        let mut used_password_source: Option<String> = None;
        let mut any_encrypted = false;

        for (idx, set) in std::mem::take(&mut self.sets).into_iter().enumerate() {
            let Some(done) = set.unpacker.into_completed_set() else {
                if self.unpack_dir.exists() {
                    let _ = std::fs::remove_dir_all(&self.unpack_dir);
                }
                return None;
            };
            if idx == 0 {
                first_format = done.format;
            }
            if used_password_source.is_none() {
                used_password_source = done.used_password_source.clone();
            }
            any_encrypted |= done.encrypted;
            for src in done.source_volumes {
                if !merged_sources.contains(&src) {
                    merged_sources.push(src);
                }
            }
            if done.slot_dir == self.unpack_dir {
                total_collisions += done.collision_renames;
                merged_files.extend(done.extracted_files);
            } else {
                let mut slot_rep = ExtractReport {
                    format: done.format,
                    extracted_files: done.extracted_files,
                    corrupt_files: Vec::new(),
                    collision_renames: done.collision_renames,
                    source_volumes: Vec::new(),
                    used_password_source: None,
                    encrypted: done.encrypted,
                    direct_unpack_multiset: None,
                    nested_par2_cache: Some(Arc::clone(&self.crypto.nested_par2_cache)),
                };
                if slot_rep
                    .relocate_from_slot_dir_with_desired(
                        &done.slot_dir,
                        &self.unpack_dir,
                        &done.desired_targets,
                    )
                    .is_err()
                {
                    let _ = std::fs::remove_dir_all(&self.unpack_dir);
                    return None;
                }
                if done.slot_dir.exists() {
                    let _ = std::fs::remove_dir_all(&done.slot_dir);
                }
                total_collisions += slot_rep.collision_renames;
                merged_files.extend(slot_rep.extracted_files);
            }
        }

        self.committed = true;
        Some(ExtractReport {
            format: first_format,
            extracted_files: merged_files,
            corrupt_files: Vec::new(),
            collision_renames: total_collisions,
            source_volumes: merged_sources,
            used_password_source,
            encrypted: any_encrypted,
            direct_unpack_multiset: None,
            nested_par2_cache: Some(Arc::clone(&self.crypto.nested_par2_cache)),
        })
    }
}

fn build_summary_report(completed_sets: &[DirectUnpackCompletedSet]) -> ExtractReport {
    let first_format = completed_sets
        .first()
        .map(|s| s.format)
        .unwrap_or(ArchiveFormat::Rar4);
    let mut extracted_files = Vec::new();
    let mut source_volumes = Vec::new();
    let mut collision_renames = 0usize;
    let mut used_password_source = None;
    let mut encrypted = false;
    for set in completed_sets {
        extracted_files.extend(set.extracted_files.iter().cloned());
        for src in &set.source_volumes {
            if !source_volumes.contains(src) {
                source_volumes.push(src.clone());
            }
        }
        collision_renames += set.collision_renames;
        if used_password_source.is_none() {
            used_password_source = set.used_password_source.clone();
        }
        encrypted |= set.encrypted;
    }
    ExtractReport {
        format: first_format,
        extracted_files,
        corrupt_files: Vec::new(),
        collision_renames,
        source_volumes,
        used_password_source,
        encrypted,
        direct_unpack_multiset: None,
        nested_par2_cache: None,
    }
}

impl Drop for DirectUnpacker {
    fn drop(&mut self) {
        self.progress.store(0, Ordering::Relaxed);
        self.crypto
            .late_par2_buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if !self.committed && (self.any_started || self.unpack_dir_initialized) {
            for set in &mut self.sets {
                set.unpacker.clear_active_handles();
            }
            let _ = std::fs::remove_dir_all(&self.unpack_dir);
        }
    }
}
