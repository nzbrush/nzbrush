mod checksums;
mod feed;
mod file_io;

pub use checksums::{
    compute_par2_range_crc_fragments, compute_slice_crc32, verify_par2_range,
    verify_par2_range_fast, Par2FileSpec, Par2SliceCrcFragment,
};
pub(super) use checksums::{
    compute_slice_checksum, crc_bitmap_contains, crc_bitmap_set, is_all_zero_md5,
    max_md5_group_width, sequential_slice_group_len, verify_slice_group, zero_16k_md5, Crc32Bitmap,
    RepairMd5, RollingCrc32, ZERO_PAD,
};
#[cfg(unix)]
pub(super) use file_io::advise_dontneed_file;
pub use file_io::safe_par2_target_path;
pub(super) use file_io::{
    advise_sequential_file, atomic_rename_file, extract_file_mtime, hash_open_file_prefix_md5,
    par2_temp_path_for_target, preallocate_file, read_file_prefix_16k_md5,
    read_open_file_prefix_16k_md5, verify_path_md5_streaming_inner, verify_slice_group_at,
    PositionedReader, TempFileGuard,
};

use super::packets::Par2Set;
use checksums::hash_16k_collides;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

/// Persisted partial CRC32 runs for a single PAR2 slice: `(slice_idx, [(rel_start, rel_len, crc32)])`.
pub type SlicePartialCrcRuns = (usize, Vec<(usize, usize, u32)>);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamingPar2Snapshot {
    /// Whether verified slice decisions in this snapshot used full MD5 + CRC32 verification.
    pub full_md5_verified: bool,
    /// Per-file verified slice outcomes: `(slice_idx, is_valid)`.
    pub verified: HashMap<String, Vec<(usize, bool)>>,
    /// Per-file in-progress partial slice CRC32 runs.
    pub partial_runs: HashMap<String, Vec<SlicePartialCrcRuns>>,
    /// Per-file slices marked uncombinable (must fall back to disk verification).
    pub uncombinable: HashMap<String, Vec<usize>>,
    /// Bound obfuscated job filenames mapped to hex PAR2 `file_id`.
    #[serde(default)]
    pub aliases: HashMap<String, String>,
    /// PAR2 `file_id` (hex) that each `verified` entry was validated against, preserving
    /// `reread=0B` across snapshot-only restarts while preventing cross-set cache bleed.
    #[serde(default)]
    pub verified_file_ids: HashMap<String, String>,
}

impl StreamingPar2Snapshot {
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
            && self.partial_runs.is_empty()
            && self.uncombinable.is_empty()
            && self.aliases.is_empty()
    }
}

#[derive(Debug)]
enum PartialSliceCrc {
    /// Sorted, strictly disjoint, non-adjacent `(rel_start, rel_len, crc32)` runs.
    Runs(Vec<(usize, usize, u32)>),
    /// Overlapping or conflicting fragments arrived; leave slice unverified for safe disk fallback.
    Uncombinable,
}

#[derive(Debug, Clone)]
struct RegisteredPar2File {
    canonical_name: String,
    hash_16k: [u8; 16],
    spec: Arc<Par2FileSpec>,
}

/// Lightweight on-disk metadata fingerprint used to detect post-download file tampering
/// at `stat()` cost (zero disk reads) before trusting cached streaming verification verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiskFileSignature {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: u32,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl DiskFileSignature {
    fn from_path(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let (mtime_sec, mtime_nsec) = extract_file_mtime(&meta)?;
        #[cfg(unix)]
        let (ctime_sec, ctime_nsec, dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (
                meta.ctime(),
                u32::try_from(meta.ctime_nsec()).unwrap_or(0),
                meta.dev(),
                meta.ino(),
            )
        };
        Some(Self {
            len: meta.len(),
            mtime_sec,
            mtime_nsec,
            #[cfg(unix)]
            ctime_sec,
            #[cfg(unix)]
            ctime_nsec,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        })
    }
}

/// Streaming PAR2 verifier used during download to avoid post-download whole-file re-reads.
#[derive(Debug, Default)]
pub struct StreamingPar2Verifier {
    /// All registered PAR2 recovery-target descriptors keyed by unique 16-byte PAR2 `file_id`.
    specs_by_id: HashMap<[u8; 16], RegisteredPar2File>,
    /// Monotonic counter incremented whenever a new `file_id` descriptor is registered.
    registration_gen: u64,
    /// Unambiguous exact canonical `desc.filename -> spec` map.
    file_specs: HashMap<String, Arc<Par2FileSpec>>,
    /// Canonical filenames declared by >= 2 distinct `file_id`s across sets (must not match by name alone).
    ambiguous_names: HashSet<String>,
    /// Unambiguously bound obfuscated/renamed job filenames (`job_filename -> (file_id, spec)`).
    alias_specs: HashMap<String, ([u8; 16], Arc<Par2FileSpec>)>,
    /// Non-deleted filenames declared in the current job (prevents non-canonical alias binding
    /// from stealing a PAR2 `file_id` whose exact canonical filename is already in the job).
    job_filenames: HashSet<String>,
    /// Aliases restored from snapshot awaiting `register_set` (`job_filename -> file_id`).
    pending_aliases: HashMap<String, [u8; 16]>,
    /// `file_id` bindings restored from `StreamingPar2Snapshot::verified_file_ids` for
    /// snapshot-only verifiers that skip `register_set` (e.g. `pending_postproc` restart).
    restored_verified_fids: HashMap<String, [u8; 16]>,
    /// Verified slices per filename: slice_index -> valid (bool)
    verified: HashMap<String, BTreeMap<usize, bool>>,
    /// Per-file partial slice CRC32 accumulators for multi-article / unaligned slices.
    partial_crcs: HashMap<String, HashMap<usize, PartialSliceCrc>>,
    /// Recorded on-disk file signatures (`len`, `mtime`, Unix `dev`/`ino`) captured at download
    /// completion to guard against post-download tampering without re-reading file bytes.
    /// Intentionally not persisted into `StreamingPar2Snapshot` (snapshots validate disk signatures
    /// via checkpoint records on restore).
    file_disk_sigs: HashMap<String, DiskFileSignature>,
    /// True once at least one slice verdict was recorded via full MD5 + CRC32 verification.
    saw_full_md5_verdicts: bool,
    /// True once any slice verdict or partial CRC run was recorded via CRC32-only verification.
    saw_crc_only_verdicts: bool,
    /// Count of slices verified directly from in-memory download stream (0 disk rereads).
    pub streaming_verified_slices: usize,
}

impl StreamingPar2Verifier {
    /// Returns `true` when cached `Verified(true)` slice verdicts were computed exclusively
    /// with `full_md5_verify == true` (never mixed with CRC32-only verdicts or partial CRC runs).
    pub fn verified_with_full_md5(&self) -> bool {
        self.saw_full_md5_verdicts && !self.saw_crc_only_verdicts
    }

    /// Returns `true` if any streaming-verified PAR2 slice recorded a mismatch (`false`),
    /// indicating PAR2 repair may be required.
    pub fn has_failed_slices(&self) -> bool {
        self.verified
            .values()
            .any(|slices| slices.values().any(|&ok| !ok))
    }

    /// Verify in memory whether `fragments` completely cover and verify every PAR2 slice
    /// spanning `[0, spec.length)`.
    pub(crate) fn verify_all_slices_from_fragments(
        spec: &Par2FileSpec,
        fragments: &[Par2SliceCrcFragment],
    ) -> bool {
        if spec.length == 0 {
            return true;
        }
        if spec.slice_size == 0 {
            return false;
        }
        let num_slices = spec.length.div_ceil(spec.slice_size) as usize;
        if spec.checksums.len() < num_slices {
            return false;
        }
        let mut sv = Self::default();
        sv.file_specs
            .insert("__reconcile__".to_string(), Arc::new(spec.clone()));
        sv.record_slice_crc_fragments("__reconcile__", fragments);
        let Some(status) = sv.verified.get("__reconcile__") else {
            return false;
        };
        (0..num_slices).all(|sidx| status.get(&sidx) == Some(&true))
    }

    #[cfg(test)]
    pub(super) fn has_no_partial_crcs(&self) -> bool {
        self.partial_crcs.is_empty()
    }

    /// Register non-deleted filenames declared in the current job so non-canonical prefix-alias
    /// binding cannot steal a PAR2 `file_id` whose exact canonical filename is already present
    /// in the job. Revokes any existing conflicting alias and clears its streaming state.
    pub fn register_job_filenames<I, S>(&mut self, names: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.job_filenames.extend(names.into_iter().map(Into::into));
        self.revoke_aliases_for_reserved_canonicals();
    }

    /// Returns `true` if `fid`'s canonical filename is present in `self.job_filenames` (and is
    /// distinct from `filename` and not already explicitly bound to a different `file_id`).
    fn is_canonical_reserved_for_other(&self, fid: [u8; 16], filename: &str) -> bool {
        let Some(reg) = self.specs_by_id.get(&fid) else {
            return false;
        };
        let canon = &reg.canonical_name;
        if canon == filename || !self.job_filenames.contains(canon) {
            return false;
        }
        let canon_bound_to_other_fid = self
            .alias_specs
            .get(canon)
            .is_some_and(|(bound_fid, _)| *bound_fid != fid);
        !canon_bound_to_other_fid
    }

    fn revoke_aliases_for_reserved_canonicals(&mut self) {
        if self.job_filenames.is_empty() || self.alias_specs.is_empty() {
            return;
        }
        let revoked: Vec<String> = self
            .alias_specs
            .iter()
            .filter(|(alias, (bound_fid, _))| {
                self.is_canonical_reserved_for_other(*bound_fid, alias)
            })
            .map(|(alias, _)| alias.clone())
            .collect();
        if !revoked.is_empty() {
            for alias in revoked {
                self.alias_specs.remove(&alias);
                self.clear_file_state(&alias);
            }
            self.registration_gen = self.registration_gen.wrapping_add(1);
        }
    }

    fn register_single_file_desc(
        &mut self,
        set: &Par2Set,
        fid: [u8; 16],
        newly_inserted: &mut Vec<([u8; 16], String, u64, [u8; 16])>,
    ) -> bool {
        let Some(desc) = set.files.get(&fid) else {
            return false;
        };
        let csums = match set.checksums.get(&fid) {
            Some(c) => c.clone(),
            None if desc.length == 0 => Vec::new(),
            None => return false,
        };
        let spec = if let Some(existing) = self.specs_by_id.get(&fid) {
            Arc::clone(&existing.spec)
        } else {
            let s = Arc::new(Par2FileSpec {
                set_id: set.set_id,
                file_id: fid,
                length: desc.length,
                slice_size: set.slice_size,
                checksums: csums,
            });
            self.specs_by_id.insert(
                fid,
                RegisteredPar2File {
                    canonical_name: desc.filename.clone(),
                    hash_16k: desc.hash_16k,
                    spec: Arc::clone(&s),
                },
            );
            self.registration_gen = self.registration_gen.wrapping_add(1);
            newly_inserted.push((fid, desc.filename.clone(), desc.length, desc.hash_16k));
            s
        };

        if !self.ambiguous_names.contains(&desc.filename) {
            match self.file_specs.get(&desc.filename) {
                Some(prev) if prev.file_id != fid => {
                    self.file_specs.remove(&desc.filename);
                    self.ambiguous_names.insert(desc.filename.clone());
                    if !self.alias_specs.contains_key(&desc.filename) {
                        self.clear_file_state(&desc.filename);
                    }
                }
                Some(_) => {}
                None => {
                    self.file_specs
                        .insert(desc.filename.clone(), Arc::clone(&spec));
                }
            }
        }
        true
    }

    fn revoke_colliding_aliases(&mut self, newly_inserted: &[([u8; 16], String, u64, [u8; 16])]) {
        if newly_inserted.is_empty() || self.alias_specs.is_empty() {
            return;
        }
        let mut revoked_aliases: Vec<String> = Vec::new();
        for (alias, (bound_fid, _)) in &self.alias_specs {
            let Some(bound_reg) = self.specs_by_id.get(bound_fid) else {
                continue;
            };
            let collides =
                newly_inserted
                    .iter()
                    .any(|(new_fid, new_canonical, new_len, new_hash)| {
                        *new_fid != *bound_fid
                            && (alias != &bound_reg.canonical_name
                                || new_canonical == &bound_reg.canonical_name)
                            && hash_16k_collides(
                                bound_reg.spec.length,
                                bound_reg.hash_16k,
                                *new_len,
                                *new_hash,
                            )
                    });
            if collides {
                revoked_aliases.push(alias.clone());
            }
        }
        for alias in revoked_aliases {
            self.alias_specs.remove(&alias);
            self.clear_file_state(&alias);
        }
    }

    fn promote_pending_aliases(&mut self, set_fids: &[[u8; 16]]) {
        for &fid in set_fids {
            let matched_pending: Vec<String> = self
                .pending_aliases
                .iter()
                .filter(|&(_, want_fid)| *want_fid == fid)
                .map(|(alias, _)| alias.clone())
                .collect();
            if matched_pending.is_empty() {
                continue;
            }
            for alias in &matched_pending {
                self.pending_aliases.remove(alias);
            }
            if matched_pending.len() > 1 {
                for alias in &matched_pending {
                    self.clear_file_state(alias);
                }
                continue;
            }
            let alias = matched_pending.into_iter().next().unwrap();
            let Some(reg) = self.specs_by_id.get(&fid) else {
                continue;
            };
            let canonical = reg.canonical_name.clone();
            let length = reg.spec.length;
            let hash_16k = reg.hash_16k;
            let spec = Arc::clone(&reg.spec);
            if self.can_accept_restored_alias(&alias, fid, &canonical, length, hash_16k) {
                self.alias_specs.insert(alias, (fid, spec));
            } else {
                self.clear_file_state(&alias);
            }
        }
    }

    pub fn register_set(&mut self, set: &Par2Set) {
        if set.slice_size == 0 {
            return;
        }
        let mut newly_inserted: Vec<([u8; 16], String, u64, [u8; 16])> = Vec::new();
        let mut set_fids: Vec<[u8; 16]> = Vec::new();

        for &fid in &set.recovery_file_ids {
            if self.register_single_file_desc(set, fid, &mut newly_inserted) {
                set_fids.push(fid);
            }
        }

        // Late-arriving ambiguity guard: if a newly registered `file_id` collides on `hash_16k`
        // (in the same length regime) with an existing `alias_specs` binding to a different
        // `file_id`, revoke that alias and clear its streaming state when the alias was bound
        // purely by prefix (`alias != bound_reg.canonical_name`) or when the new descriptor also
        // shares the same canonical name. Exact canonical-name bindings (`file_specs`) and their
        // verified progress are never disturbed here.
        self.revoke_colliding_aliases(&newly_inserted);
        self.revoke_aliases_for_reserved_canonicals();

        // Promote any snapshot-restored `pending_aliases` whose `file_id` is now registered,
        // applying the same zero-prefix, ambiguity, and single-owner invariants.
        self.promote_pending_aliases(&set_fids);
    }

    pub fn has_file(&self, filename: &str) -> bool {
        self.file_spec(filename).is_some()
    }

    pub fn has_registered_specs(&self) -> bool {
        !self.specs_by_id.is_empty()
    }

    pub fn registration_generation(&self) -> u64 {
        self.registration_gen
    }

    pub fn has_file_progress(&self, filename: &str) -> bool {
        self.verified.get(filename).is_some_and(|m| !m.is_empty())
            || self
                .partial_crcs
                .get(filename)
                .is_some_and(|m| !m.is_empty())
    }

    /// Returns `true` if `fid` is already bound via alias to a different filename or already has
    /// streaming verification progress recorded under its canonical filename (when distinct from
    /// `filename`). Prevents binding two distinct filenames to the same PAR2 `file_id`.
    fn is_fid_already_claimed_by_other(&self, fid: [u8; 16], filename: &str) -> bool {
        if self
            .alias_specs
            .iter()
            .any(|(other_name, (bound_fid, _))| *bound_fid == fid && other_name != filename)
        {
            return true;
        }
        if self
            .pending_aliases
            .iter()
            .any(|(other_name, pending_fid)| *pending_fid == fid && other_name != filename)
        {
            return true;
        }
        if self.is_canonical_reserved_for_other(fid, filename) {
            return true;
        }
        if let Some(reg) = self.specs_by_id.get(&fid) {
            let canon = &reg.canonical_name;
            if canon != filename && self.has_file_progress(canon) {
                // If `canon` became ambiguous across multiple PAR2 sets and was explicitly
                // aliased to a *different* `file_id`, its streaming progress belongs to that
                // other `file_id`, not `fid`.
                let canon_bound_to_other_fid = self
                    .alias_specs
                    .get(canon)
                    .is_some_and(|(bound_fid, _)| *bound_fid != fid);
                if !canon_bound_to_other_fid {
                    return true;
                }
            }
        }
        false
    }

    fn can_accept_restored_alias(
        &self,
        alias: &str,
        fid: [u8; 16],
        canonical_name: &str,
        length: u64,
        hash_16k: [u8; 16],
    ) -> bool {
        if is_all_zero_md5(length, hash_16k) {
            return false;
        }
        if self.is_fid_already_claimed_by_other(fid, alias) {
            return false;
        }
        let collides_with_other = self.specs_by_id.iter().any(|(other_fid, other_reg)| {
            *other_fid != fid
                && (alias != canonical_name || other_reg.canonical_name == canonical_name)
                && hash_16k_collides(length, hash_16k, other_reg.spec.length, other_reg.hash_16k)
        });
        !collides_with_other
    }

    /// Return a cheap `Arc` handle to the immutable slice spec for lock-free worker-thread verification,
    /// returning `None` if `filename` is unknown or ambiguous across registered PAR2 sets.
    ///
    /// Note: Non-exact / subdirectory basenames are intentionally NOT matched by name alone here;
    /// non-exact filenames must confirm identity via `hash_16k` ([`Self::try_bind_by_prefix`] /
    /// [`Self::try_bind_by_digest_16k`]) before applying authoritative truncation or eviction.
    pub fn file_spec(&self, filename: &str) -> Option<Arc<Par2FileSpec>> {
        if let Some((_, spec)) = self.alias_specs.get(filename) {
            return Some(Arc::clone(spec));
        }
        if !self.ambiguous_names.contains(filename) {
            if let Some(spec) = self.file_specs.get(filename) {
                return Some(Arc::clone(spec));
            }
        }
        None
    }

    /// Compute the 16-byte MD5 of the first 16,384 bytes when `prefix.len() >= 16384`.
    pub fn compute_prefix_16k_md5(prefix: &[u8]) -> Option<[u8; 16]> {
        (prefix.len() >= 16384).then(|| Md5::digest(&prefix[..16384]).into())
    }

    /// Attempt to bind `filename` using a precomputed 16 KiB prefix MD5 (`0` I/O, `0` hashing).
    ///
    /// Refuses to bind when:
    /// - `digest_16k` equals the zero-entropy all-zero 16 KiB MD5 (`ISO 9660` / `UDF` / sparse
    ///   disk images and files missing segment 0 all share it; post-processing Phase 2 matches
    ///   those safely by non-zero slices and full MD5),
    /// - 0 or `>= 2` distinct registered `file_id`s with `length >= 16384` match `digest_16k`, or
    /// - the matched `file_id` is already bound in `alias_specs` / `pending_aliases` to another
    ///   filename, has its exact canonical filename registered in `job_filenames`, or already has
    ///   streaming progress under its canonical filename.
    pub fn try_bind_by_digest_16k(
        &mut self,
        filename: &str,
        digest_16k: [u8; 16],
    ) -> Option<Arc<Par2FileSpec>> {
        self.try_bind_by_digest_16k_with_size_hint(filename, digest_16k, None, None)
    }

    fn find_unique_spec_by_hash_16k(
        &self,
        digest: [u8; 16],
        len_matches: impl Fn(u64) -> bool,
    ) -> Option<([u8; 16], Arc<Par2FileSpec>)> {
        let mut found: Option<([u8; 16], Arc<Par2FileSpec>)> = None;
        for (fid, reg) in &self.specs_by_id {
            if len_matches(reg.spec.length) && reg.hash_16k == digest {
                if found.is_some() {
                    // Ambiguous: >= 2 distinct `file_id`s share this `hash_16k`.
                    return None;
                }
                found = Some((*fid, Arc::clone(&reg.spec)));
            }
        }
        found
    }

    fn size_hints_allow_binding(
        spec_len: u64,
        consistent_declared_size: Option<u64>,
        non_conflicting_max_end: Option<u64>,
    ) -> bool {
        !consistent_declared_size.is_some_and(|sz| sz != spec_len)
            && !non_conflicting_max_end.is_some_and(|end| end > spec_len)
    }

    fn commit_alias_binding(
        &mut self,
        filename: &str,
        fid: [u8; 16],
        spec: Arc<Par2FileSpec>,
    ) -> Option<Arc<Par2FileSpec>> {
        if self.is_fid_already_claimed_by_other(fid, filename) {
            return None;
        }
        self.alias_specs
            .insert(filename.to_string(), (fid, Arc::clone(&spec)));
        Some(spec)
    }

    /// Size-aware variant of [`Self::try_bind_by_digest_16k`].
    ///
    /// In addition to the zero-prefix, uniqueness, canonical-filename reservation, and single-owner
    /// guards, refuses to bind a non-canonical alias when:
    /// - `consistent_declared_size` is `Some(sz)` and `sz != spec.length`, or
    /// - `non_conflicting_max_end` is `Some(end)` and `end > spec.length`.
    ///
    /// Exact canonical filenames (and already-bound aliases) still resolve via [`Self::file_spec`]
    /// without being blocked by size hints.
    pub fn try_bind_by_digest_16k_with_size_hint(
        &mut self,
        filename: &str,
        digest_16k: [u8; 16],
        consistent_declared_size: Option<u64>,
        non_conflicting_max_end: Option<u64>,
    ) -> Option<Arc<Par2FileSpec>> {
        if let Some(existing) = self.file_spec(filename) {
            return Some(existing);
        }
        if self.specs_by_id.is_empty() || digest_16k == zero_16k_md5() {
            return None;
        }
        let (fid, spec) = self.find_unique_spec_by_hash_16k(digest_16k, |len| len >= 16384)?;
        if !Self::size_hints_allow_binding(
            spec.length,
            consistent_declared_size,
            non_conflicting_max_end,
        ) {
            return None;
        }
        self.commit_alias_binding(filename, fid, spec)
    }

    /// Attempt to confirm and bind an obfuscated or ambiguous `filename` using the verified
    /// leading bytes starting at offset `0`.
    ///
    /// - For files of length `>= 16384`, requires `prefix.len() >= 16384` and matches `MD5(prefix[..16384])`
    ///   against `Par2FileDesc.hash_16k` (delegating to [`Self::try_bind_by_digest_16k`], which rejects
    ///   all-zero 16 KiB prefixes and duplicate `file_id` bindings).
    /// - For short files (`< 16384`), matches only when `exact_len_if_short` is provided and equals
    ///   both `prefix.len()` and `desc.length`, `prefix` is non-empty and not all-zero, and the
    ///   matched `file_id` is not already claimed by another filename.
    /// - If 0 or `>= 2` distinct `file_id`s match, leaves identity undetermined (`None`) so another
    ///   volume's boundary is never applied by mistake.
    pub fn try_bind_by_prefix(
        &mut self,
        filename: &str,
        prefix: &[u8],
        exact_len_if_short: Option<u64>,
    ) -> Option<Arc<Par2FileSpec>> {
        self.try_bind_by_prefix_with_size_hint(filename, prefix, exact_len_if_short, None, None)
    }

    /// Size-aware variant of [`Self::try_bind_by_prefix`].
    pub fn try_bind_by_prefix_with_size_hint(
        &mut self,
        filename: &str,
        prefix: &[u8],
        exact_len_if_short: Option<u64>,
        consistent_declared_size: Option<u64>,
        non_conflicting_max_end: Option<u64>,
    ) -> Option<Arc<Par2FileSpec>> {
        if let Some(existing) = self.file_spec(filename) {
            return Some(existing);
        }
        if self.specs_by_id.is_empty() {
            return None;
        }

        if prefix.len() >= 16384 {
            let digest: [u8; 16] = Md5::digest(&prefix[..16384]).into();
            return self.try_bind_by_digest_16k_with_size_hint(
                filename,
                digest,
                consistent_declared_size,
                non_conflicting_max_end,
            );
        }
        let exact_len = exact_len_if_short?;
        if exact_len >= 16384 || prefix.len() as u64 != exact_len {
            return None;
        }
        if consistent_declared_size.is_some_and(|sz| sz != exact_len) {
            return None;
        }
        if non_conflicting_max_end.is_some_and(|end| end > exact_len) {
            return None;
        }
        if prefix.iter().all(|&b| b == 0) {
            return None;
        }
        let digest: [u8; 16] = Md5::digest(prefix).into();
        let mut found: Option<([u8; 16], Arc<Par2FileSpec>)> = None;
        for (fid, reg) in &self.specs_by_id {
            if reg.spec.length == exact_len && reg.hash_16k == digest {
                if found.is_some() {
                    return None;
                }
                found = Some((*fid, Arc::clone(&reg.spec)));
            }
        }
        let (fid, spec) = found?;
        if self.is_fid_already_claimed_by_other(fid, filename) {
            return None;
        }
        self.alias_specs
            .insert(filename.to_string(), (fid, Arc::clone(&spec)));
        Some(spec)
    }
}
