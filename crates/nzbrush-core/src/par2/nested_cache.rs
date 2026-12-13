use super::naming::is_par2_filename;
use super::packets::{
    apply_par2_metadata_packet, load_par2_metadata_fast, Par2Set, Par2SliceChecksum, PAR2_MAGIC,
    TYPE_RECV_SLIC,
};
use super::streaming::{
    is_all_zero_md5, safe_par2_target_path, zero_16k_md5, Par2FileSpec, StreamingPar2Verifier,
    ZERO_PAD,
};
use super::verify::Par2VerifyReport;
use crate::checksum::crc32_pad_zeros;
use md5::{Digest, Md5};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Normalize `.` components lexically without resolving symlinks so pre-extraction target paths
/// match post-extraction paths deterministically.
pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn extract_mtime(meta: &std::fs::Metadata) -> Option<(i64, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.mtime(), u32::try_from(meta.mtime_nsec()).unwrap_or(0)))
    }
    #[cfg(not(unix))]
    {
        let t = meta.modified().ok()?;
        Some(match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                if d.subsec_nanos() == 0 {
                    (-(d.as_secs() as i64), 0)
                } else {
                    (-(d.as_secs() as i64) - 1, 1_000_000_000 - d.subsec_nanos())
                }
            }
        })
    }
}

/// Strict on-disk file identity signature combining filesystem metadata (`file_len`, `mtime`,
/// and Unix `(dev, ino)`) with the cryptographic `MD5` of the file's first `min(16384, file_len)`
/// bytes (`prefix_16k_md5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedDiskFileGuard {
    pub file_len: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    pub prefix_16k_md5: [u8; 16],
}

impl VerifiedDiskFileGuard {
    /// Construct a guard from already-captured regular-file `Metadata` and an in-RAM computed
    /// `prefix_16k_md5` (`0` disk reads).
    pub fn from_metadata_and_prefix(
        meta: &std::fs::Metadata,
        prefix_16k_md5: [u8; 16],
    ) -> Option<Self> {
        if !meta.is_file() {
            return None;
        }
        let (mtime_sec, mtime_nsec) = extract_mtime(meta)?;
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        Some(Self {
            file_len: meta.len(),
            mtime_sec,
            mtime_nsec,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
            prefix_16k_md5,
        })
    }

    /// Open `path`, inspect metadata on the open file descriptor, and hash its first
    /// `min(16384, file_len)` bytes from disk.
    pub fn capture_from_disk(path: &Path) -> Option<Self> {
        let mut file = File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let file_len = meta.len();
        let want = file_len.min(16_384) as usize;
        let mut buf = [0u8; 16_384];
        if want > 0 {
            file.read_exact(&mut buf[..want]).ok()?;
        }
        let prefix_16k_md5: [u8; 16] = Md5::digest(&buf[..want]).into();
        Self::from_metadata_and_prefix(&meta, prefix_16k_md5)
    }

    /// Validate that `path` still refers to the exact unmodified regular file on disk, checking
    /// `file_len`, `(mtime_sec, mtime_nsec)`, Unix `(dev, ino)`, and reading the first
    /// `min(16384, file_len)` bytes from disk to verify `prefix_16k_md5`.
    pub fn validate_on_disk(&self, path: &Path) -> bool {
        let Ok(mut file) = File::open(path) else {
            return false;
        };
        let Ok(meta) = file.metadata() else {
            return false;
        };
        if !meta.is_file() || meta.len() != self.file_len {
            return false;
        }
        let Some((mtime_sec, mtime_nsec)) = extract_mtime(&meta) else {
            return false;
        };
        if mtime_sec != self.mtime_sec || mtime_nsec != self.mtime_nsec {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() != self.dev || meta.ino() != self.ino {
                return false;
            }
        }
        let want = self.file_len.min(16_384) as usize;
        let mut buf = [0u8; 16_384];
        if want > 0 && file.read_exact(&mut buf[..want]).is_err() {
            return false;
        }
        let actual_md5: [u8; 16] = Md5::digest(&buf[..want]).into();
        actual_md5 == self.prefix_16k_md5
    }
}

/// Lock-free O(1)-memory incremental PAR2 slice `(CRC32, MD5)` verifier fed sequentially while an
/// extracted archive member is streamed to disk.
#[derive(Debug)]
pub(crate) struct SequentialPar2SliceVerifier {
    dir: PathBuf,
    set_id: [u8; 16],
    is_canonical: bool,
    canonical_desc_name: String,
    spec: Arc<Par2FileSpec>,
    crc_hasher: crc32fast::Hasher,
    md5_hasher: Md5,
    slice_idx: usize,
    slice_offset: usize,
    total_fed: u64,
    verdicts: Vec<(usize, bool)>,
}

#[derive(Debug, Clone)]
pub(crate) struct CompletedStreamMatch {
    pub(crate) dir: PathBuf,
    pub(crate) set_id: [u8; 16],
    pub(crate) is_canonical: bool,
    pub(crate) canonical_desc_name: String,
    pub(crate) spec: Arc<Par2FileSpec>,
    pub(crate) verdicts: Vec<(usize, bool)>,
}

impl SequentialPar2SliceVerifier {
    fn new(
        dir: PathBuf,
        set_id: [u8; 16],
        is_canonical: bool,
        canonical_desc_name: String,
        spec: Arc<Par2FileSpec>,
    ) -> Self {
        let est_slices = if spec.slice_size > 0 {
            spec.length.div_ceil(spec.slice_size) as usize
        } else {
            0
        };
        Self {
            dir,
            set_id,
            is_canonical,
            canonical_desc_name,
            spec,
            crc_hasher: crc32fast::Hasher::new(),
            md5_hasher: Md5::new(),
            slice_idx: 0,
            slice_offset: 0,
            total_fed: 0,
            verdicts: Vec::with_capacity(est_slices.min(65_536)),
        }
    }

    pub(crate) fn feed(&mut self, mut chunk: &[u8]) {
        let slice_size_u64 = self.spec.slice_size;
        if slice_size_u64 == 0 {
            return;
        }
        let slice_size = slice_size_u64 as usize;
        while !chunk.is_empty() && self.total_fed < self.spec.length {
            let s_start = (self.slice_idx as u64).saturating_mul(slice_size_u64);
            if s_start >= self.spec.length {
                break;
            }
            let want_len = ((self.spec.length - s_start).min(slice_size_u64)) as usize;
            let need = want_len - self.slice_offset;
            let take = chunk.len().min(need);
            self.crc_hasher.update(&chunk[..take]);
            self.md5_hasher.update(&chunk[..take]);
            self.slice_offset += take;
            self.total_fed += take as u64;
            chunk = &chunk[take..];

            if self.slice_offset == want_len {
                let raw_crc = std::mem::take(&mut self.crc_hasher).finalize();
                let crc32 = if want_len < slice_size {
                    crc32_pad_zeros(raw_crc, (slice_size - want_len) as u64)
                } else {
                    raw_crc
                };
                let mut md5_h = std::mem::take(&mut self.md5_hasher);
                if want_len < slice_size {
                    let mut rem = slice_size - want_len;
                    while rem > 0 {
                        let n = rem.min(ZERO_PAD.len());
                        md5_h.update(&ZERO_PAD[..n]);
                        rem -= n;
                    }
                }
                let actual = Par2SliceChecksum {
                    md5: md5_h.finalize().into(),
                    crc32,
                };
                let ok = self
                    .spec
                    .checksums
                    .get(self.slice_idx)
                    .is_some_and(|expected| *expected == actual);
                self.verdicts.push((self.slice_idx, ok));
                self.slice_idx += 1;
                self.slice_offset = 0;
            }
        }
    }

    pub(crate) fn into_completed(self) -> CompletedStreamMatch {
        CompletedStreamMatch {
            dir: self.dir,
            set_id: self.set_id,
            is_canonical: self.is_canonical,
            canonical_desc_name: self.canonical_desc_name,
            spec: self.spec,
            verdicts: self.verdicts,
        }
    }
}

#[derive(Debug, Default)]
struct SetVerifierEntry {
    verifier: StreamingPar2Verifier,
    /// Unambiguous canonical `normalized_target_path -> (desc.filename, file_id)` map.
    canonical_targets: HashMap<PathBuf, (String, [u8; 16])>,
    /// Canonical target paths claimed by >= 2 distinct `file_id`s in this set.
    ambiguous_targets: HashSet<PathBuf>,
    /// Pre-built `Arc<Par2FileSpec>` per `file_id` for zero-clone obfuscated matching.
    specs_by_fid: HashMap<[u8; 16], Arc<Par2FileSpec>>,
    /// Maps each active `verifier_key` stored in `verifier` to its actual on-disk `PathBuf`.
    key_to_disk_path: HashMap<String, PathBuf>,
    /// Inverse index mapping each active on-disk `PathBuf` to its `verifier_key`(s) in
    /// `key_to_disk_path` for O(1) path invalidation.
    disk_path_to_keys: HashMap<PathBuf, Vec<String>>,
}

impl SetVerifierEntry {
    fn has_registered_specs(&self) -> bool {
        self.verifier.has_registered_specs()
    }

    fn bind_key_to_disk_path(&mut self, key: String, disk_path: PathBuf) {
        if let Some(prev_path) = self.key_to_disk_path.insert(key.clone(), disk_path.clone()) {
            if prev_path == disk_path {
                return;
            }
            if let Some(prev_keys) = self.disk_path_to_keys.get_mut(&prev_path) {
                prev_keys.retain(|k| k != &key);
                if prev_keys.is_empty() {
                    self.disk_path_to_keys.remove(&prev_path);
                }
            }
        }
        let keys = self.disk_path_to_keys.entry(disk_path).or_default();
        if !keys.iter().any(|k| k == &key) {
            keys.push(key);
        }
    }

    fn remove_key_mapping(&mut self, key: &str) {
        if let Some(prev_path) = self.key_to_disk_path.remove(key) {
            if let Some(keys) = self.disk_path_to_keys.get_mut(&prev_path) {
                keys.retain(|k| k != key);
                if keys.is_empty() {
                    self.disk_path_to_keys.remove(&prev_path);
                }
            }
        }
    }

    fn invalidate_disk_path(&mut self, norm_path: &Path) {
        let Some(stale_keys) = self.disk_path_to_keys.remove(norm_path) else {
            return;
        };
        for k in stale_keys {
            if self
                .key_to_disk_path
                .get(&k)
                .is_some_and(|p| p.as_path() == norm_path)
            {
                self.key_to_disk_path.remove(&k);
                self.verifier.invalidate_file(&k);
            }
        }
    }

    fn sync_from_set(&mut self, norm_dir: &Path, set: &Par2Set) {
        if set.slice_size == 0 {
            return;
        }
        self.verifier.register_set(set);
        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            let csums = match set.checksums.get(fid) {
                Some(c) => c.clone(),
                None if desc.length == 0 => Vec::new(),
                None => continue,
            };
            self.specs_by_fid.entry(*fid).or_insert_with(|| {
                Arc::new(Par2FileSpec {
                    set_id: set.set_id,
                    file_id: *fid,
                    length: desc.length,
                    slice_size: set.slice_size,
                    checksums: csums,
                })
            });
            let Ok(target) = safe_par2_target_path(norm_dir, &desc.filename) else {
                continue;
            };
            let norm_target = normalize_lexical_path(&target);
            if self.ambiguous_targets.contains(&norm_target) {
                continue;
            }
            match self.canonical_targets.get(&norm_target) {
                Some((_, prev_fid)) if prev_fid != fid => {
                    self.canonical_targets.remove(&norm_target);
                    self.ambiguous_targets.insert(norm_target);
                }
                Some(_) => {}
                None => {
                    self.canonical_targets
                        .insert(norm_target, (desc.filename.clone(), *fid));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn match_stream_target(
        &self,
        dir: &Path,
        sid: [u8; 16],
        set: &Par2Set,
        norm_logical: &Path,
        prefix: &[u8],
        prefix_md5: [u8; 16],
        exact_len_if_short: Option<u64>,
    ) -> Option<SequentialPar2SliceVerifier> {
        if let Some((desc_name, fid)) = self.canonical_targets.get(norm_logical) {
            if let Some(spec) = self.specs_by_fid.get(fid) {
                return Some(SequentialPar2SliceVerifier::new(
                    dir.to_path_buf(),
                    sid,
                    true,
                    desc_name.clone(),
                    Arc::clone(spec),
                ));
            }
        }

        // Obfuscated / misnamed member matching via `hash_16k`.
        let matched_fid = if prefix.len() >= 16_384 {
            if prefix_md5 == zero_16k_md5() {
                None
            } else {
                let mut found: Option<[u8; 16]> = None;
                for fid in &set.recovery_file_ids {
                    if let Some(desc) = set.files.get(fid) {
                        if desc.length >= 16_384 && desc.hash_16k == prefix_md5 {
                            if found.is_some() {
                                found = None;
                                break;
                            }
                            found = Some(*fid);
                        }
                    }
                }
                found
            }
        } else if let Some(exact_len) = exact_len_if_short {
            if exact_len >= 16_384
                || prefix.len() as u64 != exact_len
                || is_all_zero_md5(exact_len, prefix_md5)
            {
                None
            } else {
                let mut found: Option<[u8; 16]> = None;
                for fid in &set.recovery_file_ids {
                    if let Some(desc) = set.files.get(fid) {
                        if desc.length == exact_len && desc.hash_16k == prefix_md5 {
                            if found.is_some() {
                                found = None;
                                break;
                            }
                            found = Some(*fid);
                        }
                    }
                }
                found
            }
        } else {
            None
        };

        let fid = matched_fid?;
        let spec = self.specs_by_fid.get(&fid)?;
        Some(SequentialPar2SliceVerifier::new(
            dir.to_path_buf(),
            sid,
            false,
            String::new(),
            Arc::clone(spec),
        ))
    }

    fn apply_completed_match(
        &mut self,
        norm_disk_path: &Path,
        prefix: &[u8],
        prefix_16k_md5: [u8; 16],
        total_bytes: u64,
        exact_short: Option<u64>,
        item: CompletedStreamMatch,
    ) -> Option<DiskVerifiedFileRecord> {
        let verifier_key = if item.is_canonical {
            item.canonical_desc_name
        } else {
            let rel = norm_disk_path.strip_prefix(&item.dir).ok()?;
            let rel_name = rel.to_string_lossy().replace('\\', "/");
            if rel_name.is_empty() {
                return None;
            }
            self.remove_key_mapping(&rel_name);
            self.verifier.invalidate_file(&rel_name);
            let bound_spec = self
                .verifier
                .try_bind_by_prefix(&rel_name, prefix, exact_short)?;
            if bound_spec.file_id != item.spec.file_id {
                self.verifier.invalidate_file(&rel_name);
                return None;
            }
            rel_name
        };

        if item.is_canonical {
            self.verifier.clear_file_state(&verifier_key);
        }
        self.verifier
            .record_verified_slices_with_mode(&verifier_key, &item.verdicts, true);
        self.verifier
            .record_file_disk_signature(&verifier_key, norm_disk_path);
        self.bind_key_to_disk_path(verifier_key, norm_disk_path.to_path_buf());

        if item.spec.slice_size > 0 && total_bytes == item.spec.length {
            let num_slices = item.spec.length.div_ceil(item.spec.slice_size) as usize;
            if item.verdicts.len() == num_slices && item.verdicts.iter().all(|&(_, ok)| ok) {
                return Some(DiskVerifiedFileRecord {
                    slice_size: item.spec.slice_size,
                    file_len: item.spec.length,
                    hash_16k: prefix_16k_md5,
                    checksums: item.spec.checksums.clone(),
                    full_md5_verified: true,
                });
            }
        }
        None
    }

    fn seed_verified_files(
        &mut self,
        norm_dir: &Path,
        set: &Par2Set,
        verified_files_by_path: &HashMap<PathBuf, DiskVerifiedFileRecord>,
    ) {
        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            let Some(csums) = set.checksums.get(fid) else {
                continue;
            };
            let num_slices = desc.length.div_ceil(set.slice_size) as usize;
            if num_slices == 0 || csums.len() < num_slices {
                continue;
            }

            // 1. Canonical path match in `verified_files_by_path`.
            if let Ok(canon_target) = safe_par2_target_path(norm_dir, &desc.filename) {
                let norm_canon = normalize_lexical_path(&canon_target);
                if !self.key_to_disk_path.contains_key(&desc.filename) {
                    if let Some(rec) = verified_files_by_path.get(&norm_canon) {
                        if rec.slice_size == set.slice_size
                            && rec.file_len == desc.length
                            && rec.hash_16k == desc.hash_16k
                            && rec.checksums.as_slice() == csums.as_slice()
                        {
                            let verdicts: Vec<(usize, bool)> =
                                (0..num_slices).map(|i| (i, true)).collect();
                            self.verifier.record_verified_slices_with_mode(
                                &desc.filename,
                                &verdicts,
                                rec.full_md5_verified,
                            );
                            self.verifier
                                .record_file_disk_signature(&desc.filename, &norm_canon);
                            self.bind_key_to_disk_path(desc.filename.clone(), norm_canon);
                            continue;
                        }
                    }
                }
            }

            // 2. Unambiguous obfuscated / extra file match inside `norm_dir`.
            if is_all_zero_md5(desc.length, desc.hash_16k) {
                continue;
            }
            let matching_paths: Vec<(PathBuf, bool)> = verified_files_by_path
                .iter()
                .filter_map(|(vpath, rec)| {
                    let rel = vpath.strip_prefix(norm_dir).ok()?;
                    if rel.as_os_str().is_empty()
                        || self.canonical_targets.contains_key(vpath)
                        || self.ambiguous_targets.contains(vpath)
                    {
                        return None;
                    }
                    (rec.slice_size == set.slice_size
                        && rec.file_len == desc.length
                        && rec.hash_16k == desc.hash_16k
                        && rec.checksums.as_slice() == csums.as_slice())
                    .then(|| (vpath.clone(), rec.full_md5_verified))
                })
                .collect();
            if matching_paths.len() == 1 {
                let (vpath, full_md5) = &matching_paths[0];
                let Ok(rel) = vpath.strip_prefix(norm_dir) else {
                    continue;
                };
                let rel_name = rel.to_string_lossy().replace('\\', "/");
                if rel_name.is_empty() || self.key_to_disk_path.contains_key(&rel_name) {
                    continue;
                }
                let bound = if desc.length >= 16_384 {
                    self.verifier
                        .try_bind_by_digest_16k(&rel_name, desc.hash_16k)
                } else {
                    None
                };
                if bound.is_some_and(|s| s.file_id == *fid) {
                    let verdicts: Vec<(usize, bool)> = (0..num_slices).map(|i| (i, true)).collect();
                    self.verifier
                        .record_verified_slices_with_mode(&rel_name, &verdicts, *full_md5);
                    self.verifier.record_file_disk_signature(&rel_name, vpath);
                    self.bind_key_to_disk_path(rel_name, vpath.clone());
                }
            }
        }
    }

    fn checkout_validated_verifier(
        &mut self,
        norm_dir: &Path,
        set: &Par2Set,
        verified_files_by_path: &HashMap<PathBuf, DiskVerifiedFileRecord>,
        guards_by_path: &HashMap<PathBuf, VerifiedDiskFileGuard>,
    ) -> (StreamingPar2Verifier, Vec<PathBuf>) {
        self.sync_from_set(norm_dir, set);
        if set.slice_size > 0 && !verified_files_by_path.is_empty() {
            self.seed_verified_files(norm_dir, set, verified_files_by_path);
        }

        let mut invalid_paths: Vec<PathBuf> = Vec::new();
        let pairs: Vec<(String, PathBuf)> = self
            .key_to_disk_path
            .iter()
            .map(|(k, p)| (k.clone(), p.clone()))
            .collect();
        for (vkey, dpath) in pairs {
            let valid = guards_by_path
                .get(&dpath)
                .is_some_and(|g| g.validate_on_disk(&dpath));
            if valid {
                self.verifier.record_file_disk_signature(&vkey, &dpath);
            } else {
                self.remove_key_mapping(&vkey);
                self.verifier.invalidate_file(&vkey);
                invalid_paths.push(dpath);
            }
        }

        (std::mem::take(&mut self.verifier), invalid_paths)
    }

    fn checkin_after_verify(
        &mut self,
        norm_dir: &Path,
        set: &Par2Set,
        verifier: StreamingPar2Verifier,
        bound_keys: impl IntoIterator<Item = (String, PathBuf)>,
    ) {
        self.verifier = verifier;
        self.sync_from_set(norm_dir, set);
        for (vkey, dpath) in bound_keys {
            self.bind_key_to_disk_path(vkey, dpath);
        }
    }

    fn bind_canonical_after_rename(&mut self, norm_dst: &Path, rec: &DiskVerifiedFileRecord) {
        let Some((desc_name, fid)) = self.canonical_targets.get(norm_dst).cloned() else {
            return;
        };
        let Some(spec) = self.specs_by_fid.get(&fid) else {
            return;
        };
        if spec.slice_size == rec.slice_size
            && spec.length == rec.file_len
            && spec.checksums.as_slice() == rec.checksums.as_slice()
        {
            let num_slices = spec.length.div_ceil(spec.slice_size.max(1)) as usize;
            let verdicts: Vec<(usize, bool)> = (0..num_slices).map(|i| (i, true)).collect();
            self.verifier.clear_file_state(&desc_name);
            self.verifier.record_verified_slices_with_mode(
                &desc_name,
                &verdicts,
                rec.full_md5_verified,
            );
            self.verifier
                .record_file_disk_signature(&desc_name, norm_dst);
            self.bind_key_to_disk_path(desc_name, norm_dst.to_path_buf());
        }
    }

    fn record_repaired_file(
        &mut self,
        norm_dir: &Path,
        set: &Par2Set,
        filename: &str,
        num_slices: usize,
        norm_target: PathBuf,
    ) {
        self.sync_from_set(norm_dir, set);
        let verdicts: Vec<(usize, bool)> = (0..num_slices).map(|i| (i, true)).collect();
        self.verifier
            .record_verified_slices_with_mode(filename, &verdicts, true);
        self.verifier
            .record_file_disk_signature(filename, &norm_target);
        self.bind_key_to_disk_path(filename.to_string(), norm_target);
    }

    #[cfg(test)]
    fn assert_inverse_index_consistent(&self) -> usize {
        let mut total_inverse_keys = 0usize;
        for (dpath, keys) in &self.disk_path_to_keys {
            assert!(!keys.is_empty(), "empty Vec leaked in disk_path_to_keys");
            for k in keys {
                assert_eq!(
                    self.key_to_disk_path.get(k),
                    Some(dpath),
                    "disk_path_to_keys[{dpath:?}] -> {k} missing from key_to_disk_path"
                );
                total_inverse_keys += 1;
            }
        }
        assert_eq!(
            total_inverse_keys,
            self.key_to_disk_path.len(),
            "inverse index key count mismatch"
        );
        total_inverse_keys
    }
}

#[derive(Debug, Clone)]
struct DiskVerifiedFileRecord {
    slice_size: u64,
    file_len: u64,
    hash_16k: [u8; 16],
    checksums: Vec<Par2SliceChecksum>,
    full_md5_verified: bool,
}

#[derive(Debug)]
struct PendingSlotCommit {
    logical_path: PathBuf,
    prefix_bytes: Vec<u8>,
    prefix_16k_md5: [u8; 16],
    total_bytes: u64,
    completed: Vec<CompletedStreamMatch>,
}

/// Cache of inner PAR2 set metadata, per-`(dir, set_id)` [`StreamingPar2Verifier`] slice verdicts,
/// and strict [`VerifiedDiskFileGuard`] on-disk identity signatures across archive extraction and
/// recursive nested PAR2 verification/repair rounds.
#[derive(Debug, Default)]
pub struct NestedPar2Cache {
    dir_sets: HashMap<PathBuf, HashMap<[u8; 16], Par2Set>>,
    verifiers: HashMap<(PathBuf, [u8; 16]), SetVerifierEntry>,
    guards_by_path: HashMap<PathBuf, VerifiedDiskFileGuard>,
    verified_files_by_path: HashMap<PathBuf, DiskVerifiedFileRecord>,
    pending_slot_commits: HashMap<PathBuf, PendingSlotCommit>,
    committed_streams_by_path: HashMap<PathBuf, PendingSlotCommit>,
}

fn is_staging_slot_path(path: &Path) -> bool {
    path.components().any(|comp| {
        let Component::Normal(os) = comp else {
            return false;
        };
        os.to_str()
            .is_some_and(|s| s.starts_with(".du_set_") || s.starts_with(".unpack_slot_"))
    })
}

fn find_par2_magic(haystack: &[u8]) -> Option<usize> {
    haystack.windows(8).position(|w| w == PAR2_MAGIC)
}

/// Parse only PAR2 metadata packets (`Main`, `FileDesc`, `IFSC`, `Creator`) from `data`,
/// verifying every packet's MD5 while skipping `RecvSlic` bodies so recovery slice payloads
/// are never duplicated on the heap.
fn parse_par2_metadata_bytes(data: &[u8], sets: &mut HashMap<[u8; 16], Par2Set>) -> usize {
    let mut pos = 0usize;
    let mut parsed_packets = 0usize;
    while pos + 64 <= data.len() {
        if &data[pos..pos + 8] != PAR2_MAGIC {
            if let Some(rel) = find_par2_magic(&data[pos + 1..]) {
                pos += 1 + rel;
                continue;
            }
            break;
        }
        let pkt_len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
        if pkt_len < 64 || pos.saturating_add(pkt_len) > data.len() {
            pos += 8;
            continue;
        }
        let expected_hash: [u8; 16] = data[pos + 16..pos + 32].try_into().unwrap();
        let actual_hash: [u8; 16] = Md5::digest(&data[pos + 32..pos + pkt_len]).into();
        if actual_hash != expected_hash {
            pos += 8;
            continue;
        }
        let set_id: [u8; 16] = data[pos + 32..pos + 48].try_into().unwrap();
        let pkt_type: [u8; 16] = data[pos + 48..pos + 64].try_into().unwrap();
        if &pkt_type != TYPE_RECV_SLIC {
            let body = &data[pos + 64..pos + pkt_len];
            let entry = sets
                .entry(set_id)
                .or_insert_with(|| Par2Set::new_empty(set_id));
            if apply_par2_metadata_packet(entry, &pkt_type, body) {
                parsed_packets += 1;
            }
        }
        pos += pkt_len;
    }
    parsed_packets
}

impl NestedPar2Cache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fast O(1) check returning `true` when zero inner PAR2 directory sets have been registered.
    pub fn is_empty(&self) -> bool {
        self.dir_sets.is_empty()
    }

    pub fn guard_for_path(&self, path: &Path) -> Option<&VerifiedDiskFileGuard> {
        self.guards_by_path.get(&normalize_lexical_path(path))
    }

    pub fn has_registered_sets(&self) -> bool {
        self.verifiers
            .values()
            .any(SetVerifierEntry::has_registered_specs)
    }

    /// Parse PAR2 metadata packets from `bytes` and register all complete file specs for `dir`.
    pub fn register_par2_index_bytes(&mut self, dir: &Path, bytes: &[u8]) -> usize {
        let mut incoming = HashMap::new();
        if parse_par2_metadata_bytes(bytes, &mut incoming) == 0 || incoming.is_empty() {
            return 0;
        }
        self.merge_incoming_sets(normalize_lexical_path(dir), incoming)
    }

    /// Parse PAR2 metadata packets from `par2_path` on disk (skipping `RecvSlic` payloads via
    /// `seek`) and register all complete file specs for `dir`.
    pub fn register_par2_index_path(&mut self, dir: &Path, par2_path: &Path) -> usize {
        let Ok(incoming) = load_par2_metadata_fast(&[par2_path.to_path_buf()]) else {
            return 0;
        };
        if incoming.is_empty() {
            return 0;
        }
        self.merge_incoming_sets(normalize_lexical_path(dir), incoming)
    }

    /// Recursively scan `root_dir` for any existing `.par2` files (skipping hidden/slot temp dirs)
    /// and register their PAR2 metadata sets under each `.par2` file's parent directory.
    pub fn register_existing_par2_files_in_dir(&mut self, root_dir: &Path) -> usize {
        if !root_dir.exists() {
            return 0;
        }
        let mut by_dir: HashMap<PathBuf, Vec<PathBuf>> = HashMap::new();
        let mut stack = vec![root_dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&cur) else {
                continue;
            };
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if fname_str.starts_with('.') {
                    continue;
                }
                let path = entry.path();
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() && is_par2_filename(&fname_str) {
                    let parent = path.parent().unwrap_or(root_dir).to_path_buf();
                    by_dir.entry(parent).or_default().push(path);
                }
            }
        }
        let mut registered = 0usize;
        for (dir, mut paths) in by_dir {
            paths.sort();
            if let Ok(incoming) = load_par2_metadata_fast(&paths) {
                if !incoming.is_empty() {
                    registered += self.merge_incoming_sets(normalize_lexical_path(&dir), incoming);
                }
            }
        }
        registered
    }

    fn merge_incoming_sets(
        &mut self,
        norm_dir: PathBuf,
        incoming: HashMap<[u8; 16], Par2Set>,
    ) -> usize {
        let dir_map = self.dir_sets.entry(norm_dir.clone()).or_default();
        let mut active_sets = 0usize;
        for (sid, inc) in incoming {
            let merged = match dir_map.get_mut(&sid) {
                None => dir_map.entry(sid).or_insert(inc),
                Some(existing) => {
                    if existing.slice_size == 0 && inc.slice_size > 0 {
                        existing.slice_size = inc.slice_size;
                    }
                    if existing.recovery_file_ids.is_empty() && !inc.recovery_file_ids.is_empty() {
                        existing.recovery_file_ids = inc.recovery_file_ids;
                    }
                    if existing.non_recovery_file_ids.is_empty()
                        && !inc.non_recovery_file_ids.is_empty()
                    {
                        existing.non_recovery_file_ids = inc.non_recovery_file_ids;
                    }
                    for (fid, desc) in inc.files {
                        existing.files.entry(fid).or_insert(desc);
                    }
                    for (fid, csums) in inc.checksums {
                        match existing.checksums.get_mut(&fid) {
                            Some(prev) if prev.len() < csums.len() => *prev = csums,
                            None => {
                                existing.checksums.insert(fid, csums);
                            }
                            Some(_) => {}
                        }
                    }
                    if existing.creator.is_none() {
                        existing.creator = inc.creator;
                    }
                    existing
                }
            };
            if merged.slice_size > 0 {
                let entry = self.verifiers.entry((norm_dir.clone(), sid)).or_default();
                entry.sync_from_set(&norm_dir, merged);
                active_sets += 1;
            }
        }
        active_sets
    }

    /// Pure read-only match of a newly started extraction stream against all registered `Par2Set`s
    /// in any ancestor directory of `logical_path`, matching either by exact canonical target path
    /// or by unambiguous `md5_16k` prefix digest.
    pub(crate) fn match_stream_targets(
        &self,
        logical_path: &Path,
        prefix: &[u8],
        prefix_md5: [u8; 16],
        exact_len_if_short: Option<u64>,
    ) -> Vec<SequentialPar2SliceVerifier> {
        if self.dir_sets.is_empty() {
            return Vec::new();
        }
        let norm_logical = normalize_lexical_path(logical_path);
        let mut out = Vec::new();
        for (dir, sets_map) in &self.dir_sets {
            let Ok(rel) = norm_logical.strip_prefix(dir) else {
                continue;
            };
            if rel.as_os_str().is_empty() {
                continue;
            }
            for (sid, set) in sets_map {
                if set.slice_size == 0 {
                    continue;
                }
                let Some(entry) = self.verifiers.get(&(dir.clone(), *sid)) else {
                    continue;
                };
                if let Some(matcher) = entry.match_stream_target(
                    dir,
                    *sid,
                    set,
                    &norm_logical,
                    prefix,
                    prefix_md5,
                    exact_len_if_short,
                ) {
                    out.push(matcher);
                }
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_streamed_file(
        &mut self,
        actual_path: &Path,
        logical_path: &Path,
        prefix: &[u8],
        prefix_16k_md5: [u8; 16],
        total_bytes: u64,
        guard: VerifiedDiskFileGuard,
        completed: Vec<CompletedStreamMatch>,
    ) {
        let norm_actual = normalize_lexical_path(actual_path);
        let norm_logical = normalize_lexical_path(logical_path);
        if norm_actual != norm_logical {
            self.guards_by_path.insert(norm_actual.clone(), guard);
            self.pending_slot_commits.insert(
                norm_actual,
                PendingSlotCommit {
                    logical_path: norm_logical,
                    prefix_bytes: prefix.to_vec(),
                    prefix_16k_md5,
                    total_bytes,
                    completed,
                },
            );
            return;
        }
        self.apply_completed_stream_matches(
            &norm_actual,
            &norm_logical,
            prefix,
            prefix_16k_md5,
            total_bytes,
            guard,
            completed,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_completed_stream_matches(
        &mut self,
        norm_disk_path: &Path,
        norm_logical_path: &Path,
        prefix: &[u8],
        prefix_16k_md5: [u8; 16],
        total_bytes: u64,
        guard: VerifiedDiskFileGuard,
        completed: Vec<CompletedStreamMatch>,
        allow_canonical_matches: bool,
    ) {
        let saved_prefix = if completed.iter().any(|c| !c.is_canonical) {
            prefix.to_vec()
        } else {
            Vec::new()
        };
        let saved_completed = completed.clone();
        self.invalidate_norm_path(norm_disk_path);
        self.guards_by_path
            .insert(norm_disk_path.to_path_buf(), guard);

        let exact_short = (total_bytes < 16_384).then_some(total_bytes);
        for item in completed {
            if item.is_canonical && !allow_canonical_matches {
                continue;
            }
            let Some(entry) = self.verifiers.get_mut(&(item.dir.clone(), item.set_id)) else {
                continue;
            };
            if let Some(verified_rec) = entry.apply_completed_match(
                norm_disk_path,
                prefix,
                prefix_16k_md5,
                total_bytes,
                exact_short,
                item,
            ) {
                self.verified_files_by_path
                    .insert(norm_disk_path.to_path_buf(), verified_rec);
            }
        }
        if !saved_completed.is_empty() {
            self.committed_streams_by_path.insert(
                norm_disk_path.to_path_buf(),
                PendingSlotCommit {
                    logical_path: norm_logical_path.to_path_buf(),
                    prefix_bytes: saved_prefix,
                    prefix_16k_md5,
                    total_bytes,
                    completed: saved_completed,
                },
            );
        }
    }

    /// Translate a stream-verified file moved between an isolated unpack/DirectUnpack staging slot
    /// directory (`slot_path`) and `unpack_staging` (`actual_dst`), including two-step parking of
    /// inline DirectUnpack root files into `.du_set_0` and back into `unpack_staging`.
    pub fn notify_slot_relocate(&mut self, slot_path: &Path, actual_dst: &Path) {
        let norm_slot = normalize_lexical_path(slot_path);
        let norm_dst = normalize_lexical_path(actual_dst);
        if norm_slot == norm_dst {
            return;
        }
        let prev_guard = self.guards_by_path.remove(&norm_slot);
        let pending = self
            .pending_slot_commits
            .remove(&norm_slot)
            .or_else(|| self.committed_streams_by_path.remove(&norm_slot));
        self.invalidate_norm_path(&norm_slot);
        let Some(pending) = pending else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&norm_dst) else {
            return;
        };
        if !meta.is_file() || meta.len() != pending.total_bytes {
            return;
        }
        if let Some(pg) = prev_guard {
            if pg.file_len != meta.len() {
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.dev() != pg.dev || meta.ino() != pg.ino {
                    return;
                }
            }
        }
        let Some(guard) =
            VerifiedDiskFileGuard::from_metadata_and_prefix(&meta, pending.prefix_16k_md5)
        else {
            return;
        };
        if is_staging_slot_path(&norm_dst) {
            self.invalidate_norm_path(&norm_dst);
            self.guards_by_path.insert(norm_dst.clone(), guard);
            self.pending_slot_commits.insert(norm_dst, pending);
            return;
        }
        let landed_at_logical = norm_dst == pending.logical_path;
        self.apply_completed_stream_matches(
            &norm_dst,
            &pending.logical_path,
            &pending.prefix_bytes,
            pending.prefix_16k_md5,
            pending.total_bytes,
            guard,
            pending.completed,
            landed_at_logical,
        );
    }

    /// Remove all cached guards and slice verdicts associated with `path`.
    pub fn invalidate_path(&mut self, path: &Path) {
        if self.guards_by_path.is_empty()
            && self.verified_files_by_path.is_empty()
            && self.pending_slot_commits.is_empty()
            && self.committed_streams_by_path.is_empty()
            && self.verifiers.is_empty()
        {
            return;
        }
        let norm = normalize_lexical_path(path);
        self.invalidate_norm_path(&norm);
    }

    /// Remove all cached guards and slice verdicts associated with pre-normalized `norm`.
    pub(crate) fn invalidate_norm_path(&mut self, norm: &Path) {
        self.guards_by_path.remove(norm);
        self.verified_files_by_path.remove(norm);
        self.pending_slot_commits.remove(norm);
        self.committed_streams_by_path.remove(norm);
        for entry in self.verifiers.values_mut() {
            entry.invalidate_disk_path(norm);
        }
    }

    /// Validate all cached [`VerifiedDiskFileGuard`]s for `(dir, set)` (checking metadata +
    /// reading the first `min(16384, file_len)` bytes from disk), invalidate any mutated/replaced
    /// file, and temporarily check out the set's [`StreamingPar2Verifier`] for lock-free
    /// `verify_par2_set` execution.
    pub fn checkout_verifier_for_set(
        &mut self,
        dir: &Path,
        set: &Par2Set,
    ) -> StreamingPar2Verifier {
        let norm_dir = normalize_lexical_path(dir);
        let (verifier, invalid_paths) = {
            let entry = self
                .verifiers
                .entry((norm_dir.clone(), set.set_id))
                .or_default();
            entry.checkout_validated_verifier(
                &norm_dir,
                set,
                &self.verified_files_by_path,
                &self.guards_by_path,
            )
        };
        for p in invalid_paths {
            self.invalidate_norm_path(&p);
        }
        verifier
    }

    /// Return a checked-out [`StreamingPar2Verifier`] after `verify_par2_set` completes and record
    /// any newly disk-verified intact files + [`VerifiedDiskFileGuard`]s so subsequent recursive
    /// rounds or sibling PAR2 sets do not re-read them from disk.
    pub fn checkin_verifier_after_verify(
        &mut self,
        dir: &Path,
        set: &Par2Set,
        mut verifier: StreamingPar2Verifier,
        vrep: &Par2VerifyReport,
    ) {
        let norm_dir = normalize_lexical_path(dir);
        verifier.register_set(set);

        let mut newly_guarded: Vec<(
            String,
            PathBuf,
            VerifiedDiskFileGuard,
            DiskVerifiedFileRecord,
        )> = Vec::new();

        if set.slice_size > 0 {
            for st in &vrep.files {
                if st.unsafe_path
                    || !st.damaged_slices.is_empty()
                    || st.valid_slices != st.total_slices
                    || st.total_slices == 0
                {
                    continue;
                }
                let Some((fid, desc)) = set
                    .recovery_file_ids
                    .iter()
                    .filter_map(|id| set.files.get(id).map(|d| (*id, d)))
                    .find(|(_, d)| d.filename == st.filename)
                else {
                    continue;
                };
                let Some(csums) = set.checksums.get(&fid) else {
                    continue;
                };
                if csums.len() < st.total_slices {
                    continue;
                }

                if st.present && !st.needs_reconstruction && !st.verified_without_reread {
                    let Ok(fpath) = safe_par2_target_path(&norm_dir, &desc.filename) else {
                        continue;
                    };
                    let norm_fpath = normalize_lexical_path(&fpath);
                    let Some(guard) = VerifiedDiskFileGuard::capture_from_disk(&norm_fpath) else {
                        continue;
                    };
                    if guard.file_len != desc.length {
                        continue;
                    }
                    let verdicts: Vec<(usize, bool)> =
                        (0..st.total_slices).map(|i| (i, true)).collect();
                    verifier.record_verified_slices_with_mode(
                        &desc.filename,
                        &verdicts,
                        vrep.full_md5_verified,
                    );
                    verifier.record_file_disk_signature(&desc.filename, &norm_fpath);
                    newly_guarded.push((
                        desc.filename.clone(),
                        norm_fpath,
                        guard,
                        DiskVerifiedFileRecord {
                            slice_size: set.slice_size,
                            file_len: desc.length,
                            hash_16k: desc.hash_16k,
                            checksums: csums.clone(),
                            full_md5_verified: vrep.full_md5_verified,
                        },
                    ));
                } else if !st.present && !st.verified_without_reread {
                    if let Some(ref matched_src) = st.matched_source_path {
                        let all_contiguous = st.relocated_slices.len() == st.total_slices
                            && (0..st.total_slices).all(|sidx| {
                                st.relocated_slices.get(&sidx).is_some_and(|loc| {
                                    loc.source_path == *matched_src
                                        && loc.byte_offset == (sidx as u64) * set.slice_size
                                })
                            });
                        if all_contiguous {
                            let norm_src = normalize_lexical_path(matched_src);
                            if let Some(guard) = VerifiedDiskFileGuard::capture_from_disk(&norm_src)
                            {
                                if guard.file_len == desc.length {
                                    self.guards_by_path.insert(norm_src.clone(), guard);
                                    self.verified_files_by_path.insert(
                                        norm_src,
                                        DiskVerifiedFileRecord {
                                            slice_size: set.slice_size,
                                            file_len: desc.length,
                                            hash_16k: desc.hash_16k,
                                            checksums: csums.clone(),
                                            full_md5_verified: vrep.full_md5_verified,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut bound_keys: Vec<(String, PathBuf)> = Vec::with_capacity(newly_guarded.len());
        for (vkey, dpath, guard, rec) in newly_guarded {
            bound_keys.push((vkey, dpath.clone()));
            self.guards_by_path.insert(dpath.clone(), guard);
            self.verified_files_by_path.insert(dpath, rec);
        }
        let entry = self
            .verifiers
            .entry((norm_dir.clone(), set.set_id))
            .or_default();
        entry.checkin_after_verify(&norm_dir, set, verifier, bound_keys);
    }

    /// Update guards and cached slice bindings after `repair_par2_set` atomically renames an
    /// intact obfuscated/misnamed source file `src` to its canonical destination `dst` without
    /// modifying file bytes.
    pub fn notify_zero_copy_rename(&mut self, src: &Path, dst: &Path) {
        let norm_src = normalize_lexical_path(src);
        let norm_dst = normalize_lexical_path(dst);
        if norm_src == norm_dst {
            return;
        }
        let prev_guard = self.guards_by_path.remove(&norm_src);
        let prev_rec = self.verified_files_by_path.remove(&norm_src);
        self.invalidate_norm_path(&norm_src);
        self.invalidate_norm_path(&norm_dst);

        let next_guard = prev_guard
            .and_then(|pg| {
                let meta = std::fs::metadata(&norm_dst).ok()?;
                if !meta.is_file() || meta.len() != pg.file_len {
                    return None;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.dev() != pg.dev || meta.ino() != pg.ino {
                        return None;
                    }
                }
                VerifiedDiskFileGuard::from_metadata_and_prefix(&meta, pg.prefix_16k_md5)
            })
            .or_else(|| VerifiedDiskFileGuard::capture_from_disk(&norm_dst));

        let Some(guard) = next_guard else {
            return;
        };
        self.guards_by_path.insert(norm_dst.clone(), guard);

        if let Some(rec) = prev_rec {
            if rec.file_len == guard.file_len && rec.hash_16k == guard.prefix_16k_md5 {
                for entry in self.verifiers.values_mut() {
                    entry.bind_canonical_after_rename(&norm_dst, &rec);
                }
                self.verified_files_by_path.insert(norm_dst, rec);
            }
        }
    }

    /// Update cache state after `repair_par2_set` reconstructs or repairs `filename` inside `dir`.
    pub fn notify_repaired_file(
        &mut self,
        dir: &Path,
        set: &Par2Set,
        filename: &str,
        verified_after_repair: bool,
    ) {
        let norm_dir = normalize_lexical_path(dir);
        let Ok(target) = safe_par2_target_path(&norm_dir, filename) else {
            return;
        };
        let norm_target = normalize_lexical_path(&target);
        self.invalidate_norm_path(&norm_target);

        if !verified_after_repair || set.slice_size == 0 {
            return;
        }
        let Some((fid, desc)) = set
            .recovery_file_ids
            .iter()
            .filter_map(|id| set.files.get(id).map(|d| (*id, d)))
            .find(|(_, d)| d.filename == filename)
        else {
            return;
        };
        let Some(csums) = set.checksums.get(&fid) else {
            return;
        };
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        if csums.len() < num_slices {
            return;
        }
        let Some(guard) = VerifiedDiskFileGuard::capture_from_disk(&norm_target) else {
            return;
        };
        if guard.file_len != desc.length {
            return;
        }
        self.guards_by_path.insert(norm_target.clone(), guard);
        self.verified_files_by_path.insert(
            norm_target.clone(),
            DiskVerifiedFileRecord {
                slice_size: set.slice_size,
                file_len: desc.length,
                hash_16k: desc.hash_16k,
                checksums: csums.clone(),
                full_md5_verified: true,
            },
        );
        let entry = self
            .verifiers
            .entry((norm_dir.clone(), set.set_id))
            .or_default();
        entry.record_repaired_file(&norm_dir, set, &desc.filename, num_slices, norm_target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::par2::create_par2_set;
    use tempfile::tempdir;

    fn assert_inverse_index_consistent(cache: &NestedPar2Cache) {
        for entry in cache.verifiers.values() {
            entry.assert_inverse_index_consistent();
        }
    }

    #[test]
    fn test_nested_par2_cache_invalidate_path_inverse_index_o1_consistency() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        let count = 1024usize;
        let mut paths = Vec::with_capacity(count);
        let mut payloads = Vec::with_capacity(count);
        for i in 0..count {
            let p = dir.join(format!("small_{i:04}.bin"));
            let mut data = vec![0u8; 256];
            for (j, b) in data.iter_mut().enumerate() {
                *b = ((i * 31 + j * 17 + 7) & 0xFF) as u8;
            }
            data[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            std::fs::write(&p, &data).unwrap();
            paths.push(p);
            payloads.push(data);
        }

        let par2_files = create_par2_set(&paths, dir, "many", 256, &[]).unwrap();
        let mut cache = NestedPar2Cache::new();
        assert!(cache.is_empty());
        assert_eq!(cache.register_par2_index_path(dir, &par2_files[0]), 1);
        assert!(!cache.is_empty());

        for (p, data) in paths.iter().zip(payloads.iter()) {
            let md5_16k: [u8; 16] = Md5::digest(data).into();
            let meta = std::fs::metadata(p).unwrap();
            let guard = VerifiedDiskFileGuard::from_metadata_and_prefix(&meta, md5_16k).unwrap();
            let mut matchers =
                cache.match_stream_targets(p, data, md5_16k, Some(data.len() as u64));
            assert_eq!(matchers.len(), 1);
            matchers[0].feed(data);
            let completed = vec![matchers.pop().unwrap().into_completed()];
            cache.commit_streamed_file(p, p, data, md5_16k, data.len() as u64, guard, completed);
        }
        assert_inverse_index_consistent(&cache);
        assert_eq!(
            cache
                .verifiers
                .values()
                .next()
                .unwrap()
                .assert_inverse_index_consistent(),
            count
        );

        // Overwrite path 0 commit and relocate path 1 through a staging slot and back.
        {
            let p0 = &paths[0];
            let d0 = &payloads[0];
            let md5_0: [u8; 16] = Md5::digest(d0).into();
            let g0 = VerifiedDiskFileGuard::capture_from_disk(p0).unwrap();
            let mut m0 = cache.match_stream_targets(p0, d0, md5_0, Some(d0.len() as u64));
            m0[0].feed(d0);
            cache.commit_streamed_file(
                p0,
                p0,
                d0,
                md5_0,
                d0.len() as u64,
                g0,
                vec![m0.pop().unwrap().into_completed()],
            );
            assert_inverse_index_consistent(&cache);

            let slot_dir = dir.join(".du_set_0");
            std::fs::create_dir_all(&slot_dir).unwrap();
            let slot_p1 = slot_dir.join("small_0001.bin");
            std::fs::rename(&paths[1], &slot_p1).unwrap();
            cache.notify_slot_relocate(&paths[1], &slot_p1);
            assert_inverse_index_consistent(&cache);
            std::fs::rename(&slot_p1, &paths[1]).unwrap();
            cache.notify_slot_relocate(&slot_p1, &paths[1]);
            assert_inverse_index_consistent(&cache);
        }

        // Invalidate every path (including non-normalized `./` variant) and verify 0 leaked keys.
        for (idx, p) in paths.iter().enumerate() {
            if idx % 2 == 0 {
                let dotted = dir.join(".").join(p.file_name().unwrap());
                cache.invalidate_path(&dotted);
            } else {
                cache.invalidate_path(p);
            }
        }
        assert_inverse_index_consistent(&cache);
        for entry in cache.verifiers.values() {
            assert_eq!(entry.assert_inverse_index_consistent(), 0);
        }
    }
}
