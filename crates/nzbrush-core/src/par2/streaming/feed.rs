use super::super::packets::Par2SliceChecksum;
use super::checksums::{
    compute_slice_checksum, compute_slice_crc32, is_all_zero_md5, Par2SliceCrcFragment,
};
use super::{
    DiskFileSignature, PartialSliceCrc, SlicePartialCrcRuns, StreamingPar2Snapshot,
    StreamingPar2Verifier,
};
use crate::checksum::{crc32_combine, crc32_pad_zeros};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

enum RunMergeOutcome {
    Pending,
    Completed(u32),
    Uncombinable,
}

enum OverlapRelation {
    Disjoint,
    DuplicateSubset,
    Conflict,
}

fn pad_slice_crc(crc: u32, data_len: usize, slice_size: usize) -> u32 {
    if data_len < slice_size {
        crc32_pad_zeros(crc, (slice_size - data_len) as u64)
    } else {
        crc
    }
}

fn classify_run_overlap(
    existing: (usize, usize, u32),
    frag: &Par2SliceCrcFragment,
    frag_end: usize,
) -> OverlapRelation {
    let (es, el, ec) = existing;
    let ee = es + el;
    if ee <= frag.rel_start || frag_end <= es {
        return OverlapRelation::Disjoint;
    }
    if es <= frag.rel_start && frag_end <= ee {
        if es == frag.rel_start && el == frag.rel_len && ec != frag.crc32 {
            OverlapRelation::Conflict
        } else {
            OverlapRelation::DuplicateSubset
        }
    } else {
        OverlapRelation::Conflict
    }
}

fn merge_adjacent_pair(runs: &mut Vec<(usize, usize, u32)>, left: usize) {
    if left + 1 >= runs.len() {
        return;
    }
    let (s1, l1, c1) = runs[left];
    let (s2, l2, c2) = runs[left + 1];
    if s1 + l1 == s2 {
        runs[left] = (s1, l1 + l2, crc32_combine(c1, c2, l2 as u64));
        runs.remove(left + 1);
    }
}

fn insert_crc_fragment_run(
    runs: &mut Vec<(usize, usize, u32)>,
    frag: &Par2SliceCrcFragment,
    frag_end: usize,
    expected_data_len: usize,
) -> RunMergeOutcome {
    let pos = runs.partition_point(|&(s, _, _)| s < frag.rel_start);
    if pos > 0 {
        match classify_run_overlap(runs[pos - 1], frag, frag_end) {
            OverlapRelation::Conflict => return RunMergeOutcome::Uncombinable,
            OverlapRelation::DuplicateSubset => return RunMergeOutcome::Pending,
            OverlapRelation::Disjoint => {}
        }
    }
    if pos < runs.len() {
        match classify_run_overlap(runs[pos], frag, frag_end) {
            OverlapRelation::Conflict => return RunMergeOutcome::Uncombinable,
            OverlapRelation::DuplicateSubset => return RunMergeOutcome::Pending,
            OverlapRelation::Disjoint => {}
        }
    }

    runs.insert(pos, (frag.rel_start, frag.rel_len, frag.crc32));
    merge_adjacent_pair(runs, pos);
    if pos > 0 {
        merge_adjacent_pair(runs, pos - 1);
    }

    if runs.len() == 1 && runs[0].0 == 0 && runs[0].1 == expected_data_len {
        RunMergeOutcome::Completed(runs[0].2)
    } else {
        RunMergeOutcome::Pending
    }
}

fn decode_file_id_hex(fid_hex: &str) -> Option<[u8; 16]> {
    let bytes = hex::decode(fid_hex).ok()?;
    <[u8; 16]>::try_from(bytes.as_slice()).ok()
}

fn verify_contiguous_slice(
    slice_data: &[u8],
    full_data_len: usize,
    slice_size_usize: usize,
    expected: Par2SliceChecksum,
    segment_crc32: Option<u32>,
    full_md5_verify: bool,
) -> bool {
    if full_md5_verify {
        return compute_slice_checksum(slice_data, slice_size_usize) == expected;
    }
    let actual_crc = if slice_data.len() == full_data_len {
        if let Some(pre_crc) = segment_crc32 {
            pad_slice_crc(pre_crc, slice_data.len(), slice_size_usize)
        } else {
            compute_slice_crc32(slice_data, slice_size_usize)
        }
    } else {
        compute_slice_crc32(slice_data, slice_size_usize)
    };
    actual_crc == expected.crc32
}

type ExportedVerifiedSnapshot = (HashMap<String, Vec<(usize, bool)>>, HashMap<String, String>);
type ExportedPartialSnapshot = (
    HashMap<String, Vec<SlicePartialCrcRuns>>,
    HashMap<String, Vec<usize>>,
);

impl StreamingPar2Verifier {
    /// Invalidate any cached verified or partial slice state overlapping `[offset, offset + len)`.
    pub fn invalidate_byte_range(&mut self, filename: &str, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.file_disk_sigs.remove(filename);
        let Some(spec) = self.file_spec(filename) else {
            return;
        };
        if spec.slice_size == 0 {
            return;
        }
        let first_slice = (offset / spec.slice_size) as usize;
        let last_end = offset.saturating_add(len).saturating_sub(1);
        let last_slice = (last_end / spec.slice_size) as usize;
        for sidx in first_slice..=last_slice {
            if self
                .verified
                .get_mut(filename)
                .and_then(|m| m.remove(&sidx))
                .is_some()
            {
                self.streaming_verified_slices = self.streaming_verified_slices.saturating_sub(1);
            }
            if let Some(partials) = self.partial_crcs.get_mut(filename) {
                partials.insert(sidx, PartialSliceCrc::Uncombinable);
            }
        }
    }

    /// Drop cached verified/partial slice state and any alias binding for `filename`.
    pub fn invalidate_file(&mut self, filename: &str) {
        self.alias_specs.remove(filename);
        self.pending_aliases.remove(filename);
        self.clear_file_state(filename);
    }

    /// Drop cached verified and partial slice state for a single file without discarding
    /// registered PAR2 sets or verification state for other files in the job.
    pub fn clear_file_state(&mut self, filename: &str) {
        if let Some(removed) = self.verified.remove(filename) {
            self.streaming_verified_slices =
                self.streaming_verified_slices.saturating_sub(removed.len());
        }
        self.partial_crcs.remove(filename);
        self.restored_verified_fids.remove(filename);
        self.file_disk_sigs.remove(filename);
        if self.verified.values().all(BTreeMap::is_empty) && self.partial_crcs.is_empty() {
            self.saw_full_md5_verdicts = false;
            self.saw_crc_only_verdicts = false;
        }
    }

    /// Record the current on-disk metadata signature (`len`, `mtime`, and Unix `dev`/`ino`) for
    /// `filename` at `path` (if `path` is a regular file). Subsequent Phase 1 / Phase 2 lookups
    /// call [`Self::disk_signature_matches`] before trusting cached streaming verdicts.
    pub fn record_file_disk_signature(&mut self, filename: &str, path: &Path) {
        if let Some(sig) = DiskFileSignature::from_path(path) {
            self.file_disk_sigs.insert(filename.to_string(), sig);
        }
    }

    /// Verify that the on-disk file at `path` still matches the disk signature recorded for
    /// `filename` via [`Self::record_file_disk_signature`]. Returns `true` when no signature was
    /// recorded (preserving compatibility for legacy callers and unit tests).
    pub fn disk_signature_matches(&self, filename: &str, path: &Path) -> bool {
        match self.file_disk_sigs.get(filename) {
            Some(expected) => {
                DiskFileSignature::from_path(path).is_some_and(|actual| actual == *expected)
            }
            None => true,
        }
    }

    fn export_verified_snapshot(&self) -> ExportedVerifiedSnapshot {
        let mut verified = HashMap::new();
        let mut verified_file_ids = HashMap::new();
        for (fname, slices) in &self.verified {
            if !slices.is_empty() {
                verified.insert(
                    fname.clone(),
                    slices.iter().map(|(&idx, &ok)| (idx, ok)).collect(),
                );
                if let Some(spec) = self.file_spec(fname) {
                    verified_file_ids.insert(fname.clone(), hex::encode(spec.file_id));
                } else if let Some(fid) = self.restored_verified_fids.get(fname) {
                    verified_file_ids.insert(fname.clone(), hex::encode(fid));
                }
            }
        }
        (verified, verified_file_ids)
    }

    fn export_partial_snapshot(&self) -> ExportedPartialSnapshot {
        let mut partial_runs = HashMap::new();
        let mut uncombinable = HashMap::new();
        for (fname, partials) in &self.partial_crcs {
            let mut runs_vec = Vec::new();
            let mut uncomb_vec = Vec::new();
            for (&sidx, st) in partials {
                match st {
                    PartialSliceCrc::Runs(runs) if !runs.is_empty() => {
                        runs_vec.push((sidx, runs.clone()));
                    }
                    PartialSliceCrc::Runs(_) => {}
                    PartialSliceCrc::Uncombinable => uncomb_vec.push(sidx),
                }
            }
            if !runs_vec.is_empty() {
                partial_runs.insert(fname.clone(), runs_vec);
            }
            if !uncomb_vec.is_empty() {
                uncombinable.insert(fname.clone(), uncomb_vec);
            }
        }
        (partial_runs, uncombinable)
    }

    fn export_aliases_snapshot(&self) -> HashMap<String, String> {
        let mut aliases = HashMap::new();
        for (alias, (fid, _)) in &self.alias_specs {
            aliases.insert(alias.clone(), hex::encode(fid));
        }
        for (alias, fid) in &self.pending_aliases {
            aliases
                .entry(alias.clone())
                .or_insert_with(|| hex::encode(fid));
        }
        aliases
    }

    /// Export all verified slice conclusions and in-progress partial CRC32 runs for clean-shutdown
    /// persistence across restarts.
    pub fn export_snapshot(&self, full_md5_verified: bool) -> StreamingPar2Snapshot {
        let (verified, verified_file_ids) = self.export_verified_snapshot();
        let (partial_runs, uncombinable) = self.export_partial_snapshot();
        let aliases = self.export_aliases_snapshot();
        StreamingPar2Snapshot {
            full_md5_verified,
            verified,
            partial_runs,
            uncombinable,
            aliases,
            verified_file_ids,
        }
    }

    fn restore_snapshot_verified_and_partials(&mut self, snap: &StreamingPar2Snapshot) {
        for (fname, slices) in &snap.verified {
            let entry = self.verified.entry(fname.clone()).or_default();
            for &(sidx, ok) in slices {
                if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(sidx) {
                    v.insert(ok);
                    self.streaming_verified_slices += 1;
                }
            }
        }
        for (fname, partials) in &snap.partial_runs {
            let file_partials = self.partial_crcs.entry(fname.clone()).or_default();
            for (sidx, runs) in partials {
                if !runs.is_empty()
                    && !self
                        .verified
                        .get(fname)
                        .is_some_and(|m| m.contains_key(sidx))
                {
                    file_partials
                        .entry(*sidx)
                        .or_insert_with(|| PartialSliceCrc::Runs(runs.clone()));
                }
            }
        }
        for (fname, uncomb) in &snap.uncombinable {
            let file_partials = self.partial_crcs.entry(fname.clone()).or_default();
            for &sidx in uncomb {
                file_partials.insert(sidx, PartialSliceCrc::Uncombinable);
            }
        }
    }

    fn restore_snapshot_aliases(&mut self, snap: &StreamingPar2Snapshot) {
        let mut snap_fid_counts: HashMap<[u8; 16], usize> = HashMap::new();
        let mut parsed_aliases: Vec<(String, [u8; 16])> = Vec::new();
        for (alias, fid_hex) in &snap.aliases {
            if let Some(fid) = decode_file_id_hex(fid_hex) {
                *snap_fid_counts.entry(fid).or_insert(0) += 1;
                parsed_aliases.push((alias.clone(), fid));
            }
        }
        for (alias, fid) in parsed_aliases {
            if snap_fid_counts.get(&fid).copied().unwrap_or(0) > 1 {
                self.clear_file_state(&alias);
                continue;
            }
            if let Some(reg) = self.specs_by_id.get(&fid) {
                let canonical = reg.canonical_name.clone();
                let length = reg.spec.length;
                let hash_16k = reg.hash_16k;
                let spec = Arc::clone(&reg.spec);
                if self.can_accept_restored_alias(&alias, fid, &canonical, length, hash_16k) {
                    self.alias_specs.insert(alias, (fid, spec));
                } else {
                    self.clear_file_state(&alias);
                }
            } else if !self.is_fid_already_claimed_by_other(fid, &alias) {
                self.pending_aliases.insert(alias, fid);
            } else {
                self.clear_file_state(&alias);
            }
        }
    }

    /// Restore verified slice conclusions and in-progress partial CRC32 runs from a clean-shutdown
    /// snapshot. Registered PAR2 file specs are preserved.
    pub fn restore_snapshot(&mut self, snap: &StreamingPar2Snapshot) {
        if !snap.verified.is_empty() {
            if snap.full_md5_verified {
                self.saw_full_md5_verdicts = true;
            } else {
                self.saw_crc_only_verdicts = true;
            }
        }
        if !snap.partial_runs.is_empty() {
            self.saw_crc_only_verdicts = true;
        }
        self.restore_snapshot_verified_and_partials(snap);
        for (fname, fid_hex) in &snap.verified_file_ids {
            if let Some(fid) = decode_file_id_hex(fid_hex) {
                self.restored_verified_fids.insert(fname.clone(), fid);
            }
        }
        self.restore_snapshot_aliases(snap);
    }

    /// Record pre-computed slice verification results produced off-thread by [`verify_par2_range`].
    pub fn record_verified_slices(&mut self, filename: &str, results: &[(usize, bool)]) {
        self.record_verified_slices_with_mode(filename, results, false);
    }

    /// Record pre-computed slice verification results with an explicit flag indicating whether
    /// those results were computed with `full_md5_verify == true`.
    pub fn record_verified_slices_with_mode(
        &mut self,
        filename: &str,
        results: &[(usize, bool)],
        full_md5_verified: bool,
    ) {
        if results.is_empty() {
            return;
        }
        if full_md5_verified {
            self.saw_full_md5_verdicts = true;
        } else {
            self.saw_crc_only_verdicts = true;
        }
        let entry = self.verified.entry(filename.to_string()).or_default();
        for &(sidx, ok) in results {
            if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(sidx) {
                v.insert(ok);
                self.streaming_verified_slices += 1;
            }
        }
    }

    fn record_slice_verdict_if_vacant(&mut self, filename: &str, slice_idx: usize, is_valid: bool) {
        let entry = self.verified.entry(filename.to_string()).or_default();
        if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(slice_idx) {
            v.insert(is_valid);
            self.streaming_verified_slices += 1;
        }
    }

    /// Accumulate partial or complete per-slice CRC32 fragments produced by
    /// [`compute_par2_range_crc_fragments`], combining adjacent runs via GF(2) CRC32-combine
    /// as segments arrive in any order. Once a slice's full byte range is covered, its final
    /// (zero-padded if trailing) CRC32 is verified against the PAR2 slice checksum immediately.
    pub fn record_slice_crc_fragments(
        &mut self,
        filename: &str,
        fragments: &[Par2SliceCrcFragment],
    ) {
        if fragments.is_empty() {
            return;
        }
        let Some(spec) = self.file_spec(filename) else {
            return;
        };
        let slice_size = spec.slice_size;
        if slice_size == 0 || spec.length == 0 {
            return;
        }
        self.saw_crc_only_verdicts = true;
        let slice_size_usize = slice_size as usize;

        for frag in fragments {
            if frag.rel_len == 0 || frag.slice_idx >= spec.checksums.len() {
                continue;
            }
            let s_start = (frag.slice_idx as u64).saturating_mul(slice_size);
            if s_start >= spec.length {
                continue;
            }
            let expected_data_len = ((spec.length - s_start) as usize).min(slice_size_usize);
            let Some(frag_end) = frag.rel_start.checked_add(frag.rel_len) else {
                continue;
            };
            if frag_end > expected_data_len {
                continue;
            }
            if self
                .verified
                .get(filename)
                .is_some_and(|m| m.contains_key(&frag.slice_idx))
            {
                continue;
            }

            // Fast path: single fragment covers the entire slice and no partial state exists.
            let has_partial = self
                .partial_crcs
                .get(filename)
                .is_some_and(|m| m.contains_key(&frag.slice_idx));
            if frag.rel_start == 0 && frag.rel_len == expected_data_len && !has_partial {
                let final_crc = pad_slice_crc(frag.crc32, expected_data_len, slice_size_usize);
                let is_valid = final_crc == spec.checksums[frag.slice_idx].crc32;
                self.record_slice_verdict_if_vacant(filename, frag.slice_idx, is_valid);
                continue;
            }

            // General path: accumulate and merge disjoint runs via GF(2) CRC32-combine.
            let file_partials = self.partial_crcs.entry(filename.to_string()).or_default();
            let state = file_partials
                .entry(frag.slice_idx)
                .or_insert_with(|| PartialSliceCrc::Runs(Vec::new()));

            let mut mark_uncombinable = false;
            let mut completed_crc: Option<u32> = None;

            if let PartialSliceCrc::Runs(runs) = state {
                match insert_crc_fragment_run(runs, frag, frag_end, expected_data_len) {
                    RunMergeOutcome::Uncombinable => mark_uncombinable = true,
                    RunMergeOutcome::Completed(crc) => completed_crc = Some(crc),
                    RunMergeOutcome::Pending => {}
                }
            }

            if mark_uncombinable {
                *state = PartialSliceCrc::Uncombinable;
            } else if let Some(combined_crc) = completed_crc {
                file_partials.remove(&frag.slice_idx);
                if file_partials.is_empty() {
                    self.partial_crcs.remove(filename);
                }
                let final_crc = pad_slice_crc(combined_crc, expected_data_len, slice_size_usize);
                let is_valid = final_crc == spec.checksums[frag.slice_idx].crc32;
                self.record_slice_verdict_if_vacant(filename, frag.slice_idx, is_valid);
            }
        }
    }

    /// Feed a full contiguous file buffer or aligned slices from download memory.
    /// Any complete PAR2 slice within `[offset, offset + data.len())` is verified immediately!
    pub fn feed_contiguous_range(
        &mut self,
        filename: &str,
        offset: u64,
        data: &[u8],
        file_len: u64,
    ) {
        self.feed_contiguous_range_with_mode(filename, offset, data, file_len, None, false);
    }

    /// Feed a contiguous range from download memory with explicit optional precomputed segment
    /// CRC32 and full-MD5 toggle.
    pub fn feed_contiguous_range_with_mode(
        &mut self,
        filename: &str,
        offset: u64,
        data: &[u8],
        file_len: u64,
        segment_crc32: Option<u32>,
        full_md5_verify: bool,
    ) {
        let Some(spec) = self.file_spec(filename) else {
            return;
        };
        let slice_size = spec.slice_size;
        if slice_size == 0 || data.is_empty() {
            return;
        }
        if full_md5_verify {
            self.saw_full_md5_verdicts = true;
        } else {
            self.saw_crc_only_verdicts = true;
        }
        let end = offset.saturating_add(data.len() as u64);
        let first_slice = (offset / slice_size) as usize;
        let last_slice = if end == 0 {
            0
        } else {
            ((end - 1) / slice_size) as usize
        };
        let slice_size_usize = slice_size as usize;

        let entry = self.verified.entry(filename.to_string()).or_default();
        for sidx in first_slice..=last_slice {
            if sidx >= spec.checksums.len() || entry.contains_key(&sidx) {
                continue;
            }
            let s_start = (sidx as u64) * slice_size;
            let s_end = ((sidx as u64 + 1) * slice_size).min(file_len);
            if s_start >= s_end {
                break;
            }
            if s_start >= offset && s_end <= end {
                let rel_start = (s_start - offset) as usize;
                let rel_end = (s_end - offset) as usize;
                let slice_data = &data[rel_start..rel_end];
                let expected = spec.checksums[sidx];
                let ok = verify_contiguous_slice(
                    slice_data,
                    data.len(),
                    slice_size_usize,
                    expected,
                    segment_crc32,
                    full_md5_verify,
                );
                entry.insert(sidx, ok);
                self.streaming_verified_slices += 1;
            }
        }
    }

    pub fn get_cached_slice_status(&self, filename: &str) -> Option<&BTreeMap<usize, bool>> {
        self.verified.get(filename)
    }

    /// Return cached streaming slice statuses for `filename` only when `filename` is currently
    /// bound (canonically or via verified alias) to `file_id`, preventing cross-set cache
    /// bleed when two PAR2 sets share a filename or an alias collides with another set's name.
    pub fn get_cached_slice_status_for_file(
        &self,
        filename: &str,
        file_id: &[u8; 16],
    ) -> Option<&BTreeMap<usize, bool>> {
        if !self.specs_by_id.is_empty() {
            let spec = self.file_spec(filename)?;
            if &spec.file_id != file_id {
                return None;
            }
            return self.verified.get(filename);
        }
        if let Some(restored_fid) = self.restored_verified_fids.get(filename) {
            if restored_fid != file_id {
                return None;
            }
            return self.verified.get(filename);
        }
        if let Some(pending_fid) = self.pending_aliases.get(filename) {
            if pending_fid != file_id {
                return None;
            }
            return self.verified.get(filename);
        }
        self.verified.get(filename)
    }

    /// Return cached streaming slice statuses for `filename` strictly when `filename` is currently
    /// bound in this verifier to the exact PAR2 file descriptor (`file_id`, `length`, `slice_size`,
    /// non-zero `hash_16k`, and slice checksum table).
    ///
    /// Never falls back to unproven filename lookups or snapshot-only `restored_verified_fids`,
    /// guaranteeing zero possibility of cross-set `slice_size` or checksum-table mismatch even when
    /// two PAR2 sets share a `file_id`.
    pub fn get_cached_slice_status_for_verified_alias(
        &self,
        filename: &str,
        file_id: &[u8; 16],
        expected_len: u64,
        expected_slice_size: u64,
        expected_hash_16k: [u8; 16],
        expected_checksums: &[Par2SliceChecksum],
    ) -> Option<&BTreeMap<usize, bool>> {
        if self.specs_by_id.is_empty() || is_all_zero_md5(expected_len, expected_hash_16k) {
            return None;
        }
        let spec = self.file_spec(filename)?;
        if spec.file_id != *file_id
            || spec.length != expected_len
            || spec.slice_size != expected_slice_size
            || spec.checksums.as_slice() != expected_checksums
        {
            return None;
        }
        if !self
            .specs_by_id
            .get(file_id)
            .is_some_and(|reg| reg.hash_16k == expected_hash_16k)
        {
            return None;
        }
        self.verified.get(filename)
    }
}
