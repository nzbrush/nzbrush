//! Grouping, ordering, and CRC-guided permutation resolution for obfuscated multi-volume RAR sets.

use super::super::io_helpers::{check_cancelled, PasswordCandidate};
use super::super::rar::{
    rar4_derive_aes128_key_iv_cached, AesCbcStreamDecryptor, RarChunkHeaderRef, RarKeyCache,
    RarVolumeHeaderInfo,
};
use super::naming::{
    is_compatible_renamed_split_continuation, is_header_unlocked, parse_rar_volume_with_candidates,
};
use crate::error::{NzbError, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

pub(super) struct ObfuscatedRarVolume {
    path: PathBuf,
    fname_lower: String,
    info: RarVolumeHeaderInfo,
    unlocked_pw: Option<String>,
}

pub(super) fn is_obfuscated_multivolume(info: &RarVolumeHeaderInfo) -> bool {
    info.is_multivolume || info.chunks.iter().any(|c| c.split_before || c.split_after)
}

fn is_obfuscated_first_volume(info: &RarVolumeHeaderInfo) -> bool {
    if !is_header_unlocked(info) {
        return false;
    }
    if let Some(vn) = info.volume_number {
        return vn == 0;
    }
    info.is_first_volume
        || (!info.is_multivolume && !info.chunks.is_empty())
        || info.chunks.first().is_some_and(|c| !c.split_before)
}

fn is_obfuscated_last_volume(info: &RarVolumeHeaderInfo) -> bool {
    is_header_unlocked(info) && info.chunks.last().is_some_and(|c| !c.split_after)
}

fn volumes_share_chunk_filename(a: &RarVolumeHeaderInfo, b: &RarVolumeHeaderInfo) -> bool {
    a.chunks
        .iter()
        .any(|ca| b.chunks.iter().any(|cb| ca.filename == cb.filename))
}

fn is_split_continuation_pair(prev: &RarVolumeHeaderInfo, next: &RarVolumeHeaderInfo) -> bool {
    let (Some(last), Some(first)) = (prev.chunks.last(), next.chunks.first()) else {
        return false;
    };
    if !last.split_after || !first.split_before {
        return false;
    }
    if last.filename == first.filename {
        return true;
    }
    is_compatible_renamed_split_continuation(
        last.is_rar5,
        last.method,
        last.encrypted,
        last.is_solid,
        last.unpacked_size,
        last.unp_unknown,
        last.rar4_salt,
        last.rar5_crypt.as_ref(),
        first,
    )
}

struct DisjointSet {
    parent: Vec<usize>,
}

impl DisjointSet {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent[rb] = ra;
        }
    }
}

/// Partition unlocked multi-volume obfuscated RAR entries (already sharing `(parent_dir,
/// is_rar5, header_encrypted, unlocked_pw)`) into connected archive sets.
fn group_obfuscated_multivolume_indices(entries: &[&ObfuscatedRarVolume]) -> Vec<Vec<usize>> {
    let n = entries.len();
    if n == 0 {
        return Vec::new();
    }
    let mut dsu = DisjointSet::new(n);

    // Pass 1: connect volumes that share a chunk filename or form a split continuation pair.
    for i in 0..n {
        for j in (i + 1)..n {
            let a = entries[i];
            let b = entries[j];
            if a.info.is_rar5 != b.info.is_rar5 {
                continue;
            }
            if a.info.volume_number.is_some() && a.info.volume_number == b.info.volume_number {
                continue;
            }
            if a.info.is_first_volume && b.info.is_first_volume {
                continue;
            }
            if volumes_share_chunk_filename(&a.info, &b.info)
                || is_split_continuation_pair(&a.info, &b.info)
                || is_split_continuation_pair(&b.info, &a.info)
            {
                dsu.union(i, j);
            }
        }
    }

    // Pass 2: attach orphan file-boundary volumes (`!is_first_volume && !split_before`) to an
    // existing compatible multi-volume group ONLY when `is_rar5` matches, the target group has
    // an open tail (`has_next_volume` or `split_after`), and `volume_number` (when present) is
    // contiguous and non-colliding with any other distinct RAR set in the directory.
    {
        let collect_components = |dsu: &mut DisjointSet| -> Vec<Vec<usize>> {
            let mut map: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
            let mut comps: Vec<Vec<usize>> = Vec::new();
            for idx in 0..n {
                let r = dsu.find(idx);
                if let Some(&cidx) = map.get(&r) {
                    comps[cidx].push(idx);
                } else {
                    let cidx = comps.len();
                    map.insert(r, cidx);
                    comps.push(vec![idx]);
                }
            }
            comps
        };

        // 2a. Numbered volumes (RAR5 `MHFL_VOLNUMBER` / RAR4 `EARC_VOLNUMBER`): chain in ascending
        //     `min_vn` order so multi-file non-split sets (vn = 0 -> 1 -> 2) connect cleanly while
        //     never merging across a closed set (`!has_next_volume`), a colliding vn, or a gap into
        //     a second distinct archive set.
        loop {
            let comps = collect_components(&mut dsu);
            let mut merged_any = false;
            let mut orphan_candidates: Vec<(u64, usize, usize)> = Vec::new();
            for (cidx, comp) in comps.iter().enumerate() {
                if !comp
                    .iter()
                    .all(|&i| entries[i].info.is_multivolume && entries[i].info.volume_number.is_some())
                {
                    continue;
                }
                let has_first = comp.iter().any(|&i| {
                    entries[i].info.is_first_volume || entries[i].info.volume_number == Some(0)
                });
                if has_first {
                    continue;
                }
                let (lead_idx, min_vn) = comp
                    .iter()
                    .filter_map(|&i| entries[i].info.volume_number.map(|vn| (i, vn)))
                    .min_by_key(|&(_, vn)| vn)
                    .expect("all numbered");
                let lead_info = &entries[lead_idx].info;
                if lead_info.is_first_volume
                    || lead_info.chunks.first().is_some_and(|c| c.split_before)
                {
                    continue;
                }
                orphan_candidates.push((min_vn, cidx, lead_idx));
            }
            orphan_candidates.sort_by_key(|&(vn, cidx, _)| (vn, cidx));

            for (min_vn, orphan_cidx, lead_idx) in orphan_candidates {
                let orphan_comp = &comps[orphan_cidx];
                let want_rar5 = entries[lead_idx].info.is_rar5;
                let orphan_vns: std::collections::HashSet<u64> = orphan_comp
                    .iter()
                    .filter_map(|&i| entries[i].info.volume_number)
                    .collect();

                let mut compatible_targets: Vec<usize> = Vec::new();
                for (t_cidx, target_comp) in comps.iter().enumerate() {
                    if t_cidx == orphan_cidx {
                        continue;
                    }
                    if !target_comp.iter().all(|&i| {
                        entries[i].info.is_rar5 == want_rar5
                            && entries[i].info.is_multivolume
                            && entries[i].info.volume_number.is_some()
                    }) {
                        continue;
                    }
                    if target_comp
                        .iter()
                        .filter_map(|&i| entries[i].info.volume_number)
                        .any(|vn| orphan_vns.contains(&vn))
                    {
                        continue;
                    }
                    let (tail_idx, max_vn) = target_comp
                        .iter()
                        .filter_map(|&i| entries[i].info.volume_number.map(|vn| (i, vn)))
                        .max_by_key(|&(_, vn)| vn)
                        .expect("all numbered");
                    let tail_info = &entries[tail_idx].info;
                    let tail_open = tail_info.has_next_volume
                        || tail_info.chunks.last().is_some_and(|c| c.split_after);
                    if tail_open && max_vn.saturating_add(1) == min_vn {
                        compatible_targets.push(tail_idx);
                    }
                }

                if compatible_targets.len() == 1 {
                    dsu.union(compatible_targets[0], lead_idx);
                    merged_any = true;
                    break;
                }
            }

            if !merged_any {
                break;
            }
        }

        // 2b. Unnumbered RAR4 multi-volume sets (`!is_rar5 && volume_number.is_none()`): attach
        //     orphan `!is_first_volume && !split_before` volumes only when there is a unique
        //     open-tailed unnumbered RAR4 group in this bucket.
        let comps = collect_components(&mut dsu);
        let unnumbered_rar4_first_groups: Vec<usize> = comps
            .iter()
            .enumerate()
            .filter(|(_, comp)| {
                comp.iter().all(|&i| {
                    !entries[i].info.is_rar5
                        && entries[i].info.is_multivolume
                        && entries[i].info.volume_number.is_none()
                }) && comp.iter().any(|&i| entries[i].info.is_first_volume)
                    && comp.iter().any(|&i| {
                        entries[i].info.has_next_volume
                            && !entries[i].info.chunks.last().is_some_and(|c| c.split_after)
                    })
            })
            .map(|(cidx, _)| cidx)
            .collect();
        if unnumbered_rar4_first_groups.len() == 1 {
            let target_rep = comps[unnumbered_rar4_first_groups[0]][0];
            for (cidx, comp) in comps.iter().enumerate() {
                if cidx == unnumbered_rar4_first_groups[0] {
                    continue;
                }
                let is_unnumbered_orphan = comp.iter().all(|&i| {
                    !entries[i].info.is_rar5
                        && entries[i].info.is_multivolume
                        && entries[i].info.volume_number.is_none()
                        && !entries[i].info.is_first_volume
                }) && comp.iter().any(|&i| {
                    !entries[i]
                        .info
                        .chunks
                        .first()
                        .is_some_and(|c| c.split_before)
                });
                if is_unnumbered_orphan {
                    dsu.union(target_rep, comp[0]);
                }
            }
        }
    }

    let mut root_to_group: std::collections::HashMap<usize, usize> =
        std::collections::HashMap::new();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for i in 0..n {
        let r = dsu.find(i);
        if let Some(&gidx) = root_to_group.get(&r) {
            groups[gidx].push(i);
        } else {
            let gidx = groups.len();
            root_to_group.insert(r, gidx);
            groups.push(vec![i]);
        }
    }
    groups
}

fn cmp_obfuscated_tiebreak(
    a: &ObfuscatedRarVolume,
    b: &ObfuscatedRarVolume,
    preferred_first: Option<&Path>,
) -> std::cmp::Ordering {
    let pref_a = preferred_first.is_some_and(|fp| a.path.as_path() != fp);
    let pref_b = preferred_first.is_some_and(|fp| b.path.as_path() != fp);
    a.fname_lower
        .cmp(&b.fname_lower)
        .then_with(|| pref_a.cmp(&pref_b))
        .then_with(|| a.path.cmp(&b.path))
}

fn pick_next_rar4_volume(
    prev: Option<&ObfuscatedRarVolume>,
    pool: &[&ObfuscatedRarVolume],
) -> usize {
    if let Some(prev) = prev {
        if let Some(last) = prev.info.chunks.last().filter(|last| last.split_after) {
            pool.iter()
                .position(|cand| {
                    matches!(
                        cand.info.chunks.as_slice(),
                        [first]
                            if first.split_before
                                && first.split_after
                                && first.filename == last.filename
                    )
                })
                .or_else(|| {
                    pool.iter().position(|cand| {
                        cand.info.chunks.first().is_some_and(|first| {
                            first.split_before && first.filename == last.filename
                        })
                    })
                })
                .or_else(|| {
                    pool.iter().position(|cand| {
                        matches!(cand.info.chunks.as_slice(), [first] if first.split_after)
                            && is_split_continuation_pair(&prev.info, &cand.info)
                    })
                })
                .or_else(|| {
                    pool.iter()
                        .position(|cand| is_split_continuation_pair(&prev.info, &cand.info))
                })
                .unwrap_or(0)
        } else {
            pool.iter()
                .position(|cand| cand.info.chunks.first().is_some_and(|c| !c.split_before))
                .unwrap_or(0)
        }
    } else if pool.len() > 1 {
        pool.iter()
            .enumerate()
            .position(|(idx, cand)| {
                !pool.iter().enumerate().any(|(j, other)| {
                    j != idx && is_split_continuation_pair(&other.info, &cand.info)
                })
            })
            .unwrap_or(0)
    } else {
        0
    }
}

fn partition_obfuscated_rar4_volumes<'a>(
    group: &[&'a ObfuscatedRarVolume],
) -> (
    Vec<&'a ObfuscatedRarVolume>,
    Vec<&'a ObfuscatedRarVolume>,
    Vec<&'a ObfuscatedRarVolume>,
) {
    let any_marked_first = group.iter().any(|v| v.info.is_first_volume);
    let mut first_vols: Vec<&'a ObfuscatedRarVolume> = Vec::new();
    let mut middle_vols: Vec<&'a ObfuscatedRarVolume> = Vec::new();
    let mut last_vols: Vec<&'a ObfuscatedRarVolume> = Vec::new();
    for &v in group {
        let is_first = if any_marked_first {
            v.info.is_first_volume
        } else {
            v.info.chunks.first().is_some_and(|c| !c.split_before)
        };
        if is_first {
            first_vols.push(v);
        } else if is_obfuscated_last_volume(&v.info) {
            last_vols.push(v);
        } else {
            middle_vols.push(v);
        }
    }
    (first_vols, middle_vols, last_vols)
}

/// Deterministically order volumes belonging to one obfuscated multi-volume RAR set.
/// Volumes carrying `volume_number` (RAR5 `MHFL_VOLNUMBER` or RAR4 `EARC_VOLNUMBER`) sort by
/// exact volume index, with missing-number fallbacks placing first volumes at `0` and terminal
/// volumes (`!last.split_after`) at `usize::MAX`. Legacy RAR4 sets without `volume_number` place
/// the first volume first, the terminal volume last, and chain intermediate volumes by
/// split-chunk continuity (`last.filename == next.first.filename`).
fn order_obfuscated_rar_group<'a>(
    group: &mut Vec<&'a ObfuscatedRarVolume>,
    preferred_first: Option<&Path>,
) {
    group.sort_by(|a, b| cmp_obfuscated_tiebreak(a, b, preferred_first));
    if group.len() <= 1 {
        return;
    }

    if group.iter().any(|v| v.info.volume_number.is_some()) {
        let any_vol_zero = group.iter().any(|v| v.info.volume_number == Some(0));
        let any_marked_first = group.iter().any(|v| v.info.is_first_volume);
        let fallback_ord = |v: &ObfuscatedRarVolume| -> usize {
            if v.info.is_first_volume
                || (!any_vol_zero && !any_marked_first && is_obfuscated_first_volume(&v.info))
            {
                0
            } else if is_obfuscated_last_volume(&v.info) {
                usize::MAX
            } else {
                usize::MAX / 2
            }
        };
        group.sort_by(|a, b| {
            let ord_a = a
                .info
                .volume_number
                .map(|v| usize::try_from(v).unwrap_or(usize::MAX - 1))
                .unwrap_or_else(|| fallback_ord(a));
            let ord_b = b
                .info
                .volume_number
                .map(|v| usize::try_from(v).unwrap_or(usize::MAX - 1))
                .unwrap_or_else(|| fallback_ord(b));
            ord_a
                .cmp(&ord_b)
                .then_with(|| cmp_obfuscated_tiebreak(a, b, preferred_first))
        });
        return;
    }

    let (first_vols, mut middle_vols, mut last_vols) = partition_obfuscated_rar4_volumes(group);

    let mut ordered: Vec<&'a ObfuscatedRarVolume> = Vec::with_capacity(group.len());
    ordered.extend(first_vols);

    while !middle_vols.is_empty() {
        let idx = pick_next_rar4_volume(ordered.last().copied(), &middle_vols);
        ordered.push(middle_vols.remove(idx));
    }
    while !last_vols.is_empty() {
        let idx = pick_next_rar4_volume(ordered.last().copied(), &last_vols);
        ordered.push(last_vols.remove(idx));
    }
    *group = ordered;
}

const MAX_OBFUSCATED_RAR4_CRC_REORDER_BYTES: u64 = 512 * 1024 * 1024;

fn stream_hash_disk_slice(
    path: &Path,
    data_offset: u64,
    byte_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Option<crc32fast::Hasher>> {
    check_cancelled(cancel)?;
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    if f.seek(SeekFrom::Start(data_offset)).is_err() {
        return Ok(None);
    }
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = byte_len;
    while remaining > 0 {
        check_cancelled(cancel)?;
        let to_read = (buf.len() as u64).min(remaining) as usize;
        let n = match f.read(&mut buf[..to_read]) {
            Ok(0) => return Ok(None),
            Ok(n) => n,
            Err(_) => return Ok(None),
        };
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(Some(hasher))
}

struct PlainPermSearch<'a> {
    middle_hashers: &'a [crc32fast::Hasher],
    last_hasher: &'a crc32fast::Hasher,
    expected_crc32: u32,
    cancel: Option<&'a AtomicBool>,
    used: Vec<bool>,
    cur_perm: Vec<usize>,
    found: Option<Vec<usize>>,
    matches: usize,
}

impl PlainPermSearch<'_> {
    fn dfs(&mut self, depth: usize, acc_hasher: crc32fast::Hasher) -> Result<()> {
        if self.matches > 1 {
            return Ok(());
        }
        check_cancelled(self.cancel)?;
        let k = self.middle_hashers.len();
        if depth == k {
            let mut h = acc_hasher;
            h.combine(self.last_hasher);
            if h.finalize() == self.expected_crc32 {
                self.matches += 1;
                if self.matches == 1 {
                    self.found = Some(self.cur_perm.clone());
                }
            }
            return Ok(());
        }
        for i in 0..k {
            if self.used[i] {
                continue;
            }
            self.used[i] = true;
            self.cur_perm.push(i);
            let mut next_h = acc_hasher.clone();
            next_h.combine(&self.middle_hashers[i]);
            self.dfs(depth + 1, next_h)?;
            self.cur_perm.pop();
            self.used[i] = false;
            if self.matches > 1 {
                return Ok(());
            }
        }
        Ok(())
    }
}

/// Precomputed AES-128-CBC chunk summary for a specific starting alignment phase `p = offset % 16`.
/// Decrypting each chunk once per reachable phase reduces evaluating any permutation of middle
/// volumes to O(1) bridge-block / first-block XORs plus `crc32fast::Hasher::combine`.
enum EncryptedPhaseChunk {
    Short {
        raw: [u8; 15],
        len: usize,
    },
    Blocks {
        prefix: [u8; 15],
        prefix_len: usize,
        first_block_ecb: Option<[u8; 16]>,
        tail_hasher: crc32fast::Hasher,
        tail_pt_len: u64,
        last_block_ct: Option<[u8; 16]>,
        suffix: [u8; 15],
        suffix_len: usize,
    },
}

struct EncryptedPhaseBuilder {
    phase: usize,
    short: bool,
    raw: [u8; 15],
    raw_len: usize,
    s: u64,
    m: u64,
    aligned_end: u64,
    prefix: [u8; 15],
    prefix_len: usize,
    dec: Option<AesCbcStreamDecryptor>,
    first_block_ecb: [u8; 16],
    ecb_filled: usize,
    tail_hasher: crc32fast::Hasher,
    tail_pt_len: u64,
    max_tail_bytes: u64,
    last_block_ct: [u8; 16],
    suffix: [u8; 15],
    suffix_len: usize,
}

impl EncryptedPhaseBuilder {
    fn new(phase: usize, pack_size: u64, key: &[u8; 16], max_tail_bytes: u64) -> Self {
        if (phase as u64) + pack_size < 16 {
            return Self {
                phase,
                short: true,
                raw: [0u8; 15],
                raw_len: pack_size as usize,
                s: 0,
                m: 0,
                aligned_end: 0,
                prefix: [0u8; 15],
                prefix_len: 0,
                dec: None,
                first_block_ecb: [0u8; 16],
                ecb_filled: 0,
                tail_hasher: crc32fast::Hasher::new(),
                tail_pt_len: 0,
                max_tail_bytes,
                last_block_ct: [0u8; 16],
                suffix: [0u8; 15],
                suffix_len: 0,
            };
        }
        let s_usize = (16 - phase) % 16;
        let s = s_usize as u64;
        let rem = pack_size - s;
        let m = rem / 16;
        let r = (rem % 16) as usize;
        let aligned_end = s + m * 16;
        Self {
            phase,
            short: false,
            raw: [0u8; 15],
            raw_len: 0,
            s,
            m,
            aligned_end,
            prefix: [0u8; 15],
            prefix_len: s_usize,
            dec: (m > 0).then(|| AesCbcStreamDecryptor::new(key, &[0u8; 16])),
            first_block_ecb: [0u8; 16],
            ecb_filled: 0,
            tail_hasher: crc32fast::Hasher::new(),
            tail_pt_len: 0,
            max_tail_bytes,
            last_block_ct: [0u8; 16],
            suffix: [0u8; 15],
            suffix_len: r,
        }
    }

    fn feed(&mut self, pos: u64, data: &[u8], pt_scratch: &mut Vec<u8>) {
        let end = pos + data.len() as u64;
        if self.short {
            let lo = pos as usize;
            self.raw[lo..lo + data.len()].copy_from_slice(data);
            return;
        }
        if self.s > 0 {
            let lo = pos;
            let hi = end.min(self.s);
            if lo < hi {
                let src = &data[(lo - pos) as usize..(hi - pos) as usize];
                self.prefix[lo as usize..hi as usize].copy_from_slice(src);
            }
        }
        if self.m > 0 {
            let lo = pos.max(self.s);
            let hi = end.min(self.aligned_end);
            if lo < hi {
                let src = &data[(lo - pos) as usize..(hi - pos) as usize];
                pt_scratch.clear();
                self.dec.as_mut().unwrap().decrypt_into(src, pt_scratch);
                let mut slice: &[u8] = pt_scratch.as_slice();
                if self.ecb_filled < 16 && !slice.is_empty() {
                    let need = (16 - self.ecb_filled).min(slice.len());
                    self.first_block_ecb[self.ecb_filled..self.ecb_filled + need]
                        .copy_from_slice(&slice[..need]);
                    self.ecb_filled += need;
                    slice = &slice[need..];
                }
                if !slice.is_empty() && self.tail_pt_len < self.max_tail_bytes {
                    let take =
                        (self.max_tail_bytes - self.tail_pt_len).min(slice.len() as u64) as usize;
                    self.tail_hasher.update(&slice[..take]);
                    self.tail_pt_len += take as u64;
                }
            }
            let last_start = self.aligned_end - 16;
            let llo = pos.max(last_start);
            let lhi = end.min(self.aligned_end);
            if llo < lhi {
                let src = &data[(llo - pos) as usize..(lhi - pos) as usize];
                let dst_off = (llo - last_start) as usize;
                self.last_block_ct[dst_off..dst_off + src.len()].copy_from_slice(src);
            }
        }
        if self.suffix_len > 0 {
            let lo = pos.max(self.aligned_end);
            let hi = end;
            if lo < hi {
                let src = &data[(lo - pos) as usize..(hi - pos) as usize];
                let dst_off = (lo - self.aligned_end) as usize;
                self.suffix[dst_off..dst_off + src.len()].copy_from_slice(src);
            }
        }
    }

    fn finish(self) -> EncryptedPhaseChunk {
        if self.short {
            EncryptedPhaseChunk::Short {
                raw: self.raw,
                len: self.raw_len,
            }
        } else {
            debug_assert!(self.m == 0 || self.ecb_filled == 16);
            EncryptedPhaseChunk::Blocks {
                prefix: self.prefix,
                prefix_len: self.prefix_len,
                first_block_ecb: (self.m > 0).then_some(self.first_block_ecb),
                tail_hasher: self.tail_hasher,
                tail_pt_len: self.tail_pt_len,
                last_block_ct: (self.m > 0).then_some(self.last_block_ct),
                suffix: self.suffix,
                suffix_len: self.suffix_len,
            }
        }
    }
}

fn precompute_encrypted_phase_chunks(
    path: &Path,
    data_offset: u64,
    pack_size: u64,
    key: &[u8; 16],
    phase_mask: u16,
    max_tail_bytes_for_phase: impl Fn(usize) -> u64,
    cancel: Option<&AtomicBool>,
) -> Result<Option<[Option<EncryptedPhaseChunk>; 16]>> {
    check_cancelled(cancel)?;
    let mut builders: Vec<EncryptedPhaseBuilder> = Vec::new();
    for phase in 0..16usize {
        if (phase_mask & (1u16 << phase)) != 0 {
            builders.push(EncryptedPhaseBuilder::new(
                phase,
                pack_size,
                key,
                max_tail_bytes_for_phase(phase),
            ));
        }
    }
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    if f.seek(SeekFrom::Start(data_offset)).is_err() {
        return Ok(None);
    }
    let mut buf = [0u8; 64 * 1024];
    let mut pt_scratch = Vec::with_capacity(64 * 1024 + 16);
    let mut pos = 0u64;
    while pos < pack_size {
        check_cancelled(cancel)?;
        let to_read = (buf.len() as u64).min(pack_size - pos) as usize;
        let n = match f.read(&mut buf[..to_read]) {
            Ok(0) => return Ok(None),
            Ok(n) => n,
            Err(_) => return Ok(None),
        };
        let chunk = &buf[..n];
        for b in &mut builders {
            b.feed(pos, chunk, &mut pt_scratch);
        }
        pos += n as u64;
    }
    let mut out: [Option<EncryptedPhaseChunk>; 16] = std::array::from_fn(|_| None);
    for b in builders {
        let phase = b.phase;
        out[phase] = Some(b.finish());
    }
    Ok(Some(out))
}

struct EcbBlockDecryptor {
    dec: AesCbcStreamDecryptor,
    last_fed: [u8; 16],
    scratch: Vec<u8>,
}

impl EcbBlockDecryptor {
    fn new(key: &[u8; 16]) -> Self {
        Self {
            dec: AesCbcStreamDecryptor::new(key, &[0u8; 16]),
            last_fed: [0u8; 16],
            scratch: Vec::with_capacity(16),
        }
    }

    fn decrypt_block(&mut self, block: &[u8; 16]) -> [u8; 16] {
        self.scratch.clear();
        self.dec.decrypt_into(block, &mut self.scratch);
        let mut out = [0u8; 16];
        for (dst, (&pt, &prev)) in out
            .iter_mut()
            .zip(self.scratch.iter().zip(self.last_fed.iter()))
        {
            *dst = pt ^ prev;
        }
        self.last_fed = *block;
        out
    }
}

#[derive(Clone)]
struct EncStreamCrcState {
    hasher: crc32fast::Hasher,
    pt_offset: u64,
    prev_ct: [u8; 16],
    pending: [u8; 16],
    pending_len: usize,
}

fn apply_encrypted_phase_chunk(
    state: &mut EncStreamCrcState,
    chunk: &EncryptedPhaseChunk,
    unpacked_size: u64,
    ecb: &mut EcbBlockDecryptor,
) {
    match chunk {
        EncryptedPhaseChunk::Short { raw, len } => {
            state.pending[state.pending_len..state.pending_len + *len]
                .copy_from_slice(&raw[..*len]);
            state.pending_len += *len;
        }
        EncryptedPhaseChunk::Blocks {
            prefix,
            prefix_len,
            first_block_ecb,
            tail_hasher,
            tail_pt_len,
            last_block_ct,
            suffix,
            suffix_len,
        } => {
            if state.pending_len > 0 {
                debug_assert_eq!(state.pending_len + *prefix_len, 16);
                let mut bridge_ct = [0u8; 16];
                bridge_ct[..state.pending_len].copy_from_slice(&state.pending[..state.pending_len]);
                bridge_ct[state.pending_len..16].copy_from_slice(&prefix[..*prefix_len]);
                let mut bridge_pt = ecb.decrypt_block(&bridge_ct);
                for (b, &prev) in bridge_pt.iter_mut().zip(state.prev_ct.iter()) {
                    *b ^= prev;
                }
                let take = unpacked_size.saturating_sub(state.pt_offset).min(16) as usize;
                if take > 0 {
                    state.hasher.update(&bridge_pt[..take]);
                    state.pt_offset += take as u64;
                }
                state.prev_ct = bridge_ct;
                state.pending_len = 0;
            }
            if let Some(ecb0) = first_block_ecb {
                let mut pt0 = *ecb0;
                for (b, &prev) in pt0.iter_mut().zip(state.prev_ct.iter()) {
                    *b ^= prev;
                }
                let take = unpacked_size.saturating_sub(state.pt_offset).min(16) as usize;
                if take > 0 {
                    state.hasher.update(&pt0[..take]);
                    state.pt_offset += take as u64;
                }
            }
            if *tail_pt_len > 0 {
                debug_assert!(state.pt_offset + *tail_pt_len <= unpacked_size);
                state.hasher.combine(tail_hasher);
                state.pt_offset += *tail_pt_len;
            }
            if let Some(last_ct) = last_block_ct {
                state.prev_ct = *last_ct;
            }
            if *suffix_len > 0 {
                state.pending[..*suffix_len].copy_from_slice(&suffix[..*suffix_len]);
                state.pending_len = *suffix_len;
            }
        }
    }
}

struct EncPermSearch<'a> {
    middle_phases: &'a [[Option<EncryptedPhaseChunk>; 16]],
    last_phase_chunk: &'a EncryptedPhaseChunk,
    unpacked_size: u64,
    expected_crc32: u32,
    ecb: EcbBlockDecryptor,
    cancel: Option<&'a AtomicBool>,
    used: Vec<bool>,
    cur_perm: Vec<usize>,
    found: Option<Vec<usize>>,
    matches: usize,
}

impl EncPermSearch<'_> {
    fn dfs(&mut self, depth: usize, state: EncStreamCrcState) -> Result<()> {
        if self.matches > 1 {
            return Ok(());
        }
        check_cancelled(self.cancel)?;
        let k = self.middle_phases.len();
        if depth == k {
            let mut final_state = state;
            apply_encrypted_phase_chunk(
                &mut final_state,
                self.last_phase_chunk,
                self.unpacked_size,
                &mut self.ecb,
            );
            if final_state.pt_offset == self.unpacked_size
                && final_state.hasher.finalize() == self.expected_crc32
            {
                self.matches += 1;
                if self.matches == 1 {
                    self.found = Some(self.cur_perm.clone());
                }
            }
            return Ok(());
        }
        for i in 0..k {
            if self.used[i] {
                continue;
            }
            let Some(chunk) = self.middle_phases[i][state.pending_len].as_ref() else {
                continue;
            };
            self.used[i] = true;
            self.cur_perm.push(i);
            let mut next_state = state.clone();
            apply_encrypted_phase_chunk(&mut next_state, chunk, self.unpacked_size, &mut self.ecb);
            self.dfs(depth + 1, next_state)?;
            self.cur_perm.pop();
            self.used[i] = false;
            if self.matches > 1 {
                return Ok(());
            }
        }
        Ok(())
    }
}

fn rar4_split_chunks_compatible(a: &RarChunkHeaderRef, b: &RarChunkHeaderRef) -> bool {
    a.filename == b.filename
        || is_compatible_renamed_split_continuation(
            a.is_rar5,
            a.method,
            a.encrypted,
            a.is_solid,
            a.unpacked_size,
            a.unp_unknown,
            a.rar4_salt,
            a.rar5_crypt.as_ref(),
            b,
        )
}

struct Rar4SpanMatch {
    perm: Vec<usize>,
    matched_pw: Option<String>,
}

struct Rar4SpanResolveOutcome {
    matched: Option<Rar4SpanMatch>,
    used_bytes: u64,
}

impl Rar4SpanResolveOutcome {
    fn none(used_bytes: u64) -> Self {
        Self {
            matched: None,
            used_bytes,
        }
    }
}

/// Resolve the middle-volume permutation for a single stored (`method == 0x30`) legacy RAR4
/// split-file span (`first_vol`, `2..=6` single-chunk continuation `middle_vols`, `last_vol`).
///
/// Streams each chunk once (plain or AES-128-CBC decrypted across arbitrary split boundaries) and
/// tests all middle-volume permutations via `crc32fast::Hasher::combine`. Returns `matched: Some`
/// only when a unique permutation reproduces `last_chunk.file_crc32`, with `used_bytes == 0` when
/// rejected cheaply before disk I/O.
#[allow(clippy::too_many_arguments)]
fn resolve_stored_rar4_span_middle_perm(
    first_vol: &ObfuscatedRarVolume,
    middle_vols: &[&ObfuscatedRarVolume],
    last_vol: &ObfuscatedRarVolume,
    passwords: &[PasswordCandidate],
    preferred_pw: Option<&str>,
    confirmed_rar350_mode: Option<bool>,
    max_bytes: u64,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<Rar4SpanResolveOutcome> {
    check_cancelled(cancel)?;
    let k = middle_vols.len();
    if !(2..=6).contains(&k) {
        return Ok(Rar4SpanResolveOutcome::none(0));
    }

    let (Some(first_chunk), Some(last_chunk)) =
        (first_vol.info.chunks.last(), last_vol.info.chunks.first())
    else {
        return Ok(Rar4SpanResolveOutcome::none(0));
    };
    if first_chunk.is_rar5
        || last_chunk.is_rar5
        || first_chunk.split_before
        || !first_chunk.split_after
        || !last_chunk.split_before
        || last_chunk.split_after
        || first_chunk.method != 0x30
        || last_chunk.method != 0x30
        || !last_chunk.has_crc32
        || first_chunk.encrypted != last_chunk.encrypted
        || first_chunk.rar4_salt != last_chunk.rar4_salt
        || !rar4_split_chunks_compatible(first_chunk, last_chunk)
    {
        return Ok(Rar4SpanResolveOutcome::none(0));
    }

    let mut middle_chunks: Vec<&RarChunkHeaderRef> = Vec::with_capacity(k);
    let mut middle_total_packed: u64 = 0;
    let mut unpacked_size: u64 = 0;
    if !first_chunk.unp_unknown {
        unpacked_size = unpacked_size.max(first_chunk.unpacked_size);
    }
    if !last_chunk.unp_unknown {
        unpacked_size = unpacked_size.max(last_chunk.unpacked_size);
    }
    for mv in middle_vols {
        if mv.info.chunks.len() != 1 {
            return Ok(Rar4SpanResolveOutcome::none(0));
        }
        let mc = &mv.info.chunks[0];
        if mc.is_rar5
            || !mc.split_before
            || !mc.split_after
            || mc.method != 0x30
            || mc.encrypted != first_chunk.encrypted
            || mc.rar4_salt != first_chunk.rar4_salt
            || !rar4_split_chunks_compatible(first_chunk, mc)
        {
            return Ok(Rar4SpanResolveOutcome::none(0));
        }
        if !mc.unp_unknown {
            unpacked_size = unpacked_size.max(mc.unpacked_size);
        }
        let Some(next_mid) = middle_total_packed.checked_add(mc.pack_size) else {
            return Ok(Rar4SpanResolveOutcome::none(0));
        };
        middle_total_packed = next_mid;
        middle_chunks.push(mc);
    }

    if unpacked_size == 0 {
        return Ok(Rar4SpanResolveOutcome::none(0));
    }
    let Some(last_offset) = first_chunk.pack_size.checked_add(middle_total_packed) else {
        return Ok(Rar4SpanResolveOutcome::none(0));
    };
    let Some(total_packed) = last_offset.checked_add(last_chunk.pack_size) else {
        return Ok(Rar4SpanResolveOutcome::none(0));
    };
    let last_offset_ok = if first_chunk.encrypted {
        // An encrypted stored RAR4 split may put only trailing AES-128-CBC padding bytes
        // (`1..=15`) into the final volume (`last_offset > unpacked_size`). Requiring
        // `(last_offset / 16) * 16 <= unpacked_size` guarantees every complete 16-byte AES
        // block inside `first` or any `middle` chunk lies strictly within `unpacked_size`,
        // so middle `tail_hasher`s never hash past `unpacked_size`.
        (last_offset / 16) * 16 <= unpacked_size
            && !(last_offset > unpacked_size && last_chunk.pack_size == 0)
    } else {
        last_offset <= unpacked_size
    };
    if total_packed > max_bytes || total_packed < unpacked_size || !last_offset_ok {
        return Ok(Rar4SpanResolveOutcome::none(0));
    }

    let expected_crc32 = last_chunk.file_crc32;

    if !first_chunk.encrypted {
        let Some(first_hasher) = stream_hash_disk_slice(
            &first_chunk.volume_path,
            first_chunk.data_offset,
            first_chunk.pack_size,
            cancel,
        )?
        else {
            return Ok(Rar4SpanResolveOutcome::none(total_packed));
        };
        let mut middle_hashers = Vec::with_capacity(k);
        for mc in &middle_chunks {
            let Some(h) =
                stream_hash_disk_slice(&mc.volume_path, mc.data_offset, mc.pack_size, cancel)?
            else {
                return Ok(Rar4SpanResolveOutcome::none(total_packed));
            };
            middle_hashers.push(h);
        }
        let last_hash_len = unpacked_size - last_offset;
        let Some(last_hasher) = stream_hash_disk_slice(
            &last_chunk.volume_path,
            last_chunk.data_offset,
            last_hash_len,
            cancel,
        )?
        else {
            return Ok(Rar4SpanResolveOutcome::none(total_packed));
        };

        let mut search = PlainPermSearch {
            middle_hashers: &middle_hashers,
            last_hasher: &last_hasher,
            expected_crc32,
            cancel,
            used: vec![false; k],
            cur_perm: Vec::with_capacity(k),
            found: None,
            matches: 0,
        };
        search.dfs(0, first_hasher)?;
        if search.matches == 1 {
            if let Some(perm) = search.found {
                return Ok(Rar4SpanResolveOutcome {
                    matched: Some(Rar4SpanMatch {
                        perm,
                        matched_pw: None,
                    }),
                    used_bytes: total_packed,
                });
            }
        }
        return Ok(Rar4SpanResolveOutcome::none(total_packed));
    }

    let full_block_bytes = (total_packed / 16) * 16;
    if full_block_bytes < unpacked_size || total_packed - unpacked_size > 16 {
        return Ok(Rar4SpanResolveOutcome::none(0));
    }

    let mut candidate_pws: Vec<&str> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    if let Some(pw) = preferred_pw {
        if seen.insert(pw) {
            candidate_pws.push(pw);
        }
    }
    for cand in passwords {
        if seen.insert(cand.value.as_str()) {
            candidate_pws.push(cand.value.as_str());
        }
    }
    if candidate_pws.is_empty() {
        return Ok(Rar4SpanResolveOutcome::none(0));
    }

    let p0 = (first_chunk.pack_size % 16) as usize;
    let mut phase_masks: Vec<u16> = Vec::with_capacity(k);
    for i in 0..k {
        let mut mask = 1u16 << p0;
        for (j, mc) in middle_chunks.iter().enumerate() {
            if j == i {
                continue;
            }
            let shift = (mc.pack_size % 16) as u32;
            mask |= mask.rotate_left(shift);
        }
        phase_masks.push(mask);
    }
    let last_phase = (last_offset % 16) as usize;
    let last_s = (16 - last_phase) % 16;
    let last_max_tail = unpacked_size.saturating_sub(last_offset + last_s as u64 + 16);

    let mut disk_budget_used = 0u64;
    for pw in candidate_pws {
        let pw_long = pw.encode_utf16().count() >= 28;
        let modes: &[bool] = if let Some(m) = confirmed_rar350_mode {
            if m {
                &[true]
            } else {
                &[false]
            }
        } else if pw_long {
            &[true, false]
        } else {
            &[true]
        };

        for &mode in modes {
            check_cancelled(cancel)?;
            let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                pw,
                first_chunk.rar4_salt.as_ref(),
                mode,
                cancel,
                Some(&mut *key_cache),
            )?;
            disk_budget_used = total_packed;
            let Some(mut first_arr) = precompute_encrypted_phase_chunks(
                &first_chunk.volume_path,
                first_chunk.data_offset,
                first_chunk.pack_size,
                &aes_key,
                1u16 << 0,
                |_| unpacked_size.saturating_sub(16),
                cancel,
            )?
            else {
                return Ok(Rar4SpanResolveOutcome::none(disk_budget_used));
            };
            let first_phase_chunk = first_arr[0].take().expect("phase 0 precomputed");

            let mut middle_phases: Vec<[Option<EncryptedPhaseChunk>; 16]> = Vec::with_capacity(k);
            for (idx, mc) in middle_chunks.iter().enumerate() {
                let Some(arr) = precompute_encrypted_phase_chunks(
                    &mc.volume_path,
                    mc.data_offset,
                    mc.pack_size,
                    &aes_key,
                    phase_masks[idx],
                    |_| u64::MAX,
                    cancel,
                )?
                else {
                    return Ok(Rar4SpanResolveOutcome::none(disk_budget_used));
                };
                middle_phases.push(arr);
            }

            let Some(mut last_arr) = precompute_encrypted_phase_chunks(
                &last_chunk.volume_path,
                last_chunk.data_offset,
                last_chunk.pack_size,
                &aes_key,
                1u16 << last_phase,
                |_| last_max_tail,
                cancel,
            )?
            else {
                return Ok(Rar4SpanResolveOutcome::none(disk_budget_used));
            };
            let last_phase_chunk = last_arr[last_phase]
                .take()
                .expect("last volume phase precomputed");

            let mut ecb = EcbBlockDecryptor::new(&aes_key);
            let mut init_state = EncStreamCrcState {
                hasher: crc32fast::Hasher::new(),
                pt_offset: 0,
                prev_ct: iv,
                pending: [0u8; 16],
                pending_len: 0,
            };
            apply_encrypted_phase_chunk(
                &mut init_state,
                &first_phase_chunk,
                unpacked_size,
                &mut ecb,
            );

            let mut search = EncPermSearch {
                middle_phases: &middle_phases,
                last_phase_chunk: &last_phase_chunk,
                unpacked_size,
                expected_crc32,
                ecb,
                cancel,
                used: vec![false; k],
                cur_perm: Vec::with_capacity(k),
                found: None,
                matches: 0,
            };
            search.dfs(0, init_state)?;
            if search.matches == 1 {
                if let Some(perm) = search.found {
                    return Ok(Rar4SpanResolveOutcome {
                        matched: Some(Rar4SpanMatch {
                            perm,
                            matched_pw: Some(pw.to_string()),
                        }),
                        used_bytes: total_packed,
                    });
                }
            }
        }
    }

    Ok(Rar4SpanResolveOutcome::none(disk_budget_used))
}

/// Fallback ordering for legacy pre-RAR3.6 obfuscated multi-volume RAR4 sets that lack
/// `EARC_VOLNUMBER` (`volume_number == None` on all volumes).
///
/// Expects `group` to have already been chain-ordered by [`order_obfuscated_rar_group`], so every
/// split file `F` spanning `2..=6` pure continuation-only middle volumes occupies a contiguous
/// slice `[start_idx ..= end_idx]`. Scans every stored (`method == 0x30`) split-file span in the
/// group and reorders its middle volumes in place whenever a unique permutation reproduces `F`'s
/// whole-file CRC32.
fn resolve_ambiguous_rar4_group_order<'a>(
    group: &mut [&'a ObfuscatedRarVolume],
    passwords: &[PasswordCandidate],
    unlocked_pw: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<()> {
    check_cancelled(cancel)?;
    if group.len() < 4 {
        return Ok(());
    }

    let confirmed_rar350_mode = group.iter().find_map(|v| v.info.confirmed_rar350_mode);
    // For `-hp` archives whose headers were already unlocked, only try `unlocked_pw` rather than
    // spending KDF rounds on unrelated candidates if a span is corrupt or ambiguous.
    let span_passwords: &[PasswordCandidate] = if unlocked_pw.is_some() {
        &[]
    } else {
        passwords
    };
    let mut remaining_budget = MAX_OBFUSCATED_RAR4_CRC_REORDER_BYTES;
    let mut known_pw: Option<String> = unlocked_pw.map(str::to_string);

    let mut i = 0usize;
    while i + 3 < group.len() {
        check_cancelled(cancel)?;
        let Some(start_chunk) = group[i].info.chunks.last() else {
            i += 1;
            continue;
        };
        if start_chunk.is_rar5
            || start_chunk.split_before
            || !start_chunk.split_after
            || start_chunk.method != 0x30
        {
            i += 1;
            continue;
        }

        let mut j = i + 1;
        while j < group.len() {
            let mv = group[j];
            if mv.info.chunks.len() != 1 {
                break;
            }
            let mc = &mv.info.chunks[0];
            if mc.is_rar5
                || !mc.split_before
                || !mc.split_after
                || mc.method != 0x30
                || mc.encrypted != start_chunk.encrypted
                || mc.rar4_salt != start_chunk.rar4_salt
                || !rar4_split_chunks_compatible(start_chunk, mc)
            {
                break;
            }
            j += 1;
        }

        let mid_len = j - (i + 1);
        if j < group.len() && (2..=6).contains(&mid_len) && remaining_budget > 0 {
            let closes_span = group[j].info.chunks.first().is_some_and(|end_chunk| {
                !end_chunk.is_rar5
                    && end_chunk.split_before
                    && !end_chunk.split_after
                    && end_chunk.method == 0x30
                    && end_chunk.has_crc32
                    && end_chunk.encrypted == start_chunk.encrypted
                    && end_chunk.rar4_salt == start_chunk.rar4_salt
                    && rar4_split_chunks_compatible(start_chunk, end_chunk)
            });
            if closes_span {
                let outcome = resolve_stored_rar4_span_middle_perm(
                    group[i],
                    &group[i + 1..j],
                    group[j],
                    span_passwords,
                    known_pw.as_deref(),
                    confirmed_rar350_mode,
                    remaining_budget,
                    cancel,
                    key_cache,
                )?;
                remaining_budget = remaining_budget.saturating_sub(outcome.used_bytes);
                if let Some(m) = outcome.matched {
                    let reordered: Vec<&'a ObfuscatedRarVolume> =
                        m.perm.iter().map(|&idx| group[i + 1 + idx]).collect();
                    group[i + 1..j].copy_from_slice(&reordered);
                    if known_pw.is_none() {
                        known_pw = m.matched_pw;
                    }
                }
            }
        }

        // Advance to `j` (not `j + 1`): `group[j]` may close this file in `chunks[0]` and start
        // the next split file in `chunks.last()`, while `group[i + 1..j]` were single-chunk
        // `split_before && split_after` continuations that cannot start a span.
        i = j;
    }

    Ok(())
}

impl ObfuscatedRarVolume {
    pub(super) fn new(
        path: PathBuf,
        fname_lower: String,
        info: RarVolumeHeaderInfo,
        unlocked_pw: Option<String>,
    ) -> Self {
        Self {
            path,
            fname_lower,
            info,
            unlocked_pw,
        }
    }
}

/// Group, order, and (for ambiguous unnumbered RAR4 spans) CRC-resolve the obfuscated
/// multi-volume set containing `entries[0]`, returning the ordered volume paths.
pub(super) fn order_obfuscated_set_for_first(
    entries: &[ObfuscatedRarVolume],
    first_volume: &Path,
    passwords: &[PasswordCandidate],
    unlocked_pw: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<Vec<PathBuf>> {
    let refs: Vec<&ObfuscatedRarVolume> = entries.iter().collect();
    let groups = group_obfuscated_multivolume_indices(&refs);
    let mut matched: Vec<&ObfuscatedRarVolume> = groups
        .into_iter()
        .find(|g| g.contains(&0))
        .map(|g| g.into_iter().map(|idx| refs[idx]).collect())
        .unwrap_or_else(|| vec![refs[0]]);
    order_obfuscated_rar_group(&mut matched, Some(first_volume));
    if !matched[0].info.is_rar5 && matched.iter().all(|v| v.info.volume_number.is_none()) {
        resolve_ambiguous_rar4_group_order(
            &mut matched,
            passwords,
            unlocked_pw,
            cancel,
            key_cache,
        )?;
    }
    Ok(matched.into_iter().map(|v| v.path.clone()).collect())
}

/// Partition an obfuscated RAR directory bucket into standalone archives, multi-volume sets
/// (emitting each set's ordered first volume), and locked encrypted-header archives (emitting
/// one deterministic representative).
pub(super) fn select_obfuscated_group_entrypoints(
    files: Vec<(&PathBuf, String)>,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<Vec<PathBuf>> {
    let mut selected = Vec::new();
    let mut preferred_pw: Option<String> = None;
    let mut locked: Vec<ObfuscatedRarVolume> = Vec::new();
    let mut unlocked_standalone: Vec<ObfuscatedRarVolume> = Vec::new();
    let mut unlocked_multi: Vec<ObfuscatedRarVolume> = Vec::new();

    for (p, fname_lower) in files {
        check_cancelled(cancel)?;
        match parse_rar_volume_with_candidates(
            p,
            passwords,
            preferred_pw.as_deref(),
            cancel,
            key_cache,
        ) {
            Ok((info, unlocked_pw)) => {
                if unlocked_pw.is_some() && preferred_pw.is_none() {
                    preferred_pw = unlocked_pw.clone();
                }
                let entry = ObfuscatedRarVolume {
                    path: p.clone(),
                    fname_lower,
                    info,
                    unlocked_pw,
                };
                if !is_header_unlocked(&entry.info) {
                    locked.push(entry);
                } else if is_obfuscated_multivolume(&entry.info) {
                    unlocked_multi.push(entry);
                } else {
                    unlocked_standalone.push(entry);
                }
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            Err(_) => {}
        }
    }

    for entry in unlocked_standalone {
        if entry.info.is_first_volume || !entry.info.chunks.is_empty() {
            selected.push(entry.path);
        }
    }

    let mut bucket_order: Vec<(bool, bool, Option<String>)> = Vec::new();
    let mut buckets: std::collections::HashMap<(bool, bool, Option<String>), Vec<usize>> =
        std::collections::HashMap::new();
    for (idx, entry) in unlocked_multi.iter().enumerate() {
        let bkey = (
            entry.info.is_rar5,
            entry.info.header_encrypted,
            entry.unlocked_pw.clone(),
        );
        if !buckets.contains_key(&bkey) {
            bucket_order.push(bkey.clone());
        }
        buckets.entry(bkey).or_default().push(idx);
    }
    for bkey in bucket_order {
        let Some(idxs) = buckets.remove(&bkey) else {
            continue;
        };
        let refs: Vec<&ObfuscatedRarVolume> = idxs.iter().map(|&i| &unlocked_multi[i]).collect();
        for comp in group_obfuscated_multivolume_indices(&refs) {
            let mut group: Vec<&ObfuscatedRarVolume> = comp.into_iter().map(|i| refs[i]).collect();
            order_obfuscated_rar_group(&mut group, None);
            if let Some(first) = group.first() {
                selected.push(first.path.clone());
            }
        }
    }

    if !locked.is_empty() {
        locked.sort_by(|a, b| {
            b.info
                .is_first_volume
                .cmp(&a.info.is_first_volume)
                .then_with(|| a.fname_lower.cmp(&b.fname_lower))
                .then_with(|| a.path.cmp(&b.path))
        });
        selected.push(locked[0].path.clone());
    }

    Ok(selected)
}
