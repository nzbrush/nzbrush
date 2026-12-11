use super::io_helpers::{
    check_cancelled, create_unique_rar_extract_file, detect_archive_format, is_cancelled,
    map_write_io_error, safe_join_extract_path, ArchiveFormat, ExtractOptions, ExtractOutcome,
    ExtractReport, PasswordCandidate,
};
use super::rar::{
    create_rar4_volumes_real, decode_rar_file_payload_ex, decode_rar_file_to_file,
    decode_rar_file_to_file_with_options, parse_any_rar_volume, parse_rar_volume_headers_from_file,
    parse_rar_volume_headers_from_file_cached, parse_rar_volume_headers_from_file_cancellable,
    rar4_derive_aes128_key_iv_cached, rar5_derive_keys_cached, rar5_mac_blake2, rar5_mac_crc32,
    AesCbcStreamDecryptor, Blake2spHasher, Rar5EncryptionInfo, Rar5StreamDecoder,
    RarArchiveDecoderState, RarChunkDiskSlice, RarChunkHeaderRef, RarDecodeFailure,
    RarFileStreamSpec, RarKeyCache, RarVolumeHeaderInfo,
};
use crate::error::{NzbError, Result};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

fn rar_format_label(fmt: ArchiveFormat) -> &'static str {
    match fmt {
        ArchiveFormat::Rar5 => "RAR5",
        ArchiveFormat::Rar4 => "RAR4",
        _ => "RAR",
    }
}

fn path_basename(path: &Path) -> std::borrow::Cow<'_, str> {
    path.file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| path.to_string_lossy())
}

/// Returns true when a `split_before` continuation chunk whose header filename differs from the
/// active in-flight split entry (for example, when a release tool renames the entry only in
/// `part01.rar` while `part02..partN` retain the pre-rename name) is structurally compatible with
/// the active entry and can safely continue streaming under `part01.rar`'s filename (matching
/// official UnRAR behavior).
#[allow(clippy::too_many_arguments)]
fn is_compatible_renamed_split_continuation(
    entry_is_rar5: bool,
    entry_method: u8,
    entry_encrypted: bool,
    entry_is_solid: bool,
    entry_unpacked_size: u64,
    entry_unp_unknown: bool,
    entry_rar4_salt: Option<[u8; 8]>,
    entry_rar5_crypt: Option<&Rar5EncryptionInfo>,
    ch: &RarChunkHeaderRef,
) -> bool {
    if entry_is_rar5 != ch.is_rar5
        || entry_method != ch.method
        || entry_encrypted != ch.encrypted
        || entry_is_solid != ch.is_solid
    {
        return false;
    }
    if !entry_unp_unknown
        && !ch.unp_unknown
        && entry_unpacked_size > 0
        && ch.unpacked_size > 0
        && entry_unpacked_size != ch.unpacked_size
    {
        return false;
    }
    if entry_rar4_salt != ch.rar4_salt {
        return false;
    }
    if let (Some(a), Some(b)) = (entry_rar5_crypt, ch.rar5_crypt.as_ref()) {
        if a.salt != b.salt || a.iv != b.iv || a.lg2_count != b.lg2_count {
            return false;
        }
    }
    true
}

/// Read entries from a single RAR4 or RAR5 archive in memory (stored or compressed, used by NZB container import).
pub fn read_rar_stored_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let info = parse_any_rar_volume(data)?;
    if info.header_encrypted {
        return Err(NzbError::Archive(
            "Encrypted RAR container not supported for NZB auto-import".into(),
        ));
    }
    let mut out = Vec::new();
    let mut dec_state = RarArchiveDecoderState::new();
    for ch in info.chunks {
        if ch.encrypted {
            return Err(NzbError::Archive(
                "Encrypted RAR container not supported for NZB auto-import".into(),
            ));
        }
        let plain = decode_rar_file_payload_ex(
            ch.is_rar5,
            &ch.data,
            ch.unpacked_size,
            ch.unp_unknown,
            ch.file_crc32,
            ch.has_crc32,
            ch.method,
            ch.unp_ver,
            ch.is_solid,
            ch.use_large_dc,
            ch.dict_size,
            false,
            ch.rar4_salt,
            ch.rar5_crypt.as_ref(),
            None,
            &mut dec_state,
        )
        .map_err(|e| match e {
            RarDecodeFailure::WrongPassword => NzbError::Archive("Encrypted RAR entry".into()),
            RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => {
                NzbError::Archive(m)
            }
            RarDecodeFailure::Cancelled => NzbError::Cancelled,
        })?;
        out.push((ch.filename, plain));
    }
    Ok(out)
}

/// Convenience wrapper for creating RAR4 stored volumes with real RAR4 AES-128-CBC + SHA-1 encryption when password is set.
pub fn create_rar4_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    create_rar4_volumes_real(files, output_dir, volume_names, false, password)
}

fn is_header_unlocked(info: &RarVolumeHeaderInfo) -> bool {
    !info.header_encrypted || info.header_decrypted_ok || !info.chunks.is_empty()
}

fn parse_rar_volume_with_candidates(
    path: &Path,
    passwords: &[PasswordCandidate],
    preferred_pw: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<(RarVolumeHeaderInfo, Option<String>)> {
    check_cancelled(cancel)?;
    let info =
        parse_rar_volume_headers_from_file_cached(path, None, cancel, Some(&mut *key_cache))?;
    if !info.header_encrypted {
        return Ok((info, None));
    }

    let mut tried: std::collections::HashSet<&str> = std::collections::HashSet::new();
    if let Some(pw) = preferred_pw {
        tried.insert(pw);
        check_cancelled(cancel)?;
        match parse_rar_volume_headers_from_file_cached(
            path,
            Some(pw),
            cancel,
            Some(&mut *key_cache),
        ) {
            Ok(dec) if is_header_unlocked(&dec) => {
                return Ok((dec, Some(pw.to_string())));
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            _ => {}
        }
    }

    for cand in passwords {
        if !tried.insert(cand.value.as_str()) {
            continue;
        }
        check_cancelled(cancel)?;
        match parse_rar_volume_headers_from_file_cached(
            path,
            Some(&cand.value),
            cancel,
            Some(&mut *key_cache),
        ) {
            Ok(dec) if is_header_unlocked(&dec) => {
                return Ok((dec, Some(cand.value.clone())));
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            _ => {}
        }
    }

    Ok((info, None))
}

struct ObfuscatedRarVolume {
    path: PathBuf,
    fname_lower: String,
    info: RarVolumeHeaderInfo,
    unlocked_pw: Option<String>,
}

fn is_obfuscated_multivolume(info: &RarVolumeHeaderInfo) -> bool {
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
            if a.info.volume_number.is_some() && a.info.volume_number == b.info.volume_number {
                continue;
            }
            if !a.info.is_rar5 && a.info.is_first_volume && b.info.is_first_volume {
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

    // Pass 2: for RAR4/RAR5 multi-volume archives whose files happen not to span volume
    // boundaries, connect all volumes in the bucket when every volume carries a distinct
    // `volume_number`.
    if entries
        .iter()
        .all(|e| e.info.is_multivolume && e.info.volume_number.is_some())
    {
        let mut seen_vns = std::collections::HashSet::with_capacity(n);
        if entries
            .iter()
            .all(|e| e.info.volume_number.is_some_and(|vn| seen_vns.insert(vn)))
        {
            for i in 1..n {
                dsu.union(0, i);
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

/// Strip a numeric deduplication suffix `.N` (`N >= 1`, ASCII digits with no leading zero)
/// produced by `deduplicate_job_filename` — either before the final extension
/// (e.g. `nr.part1.1.rar` -> `("nr.part1.rar", 1)`, `foo.1.r00` -> `("foo.r00", 1)`,
/// `foo.1.rar` -> `("foo.rar", 1)`, `obf.1.bin` -> `("obf.bin", 1)`) or at the end of an
/// extensionless filename (e.g. `obf.1` -> `("obf", 1)`, `.hidden.1` -> `(".hidden", 1)`).
///
/// Rejects leading-zero tokens (`.0`, `.01`, `.001`) and RAR legacy extensions (`.r00`) so
/// numbered split sets (`.7z.001`, `.part01.rar`) are never misclassified.
pub fn strip_dedup_numeric_suffix(leaf: &str) -> Option<(String, usize)> {
    fn parse_positive_no_leading_zero(s: &str) -> Option<usize> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<usize>().ok().filter(|&n| n >= 1)
    }

    let dot_pos = leaf.rfind('.')?;
    if dot_pos == 0 || dot_pos + 1 >= leaf.len() {
        return None;
    }

    let before_ext = &leaf[..dot_pos];
    let ext = &leaf[dot_pos..];

    // Primary pattern: `<stem>.<N>.<ext>` (e.g. `nr.part1.1.rar`, `foo.1.r00`, `obf.1.bin`).
    if let Some(d2) = before_ext.rfind('.') {
        if d2 > 0 {
            if let Some(num) = parse_positive_no_leading_zero(&before_ext[d2 + 1..]) {
                return Some((format!("{}{}", &before_ext[..d2], ext), num));
            }
        }
    }

    // Secondary pattern: extensionless `<stem>.<N>` or `.hidden.<N>`.
    if let Some(num) = parse_positive_no_leading_zero(&ext[1..]) {
        return Some((before_ext.to_string(), num));
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileOverlapStats {
    len_a: u64,
    len_b: u64,
    exact_equal: bool,
    matching_nonzero_bytes: u64,
    a_zero_where_b_nonzero: u64,
    b_zero_where_a_nonzero: u64,
    nonzero_conflicts: u64,
    a_all_zero: bool,
    b_all_zero: bool,
}

impl FileOverlapStats {
    fn is_clean_zero_hole_or_truncated_pair(&self) -> bool {
        self.nonzero_conflicts == 0
            && self.matching_nonzero_bytes >= 7
            && (self.exact_equal
                || self.a_zero_where_b_nonzero > 0
                || self.b_zero_where_a_nonzero > 0
                || self.len_a != self.len_b)
    }

    /// True if `b` is strictly more complete than `a` (zero-hole or truncation dominance).
    fn b_strictly_dominates_a(&self) -> bool {
        self.nonzero_conflicts == 0
            && self.b_zero_where_a_nonzero == 0
            && self.len_b >= self.len_a
            && (self.a_zero_where_b_nonzero > 0 || self.len_b > self.len_a)
    }

    /// True if `a` is strictly more complete than `b` (zero-hole or truncation dominance).
    fn a_strictly_dominates_b(&self) -> bool {
        self.nonzero_conflicts == 0
            && self.a_zero_where_b_nonzero == 0
            && self.len_a >= self.len_b
            && (self.b_zero_where_a_nonzero > 0 || self.len_a > self.len_b)
    }
}

/// Stream-compare two files in 64 KiB chunks to classify exact equality, missing-segment zero
/// holes, truncation, or distinct non-zero content in O(1) memory.
///
/// Early-aborts once `nonzero_conflicts >= 64` so genuinely distinct archives exit on the first
/// chunk without scanning large payloads.
fn compare_file_overlap(
    a: &Path,
    b: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<FileOverlapStats> {
    const CONFLICT_EARLY_ABORT: u64 = 64;
    check_cancelled(cancel)?;
    let mut fa = File::open(a)?;
    let mut fb = File::open(b)?;
    let len_a = fa.metadata()?.len();
    let len_b = fb.metadata()?.len();
    let common_len = len_a.min(len_b);

    let mut buf_a = vec![0u8; 64 * 1024];
    let mut buf_b = vec![0u8; 64 * 1024];
    let mut remaining = common_len;

    let mut matching_nonzero_bytes = 0u64;
    let mut a_zero_where_b_nonzero = 0u64;
    let mut b_zero_where_a_nonzero = 0u64;
    let mut nonzero_conflicts = 0u64;
    let mut a_all_zero = true;
    let mut b_all_zero = true;

    while remaining > 0 {
        check_cancelled(cancel)?;
        let want = (remaining as usize).min(buf_a.len());
        fa.read_exact(&mut buf_a[..want])?;
        fb.read_exact(&mut buf_b[..want])?;
        remaining -= want as u64;

        let sa = &buf_a[..want];
        let sb = &buf_b[..want];
        if sa == sb {
            let nz = sa.iter().filter(|&&x| x != 0).count() as u64;
            if nz > 0 {
                matching_nonzero_bytes += nz;
                a_all_zero = false;
                b_all_zero = false;
            }
            continue;
        }

        for (&ba, &bb) in sa.iter().zip(sb.iter()) {
            if ba == bb {
                if ba != 0 {
                    matching_nonzero_bytes += 1;
                    a_all_zero = false;
                    b_all_zero = false;
                }
            } else if ba == 0 {
                b_all_zero = false;
                a_zero_where_b_nonzero += 1;
            } else if bb == 0 {
                a_all_zero = false;
                b_zero_where_a_nonzero += 1;
            } else {
                a_all_zero = false;
                b_all_zero = false;
                nonzero_conflicts += 1;
                if nonzero_conflicts >= CONFLICT_EARLY_ABORT {
                    return Ok(FileOverlapStats {
                        len_a,
                        len_b,
                        exact_equal: false,
                        matching_nonzero_bytes,
                        a_zero_where_b_nonzero,
                        b_zero_where_a_nonzero,
                        nonzero_conflicts,
                        a_all_zero,
                        b_all_zero,
                    });
                }
            }
        }
    }

    if len_a > common_len && a_all_zero {
        let mut tail_rem = (len_a - common_len).min(256 * 1024);
        while tail_rem > 0 {
            check_cancelled(cancel)?;
            let want = (tail_rem as usize).min(buf_a.len());
            fa.read_exact(&mut buf_a[..want])?;
            tail_rem -= want as u64;
            if buf_a[..want].iter().any(|&x| x != 0) {
                a_all_zero = false;
                break;
            }
        }
    }
    if len_b > common_len && b_all_zero {
        let mut tail_rem = (len_b - common_len).min(256 * 1024);
        while tail_rem > 0 {
            check_cancelled(cancel)?;
            let want = (tail_rem as usize).min(buf_b.len());
            fb.read_exact(&mut buf_b[..want])?;
            tail_rem -= want as u64;
            if buf_b[..want].iter().any(|&x| x != 0) {
                b_all_zero = false;
                break;
            }
        }
    }

    let exact_equal = len_a == len_b
        && a_zero_where_b_nonzero == 0
        && b_zero_where_a_nonzero == 0
        && nonzero_conflicts == 0;

    Ok(FileOverlapStats {
        len_a,
        len_b,
        exact_equal,
        matching_nonzero_bytes,
        a_zero_where_b_nonzero,
        b_zero_where_a_nonzero,
        nonzero_conflicts,
        a_all_zero,
        b_all_zero,
    })
}

fn rar_volume_headers_match_same_volume(a: &RarVolumeHeaderInfo, b: &RarVolumeHeaderInfo) -> bool {
    if a.is_rar5 != b.is_rar5
        || a.is_multivolume != b.is_multivolume
        || a.is_first_volume != b.is_first_volume
        || a.header_encrypted != b.header_encrypted
    {
        return false;
    }
    if let (Some(va), Some(vb)) = (a.volume_number, b.volume_number) {
        if va != vb {
            return false;
        }
    } else if a.volume_number.is_some() != b.volume_number.is_some() {
        return false;
    }
    if a.chunks.len() != b.chunks.len() {
        return false;
    }
    if a.chunks.is_empty() && a.volume_number.is_none() {
        return false;
    }
    a.chunks.iter().zip(b.chunks.iter()).all(|(ca, cb)| {
        ca.filename == cb.filename
            && ca.unpacked_size == cb.unpacked_size
            && ca.unp_unknown == cb.unp_unknown
            && ca.pack_size == cb.pack_size
            && ca.method == cb.method
            && ca.split_before == cb.split_before
            && ca.split_after == cb.split_after
            && ca.encrypted == cb.encrypted
            && (!(ca.has_crc32 && cb.has_crc32) || ca.file_crc32 == cb.file_crc32)
            && (ca.blake2sp.is_none() || cb.blake2sp.is_none() || ca.blake2sp == cb.blake2sp)
    })
}

/// Returns true when `damaged` (which may lack RAR magic due to a leading-zero seg0 hole or
/// header damage) is a damaged/zeroed duplicate copy of the valid RAR volume `intact`.
fn is_damaged_duplicate_of_intact(
    intact: &Path,
    damaged: &Path,
    base_is_multivol: bool,
    dup_has_own_companions: bool,
    cancel: Option<&AtomicBool>,
) -> Result<bool> {
    let stats = match compare_file_overlap(intact, damaged, cancel) {
        Ok(s) => s,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(_) => return Ok(false),
    };
    if stats.len_a == 0 {
        return Ok(false);
    }
    if stats.exact_equal {
        return Ok(true);
    }
    // Damaged missing-segment copy is typically <= intact length (same yEnc total or truncated).
    if stats.len_b > stats.len_a {
        return Ok(false);
    }
    // Pure zero-hole / truncated copy sharing identical non-zero bytes with `intact`.
    if stats.nonzero_conflicts == 0 && stats.matching_nonzero_bytes >= 16 {
        return Ok(true);
    }
    // Leading-zero/all-zero (or empty) orphan duplicate of a known multi-volume RAR member.
    if stats.b_all_zero && base_is_multivol && !dup_has_own_companions {
        return Ok(true);
    }
    // Small header bit-corruption tolerance when almost all remaining non-zero bytes match.
    if stats.matching_nonzero_bytes >= 64
        && stats.nonzero_conflicts <= 32
        && stats.nonzero_conflicts.saturating_mul(100) < stats.matching_nonzero_bytes
    {
        return Ok(true);
    }
    Ok(false)
}

/// Structural proof that two valid-magic RAR files in the same directory — where `dup_path`
/// carries a `deduplicate_job_filename` `.N` suffix of `base_path` — are duplicate copies of the
/// same RAR volume rather than two genuinely distinct archives.
fn is_confirmed_rar_volume_duplicate(
    base_path: &Path,
    dup_path: &Path,
    base_is_named_multivol: bool,
    dup_has_own_companions: bool,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<bool> {
    check_cancelled(cancel)?;
    let (Some(fmt_base), Some(fmt_dup)) = (
        detect_archive_format(base_path),
        detect_archive_format(dup_path),
    ) else {
        return Ok(false);
    };
    if !matches!(fmt_base, ArchiveFormat::Rar4 | ArchiveFormat::Rar5) || fmt_base != fmt_dup {
        return Ok(false);
    }

    let base_hdr = parse_rar_volume_with_candidates(base_path, passwords, None, cancel, key_cache);
    if matches!(base_hdr, Err(NzbError::Cancelled)) {
        return Err(NzbError::Cancelled);
    }
    let preferred_pw = base_hdr.as_ref().ok().and_then(|(_, pw)| pw.as_deref());
    let dup_hdr =
        parse_rar_volume_with_candidates(dup_path, passwords, preferred_pw, cancel, key_cache);
    if matches!(dup_hdr, Err(NzbError::Cancelled)) {
        return Err(NzbError::Cancelled);
    }

    match (base_hdr, dup_hdr) {
        (Ok((info_b, _)), Ok((info_d, _))) => {
            if is_header_unlocked(&info_b) && is_header_unlocked(&info_d) {
                let both_multivol = (info_b.is_multivolume || is_obfuscated_multivolume(&info_b))
                    && (info_d.is_multivolume || is_obfuscated_multivolume(&info_d));
                let headers_match = rar_volume_headers_match_same_volume(&info_b, &info_d);

                if headers_match {
                    // Orphan multi-volume duplicate (e.g. `nr.part1.1.rar` or `nr.part2.1.rar`):
                    // matching volume headers are conclusive in O(1) without reading payloads.
                    if both_multivol && !dup_has_own_companions {
                        return Ok(true);
                    }
                    // Single-volume duplicate (e.g. `pack.rar` + `pack.1.rar`) or complete
                    // legacy sibling set (`foo.1.rar` + `foo.1.r00`): confirm byte identity or
                    // clean zero-hole copy so genuinely distinct archives are never merged.
                    let stats = compare_file_overlap(base_path, dup_path, cancel)?;
                    return Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair());
                }

                // Both parsed cleanly with disagreeing unlocked headers:
                // - Distinct single-volume archives (`pack.rar` with `a.txt` vs `pack.1.rar` with
                //   `b.txt`, or same filename with different CRC32): NEVER merge.
                if !info_b.is_multivolume && !info_d.is_multivolume {
                    return Ok(false);
                }
                // - Distinct multi-volume sets whose first member filename already differs: never merge.
                if let (Some(cb), Some(cd)) = (info_b.chunks.first(), info_d.chunks.first()) {
                    if cb.filename != cd.filename {
                        return Ok(false);
                    }
                }
                // - Multi-volume where a trailing zero-hole truncated ENDARC or later chunks:
                //   accept only if byte overlap confirms exact equality or a clean zero-hole copy.
                let stats = compare_file_overlap(base_path, dup_path, cancel)?;
                Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair())
            } else {
                // Header-locked `-hp` archive (wrong or missing password): accept exact byte
                // identity or a clean zero-hole copy (distinct `-hp` archives use distinct salts/IVs).
                let stats = compare_file_overlap(base_path, dup_path, cancel)?;
                Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair())
            }
        }
        (Ok((info_b, _)), Err(_)) => {
            let is_mv = base_is_named_multivol
                || info_b.is_multivolume
                || is_obfuscated_multivolume(&info_b);
            is_damaged_duplicate_of_intact(
                base_path,
                dup_path,
                is_mv,
                dup_has_own_companions,
                cancel,
            )
        }
        (Err(_), Ok((info_d, _))) => {
            let is_mv = base_is_named_multivol
                || info_d.is_multivolume
                || is_obfuscated_multivolume(&info_d);
            is_damaged_duplicate_of_intact(
                dup_path,
                base_path,
                is_mv,
                dup_has_own_companions,
                cancel,
            )
        }
        (Err(_), Err(_)) => {
            let stats = match compare_file_overlap(base_path, dup_path, cancel) {
                Ok(s) => s,
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(_) => return Ok(false),
            };
            Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair())
        }
    }
}

/// One logical volume slot in a discovered RAR set, together with any dedup-suffixed alternate
/// copies and damaged/zero-seg0 sibling files belonging to that slot.
#[derive(Debug, Clone)]
pub(super) struct RarVolumeSlot {
    /// Ordered candidate volume paths with valid RAR magic (`candidates[0]` is primary).
    pub(super) candidates: Vec<PathBuf>,
    /// Duplicate or damaged sibling files for this slot lacking valid RAR magic (e.g. zeroed
    /// seg0), kept so successful extraction records them in `ExtractReport::source_volumes`.
    pub(super) damaged_siblings: Vec<PathBuf>,
}

/// Ordered RAR volume slots plus attached duplicate/damaged sibling files for one archive set.
#[derive(Debug, Clone)]
pub(super) struct DiscoveredRarSet {
    pub(super) slots: Vec<RarVolumeSlot>,
}

impl DiscoveredRarSet {
    pub(super) fn single(path: PathBuf) -> Self {
        Self {
            slots: vec![RarVolumeSlot {
                candidates: vec![path],
                damaged_siblings: Vec::new(),
            }],
        }
    }

    pub(super) fn primary_volumes(&self) -> Vec<PathBuf> {
        self.slots
            .iter()
            .filter_map(|s| s.candidates.first().cloned())
            .collect()
    }

    /// All primary, alternate, and damaged-sibling paths belonging to this RAR set
    /// (primary volumes first, then alternates and damaged siblings, deduplicated).
    pub(super) fn all_source_volumes(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for slot in &self.slots {
            if let Some(first) = slot.candidates.first() {
                if seen.insert(first.clone()) {
                    out.push(first.clone());
                }
            }
        }
        for slot in &self.slots {
            for alt in slot.candidates.iter().skip(1) {
                if seen.insert(alt.clone()) {
                    out.push(alt.clone());
                }
            }
            for dmg in &slot.damaged_siblings {
                if seen.insert(dmg.clone()) {
                    out.push(dmg.clone());
                }
            }
        }
        out
    }
}

fn dir_has_own_legacy_companions(
    dir_files: &[PathBuf],
    fname_lower: &str,
    self_path: &Path,
) -> bool {
    let Some(parsed) = parse_rar_volume_name(fname_lower) else {
        return false;
    };
    if parsed.scheme != RarVolumeScheme::Legacy {
        return false;
    }
    let stem_lower = parsed.stem.to_ascii_lowercase();
    dir_files.iter().any(|other| {
        if other == self_path {
            return false;
        }
        let Some(ofname) = other
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
        else {
            return false;
        };
        let Some(op) = parse_rar_volume_name(&ofname) else {
            return false;
        };
        op.scheme == RarVolumeScheme::Legacy
            && op.order != parsed.order
            && op.stem.eq_ignore_ascii_case(&stem_lower)
            && matches!(
                detect_archive_format(other),
                Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
            )
    })
}

/// Attach dedup-suffixed duplicate/damaged siblings (and any damaged unsuffixed base if `slot_vol`
/// itself is a dedup-suffixed rescue) in `dir_files` to `slot`.
fn attach_duplicate_siblings_for_volume(
    slot: &mut RarVolumeSlot,
    slot_vol: &Path,
    dir_files: &[PathBuf],
    is_multivol: bool,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<()> {
    let vol_lower = slot_vol
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let self_stripped = strip_dedup_numeric_suffix(&vol_lower);

    let mut alts: Vec<(usize, String, PathBuf)> = Vec::new();
    let mut damaged: Vec<(String, PathBuf)> = Vec::new();

    for p in dir_files {
        check_cancelled(cancel)?;
        if p == slot_vol || super::rar_recovery::is_rar_rev_file(p) {
            continue;
        }
        let Some(fname) = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
        else {
            continue;
        };

        // Case A: `p` is a dedup-suffixed copy of `slot_vol` (`nr.part1.1.rar` -> `nr.part1.rar`).
        if let Some((base_name, dedup_num)) = strip_dedup_numeric_suffix(&fname) {
            if base_name == vol_lower {
                let dup_has_own = dir_has_own_legacy_companions(dir_files, &fname, p);
                let is_rar = matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                );
                if is_rar {
                    if is_confirmed_rar_volume_duplicate(
                        slot_vol,
                        p,
                        is_multivol,
                        dup_has_own,
                        passwords,
                        cancel,
                        key_cache,
                    )? {
                        alts.push((dedup_num, fname, p.clone()));
                    }
                } else if is_damaged_duplicate_of_intact(
                    slot_vol,
                    p,
                    is_multivol,
                    dup_has_own,
                    cancel,
                )? {
                    damaged.push((fname, p.clone()));
                }
                continue;
            }
        }

        // Case B: `slot_vol` itself is a dedup-suffixed rescue (e.g. `bbb.1.bin` or `pack.1.rar`)
        // and `p` is its damaged unsuffixed base (`bbb.bin` or `pack.rar`) lacking RAR magic.
        if let Some((ref self_base, _)) = self_stripped {
            if fname == *self_base {
                let is_rar = matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                );
                if !is_rar
                    && is_damaged_duplicate_of_intact(slot_vol, p, is_multivol, false, cancel)?
                {
                    damaged.push((fname, p.clone()));
                }
            }
        }
    }

    alts.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, _, p) in alts {
        if !slot.candidates.contains(&p) {
            slot.candidates.push(p);
        }
    }
    damaged.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, p) in damaged {
        if !slot.candidates.contains(&p) && !slot.damaged_siblings.contains(&p) {
            slot.damaged_siblings.push(p);
        }
    }
    Ok(())
}

/// Discover and order RAR4/RAR5 volumes belonging to the same set, including obfuscated names.
pub fn discover_rar_volumes(first_volume: &Path, all_files: &[PathBuf]) -> Result<Vec<PathBuf>> {
    discover_rar_volumes_cancellable(first_volume, all_files, None)
}

pub(super) fn discover_rar_volumes_cancellable(
    first_volume: &Path,
    all_files: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>> {
    discover_rar_volumes_with_passwords(first_volume, all_files, &[], cancel)
}

/// Discover and order RAR4/RAR5 volumes belonging to the same set, including obfuscated names
/// and `-hp` (encrypted-header) archives using `passwords` and a shared `RarKeyCache`.
pub fn discover_rar_volumes_with_passwords(
    first_volume: &Path,
    all_files: &[PathBuf],
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>> {
    let discovered = discover_rar_set_with_passwords(first_volume, all_files, passwords, cancel)?;
    Ok(discovered.primary_volumes())
}

/// Discover ordered RAR4/RAR5 volume slots together with dedup-suffixed alternate copies and
/// damaged/zero-seg0 sibling copies in the same directory.
pub(super) fn discover_rar_set_with_passwords(
    first_volume: &Path,
    all_files: &[PathBuf],
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<DiscoveredRarSet> {
    check_cancelled(cancel)?;
    let first_name = first_volume
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // Volumes of one set live side by side. Callers pass a recursive job listing, so a
    // same-named set in a sibling directory (`CD1/x.r00`, `CD2/x.r00`) must not be mixed in.
    let first_dir = first_volume.parent();
    let mut dir_files: Vec<PathBuf> = Vec::new();
    let mut seen_dir_paths: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    if first_volume.exists() && seen_dir_paths.insert(first_volume.to_path_buf()) {
        dir_files.push(first_volume.to_path_buf());
    }
    for p in all_files {
        check_cancelled(cancel)?;
        if p.parent() == first_dir && p.exists() && seen_dir_paths.insert(p.clone()) {
            dir_files.push(p.clone());
        }
    }

    let first_fmt = detect_archive_format(first_volume)
        .filter(|f| matches!(f, ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
    let mut key_cache = RarKeyCache::default();

    // Determine effective named-set identity for `first_volume`: if `first_volume` is a rescued
    // dedup-suffixed first volume (e.g. `nr.part1.1.rar` when `nr.part1.rar` has zeroed seg0 and
    // `nr.part2..4.rar` exist), adopt the unsuffixed base's `(scheme, stem, order)`.
    let first_parsed_raw = parse_rar_volume_name(&first_name);
    let mut effective_first: Option<(RarVolumeScheme, String, usize)> =
        first_parsed_raw.map(|p| (p.scheme, p.stem.to_ascii_lowercase(), p.order));

    if let Some((base_name, _)) = strip_dedup_numeric_suffix(&first_name) {
        if !dir_has_own_legacy_companions(&dir_files, &first_name, first_volume) {
            if let Some(bp) = parse_rar_volume_name(&base_name) {
                let base_stem_lower = bp.stem.to_ascii_lowercase();
                let base_valid_exists = dir_files.iter().any(|p| {
                    p != first_volume
                        && p.file_name()
                            .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case(&base_name))
                        && matches!(
                            detect_archive_format(p),
                            Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                        )
                });
                let has_other_set_volume = dir_files.iter().any(|p| {
                    if p == first_volume {
                        return false;
                    }
                    let Some(fn_low) = p
                        .file_name()
                        .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    else {
                        return false;
                    };
                    let Some(op) = parse_rar_volume_name(&fn_low) else {
                        return false;
                    };
                    op.scheme == bp.scheme
                        && op.order != bp.order
                        && op.stem.eq_ignore_ascii_case(&base_stem_lower)
                        && matches!(
                            detect_archive_format(p),
                            Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                        )
                });
                if !base_valid_exists && has_other_set_volume {
                    effective_first = Some((bp.scheme, base_stem_lower, bp.order));
                }
            }
        }
    }

    if let Some((first_scheme, first_stem_lower, first_order)) = effective_first {
        let mut primary_valid_by_order: std::collections::BTreeMap<usize, Vec<(String, PathBuf)>> =
            std::collections::BTreeMap::new();
        let mut primary_damaged_by_order: std::collections::BTreeMap<
            usize,
            Vec<(String, PathBuf)>,
        > = std::collections::BTreeMap::new();
        let mut dedup_candidates_by_order: std::collections::BTreeMap<
            usize,
            Vec<(usize, String, PathBuf, bool)>,
        > = std::collections::BTreeMap::new();

        for p in &dir_files {
            check_cancelled(cancel)?;
            if super::rar_recovery::is_rar_rev_file(p) {
                continue;
            }
            let fname = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let p_fmt = detect_archive_format(p)
                .filter(|f| matches!(f, ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
            let is_rar_magic = p_fmt.is_some();

            if let Some(cand) = parse_rar_volume_name(&fname) {
                if cand.scheme == first_scheme && cand.stem.eq_ignore_ascii_case(&first_stem_lower)
                {
                    if is_rar_magic {
                        primary_valid_by_order
                            .entry(cand.order)
                            .or_default()
                            .push((fname, p.clone()));
                    } else {
                        primary_damaged_by_order
                            .entry(cand.order)
                            .or_default()
                            .push((fname, p.clone()));
                    }
                    continue;
                }
            }

            // Dedup-suffixed volume mapping onto this set (e.g. `nr.part1.1.rar`,
            // `nr.part2.1.rar`, `foo.1.rar`, `foo.1.r00`).
            if let Some((base_name, dedup_num)) = strip_dedup_numeric_suffix(&fname) {
                if let Some(base_cand) = parse_rar_volume_name(&base_name) {
                    if base_cand.scheme == first_scheme
                        && base_cand.stem.eq_ignore_ascii_case(&first_stem_lower)
                    {
                        dedup_candidates_by_order
                            .entry(base_cand.order)
                            .or_default()
                            .push((dedup_num, fname, p.clone(), is_rar_magic));
                        continue;
                    }
                }
            }

            if p == first_volume && is_rar_magic {
                primary_valid_by_order
                    .entry(first_order)
                    .or_default()
                    .push((fname, p.clone()));
            }
        }

        // Determine if this named set has any continuation volumes (either primary or rescued
        // dedup-suffixed); a lone legacy `.rar` with no continuations falls through to single-
        // volume / obfuscated header-based discovery.
        let has_legacy_continuation = first_scheme == RarVolumeScheme::Legacy
            && (primary_valid_by_order.keys().any(|&ord| ord >= 1)
                || dedup_candidates_by_order
                    .iter()
                    .any(|(&ord, list)| ord >= 1 && list.iter().any(|(_, _, _, is_rar)| *is_rar)));

        let is_lone_legacy_zero =
            first_scheme == RarVolumeScheme::Legacy && first_order == 0 && !has_legacy_continuation;

        if !is_lone_legacy_zero {
            let mut all_orders: std::collections::BTreeSet<usize> =
                std::collections::BTreeSet::new();
            all_orders.extend(primary_valid_by_order.keys().copied());
            all_orders.extend(dedup_candidates_by_order.keys().copied());

            let mut slots: Vec<RarVolumeSlot> = Vec::new();
            for ord in all_orders {
                let mut primaries = primary_valid_by_order.remove(&ord).unwrap_or_default();
                // Keep one primary per (order, lowercased name), preferring `first_volume` and
                // then the byte-wise smallest path for determinism.
                primaries.sort_by(|a, b| {
                    a.0.cmp(&b.0)
                        .then_with(|| (a.1 != first_volume).cmp(&(b.1 != first_volume)))
                        .then_with(|| a.1.cmp(&b.1))
                });
                primaries.dedup_by(|later, kept| later.0 == kept.0);

                let damaged_primaries = primary_damaged_by_order.remove(&ord).unwrap_or_default();
                let mut dedups = dedup_candidates_by_order.remove(&ord).unwrap_or_default();
                dedups.sort_by(|a, b| {
                    (a.2 != first_volume)
                        .cmp(&(b.2 != first_volume))
                        .then_with(|| a.0.cmp(&b.0))
                        .then_with(|| a.1.cmp(&b.1))
                        .then_with(|| a.2.cmp(&b.2))
                });

                if !primaries.is_empty() {
                    let anchor_path = primaries[0].1.clone();
                    let mut candidates: Vec<PathBuf> =
                        primaries.into_iter().map(|(_, p)| p).collect();
                    let mut damaged_siblings: Vec<PathBuf> = Vec::new();

                    for (_, dfname, dp, dup_is_rar) in dedups {
                        let dup_has_own = dir_has_own_legacy_companions(&dir_files, &dfname, &dp);
                        if dup_is_rar {
                            if is_confirmed_rar_volume_duplicate(
                                &anchor_path,
                                &dp,
                                true,
                                dup_has_own,
                                passwords,
                                cancel,
                                &mut key_cache,
                            )? && !candidates.contains(&dp)
                            {
                                candidates.push(dp);
                            }
                        } else if is_damaged_duplicate_of_intact(
                            &anchor_path,
                            &dp,
                            true,
                            dup_has_own,
                            cancel,
                        )? && !damaged_siblings.contains(&dp)
                        {
                            damaged_siblings.push(dp);
                        }
                    }

                    slots.push(RarVolumeSlot {
                        candidates,
                        damaged_siblings,
                    });
                } else {
                    // No valid-magic primary for this order (e.g. `nr.part2.rar` or `nr.part1.rar`
                    // has a leading-zero seg0 hole): check whether a valid-magic dedup-suffixed
                    // copy rescues this volume slot!
                    let mut rescued_candidates: Vec<PathBuf> = Vec::new();
                    let mut damaged_siblings: Vec<PathBuf> = Vec::new();

                    for (_, dfname, dp, dup_is_rar) in dedups {
                        if !dup_is_rar {
                            continue;
                        }
                        if let Some(exp_fmt) = first_fmt {
                            if detect_archive_format(&dp) != Some(exp_fmt) {
                                continue;
                            }
                        }
                        let dup_has_own = dir_has_own_legacy_companions(&dir_files, &dfname, &dp);
                        if dup_has_own && dp != first_volume {
                            continue;
                        }

                        // Accept if it matches a damaged primary on disk, is `first_volume`, or
                        // its RAR headers confirm it is a multi-volume (or locked `-hp`) volume.
                        let mut matches_damaged_primary = false;
                        for (_, dmg_p) in &damaged_primaries {
                            if is_damaged_duplicate_of_intact(
                                &dp,
                                dmg_p,
                                true,
                                dup_has_own,
                                cancel,
                            )? {
                                matches_damaged_primary = true;
                                if !damaged_siblings.contains(dmg_p) {
                                    damaged_siblings.push(dmg_p.clone());
                                }
                            }
                        }
                        let header_compatible = if dp == first_volume || matches_damaged_primary {
                            true
                        } else {
                            match parse_rar_volume_with_candidates(
                                &dp,
                                passwords,
                                None,
                                cancel,
                                &mut key_cache,
                            ) {
                                Ok((info, _)) => {
                                    !is_header_unlocked(&info) || is_obfuscated_multivolume(&info)
                                }
                                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                                Err(_) => false,
                            }
                        };
                        if header_compatible && !rescued_candidates.contains(&dp) {
                            rescued_candidates.push(dp);
                        }
                    }

                    if !rescued_candidates.is_empty() {
                        // Also attach any remaining damaged primaries that matched any rescued copy.
                        let anchor = rescued_candidates[0].clone();
                        for (_, dmg_p) in damaged_primaries {
                            if !damaged_siblings.contains(&dmg_p)
                                && is_damaged_duplicate_of_intact(
                                    &anchor, &dmg_p, true, false, cancel,
                                )?
                            {
                                damaged_siblings.push(dmg_p);
                            }
                        }
                        slots.push(RarVolumeSlot {
                            candidates: rescued_candidates,
                            damaged_siblings,
                        });
                    }
                }
            }

            if slots.is_empty() {
                return Ok(DiscoveredRarSet::single(first_volume.to_path_buf()));
            }
            return Ok(DiscoveredRarSet { slots });
        }
    }

    if !first_volume.exists() {
        return Ok(DiscoveredRarSet::single(first_volume.to_path_buf()));
    }

    let (first_info, unlocked_pw) = match parse_rar_volume_with_candidates(
        first_volume,
        passwords,
        None,
        cancel,
        &mut key_cache,
    ) {
        Ok(res) => res,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(_) => {
            let mut slot = RarVolumeSlot {
                candidates: vec![first_volume.to_path_buf()],
                damaged_siblings: Vec::new(),
            };
            attach_duplicate_siblings_for_volume(
                &mut slot,
                first_volume,
                &dir_files,
                false,
                passwords,
                cancel,
                &mut key_cache,
            )?;
            return Ok(DiscoveredRarSet { slots: vec![slot] });
        }
    };

    // If headers remain locked or this is a standalone single-volume archive, return it alone
    // (with any confirmed byte-identical or zero-hole duplicate siblings attached to its slot).
    if !is_header_unlocked(&first_info) || !is_obfuscated_multivolume(&first_info) {
        let mut slot = RarVolumeSlot {
            candidates: vec![first_volume.to_path_buf()],
            damaged_siblings: Vec::new(),
        };
        attach_duplicate_siblings_for_volume(
            &mut slot,
            first_volume,
            &dir_files,
            first_info.is_multivolume,
            passwords,
            cancel,
            &mut key_cache,
        )?;
        return Ok(DiscoveredRarSet { slots: vec![slot] });
    }

    let expected_fmt = if first_info.is_rar5 {
        ArchiveFormat::Rar5
    } else {
        ArchiveFormat::Rar4
    };
    let mut entries: Vec<ObfuscatedRarVolume> = Vec::new();
    let mut seen_paths: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    seen_paths.insert(first_volume.to_path_buf());
    entries.push(ObfuscatedRarVolume {
        path: first_volume.to_path_buf(),
        fname_lower: first_name,
        info: first_info,
        unlocked_pw: unlocked_pw.clone(),
    });

    let legacy_cont_stems: std::collections::HashSet<String> = dir_files
        .iter()
        .filter_map(|p| {
            let fname = p.file_name()?.to_string_lossy().to_ascii_lowercase();
            let parsed = parse_rar_volume_name(&fname)?;
            (parsed.scheme == RarVolumeScheme::Legacy && parsed.order >= 1)
                .then(|| parsed.stem.to_ascii_lowercase())
        })
        .collect();

    let mut dir_valid_by_lower: std::collections::HashMap<String, PathBuf> =
        std::collections::HashMap::new();
    for p in &dir_files {
        if !super::rar_recovery::is_rar_rev_file(p)
            && detect_archive_format(p) == Some(expected_fmt)
        {
            if let Some(fn_low) = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
            {
                dir_valid_by_lower
                    .entry(fn_low)
                    .or_insert_with(|| p.clone());
            }
        }
    }

    for p in &dir_files {
        check_cancelled(cancel)?;
        if !seen_paths.insert(p.clone()) {
            continue;
        }
        if super::rar_recovery::is_rar_rev_file(p) {
            continue;
        }
        if detect_archive_format(p) != Some(expected_fmt) {
            continue;
        }
        let fname = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        // Do not feed a confirmed dedup-suffixed duplicate of another valid RAR volume in this
        // directory into obfuscated multi-volume grouping (it will be attached to its base slot).
        if let Some((base_name, _)) = strip_dedup_numeric_suffix(&fname) {
            if let Some(base_path) = dir_valid_by_lower.get(&base_name) {
                if base_path != p {
                    let dup_has_own = dir_has_own_legacy_companions(&dir_files, &fname, p);
                    if is_confirmed_rar_volume_duplicate(
                        base_path,
                        p,
                        true,
                        dup_has_own,
                        passwords,
                        cancel,
                        &mut key_cache,
                    )? {
                        continue;
                    }
                }
            }
        }

        if let Some(parsed) = parse_rar_volume_name(&fname) {
            let is_lone_legacy_rar = parsed.scheme == RarVolumeScheme::Legacy
                && parsed.order == 0
                && !legacy_cont_stems.contains(&parsed.stem.to_ascii_lowercase());
            if !is_lone_legacy_rar {
                continue;
            }
        }
        match parse_rar_volume_with_candidates(
            p,
            passwords,
            unlocked_pw.as_deref(),
            cancel,
            &mut key_cache,
        ) {
            Ok((info2, pw2)) => {
                if is_header_unlocked(&info2)
                    && info2.is_rar5 == entries[0].info.is_rar5
                    && info2.header_encrypted == entries[0].info.header_encrypted
                    && pw2 == unlocked_pw
                    && is_obfuscated_multivolume(&info2)
                {
                    entries.push(ObfuscatedRarVolume {
                        path: p.clone(),
                        fname_lower: fname,
                        info: info2,
                        unlocked_pw: pw2,
                    });
                }
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            Err(_) => {}
        }
    }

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
            unlocked_pw.as_deref(),
            cancel,
            &mut key_cache,
        )?;
    }

    let mut slots: Vec<RarVolumeSlot> = Vec::with_capacity(matched.len());
    for v in matched {
        let mut slot = RarVolumeSlot {
            candidates: vec![v.path.clone()],
            damaged_siblings: Vec::new(),
        };
        attach_duplicate_siblings_for_volume(
            &mut slot,
            &v.path,
            &dir_files,
            true,
            passwords,
            cancel,
            &mut key_cache,
        )?;
        slots.push(slot);
    }
    Ok(DiscoveredRarSet { slots })
}

/// RAR multi-volume naming scheme recognised from a file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RarVolumeScheme {
    /// `name.partNNN.rar`
    NewPart,
    /// `name.rar`, `name.r00`..`name.r99`, `name.s00`, ... `name.z99`
    Legacy,
}

/// Set stem, naming scheme and volume order parsed from a RAR volume file name.
///
/// `order` is the `.partNNN` number for [`RarVolumeScheme::NewPart`]; for
/// [`RarVolumeScheme::Legacy`] it is `0` for `.rar` and `1 + 100 * (letter - 'r') + NN`
/// for `.rNN`..`.zNN`. `stem` keeps the original case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedRarVolume<'a> {
    pub stem: &'a str,
    pub scheme: RarVolumeScheme,
    pub order: usize,
}

/// Parses a RAR volume file name into its set stem, naming scheme and volume order.
pub fn parse_rar_volume_name(name: &str) -> Option<ParsedRarVolume<'_>> {
    let bytes = name.as_bytes();
    if bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".rar") {
        let before_rar = &name[..bytes.len() - 4];
        if let Some(dot) = before_rar.rfind('.') {
            let tag = &before_rar[dot + 1..];
            if dot > 0
                && tag.len() > 4
                && tag.as_bytes()[..4].eq_ignore_ascii_case(b"part")
                && tag.as_bytes()[4..].iter().all(|b| b.is_ascii_digit())
            {
                if let Ok(order) = tag[4..].parse::<usize>() {
                    return Some(ParsedRarVolume {
                        stem: &before_rar[..dot],
                        scheme: RarVolumeScheme::NewPart,
                        order,
                    });
                }
            }
        }
        if !before_rar.is_empty() {
            return Some(ParsedRarVolume {
                stem: before_rar,
                scheme: RarVolumeScheme::Legacy,
                order: 0,
            });
        }
        return None;
    }

    if bytes.len() > 4 {
        let dot = bytes.len() - 4;
        if bytes[dot] == b'.' && bytes[dot + 2].is_ascii_digit() && bytes[dot + 3].is_ascii_digit()
        {
            let letter = bytes[dot + 1].to_ascii_lowercase();
            if (b'r'..=b'z').contains(&letter) {
                let num =
                    ((bytes[dot + 2] - b'0') as usize) * 10 + (bytes[dot + 3] - b'0') as usize;
                let order = 1 + ((letter - b'r') as usize) * 100 + num;
                return Some(ParsedRarVolume {
                    stem: &name[..dot],
                    scheme: RarVolumeScheme::Legacy,
                    order,
                });
            }
        }
    }

    None
}

pub fn rar_volume_order(name: &str) -> usize {
    parse_rar_volume_name(name)
        .map(|v| v.order)
        .unwrap_or(usize::MAX)
}

/// Returns true if `path` is the first volume of a RAR4 or RAR5 archive set.
pub fn is_first_rar_volume(path: &Path) -> bool {
    if super::rar_recovery::is_rar_rev_file(path) {
        return false;
    }
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Some(parsed) = parse_rar_volume_name(&fname) {
        return match parsed.scheme {
            RarVolumeScheme::NewPart => parsed.order == 1,
            RarVolumeScheme::Legacy if parsed.order == 0 => {
                // Guard against dedup-suffixed non-first `.partN.M.rar` volumes (e.g.
                // `nr.part2.1.rar`), which parse as legacy `.rar` with stem `nr.part2.1`.
                if let Some((base_name, _)) = strip_dedup_numeric_suffix(&fname) {
                    if let Some(base_parsed) = parse_rar_volume_name(&base_name) {
                        if base_parsed.scheme == RarVolumeScheme::NewPart && base_parsed.order != 1
                        {
                            return parse_rar_volume_headers_from_file(path, None).is_ok_and(
                                |info| {
                                    !(info.is_rar5
                                        && info.header_encrypted
                                        && !info.header_decrypted_ok)
                                        && (info.is_first_volume
                                            || (!info.is_multivolume && !info.chunks.is_empty()))
                                },
                            );
                        }
                    }
                }
                true
            }
            // A set posted without `.rar` starts at `.r00`; only trust the archive's own
            // first-volume marker so a regular `.r00` continuation is never an entrypoint.
            RarVolumeScheme::Legacy if parsed.order == 1 => {
                parse_rar_volume_headers_from_file(path, None).is_ok_and(|info| {
                    !(info.is_rar5 && info.header_encrypted && !info.header_decrypted_ok)
                        && (info.is_first_volume
                            || (!info.is_multivolume && !info.chunks.is_empty()))
                })
            }
            RarVolumeScheme::Legacy => false,
        };
    }
    if let Ok(info) = parse_rar_volume_headers_from_file(path, None) {
        if info.is_rar5 && info.header_encrypted && !info.header_decrypted_ok {
            return false;
        }
        return info.is_first_volume
            || (!info.is_multivolume && !info.chunks.is_empty())
            || info
                .chunks
                .first()
                .map(|c| !c.split_before)
                .unwrap_or(false);
    }
    false
}

/// Select one entrypoint per RAR4/RAR5 archive set, decrypting `-hp` encrypted headers of
/// obfuscated volumes using `passwords` and a shared `RarKeyCache` so multi-volume sets yield
/// only their true first volume (or one deterministic representative when headers remain locked).
///
/// Confirmed `deduplicate_job_filename` duplicate volume copies (e.g. `nr.part1.1.rar`,
/// `nr.part2.1.rar`, `foo.1.rar`, byte-identical `pack.1.rar`) are suppressed so they never spawn
/// bogus standalone/broken RAR sets, while genuinely distinct archives sharing a `.1` suffix
/// (e.g. `pack.rar` with `a.txt` and `pack.1.rar` with `b.txt`) are both preserved.
pub fn select_rar_entrypoints_with_passwords(
    rar_files: &[PathBuf],
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>> {
    check_cancelled(cancel)?;
    let mut key_cache = RarKeyCache::default();

    // Pass 1: filter valid non-.rev RAR4/RAR5 files and build directory-scoped lookup indices.
    let mut valid_rars: Vec<(&PathBuf, PathBuf, String, bool)> = Vec::new();
    let mut by_dir_lower: std::collections::HashMap<(PathBuf, String), (&PathBuf, bool)> =
        std::collections::HashMap::new();
    let mut raw_legacy_cont_stems: std::collections::HashSet<(PathBuf, String)> =
        std::collections::HashSet::new();
    let mut raw_legacy_counts: std::collections::HashMap<(PathBuf, String), usize> =
        std::collections::HashMap::new();
    let mut raw_newpart_orders: std::collections::HashMap<
        (PathBuf, String),
        std::collections::HashSet<usize>,
    > = std::collections::HashMap::new();

    for p in rar_files {
        check_cancelled(cancel)?;
        if super::rar_recovery::is_rar_rev_file(p) {
            continue;
        }
        let Some(fmt) = detect_archive_format(p) else {
            continue;
        };
        let is_rar5 = match fmt {
            ArchiveFormat::Rar5 => true,
            ArchiveFormat::Rar4 => false,
            _ => continue,
        };
        let fname_lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let parent = p.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
        by_dir_lower
            .entry((parent.clone(), fname_lower.clone()))
            .or_insert((p, is_rar5));
        if let Some(parsed) = parse_rar_volume_name(&fname_lower) {
            let stem_lower = parsed.stem.to_ascii_lowercase();
            match parsed.scheme {
                RarVolumeScheme::NewPart => {
                    raw_newpart_orders
                        .entry((parent.clone(), stem_lower))
                        .or_default()
                        .insert(parsed.order);
                }
                RarVolumeScheme::Legacy => {
                    if parsed.order >= 1 {
                        raw_legacy_cont_stems.insert((parent.clone(), stem_lower.clone()));
                    }
                    *raw_legacy_counts
                        .entry((parent.clone(), stem_lower))
                        .or_insert(0) += 1;
                }
            }
        }
        valid_rars.push((p, parent, fname_lower, is_rar5));
    }

    // Pass 2: suppress confirmed dedup-suffixed duplicates and alias rescued dedup-suffixed
    // volumes whose unsuffixed primary lacks valid RAR magic (e.g. zeroed seg0).
    type RescuedNamedSlotKey = (PathBuf, RarVolumeScheme, String, usize);
    type RescuedNamedCand<'a> = (usize, String, &'a PathBuf);
    let mut suppressed_dups: std::collections::HashSet<&PathBuf> = std::collections::HashSet::new();
    let mut rescued_named_best: std::collections::HashMap<
        RescuedNamedSlotKey,
        RescuedNamedCand<'_>,
    > = std::collections::HashMap::new();
    let mut rescued_named_alias: std::collections::HashMap<
        &PathBuf,
        (RarVolumeScheme, String, usize),
    > = std::collections::HashMap::new();

    for &(p, ref parent, ref fname_lower, is_rar5) in &valid_rars {
        check_cancelled(cancel)?;
        let Some((base_name, dedup_num)) = strip_dedup_numeric_suffix(fname_lower) else {
            continue;
        };

        let dup_has_own_companions = parse_rar_volume_name(fname_lower).is_some_and(|parsed| {
            if parsed.scheme != RarVolumeScheme::Legacy {
                return false;
            }
            let stem_lower = parsed.stem.to_ascii_lowercase();
            if parsed.order == 0 {
                raw_legacy_cont_stems.contains(&(parent.clone(), stem_lower))
            } else {
                raw_legacy_counts
                    .get(&(parent.clone(), stem_lower))
                    .copied()
                    .unwrap_or(0)
                    >= 2
            }
        });

        if let Some(&(base_path, base_is_rar5)) =
            by_dir_lower.get(&(parent.clone(), base_name.clone()))
        {
            if base_path == p || base_is_rar5 != is_rar5 {
                continue;
            }
            let base_is_named_multivol = parse_rar_volume_name(&base_name).is_some_and(|bp| {
                bp.scheme == RarVolumeScheme::NewPart
                    || bp.order >= 1
                    || raw_legacy_cont_stems
                        .contains(&(parent.clone(), bp.stem.to_ascii_lowercase()))
            });
            if is_confirmed_rar_volume_duplicate(
                base_path,
                p,
                base_is_named_multivol,
                dup_has_own_companions,
                passwords,
                cancel,
                &mut key_cache,
            )? {
                suppressed_dups.insert(p);
            }
            continue;
        }

        // Unsuffixed base is absent or lacks valid RAR magic (e.g. zeroed seg0 on `nr.part2.rar`
        // or `nr.part1.rar`). If `p` has no companion volumes of its own and its unsuffixed base
        // belongs to another named volume set already present in this directory, alias `p` into
        // that set so continuation copies never spawn bogus sets and rescued vol-1 becomes the
        // single entrypoint.
        if dup_has_own_companions {
            continue;
        }
        if let Some(bp) = parse_rar_volume_name(&base_name) {
            let base_stem_lower = bp.stem.to_ascii_lowercase();
            let belongs_to_existing_set = match bp.scheme {
                RarVolumeScheme::NewPart => raw_newpart_orders
                    .get(&(parent.clone(), base_stem_lower.clone()))
                    .is_some_and(|orders| orders.iter().any(|&o| o != bp.order)),
                RarVolumeScheme::Legacy => {
                    if bp.order == 0 {
                        raw_legacy_cont_stems.contains(&(parent.clone(), base_stem_lower.clone()))
                    } else {
                        by_dir_lower
                            .contains_key(&(parent.clone(), format!("{base_stem_lower}.rar")))
                            || raw_legacy_cont_stems
                                .contains(&(parent.clone(), base_stem_lower.clone()))
                    }
                }
            };
            if !belongs_to_existing_set {
                continue;
            }
            let header_consistent = match parse_rar_volume_with_candidates(
                p,
                passwords,
                None,
                cancel,
                &mut key_cache,
            ) {
                Ok((info, _)) => !is_header_unlocked(&info) || is_obfuscated_multivolume(&info),
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(_) => false,
            };
            if header_consistent {
                let slot_key = (parent.clone(), bp.scheme, base_stem_lower, bp.order);
                let cand_rank = (dedup_num, fname_lower.clone(), p);
                match rescued_named_best.get(&slot_key) {
                    Some((prev_num, prev_name, prev_p))
                        if (prev_num, prev_name, prev_p)
                            <= (&cand_rank.0, &cand_rank.1, &cand_rank.2) =>
                    {
                        suppressed_dups.insert(p);
                    }
                    Some((_, _, prev_p)) => {
                        suppressed_dups.insert(*prev_p);
                        rescued_named_best.insert(slot_key, cand_rank);
                    }
                    None => {
                        rescued_named_best.insert(slot_key, cand_rank);
                    }
                }
            }
        }
    }

    for ((_, scheme, stem_lower, order), (_, _, p)) in rescued_named_best {
        rescued_named_alias.insert(p, (scheme, stem_lower, order));
    }

    let mut legacy_zero_stems: std::collections::HashSet<(PathBuf, String)> =
        std::collections::HashSet::new();
    let mut legacy_cont_stems: std::collections::HashSet<(PathBuf, String)> =
        std::collections::HashSet::new();
    let mut named_entries: Vec<(&PathBuf, PathBuf, bool, RarVolumeScheme, String, usize)> =
        Vec::new();
    let mut obf_group_order: Vec<(PathBuf, bool)> = Vec::new();
    let mut obf_groups: std::collections::HashMap<(PathBuf, bool), Vec<(&PathBuf, String)>> =
        std::collections::HashMap::new();
    let mut seen_obf_paths: std::collections::HashSet<&PathBuf> = std::collections::HashSet::new();

    for (p, parent, fname_lower, is_rar5) in valid_rars {
        if suppressed_dups.contains(p) {
            continue;
        }
        let effective = rescued_named_alias.get(p).cloned().or_else(|| {
            parse_rar_volume_name(&fname_lower).map(|parsed| {
                (
                    parsed.scheme,
                    parsed.stem.to_ascii_lowercase(),
                    parsed.order,
                )
            })
        });
        if let Some((scheme, stem_lower, order)) = effective {
            if scheme == RarVolumeScheme::Legacy {
                if order == 0 {
                    legacy_zero_stems.insert((parent.clone(), stem_lower.clone()));
                } else {
                    legacy_cont_stems.insert((parent.clone(), stem_lower.clone()));
                }
            }
            named_entries.push((p, parent, is_rar5, scheme, stem_lower, order));
        } else if seen_obf_paths.insert(p) {
            let key = (parent, is_rar5);
            if !obf_groups.contains_key(&key) {
                obf_group_order.push(key.clone());
            }
            obf_groups.entry(key).or_default().push((p, fname_lower));
        }
    }

    let mut selected: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    for (p, parent, is_rar5, scheme, stem_lower, order) in named_entries {
        check_cancelled(cancel)?;
        let is_first = match scheme {
            RarVolumeScheme::NewPart => order == 1,
            RarVolumeScheme::Legacy if order == 0 => {
                // Obfuscated multi-volume sets are frequently posted as `<rand1>.rar`,
                // `<rand2>.rar`, `<rand3>.rar` (distinct stems, no `.rNN` siblings). When
                // multiple RAR files exist and headers confirm multi-volume, route them through
                // obfuscated header-based grouping so only the true first volume is an entrypoint.
                let is_lone_legacy = rar_files.len() > 1
                    && !legacy_cont_stems.contains(&(parent.clone(), stem_lower));
                if is_lone_legacy {
                    match parse_rar_volume_with_candidates(
                        p,
                        passwords,
                        None,
                        cancel,
                        &mut key_cache,
                    ) {
                        Ok((info, _))
                            if is_header_unlocked(&info) && is_obfuscated_multivolume(&info) =>
                        {
                            if seen_obf_paths.insert(p) {
                                let key = (parent, is_rar5);
                                if !obf_groups.contains_key(&key) {
                                    obf_group_order.push(key.clone());
                                }
                                let fname_lower = p
                                    .file_name()
                                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                                    .unwrap_or_default();
                                obf_groups.entry(key).or_default().push((p, fname_lower));
                            }
                            false
                        }
                        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                        _ => true,
                    }
                } else {
                    true
                }
            }
            RarVolumeScheme::Legacy if order == 1 => {
                match parse_rar_volume_with_candidates(p, passwords, None, cancel, &mut key_cache) {
                    Ok((info, _)) => {
                        if is_header_unlocked(&info) {
                            info.is_first_volume
                                || (!info.is_multivolume && !info.chunks.is_empty())
                        } else if !info.is_rar5 {
                            info.is_first_volume
                        } else {
                            !legacy_zero_stems.contains(&(parent, stem_lower))
                        }
                    }
                    Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                    Err(_) => false,
                }
            }
            RarVolumeScheme::Legacy => false,
        };
        if is_first {
            selected.insert(p.clone());
        }
    }

    for key in obf_group_order {
        let Some(files) = obf_groups.remove(&key) else {
            continue;
        };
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
                &mut key_cache,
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
                selected.insert(entry.path);
            }
        }

        let mut bucket_order: Vec<(bool, Option<String>)> = Vec::new();
        let mut buckets: std::collections::HashMap<(bool, Option<String>), Vec<usize>> =
            std::collections::HashMap::new();
        for (idx, entry) in unlocked_multi.iter().enumerate() {
            let bkey = (entry.info.header_encrypted, entry.unlocked_pw.clone());
            if !buckets.contains_key(&bkey) {
                bucket_order.push(bkey.clone());
            }
            buckets.entry(bkey).or_default().push(idx);
        }
        for bkey in bucket_order {
            let Some(idxs) = buckets.remove(&bkey) else {
                continue;
            };
            let refs: Vec<&ObfuscatedRarVolume> =
                idxs.iter().map(|&i| &unlocked_multi[i]).collect();
            for comp in group_obfuscated_multivolume_indices(&refs) {
                let mut group: Vec<&ObfuscatedRarVolume> =
                    comp.into_iter().map(|i| refs[i]).collect();
                order_obfuscated_rar_group(&mut group, None);
                if let Some(first) = group.first() {
                    selected.insert(first.path.clone());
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
            selected.insert(locked[0].path.clone());
        }
    }

    let mut out = Vec::with_capacity(selected.len());
    for p in rar_files {
        if selected.remove(p) {
            out.push(p.clone());
        }
    }
    Ok(out)
}

/// Reorders recognised RAR volumes so each set appears in volume order.
///
/// Members of a set (same naming scheme and case-insensitive stem) are permuted only among
/// the positions the set already occupies; every other item, including items for which
/// `name_of` returns `None`, keeps its position. Used to feed DirectUnpack in volume order
/// when the NZB lists `.r00`..`.r99` before `.rar`, or `.s00` before `.r99`.
pub fn sort_rar_volumes_within_sets<T>(items: &mut Vec<T>, name_of: impl Fn(&T) -> Option<&str>) {
    let mut sets: std::collections::HashMap<(RarVolumeScheme, String), Vec<(usize, usize)>> =
        std::collections::HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        if let Some(v) = name_of(item).and_then(parse_rar_volume_name) {
            sets.entry((v.scheme, v.stem.to_ascii_lowercase()))
                .or_default()
                .push((idx, v.order));
        }
    }
    let mut perm: Vec<usize> = (0..items.len()).collect();
    let mut changed = false;
    for members in sets.into_values() {
        if members.len() < 2 {
            continue;
        }
        let mut by_order = members.clone();
        by_order.sort_by_key(|&(idx, order)| (order, idx));
        for (&(slot, _), &(src, _)) in members.iter().zip(by_order.iter()) {
            if slot != src {
                perm[slot] = src;
                changed = true;
            }
        }
    }
    if !changed {
        return;
    }
    let mut old: Vec<Option<T>> = std::mem::take(items).into_iter().map(Some).collect();
    items.extend(
        perm.into_iter()
            .map(|src| old[src].take().expect("permutation")),
    );
}

struct StreamableRarFile {
    is_rar5: bool,
    slices: Vec<RarChunkDiskSlice>,
    unpacked_size: u64,
    unp_unknown: bool,
    file_crc32: u32,
    has_crc32: bool,
    blake2sp: Option<[u8; 32]>,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    dict_size: u64,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<Rar5EncryptionInfo>,
    trailing_incomplete: bool,
}

/// Extract a discovered RAR volume set, falling back to attached dedup-suffixed alternate
/// volume copies if a primary volume is damaged (CRC error, corrupt header, or missing-segment
/// hole) and recording all primary, alternate, and damaged-sibling paths in `source_volumes`.
pub(super) fn extract_rar_set_volumes(
    discovered: &DiscoveredRarSet,
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    const MAX_ALT_RETRIES: usize = 16;

    let primary = discovered.primary_volumes();
    let all_sources = discovered.all_source_volumes();
    let has_alternates = discovered.slots.iter().any(|s| s.candidates.len() > 1);

    let attach_sources = |outcome: ExtractOutcome| -> ExtractOutcome {
        match outcome {
            ExtractOutcome::Success(mut rep) => {
                rep.source_volumes = all_sources.clone();
                ExtractOutcome::Success(rep)
            }
            ExtractOutcome::PartialCorrupt { mut report, reason } => {
                report.source_volumes = all_sources.clone();
                ExtractOutcome::PartialCorrupt { report, reason }
            }
            other => other,
        }
    };

    if !has_alternates {
        let outcome = extract_rar_volumes(&primary, dest_dir, options, passwords, fmt, cancel)?;
        return Ok(attach_sources(outcome));
    }

    // Run primary cleanly (`keep_broken: false`) first so a damaged primary does not leave
    // partial files in `dest_dir` before intact alternate volume candidates are tried.
    let clean_opts = ExtractOptions {
        flat: options.flat,
        keep_broken: false,
    };
    let primary_outcome =
        extract_rar_volumes(&primary, dest_dir, clean_opts, passwords, fmt, cancel)?;
    if matches!(primary_outcome, ExtractOutcome::Success(_)) {
        return Ok(attach_sources(primary_outcome));
    }

    let retry_on_wrong_pw = matches!(
        primary_outcome,
        ExtractOutcome::WrongPassword { encrypted: true }
    ) && !passwords.is_empty()
        && discovered
            .slots
            .first()
            .is_some_and(|s| s.candidates.len() > 1);
    if !matches!(primary_outcome, ExtractOutcome::Corrupt(_)) && !retry_on_wrong_pw {
        return Ok(primary_outcome);
    }

    // Filter each slot to byte-distinct candidates so identical duplicates (e.g. `d1`/`d4`) do
    // not waste extraction retries.
    let mut distinct_slots: Vec<Vec<PathBuf>> = Vec::with_capacity(discovered.slots.len());
    for slot in &discovered.slots {
        let mut kept: Vec<PathBuf> = Vec::with_capacity(slot.candidates.len());
        for cand in &slot.candidates {
            check_cancelled(cancel)?;
            let mut is_identical = false;
            for existing in &kept {
                match compare_file_overlap(existing, cand, cancel) {
                    Ok(stats) if stats.exact_equal => {
                        is_identical = true;
                        break;
                    }
                    Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                    _ => {}
                }
            }
            if !is_identical {
                kept.push(cand.clone());
            }
        }
        distinct_slots.push(kept);
    }

    let diff_slot_indices: Vec<usize> = distinct_slots
        .iter()
        .enumerate()
        .filter(|(_, cands)| cands.len() > 1)
        .map(|(i, _)| i)
        .collect();

    if diff_slot_indices.is_empty() {
        if options.keep_broken {
            let outcome = extract_rar_volumes(&primary, dest_dir, options, passwords, fmt, cancel)?;
            return Ok(attach_sources(outcome));
        }
        return Ok(primary_outcome);
    }

    // Score each differing slot by header parseability and zero-hole completeness dominance so
    // even multi-slot damage (e.g. 2+ damaged volumes with intact `.1` copies) succeeds on the
    // very first retry without exponential search.
    let mut key_cache = RarKeyCache::default();
    let mut ranked_slots: Vec<Vec<PathBuf>> = distinct_slots.clone();
    for &slot_idx in &diff_slot_indices {
        let cands = &distinct_slots[slot_idx];
        let n = cands.len();
        let mut header_fail = vec![false; n];
        for (i, c) in cands.iter().enumerate() {
            match parse_rar_volume_with_candidates(c, passwords, None, cancel, &mut key_cache) {
                Ok((info, _)) => {
                    if info.header_encrypted && !is_header_unlocked(&info) && !passwords.is_empty()
                    {
                        header_fail[i] = true;
                    }
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(_) => header_fail[i] = true,
            }
        }
        let mut dominance_losses = vec![0usize; n];
        for i in 0..n {
            for j in (i + 1)..n {
                match compare_file_overlap(&cands[i], &cands[j], cancel) {
                    Ok(stats) => {
                        if stats.b_strictly_dominates_a() {
                            dominance_losses[i] += 1;
                        } else if stats.a_strictly_dominates_b() {
                            dominance_losses[j] += 1;
                        }
                    }
                    Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                    Err(_) => {}
                }
            }
        }
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|&i| (header_fail[i], dominance_losses[i], i));
        ranked_slots[slot_idx] = order.into_iter().map(|i| cands[i].clone()).collect();
    }

    let best_plan: Vec<PathBuf> = ranked_slots
        .iter()
        .filter_map(|cands| cands.first().cloned())
        .collect();

    let mut tried: std::collections::HashSet<Vec<PathBuf>> = std::collections::HashSet::new();
    tried.insert(primary.clone());
    let mut plans: Vec<Vec<PathBuf>> = Vec::new();
    let mut push_plan = |plan: Vec<PathBuf>| {
        if plans.len() < MAX_ALT_RETRIES && tried.insert(plan.clone()) {
            plans.push(plan);
        }
    };

    // 1. Best-ranked combination across all differing slots.
    push_plan(best_plan.clone());

    // 2. Single-slot substitutions from primary and from best_plan.
    for &slot_idx in &diff_slot_indices {
        for cand in &ranked_slots[slot_idx] {
            let mut from_primary = primary.clone();
            from_primary[slot_idx] = cand.clone();
            push_plan(from_primary);

            let mut from_best = best_plan.clone();
            from_best[slot_idx] = cand.clone();
            push_plan(from_best);
        }
    }
    drop(push_plan);

    // 3. Bounded Cartesian combinations across differing slots (e.g. non-zero bitflips in 2+ slots).
    if plans.len() < MAX_ALT_RETRIES && diff_slot_indices.len() >= 2 {
        fn gen_combos(
            diff_pos: usize,
            diff_slot_indices: &[usize],
            ranked_slots: &[Vec<PathBuf>],
            cur: &mut Vec<PathBuf>,
            tried: &mut std::collections::HashSet<Vec<PathBuf>>,
            plans: &mut Vec<Vec<PathBuf>>,
            cap: usize,
        ) {
            if plans.len() >= cap {
                return;
            }
            if diff_pos == diff_slot_indices.len() {
                if tried.insert(cur.clone()) {
                    plans.push(cur.clone());
                }
                return;
            }
            let slot_idx = diff_slot_indices[diff_pos];
            for cand in &ranked_slots[slot_idx] {
                if plans.len() >= cap {
                    return;
                }
                cur[slot_idx] = cand.clone();
                gen_combos(
                    diff_pos + 1,
                    diff_slot_indices,
                    ranked_slots,
                    cur,
                    tried,
                    plans,
                    cap,
                );
            }
        }
        let mut cur = best_plan.clone();
        gen_combos(
            0,
            &diff_slot_indices,
            &ranked_slots,
            &mut cur,
            &mut tried,
            &mut plans,
            MAX_ALT_RETRIES,
        );
    }

    for (attempt_idx, plan) in plans.iter().enumerate() {
        check_cancelled(cancel)?;
        let outcome = extract_rar_volumes(plan, dest_dir, clean_opts, passwords, fmt, cancel)?;
        if matches!(outcome, ExtractOutcome::Success(_)) {
            tracing::info!(
                component = "unpack",
                format = rar_format_label(fmt),
                first_volume = %path_basename(&plan[0]),
                retry_attempt = attempt_idx + 1,
                total_sources = all_sources.len(),
                "RAR extraction succeeded after substituting intact duplicate volume"
            );
            return Ok(attach_sources(outcome));
        }
    }

    if options.keep_broken {
        let outcome = extract_rar_volumes(&best_plan, dest_dir, options, passwords, fmt, cancel)?;
        return Ok(attach_sources(outcome));
    }

    Ok(primary_outcome)
}

pub(super) fn extract_rar_volumes(
    volumes: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    if volumes.is_empty() {
        tracing::warn!(
            component = "unpack",
            volume = "<none>",
            vol_index = 0usize,
            member_name = "<archive>",
            method = 0u8,
            written_bytes = 0u64,
            expected_bytes = 0u64,
            reason = "No RAR volumes provided",
            "RAR extraction failed"
        );
        return Ok(ExtractOutcome::Corrupt("No RAR volumes provided".into()));
    }

    tracing::debug!(
        component = "unpack",
        format = rar_format_label(fmt),
        volumes = volumes.len(),
        first_volume = %path_basename(&volumes[0]),
        flat = options.flat,
        keep_broken = options.keep_broken,
        password_candidates = passwords.len(),
        "Starting RAR volume extraction"
    );

    // Probe volume 0 headers only from disk (never loads payloads into RAM)
    let mut key_cache = RarKeyCache::default();
    let probe = match parse_rar_volume_headers_from_file_cached(
        &volumes[0],
        None,
        cancel,
        Some(&mut key_cache),
    ) {
        Ok(i) => i,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(e) => {
            let reason = e.to_string();
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                reason = %reason,
                "RAR volume header parse failed"
            );
            return Ok(ExtractOutcome::Corrupt(reason));
        }
    };

    let mut parsed_vols: Vec<RarVolumeHeaderInfo> = Vec::with_capacity(volumes.len());
    let mut any_encrypted = probe.header_encrypted;
    let mut header_pw_used: Option<PasswordCandidate> = None;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut initial_error: Option<String> = None;

    if probe.header_encrypted {
        if passwords.is_empty() {
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                candidates_tried = 0usize,
                reason = "encrypted_header_requires_password",
                "RAR extraction failed: encrypted header requires password"
            );
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
        struct RarHeaderFallback {
            vols: Vec<RarVolumeHeaderInfo>,
            pw: PasswordCandidate,
            mode_hint: Option<bool>,
            err: Option<String>,
        }
        let mut unlocked = false;
        let mut partial_fallback: Option<RarHeaderFallback> = None;
        let mut corrupt_after_hp_unlock: Option<(usize, String, String)> = None;
        for cand in passwords {
            check_cancelled(cancel)?;
            let first_info = match parse_rar_volume_headers_from_file_cached(
                &volumes[0],
                Some(&cand.value),
                cancel,
                Some(&mut key_cache),
            ) {
                Ok(info)
                    if info.header_decrypted_ok
                        || !info.chunks.is_empty()
                        || !info.header_encrypted =>
                {
                    info
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                _ => continue,
            };
            let mode_hint = first_info.confirmed_rar350_mode;
            let mut attempt_vols = Vec::with_capacity(volumes.len());
            attempt_vols.push(first_info);
            let mut ok = true;
            let mut cand_error: Option<String> = None;
            for (idx, v) in volumes[1..].iter().enumerate() {
                let vol_index = idx + 1;
                check_cancelled(cancel)?;
                match parse_rar_volume_headers_from_file_cached(
                    v,
                    Some(&cand.value),
                    cancel,
                    Some(&mut key_cache),
                ) {
                    Ok(info)
                        if info.header_decrypted_ok
                            || !info.chunks.is_empty()
                            || !info.header_encrypted =>
                    {
                        attempt_vols.push(info);
                    }
                    Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                    Err(e) if options.keep_broken => {
                        let err_str = e.to_string();
                        tracing::warn!(
                            component = "unpack",
                            volume = %path_basename(v),
                            vol_index,
                            member_name = "<header>",
                            method = 0u8,
                            written_bytes = 0u64,
                            expected_bytes = 0u64,
                            reason = %err_str,
                            "RAR encrypted continuation volume header parse failed (keep_broken)"
                        );
                        cand_error.get_or_insert(err_str);
                        break;
                    }
                    Err(e) => {
                        // Volume 1 already decrypted cleanly with this password, so a subsequent
                        // volume parse error indicates volume corruption, not a wrong password.
                        corrupt_after_hp_unlock.get_or_insert_with(|| {
                            (vol_index, path_basename(v).into_owned(), e.to_string())
                        });
                        ok = false;
                        break;
                    }
                    Ok(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && attempt_vols.iter().any(|v| !v.chunks.is_empty()) {
                if cand_error.is_none() {
                    parsed_vols = attempt_vols;
                    header_pw_used = Some(cand.clone());
                    confirmed_rar350_mode = mode_hint;
                    initial_error = None;
                    unlocked = true;
                    break;
                }
                if partial_fallback.is_none() {
                    partial_fallback = Some(RarHeaderFallback {
                        vols: attempt_vols,
                        pw: cand.clone(),
                        mode_hint,
                        err: cand_error,
                    });
                }
            }
        }
        if !unlocked {
            if let Some(fb) = partial_fallback {
                parsed_vols = fb.vols;
                header_pw_used = Some(fb.pw);
                confirmed_rar350_mode = fb.mode_hint;
                initial_error = fb.err;
                unlocked = true;
            }
        }
        if !unlocked {
            if let Some((vol_index, vol_name, err)) = corrupt_after_hp_unlock {
                tracing::warn!(
                    component = "unpack",
                    volume = %vol_name,
                    vol_index,
                    member_name = "<header>",
                    method = 0u8,
                    written_bytes = 0u64,
                    expected_bytes = 0u64,
                    reason = %err,
                    "RAR encrypted continuation volume corrupt"
                );
                return Ok(ExtractOutcome::Corrupt(err));
            }
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                candidates_tried = passwords.len(),
                reason = "wrong_password",
                "RAR encrypted header could not be unlocked with candidate passwords"
            );
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    } else {
        if probe.chunks.iter().any(|c| c.encrypted) {
            any_encrypted = true;
        }
        parsed_vols.push(probe);
        for (idx, v) in volumes[1..].iter().enumerate() {
            let vol_index = idx + 1;
            check_cancelled(cancel)?;
            match parse_rar_volume_headers_from_file_cancellable(v, None, cancel) {
                Ok(info) => {
                    if info.header_encrypted {
                        tracing::warn!(
                            component = "unpack",
                            volume = %path_basename(v),
                            vol_index,
                            member_name = "<header>",
                            method = 0u8,
                            written_bytes = 0u64,
                            expected_bytes = 0u64,
                            reason = "unexpected_encrypted_continuation_header",
                            "RAR continuation volume has encrypted header"
                        );
                        return Ok(ExtractOutcome::WrongPassword { encrypted: true });
                    }
                    if info.chunks.iter().any(|c| c.encrypted) {
                        any_encrypted = true;
                    }
                    parsed_vols.push(info);
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(e) if options.keep_broken => {
                    let err_str = e.to_string();
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(v),
                        vol_index,
                        member_name = "<header>",
                        method = 0u8,
                        written_bytes = 0u64,
                        expected_bytes = 0u64,
                        reason = %err_str,
                        "RAR continuation volume header parse failed (keep_broken)"
                    );
                    initial_error.get_or_insert(err_str);
                    break;
                }
                Err(e) => {
                    let err_str = e.to_string();
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(v),
                        vol_index,
                        member_name = "<header>",
                        method = 0u8,
                        written_bytes = 0u64,
                        expected_bytes = 0u64,
                        reason = %err_str,
                        "RAR continuation volume header parse failed"
                    );
                    return Ok(ExtractOutcome::Corrupt(err_str));
                }
            }
        }
    }

    let mut file_order: Vec<String> = Vec::new();
    let mut file_entries: std::collections::HashMap<String, StreamableRarFile> =
        std::collections::HashMap::new();
    // Open split entries (`(entry_key, last_vol_index)`). Tracking per-volume allows both standard
    // sequential RAR sets and interleaved multi-file test volumes while still catching dangling
    // splits that fail to continue in the very next volume.
    let mut open_splits: Vec<(String, usize)> = Vec::new();

    for (vol_index, info) in parsed_vols.iter().enumerate() {
        check_cancelled(cancel)?;
        let vol_path_for_log = volumes.get(vol_index).unwrap_or(&volumes[0]);
        if vol_index > 0 {
            if let (Some(prev_vol_num), Some(next_vol_num)) =
                (parsed_vols[vol_index - 1].volume_number, info.volume_number)
            {
                let expected_vol_num = prev_vol_num.saturating_add(1);
                if info.is_rar5 && info.is_multivolume && next_vol_num > expected_vol_num {
                    let msg = format!(
                        "Incomplete multi-volume RAR5 set: missing volume(s) between {} and {} (expected {})",
                        prev_vol_num, next_vol_num, expected_vol_num
                    );
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(vol_path_for_log),
                        vol_index,
                        prev_vol_num,
                        next_vol_num,
                        expected_vol_num,
                        member_name = "<volume>",
                        method = 0u8,
                        written_bytes = 0u64,
                        expected_bytes = 0u64,
                        reason = %msg,
                        "RAR5 volume sequence gap detected (missing middle volume)"
                    );
                    if options.keep_broken {
                        initial_error.get_or_insert(msg);
                    } else {
                        return Ok(ExtractOutcome::Corrupt(msg));
                    }
                }
            }
        }
        for ch in &info.chunks {
            check_cancelled(cancel)?;
            let entry_key = if ch.split_before {
                let matched_active = if open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    Some((ch.filename.clone(), false, 0u64))
                } else if open_splits.len() == 1 {
                    let active_key = &open_splits[0].0;
                    file_entries.get(active_key).and_then(|active| {
                        if is_compatible_renamed_split_continuation(
                            active.is_rar5,
                            active.method,
                            active.encrypted,
                            active.is_solid,
                            active.unpacked_size,
                            active.unp_unknown,
                            active.rar4_salt,
                            active.rar5_crypt.as_ref(),
                            ch,
                        ) {
                            let bytes_so_far: u64 = active.slices.iter().map(|s| s.pack_size).sum();
                            Some((active_key.clone(), true, bytes_so_far))
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                match matched_active {
                    Some((key, renamed_continuation, bytes_so_far)) => {
                        if renamed_continuation {
                            tracing::debug!(
                                component = "unpack",
                                vol_index,
                                volume = %path_basename(&ch.volume_path),
                                prev_member = %key,
                                header_filename = %ch.filename,
                                split_before = ch.split_before,
                                split_after = ch.split_after,
                                bytes_so_far,
                                "RAR renamed split continuation matched active member"
                            );
                        }
                        key
                    }
                    None => {
                        let msg = format!("Missing first volume for '{}'", ch.filename);
                        tracing::warn!(
                            component = "unpack",
                            volume = %path_basename(&ch.volume_path),
                            vol_index,
                            member_name = %ch.filename,
                            method = ch.method,
                            written_bytes = 0u64,
                            expected_bytes = ch.unpacked_size,
                            reason = %msg,
                            "RAR split continuation missing preceding volume"
                        );
                        if options.keep_broken {
                            initial_error.get_or_insert(msg);
                            continue;
                        }
                        return Ok(ExtractOutcome::Corrupt(msg));
                    }
                }
            } else {
                if open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    open_splits.retain(|(k, _)| k != &ch.filename);
                    let (prev_method, prev_expected, prev_packed) = file_entries
                        .get(&ch.filename)
                        .map(|e| {
                            (
                                e.method,
                                e.unpacked_size,
                                e.slices.iter().map(|s| s.pack_size).sum::<u64>(),
                            )
                        })
                        .unwrap_or((0, 0, 0));
                    let msg = format!(
                        "Incomplete multi-volume RAR set: missing continuation for '{}'",
                        ch.filename
                    );
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(&ch.volume_path),
                        vol_index,
                        member_name = %ch.filename,
                        method = prev_method,
                        written_bytes = prev_packed,
                        expected_bytes = prev_expected,
                        reason = %msg,
                        "RAR incomplete multi-volume continuation"
                    );
                    if options.keep_broken {
                        initial_error.get_or_insert(msg);
                    } else {
                        return Ok(ExtractOutcome::Corrupt(msg));
                    }
                }
                if !file_entries.contains_key(&ch.filename) {
                    file_order.push(ch.filename.clone());
                    file_entries.insert(
                        ch.filename.clone(),
                        StreamableRarFile {
                            is_rar5: ch.is_rar5,
                            slices: Vec::new(),
                            unpacked_size: ch.unpacked_size,
                            unp_unknown: ch.unp_unknown,
                            file_crc32: ch.file_crc32,
                            has_crc32: ch.has_crc32,
                            blake2sp: ch.blake2sp,
                            method: ch.method,
                            unp_ver: ch.unp_ver,
                            is_solid: ch.is_solid,
                            use_large_dc: ch.use_large_dc,
                            dict_size: ch.dict_size,
                            encrypted: ch.encrypted,
                            rar4_salt: ch.rar4_salt,
                            rar5_crypt: ch.rar5_crypt.clone(),
                            trailing_incomplete: false,
                        },
                    );
                }
                ch.filename.clone()
            };

            let entry = file_entries.get_mut(&entry_key).unwrap();
            entry.slices.push(RarChunkDiskSlice {
                volume_path: ch.volume_path.clone(),
                data_offset: ch.data_offset,
                pack_size: ch.pack_size,
            });
            // Authoritative whole-file CRC32 / BLAKE2sp (and RAR5 MAC-CRC32 flag
            // `RAR5_FHCRYPT_CHKSUM`) in multi-volume RAR4 & RAR5 lives on the final chunk (`!split_after`).
            if ch.has_crc32 || ch.blake2sp.is_some() || !ch.split_after {
                entry.file_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
                entry.blake2sp = ch.blake2sp;
                if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                    (&mut entry.rar5_crypt, &ch.rar5_crypt)
                {
                    dst_ci.use_hash_key = src_ci.use_hash_key;
                }
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
            }
            entry.trailing_incomplete = ch.split_after;
            open_splits.retain(|(k, _)| k != &entry_key);
            if ch.split_after {
                open_splits.push((entry_key, vol_index));
            }
        }

        // Every split entry opened in an earlier volume must have received a continuation chunk in
        // this volume; otherwise the multi-volume chain is broken.
        let mut dangling = Vec::new();
        open_splits.retain(|(k, last_vol)| {
            if *last_vol < vol_index {
                dangling.push(k.clone());
                false
            } else {
                true
            }
        });
        for prev_key in dangling {
            let (prev_method, prev_expected, prev_packed) = file_entries
                .get(&prev_key)
                .map(|e| {
                    (
                        e.method,
                        e.unpacked_size,
                        e.slices.iter().map(|s| s.pack_size).sum::<u64>(),
                    )
                })
                .unwrap_or((0, 0, 0));
            let msg =
                format!("Incomplete multi-volume RAR set: missing continuation for '{prev_key}'");
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(vol_path_for_log),
                vol_index,
                member_name = %prev_key,
                method = prev_method,
                written_bytes = prev_packed,
                expected_bytes = prev_expected,
                reason = %msg,
                "RAR incomplete multi-volume continuation"
            );
            if options.keep_broken {
                initial_error.get_or_insert(msg);
            } else {
                return Ok(ExtractOutcome::Corrupt(msg));
            }
        }
    }

    if let Some((trailing_key, _)) = open_splits.first() {
        let (method, expected_bytes, packed_bytes) = file_entries
            .get(trailing_key)
            .map(|e| {
                (
                    e.method,
                    e.unpacked_size,
                    e.slices.iter().map(|s| s.pack_size).sum::<u64>(),
                )
            })
            .unwrap_or((0, 0, 0));
        let last_vol = volumes.last().unwrap_or(&volumes[0]);
        let msg = "Incomplete multi-volume RAR set: missing trailing volume".to_string();
        tracing::warn!(
            component = "unpack",
            volume = %path_basename(last_vol),
            vol_index = volumes.len().saturating_sub(1),
            member_name = %trailing_key,
            method,
            written_bytes = packed_bytes,
            expected_bytes,
            reason = %msg,
            "RAR set missing trailing volume"
        );
        if options.keep_broken {
            initial_error.get_or_insert(msg);
        } else {
            return Ok(ExtractOutcome::Corrupt(msg));
        }
    }

    let mut try_pws: Vec<Option<&PasswordCandidate>> = Vec::new();
    if let Some(ref hpw) = header_pw_used {
        try_pws.push(Some(hpw));
    } else if !any_encrypted {
        try_pws.push(None);
    } else {
        for p in passwords {
            try_pws.push(Some(p));
        }
        if try_pws.is_empty() {
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = %file_order.first().map(|s| s.as_str()).unwrap_or("<archive>"),
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                candidates_tried = 0usize,
                reason = "encrypted_entry_requires_password",
                "RAR extraction failed: encrypted member requires password"
            );
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    }

    let total_pw_candidates = try_pws.len();
    for pw_opt in try_pws {
        check_cancelled(cancel)?;
        let mut all_ok = true;
        let mut extracted: Vec<PathBuf> = Vec::new();
        let mut corrupt_files: Vec<PathBuf> = Vec::new();
        let mut collision_renames = 0usize;
        let mut dec_state = RarArchiveDecoderState::new();
        std::mem::swap(&mut dec_state.key_cache, &mut key_cache);
        let mut first_error: Option<String> = initial_error.clone();
        let mut solid_chain_broken = false;

        for fname in &file_order {
            if is_cancelled(cancel) {
                std::mem::swap(&mut dec_state.key_cache, &mut key_cache);
                for p in extracted.drain(..) {
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            let entry = &file_entries[fname];
            if solid_chain_broken && entry.is_solid {
                continue;
            }
            let last_vol = entry
                .slices
                .last()
                .map(|s| s.volume_path.as_path())
                .unwrap_or(&volumes[0]);
            let vol_index = volumes.iter().position(|v| v == last_vol).unwrap_or(0);
            let desired_target = safe_join_extract_path(dest_dir, fname, options.flat)?;
            // Atomically reserve a unique output path via `create_new(true)` so we never
            // overwrite an existing file from an earlier archive or flat_unpack collision.
            let (target, reserved_handle) =
                create_unique_rar_extract_file(&desired_target).map_err(map_write_io_error)?;
            let was_renamed = target != desired_target;
            drop(reserved_handle);
            let spec = RarFileStreamSpec {
                is_rar5: entry.is_rar5,
                unpacked_size: entry.unpacked_size,
                unp_unknown: entry.unp_unknown,
                expected_crc32: entry.file_crc32,
                has_crc32: entry.has_crc32,
                expected_blake2sp: entry.blake2sp,
                method: entry.method,
                unp_ver: entry.unp_ver,
                is_solid: entry.is_solid,
                use_large_dc: entry.use_large_dc,
                dict_size: entry.dict_size,
                encrypted: entry.encrypted,
                rar4_salt: entry.rar4_salt,
                rar5_crypt: entry.rar5_crypt.as_ref(),
                confirmed_rar350_mode,
            };

            match decode_rar_file_to_file_with_options(
                &entry.slices,
                &spec,
                pw_opt.map(|p| p.value.as_str()),
                &target,
                &mut dec_state,
                cancel,
                options.keep_broken,
            ) {
                Ok(()) => {
                    if was_renamed {
                        collision_renames += 1;
                    }
                    if entry.trailing_incomplete {
                        corrupt_files.push(target.clone());
                        first_error.get_or_insert_with(|| {
                            format!("Incomplete multi-volume RAR file '{fname}': missing trailing volume")
                        });
                    }
                    extracted.push(target);
                    solid_chain_broken = false;
                }
                Err(RarDecodeFailure::Cancelled) => {
                    let _ = std::fs::remove_file(&target);
                    for p in extracted.drain(..) {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                Err(RarDecodeFailure::WrongPassword) => {
                    tracing::debug!(
                        component = "unpack",
                        volume = %path_basename(last_vol),
                        vol_index,
                        member_name = %fname,
                        method = entry.method,
                        password_source = %pw_opt.map(|p| p.source.as_str()).unwrap_or("none"),
                        reason = "wrong_password",
                        "RAR member password candidate rejected"
                    );
                    let _ = std::fs::remove_file(&target);
                    for p in extracted.drain(..) {
                        let _ = std::fs::remove_file(p);
                    }
                    all_ok = false;
                    break;
                }
                Err(RarDecodeFailure::PartialCorrupt(msg)) => {
                    let written_bytes = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(last_vol),
                        vol_index,
                        member_name = %fname,
                        method = entry.method,
                        written_bytes,
                        expected_bytes = entry.unpacked_size,
                        reason = %msg,
                        "RAR member partially extracted with corruption"
                    );
                    if was_renamed {
                        collision_renames += 1;
                    }
                    corrupt_files.push(target.clone());
                    extracted.push(target);
                    first_error.get_or_insert(msg);
                    solid_chain_broken = true;
                }
                Err(RarDecodeFailure::Corrupt(msg)) => {
                    let written_bytes = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(last_vol),
                        vol_index,
                        member_name = %fname,
                        method = entry.method,
                        written_bytes,
                        expected_bytes = entry.unpacked_size,
                        reason = %msg,
                        "RAR member extraction failed"
                    );
                    let _ = std::fs::remove_file(&target);
                    if options.keep_broken {
                        first_error.get_or_insert(msg);
                        solid_chain_broken = true;
                        continue;
                    }
                    for p in extracted.drain(..) {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(msg));
                }
            }
        }
        std::mem::swap(&mut dec_state.key_cache, &mut key_cache);

        if all_ok {
            if let Some(reason) = first_error {
                if !extracted.is_empty() {
                    return Ok(ExtractOutcome::PartialCorrupt {
                        report: ExtractReport {
                            format: fmt,
                            extracted_files: extracted,
                            corrupt_files,
                            collision_renames,
                            source_volumes: volumes.to_vec(),
                            used_password_source: pw_opt.map(|p| p.source.clone()),
                            encrypted: any_encrypted,
                        },
                        reason,
                    });
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: fmt,
                extracted_files: extracted,
                corrupt_files: Vec::new(),
                collision_renames,
                source_volumes: volumes.to_vec(),
                used_password_source: pw_opt.map(|p| p.source.clone()),
                encrypted: any_encrypted,
            }));
        }
    }

    tracing::warn!(
        component = "unpack",
        volume = %path_basename(&volumes[0]),
        vol_index = 0usize,
        member_name = %file_order.first().map(|s| s.as_str()).unwrap_or("<archive>"),
        method = 0u8,
        written_bytes = 0u64,
        expected_bytes = 0u64,
        candidates_tried = total_pw_candidates,
        reason = "wrong_password",
        "RAR archive extraction failed: all candidate passwords rejected"
    );
    Ok(ExtractOutcome::WrongPassword { encrypted: true })
}

struct DirectUnpackActiveFile {
    is_rar5: bool,
    target: PathBuf,
    unpacked_size: u64,
    unp_unknown: bool,
    expected_crc32: u32,
    has_crc32: bool,
    expected_blake2sp: Option<[u8; 32]>,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    dict_size: u64,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<Rar5EncryptionInfo>,
    rar5_hash_key: Option<[u8; 32]>,
    /// Incremental CRC32 + byte counter for stored AND streaming compressed RAR5 modes
    hasher: crc32fast::Hasher,
    blake2sp_hasher: Option<Blake2spHasher>,
    written: u64,
    /// Stateful streaming AES-CBC decryptor maintained across volume split boundaries
    aes_stream: Option<AesCbcStreamDecryptor>,
    /// Live incremental streaming decoder for compressed RAR5 multi-volume Direct Unpack
    rar5_stream: Option<Rar5StreamDecoder>,
    /// Disk slice locations for compressed RAR4 multi-volume Direct Unpack (zero RAM buffering)
    rar4_disk_chunks: Vec<RarChunkDiskSlice>,
    /// Buffered output writer kept open across chunks and flushed after each volume
    out_file: Option<BufWriter<File>>,
}

/// Streaming Direct Unpack coordinator for multi-volume RAR4 and RAR5 archives during download.
/// Supports stored, compressed, and encrypted (including `-hp` encrypted header) multi-volume archives
/// with O(1) bounded memory, writing decoded plaintext to `_UNPACK_<job>/` as soon as Volume 1 arrives.
pub struct DirectUnpacker {
    unpack_dir: PathBuf,
    flat: bool,
    passwords: Vec<PasswordCandidate>,
    used_password: Option<PasswordCandidate>,
    confirmed_rar350_mode: Option<bool>,
    any_encrypted: bool,
    started: bool,
    aborted: bool,
    format: ArchiveFormat,
    abort_reason: Option<String>,
    consumed_volumes: Vec<PathBuf>,
    /// Confirmed dedup-suffixed duplicate volumes skipped during Direct Unpack so they are still
    /// reported in `ExtractReport::source_volumes` for completeness-gate exemption and cleanup.
    duplicate_source_volumes: Vec<PathBuf>,
    /// Volumes consumed by the live session, shared with progress readers; `0` when idle,
    /// aborted or finished.
    progress: Arc<AtomicUsize>,
    active_files: std::collections::HashMap<String, DirectUnpackActiveFile>,
    open_splits: Vec<(String, usize)>,
    last_rar5_vol_number: Option<u64>,
    finished_files: Vec<PathBuf>,
    collision_renames: usize,
    expecting_more_volumes: bool,
    committed: bool,
    key_cache: RarKeyCache,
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
            flat,
            passwords,
            used_password: None,
            confirmed_rar350_mode: None,
            any_encrypted: false,
            started: false,
            aborted: false,
            format: ArchiveFormat::Rar4,
            abort_reason: None,
            consumed_volumes: Vec::new(),
            duplicate_source_volumes: Vec::new(),
            progress: Arc::new(AtomicUsize::new(0)),
            active_files: std::collections::HashMap::new(),
            open_splits: Vec::new(),
            last_rar5_vol_number: None,
            finished_files: Vec::new(),
            collision_renames: 0,
            expecting_more_volumes: false,
            committed: false,
            key_cache: RarKeyCache::default(),
        }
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

    /// Replace or attach candidate passwords before feeding volumes.
    pub fn set_passwords(&mut self, passwords: Vec<PasswordCandidate>) {
        self.passwords = passwords;
    }

    /// Convenience setter accepting raw password strings.
    pub fn set_password_strings(&mut self, passwords: Vec<String>) {
        self.passwords = passwords
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(|value| PasswordCandidate {
                source: "direct_unpack".to_string(),
                value,
            })
            .collect();
    }

    pub fn is_started(&self) -> bool {
        self.started
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted
    }

    pub fn abort_reason(&self) -> Option<&str> {
        self.abort_reason.as_deref()
    }

    pub fn unpack_dir(&self) -> &Path {
        &self.unpack_dir
    }

    /// Number of RAR volumes consumed into this Direct Unpack session so far.
    pub fn consumed_volume_count(&self) -> usize {
        self.consumed_volumes.len()
    }

    /// Shared count of volumes this session has consumed, for progress display. It reads `0`
    /// once the session aborts, finishes or is dropped.
    pub fn progress_handle(&self) -> Arc<AtomicUsize> {
        self.progress.clone()
    }

    /// Flush buffered output bytes of all active in-flight files to disk (used when pausing a job
    /// so extracted progress is durable and visible while paused).
    pub fn flush_active_files(&mut self) {
        for active in self.active_files.values_mut() {
            if let Some(ref mut w) = active.out_file {
                let _ = w.flush();
            }
        }
    }

    /// Atomically move `self.unpack_dir` to a unique sibling path before releasing an external
    /// cache lock, so `Drop` can run `remove_dir_all` outside the lock without racing with a
    /// concurrent resume creating a fresh `_UNPACK_<nzo_id>`.
    pub fn detach_unpack_dir(&mut self) {
        if self.committed || !self.started {
            return;
        }
        self.active_files.clear();
        self.open_splits.clear();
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

    fn active_member_snapshot(&self) -> (Option<String>, u64, u64) {
        if let Some((key, _)) = self.open_splits.last() {
            if let Some(active) = self.active_files.get(key) {
                return (Some(key.clone()), active.written, active.unpacked_size);
            }
            return (Some(key.clone()), 0, 0);
        }
        if let Some((key, active)) = self.active_files.iter().next() {
            return (Some(key.clone()), active.written, active.unpacked_size);
        }
        (None, 0, 0)
    }

    fn abort_inner(&mut self, reason: &str) {
        self.aborted = true;
        self.progress.store(0, Ordering::Relaxed);
        self.abort_reason = Some(reason.to_string());
        self.active_files.clear();
        self.open_splits.clear();
        self.finished_files.clear();
        self.duplicate_source_volumes.clear();
        let _ = std::fs::remove_dir_all(&self.unpack_dir);
    }

    #[allow(clippy::too_many_arguments)]
    fn abort_with_context(
        &mut self,
        vol_index: usize,
        filename: &str,
        active_member: Option<&str>,
        written_bytes: u64,
        expected_bytes: u64,
        reason: &str,
        detail: Option<&str>,
    ) {
        let log_reason = detail.unwrap_or(reason);
        tracing::warn!(
            component = "unpack",
            vol_index,
            filename = %filename,
            active_member = %active_member.unwrap_or("<none>"),
            written_bytes,
            expected_bytes,
            reason = %log_reason,
            "DirectUnpack aborted"
        );
        self.abort_inner(reason);
    }

    fn scan_volume_headers(&mut self, volume_path: &Path) -> Option<RarVolumeHeaderInfo> {
        let vol_index = self.consumed_volumes.len();
        let vol_name = path_basename(volume_path).into_owned();
        let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
        if let Some(ref cached) = self.used_password {
            match parse_rar_volume_headers_from_file_cached(
                volume_path,
                Some(&cached.value),
                None,
                Some(&mut self.key_cache),
            ) {
                Ok(info) => {
                    if info.header_encrypted && !info.header_decrypted_ok && info.chunks.is_empty()
                    {
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            active_member.as_deref(),
                            written_bytes,
                            expected_bytes,
                            "Encrypted RAR volume header failed with cached password",
                            None,
                        );
                        return None;
                    }
                    if info.header_encrypted {
                        self.any_encrypted = true;
                    }
                    if self.confirmed_rar350_mode.is_none() {
                        self.confirmed_rar350_mode = info.confirmed_rar350_mode;
                    }
                    return Some(info);
                }
                Err(e) => {
                    let msg = format!("Corrupt volume header: {e}");
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        active_member.as_deref(),
                        written_bytes,
                        expected_bytes,
                        &msg,
                        None,
                    );
                    return None;
                }
            }
        }

        let probe = match parse_rar_volume_headers_from_file_cached(
            volume_path,
            None,
            None,
            Some(&mut self.key_cache),
        ) {
            Ok(i) => i,
            Err(e) => {
                let msg = format!("Corrupt volume header: {e}");
                self.abort_with_context(
                    vol_index,
                    &vol_name,
                    active_member.as_deref(),
                    written_bytes,
                    expected_bytes,
                    &msg,
                    None,
                );
                return None;
            }
        };

        if !probe.header_encrypted {
            return Some(probe);
        }

        self.any_encrypted = true;
        if self.passwords.is_empty() {
            self.abort_with_context(
                vol_index,
                &vol_name,
                active_member.as_deref(),
                written_bytes,
                expected_bytes,
                "Encrypted RAR archive requires password resolution",
                None,
            );
            return None;
        }

        let cands = self.passwords.clone();
        for cand in cands {
            if let Ok(info) = parse_rar_volume_headers_from_file_cached(
                volume_path,
                Some(&cand.value),
                None,
                Some(&mut self.key_cache),
            ) {
                if info.header_decrypted_ok || !info.chunks.is_empty() {
                    self.confirmed_rar350_mode = info.confirmed_rar350_mode;
                    self.used_password = Some(cand);
                    return Some(info);
                }
            }
        }

        self.abort_with_context(
            vol_index,
            &vol_name,
            active_member.as_deref(),
            written_bytes,
            expected_bytes,
            "Encrypted RAR header could not be decrypted with candidate passwords",
            None,
        );
        None
    }

    /// Feed the next completed RAR4 or RAR5 volume in order (streaming directly from disk).
    pub fn feed_volume(&mut self, volume_path: &Path) -> Result<bool> {
        if self.aborted {
            return Ok(false);
        }

        let vol_index = self.consumed_volumes.len();
        let vol_name = path_basename(volume_path).into_owned();

        // Skip confirmed dedup-suffixed duplicate copies of a volume already consumed in this
        // Direct Unpack session (e.g. `nr.part1.1.rar` after `nr.part1.rar`, or byte-identical
        // `pack.1.rar` after `pack.rar`), recording them for `source_volumes` cleanup while
        // preserving genuinely distinct archives (`pack.rar` with `a.txt` + `pack.1.rar` with `b.txt`).
        if self.started {
            if let Some((base_name, _)) = strip_dedup_numeric_suffix(&vol_name) {
                let matched_prev = self
                    .consumed_volumes
                    .iter()
                    .find(|prev| {
                        prev.parent() == volume_path.parent()
                            && prev.file_name().is_some_and(|s| {
                                s.to_string_lossy().eq_ignore_ascii_case(&base_name)
                            })
                    })
                    .cloned();
                if let Some(prev) = matched_prev {
                    let base_is_multivol = parse_rar_volume_name(&base_name)
                        .is_some_and(|p| p.scheme == RarVolumeScheme::NewPart || p.order > 0)
                        || self.consumed_volumes.len() > 1
                        || !self.open_splits.is_empty();
                    let mut pws = Vec::new();
                    if let Some(ref used) = self.used_password {
                        pws.push(used.clone());
                    }
                    pws.extend(self.passwords.iter().cloned());
                    if is_confirmed_rar_volume_duplicate(
                        &prev,
                        volume_path,
                        base_is_multivol,
                        false,
                        &pws,
                        None,
                        &mut self.key_cache,
                    )
                    .unwrap_or(false)
                    {
                        let dup_buf = volume_path.to_path_buf();
                        if !self.duplicate_source_volumes.contains(&dup_buf) {
                            self.duplicate_source_volumes.push(dup_buf);
                        }
                        tracing::debug!(
                            component = "unpack",
                            vol_index,
                            filename = %vol_name,
                            base_volume = %path_basename(&prev),
                            "DirectUnpack skipped confirmed duplicate RAR volume"
                        );
                        return Ok(true);
                    }
                }
            }
        }

        let Some(info) = self.scan_volume_headers(volume_path) else {
            return Ok(false);
        };

        if !self.started {
            if !info.is_first_volume && info.chunks.first().map(|c| c.split_before).unwrap_or(true)
            {
                let first_member = info.chunks.first().map(|c| c.filename.as_str());
                let first_expected = info.chunks.first().map(|c| c.unpacked_size).unwrap_or(0);
                self.abort_with_context(
                    vol_index,
                    &vol_name,
                    first_member,
                    0,
                    first_expected,
                    "First volume arrived out of order or obfuscated",
                    None,
                );
                return Ok(false);
            }
            // Remove any stale partial staging directory left behind by a prior crashed run.
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            std::fs::create_dir_all(&self.unpack_dir)?;
            self.format = if info.is_rar5 {
                ArchiveFormat::Rar5
            } else {
                ArchiveFormat::Rar4
            };
            self.started = true;
        }

        if let (Some(prev_vol_num), Some(next_vol_num)) =
            (self.last_rar5_vol_number, info.volume_number)
        {
            let expected_vol_num = prev_vol_num.saturating_add(1);
            if info.is_rar5 && info.is_multivolume && next_vol_num > expected_vol_num {
                let msg = format!(
                    "Incomplete multi-volume RAR5 stream: missing volume(s) between {} and {} (expected {})",
                    prev_vol_num, next_vol_num, expected_vol_num
                );
                tracing::warn!(
                    component = "unpack",
                    volume = %vol_name,
                    vol_index,
                    prev_vol_num,
                    next_vol_num,
                    expected_vol_num,
                    member_name = "<volume>",
                    method = 0u8,
                    written_bytes = 0u64,
                    expected_bytes = 0u64,
                    reason = %msg,
                    "DirectUnpack RAR5 volume sequence gap detected (missing middle volume)"
                );
                let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
                self.abort_with_context(
                    vol_index,
                    &vol_name,
                    active_member.as_deref(),
                    written_bytes,
                    expected_bytes,
                    &msg,
                    None,
                );
                return Ok(false);
            }
        }

        tracing::debug!(
            component = "unpack",
            vol_index,
            filename = %vol_name,
            format = rar_format_label(self.format),
            chunks = info.chunks.len(),
            "DirectUnpack feeding RAR volume"
        );

        let mut read_buf = vec![0u8; 64 * 1024];
        let mut plain_buf = Vec::with_capacity(64 * 1024 + 16);

        for ch in info.chunks {
            let is_stored = (ch.is_rar5 && ch.method == 0) || (!ch.is_rar5 && ch.method == 0x30);
            if ch.encrypted {
                self.any_encrypted = true;
            }

            let entry_key = if ch.split_before {
                let matched_active = if self.open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    self.active_files
                        .get(&ch.filename)
                        .map(|active| (ch.filename.clone(), false, active.written))
                } else if self.open_splits.len() == 1 {
                    let active_key = &self.open_splits[0].0;
                    self.active_files.get(active_key).and_then(|active| {
                        if is_compatible_renamed_split_continuation(
                            active.is_rar5,
                            active.method,
                            active.encrypted,
                            active.is_solid,
                            active.unpacked_size,
                            active.unp_unknown,
                            active.rar4_salt,
                            active.rar5_crypt.as_ref(),
                            &ch,
                        ) {
                            Some((active_key.clone(), true, active.written))
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                match matched_active {
                    Some((key, renamed_continuation, bytes_so_far)) => {
                        if renamed_continuation {
                            tracing::debug!(
                                component = "unpack",
                                vol_index,
                                filename = %vol_name,
                                prev_member = %key,
                                header_filename = %ch.filename,
                                split_before = ch.split_before,
                                split_after = ch.split_after,
                                bytes_so_far,
                                "DirectUnpack attached renamed split continuation"
                            );
                        }
                        key
                    }
                    None => {
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&ch.filename),
                            0,
                            ch.unpacked_size,
                            "Missing preceding volume in Direct Unpack stream",
                            None,
                        );
                        return Ok(false);
                    }
                }
            } else {
                if self.open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    let (active_member, written_bytes, expected_bytes) =
                        self.active_member_snapshot();
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        active_member.as_deref(),
                        written_bytes,
                        expected_bytes,
                        "Incomplete multi-volume RAR stream: missing continuation chunk",
                        None,
                    );
                    return Ok(false);
                }
                ch.filename.clone()
            };

            if !self.active_files.contains_key(&entry_key) {
                let target = match safe_join_extract_path(&self.unpack_dir, &entry_key, self.flat) {
                    Ok(t) => t,
                    Err(e) => {
                        let msg = e.to_string();
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            0,
                            ch.unpacked_size,
                            &msg,
                            None,
                        );
                        return Ok(false);
                    }
                };
                if ch.is_solid {
                    // Solid archives share dictionary across files; defer to full post-processing
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        Some(&entry_key),
                        0,
                        ch.unpacked_size,
                        "Solid RAR archive deferred to post-processing unpack",
                        None,
                    );
                    return Ok(false);
                }

                // Initialize streaming cipher if this entry is encrypted
                let mut aes_stream: Option<AesCbcStreamDecryptor> = None;
                let mut rar5_hash_key: Option<[u8; 32]> = None;
                if ch.encrypted {
                    if ch.is_rar5 {
                        let Some(ci) = ch.rar5_crypt.as_ref() else {
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                0,
                                ch.unpacked_size,
                                "Encrypted RAR5 entry missing crypto extra record",
                                None,
                            );
                            return Ok(false);
                        };
                        let resolved = if let Some(ref cached) = self.used_password {
                            let (ak, hk, chk, csum) = rar5_derive_keys_cached(
                                &cached.value,
                                &ci.salt,
                                ci.lg2_count,
                                None,
                                Some(&mut self.key_cache),
                            )?;
                            let ok = ci
                                .pw_check
                                .map(|(ec, es)| chk == ec && csum == es)
                                .unwrap_or(true);
                            if ok {
                                Some((cached.clone(), ak, hk))
                            } else {
                                None
                            }
                        } else {
                            let mut found = None;
                            for cand in &self.passwords {
                                let (ak, hk, chk, csum) = rar5_derive_keys_cached(
                                    &cand.value,
                                    &ci.salt,
                                    ci.lg2_count,
                                    None,
                                    Some(&mut self.key_cache),
                                )?;
                                if let Some((ec, es)) = ci.pw_check {
                                    if chk == ec && csum == es {
                                        found = Some((cand.clone(), ak, hk));
                                        break;
                                    }
                                } else if self.passwords.len() == 1 {
                                    found = Some((cand.clone(), ak, hk));
                                    break;
                                }
                            }
                            found
                        };
                        let Some((pw_cand, aes_key, hash_key)) = resolved else {
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                0,
                                ch.unpacked_size,
                                "Encrypted RAR5 entry could not be unlocked with candidate passwords",
                                None,
                            );
                            return Ok(false);
                        };
                        self.used_password = Some(pw_cand);
                        rar5_hash_key = Some(hash_key);
                        aes_stream = Some(AesCbcStreamDecryptor::new(&aes_key, &ci.iv));
                    } else {
                        let pw_cand = if let Some(ref cached) = self.used_password {
                            cached.clone()
                        } else if let Some(first) = self.passwords.first() {
                            self.used_password = Some(first.clone());
                            first.clone()
                        } else {
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                0,
                                ch.unpacked_size,
                                "Encrypted RAR4 archive requires password resolution",
                                None,
                            );
                            return Ok(false);
                        };
                        let mode = self.confirmed_rar350_mode.unwrap_or(true);
                        let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                            &pw_cand.value,
                            ch.rar4_salt.as_ref(),
                            mode,
                            None,
                            Some(&mut self.key_cache),
                        )?;
                        aes_stream = Some(AesCbcStreamDecryptor::new(&aes_key, &iv));
                    }
                }

                let desired_target = target;
                let (target, reserved_file) = match create_unique_rar_extract_file(&desired_target)
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        let msg = format!("Direct Unpack failed to create output file: {e}");
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            0,
                            ch.unpacked_size,
                            &msg,
                            None,
                        );
                        return Err(e.into());
                    }
                };
                if target != desired_target {
                    self.collision_renames += 1;
                }
                let out_file = if is_stored || ch.is_rar5 {
                    Some(BufWriter::with_capacity(64 * 1024, reserved_file))
                } else {
                    drop(reserved_file);
                    None
                };
                let rar5_stream = if ch.is_rar5 && !is_stored {
                    let exp = if ch.unp_unknown {
                        None
                    } else {
                        Some(ch.unpacked_size as usize)
                    };
                    Some(Rar5StreamDecoder::new(exp, ch.use_large_dc, ch.dict_size))
                } else {
                    None
                };
                self.active_files.insert(
                    entry_key.clone(),
                    DirectUnpackActiveFile {
                        is_rar5: ch.is_rar5,
                        target: target.clone(),
                        unpacked_size: ch.unpacked_size,
                        unp_unknown: ch.unp_unknown,
                        expected_crc32: ch.file_crc32,
                        has_crc32: ch.has_crc32,
                        expected_blake2sp: ch.blake2sp,
                        method: ch.method,
                        unp_ver: ch.unp_ver,
                        is_solid: ch.is_solid,
                        use_large_dc: ch.use_large_dc,
                        dict_size: ch.dict_size,
                        encrypted: ch.encrypted,
                        rar4_salt: ch.rar4_salt,
                        rar5_crypt: ch.rar5_crypt.clone(),
                        rar5_hash_key,
                        hasher: crc32fast::Hasher::new(),
                        blake2sp_hasher: if ch.is_rar5 && (ch.blake2sp.is_some() || !ch.has_crc32) {
                            Some(Blake2spHasher::new())
                        } else {
                            None
                        },
                        written: 0,
                        aes_stream,
                        rar5_stream,
                        rar4_disk_chunks: Vec::new(),
                        out_file,
                    },
                );
            }

            let entry = self.active_files.get_mut(&entry_key).unwrap();
            // Update authoritative CRC32, BLAKE2sp, MAC flag & size from final/continuation chunk header
            if ch.has_crc32 || ch.blake2sp.is_some() || !ch.split_after {
                entry.expected_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
                entry.expected_blake2sp = ch.blake2sp;
                if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                    (&mut entry.rar5_crypt, &ch.rar5_crypt)
                {
                    dst_ci.use_hash_key = src_ci.use_hash_key;
                }
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
            }

            if is_stored {
                let mut vf = File::open(&ch.volume_path)?;
                vf.seek(SeekFrom::Start(ch.data_offset))?;
                let mut remaining = ch.pack_size;
                let out_w = entry.out_file.as_mut().unwrap();
                while remaining > 0 {
                    let to_read = (read_buf.len() as u64).min(remaining) as usize;
                    let n = vf.read(&mut read_buf[..to_read])?;
                    if n == 0 {
                        let written = entry.written;
                        let expected = entry.unpacked_size;
                        let msg = format!("Truncated RAR volume chunk on '{}'", ch.filename);
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            written,
                            expected,
                            &msg,
                            None,
                        );
                        return Ok(false);
                    }
                    remaining -= n as u64;

                    let slice: &[u8] = if let Some(ref mut aes) = entry.aes_stream {
                        plain_buf.clear();
                        aes.decrypt_into(&read_buf[..n], &mut plain_buf);
                        &plain_buf
                    } else {
                        &read_buf[..n]
                    };

                    if !slice.is_empty() {
                        let write_len = if entry.unp_unknown {
                            slice.len()
                        } else {
                            let rem_unp = entry.unpacked_size.saturating_sub(entry.written);
                            (slice.len() as u64).min(rem_unp) as usize
                        };
                        if write_len > 0 {
                            out_w.write_all(&slice[..write_len])?;
                            entry.hasher.update(&slice[..write_len]);
                            if let Some(ref mut b2) = entry.blake2sp_hasher {
                                b2.update(&slice[..write_len]);
                            }
                            entry.written += write_len as u64;
                        }
                    }
                }
                out_w.flush()?;
            } else if entry.rar5_stream.is_some() {
                let mut vf = File::open(&ch.volume_path)?;
                vf.seek(SeekFrom::Start(ch.data_offset))?;
                let mut remaining = ch.pack_size;
                let mut decode_err: Option<String> = None;
                let written_at_err;
                let expected_at_err;
                {
                    let dec = entry.rar5_stream.as_mut().unwrap();
                    let out_w = entry.out_file.as_mut().unwrap();
                    while remaining > 0 {
                        let to_read = (read_buf.len() as u64).min(remaining) as usize;
                        let n = vf.read(&mut read_buf[..to_read])?;
                        if n == 0 {
                            decode_err = Some(format!(
                                "Truncated RAR5 compressed volume chunk on '{}'",
                                ch.filename
                            ));
                            break;
                        }
                        remaining -= n as u64;

                        let chunk_slice: &[u8] = if let Some(ref mut aes) = entry.aes_stream {
                            plain_buf.clear();
                            aes.decrypt_into(&read_buf[..n], &mut plain_buf);
                            &plain_buf
                        } else {
                            &read_buf[..n]
                        };
                        if chunk_slice.is_empty() {
                            continue;
                        }
                        dec.feed(chunk_slice);
                        let mut io_err: Option<std::io::Error> = None;
                        let dec_res = dec.decode_available_with(None, |plain_chunk| {
                            if let Err(e) = out_w.write_all(plain_chunk) {
                                io_err = Some(e);
                                return Err(NzbError::Archive("Direct Unpack write failed".into()));
                            }
                            entry.hasher.update(plain_chunk);
                            if let Some(ref mut b2) = entry.blake2sp_hasher {
                                b2.update(plain_chunk);
                            }
                            entry.written += plain_chunk.len() as u64;
                            Ok(())
                        });
                        if let Some(e) = io_err {
                            return Err(e.into());
                        }
                        if let Err(e) = dec_res {
                            decode_err = Some(format!(
                                "Direct Unpack RAR5 streaming decode failed on '{}': {e}",
                                ch.filename
                            ));
                            break;
                        }
                    }
                    if decode_err.is_none() {
                        out_w.flush()?;
                    }
                    written_at_err = entry.written;
                    expected_at_err = entry.unpacked_size;
                }
                if let Some(msg) = decode_err {
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        Some(&entry_key),
                        written_at_err,
                        expected_at_err,
                        &msg,
                        None,
                    );
                    return Ok(false);
                }
            } else {
                entry.rar4_disk_chunks.push(RarChunkDiskSlice {
                    volume_path: ch.volume_path.clone(),
                    data_offset: ch.data_offset,
                    pack_size: ch.pack_size,
                });
            }

            self.open_splits.retain(|(k, _)| k != &entry_key);
            if ch.split_after {
                self.open_splits.push((entry_key, vol_index));
                self.expecting_more_volumes = true;
            } else {
                self.expecting_more_volumes = !self.open_splits.is_empty();
                let mut fin = self.active_files.remove(&entry_key).unwrap();
                let completed_bytes;
                if is_stored {
                    if let Some(mut w) = fin.out_file.take() {
                        w.flush()?;
                    }
                    let raw_crc = fin.hasher.finalize();
                    let use_mac_crc = fin.rar5_crypt.as_ref().is_some_and(|ci| ci.use_hash_key);
                    let check_crc = match (use_mac_crc, fin.rar5_hash_key) {
                        (true, Some(ref hk)) => rar5_mac_crc32(hk, raw_crc),
                        _ => raw_crc,
                    };
                    let blake2_ok = if let Some(exp_b2) = fin.expected_blake2sp {
                        let computed = fin
                            .blake2sp_hasher
                            .take()
                            .map(|h| h.finalize())
                            .unwrap_or_else(|| Blake2spHasher::new().finalize());
                        let check_b2 = match (use_mac_crc, fin.rar5_hash_key) {
                            (true, Some(ref hk)) => rar5_mac_blake2(hk, &computed),
                            _ => computed,
                        };
                        check_b2 == exp_b2
                    } else {
                        true
                    };
                    let size_mismatch = !fin.unp_unknown && fin.written != fin.unpacked_size;
                    let crc_mismatch = fin.has_crc32 && check_crc != fin.expected_crc32;
                    if size_mismatch || crc_mismatch || !blake2_ok {
                        let msg =
                            format!("Direct Unpack CRC/hash/size mismatch on '{}'", ch.filename);
                        let detail = format!(
                            "{msg} (size_mismatch={size_mismatch}, crc_mismatch={crc_mismatch}, blake2_mismatch={})",
                            !blake2_ok
                        );
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            fin.written,
                            fin.unpacked_size,
                            &msg,
                            Some(&detail),
                        );
                        return Ok(false);
                    }
                    completed_bytes = fin.written;
                } else if let Some(ref mut dec) = fin.rar5_stream {
                    let mut out_file = fin.out_file.take();
                    let mut io_err: Option<std::io::Error> = None;
                    let fin_res = dec.finish_with(None, |tail| {
                        if let Some(ref mut w) = out_file {
                            if let Err(e) = w.write_all(tail) {
                                io_err = Some(e);
                                return Err(NzbError::Archive("Direct Unpack write failed".into()));
                            }
                            fin.hasher.update(tail);
                            if let Some(ref mut b2) = fin.blake2sp_hasher {
                                b2.update(tail);
                            }
                            fin.written += tail.len() as u64;
                        }
                        Ok(())
                    });
                    if let Some(e) = io_err {
                        return Err(e.into());
                    }
                    match fin_res {
                        Ok(()) => {
                            if let Some(mut w) = out_file {
                                w.flush()?;
                            }
                            let raw_crc = fin.hasher.finalize();
                            let use_mac_crc =
                                fin.rar5_crypt.as_ref().is_some_and(|ci| ci.use_hash_key);
                            let check_crc = match (use_mac_crc, fin.rar5_hash_key) {
                                (true, Some(ref hk)) => rar5_mac_crc32(hk, raw_crc),
                                _ => raw_crc,
                            };
                            let blake2_ok = if let Some(exp_b2) = fin.expected_blake2sp {
                                let computed = fin
                                    .blake2sp_hasher
                                    .take()
                                    .map(|h| h.finalize())
                                    .unwrap_or_else(|| Blake2spHasher::new().finalize());
                                let check_b2 = match (use_mac_crc, fin.rar5_hash_key) {
                                    (true, Some(ref hk)) => rar5_mac_blake2(hk, &computed),
                                    _ => computed,
                                };
                                check_b2 == exp_b2
                            } else {
                                true
                            };
                            let size_mismatch =
                                !fin.unp_unknown && fin.written != fin.unpacked_size;
                            let crc_mismatch = fin.has_crc32 && check_crc != fin.expected_crc32;
                            if size_mismatch || crc_mismatch || !blake2_ok {
                                let msg = format!(
                                    "Direct Unpack RAR5 final CRC/hash/size mismatch on '{}'",
                                    ch.filename
                                );
                                let detail = format!(
                                    "{msg} (size_mismatch={size_mismatch}, crc_mismatch={crc_mismatch}, blake2_mismatch={})",
                                    !blake2_ok
                                );
                                self.abort_with_context(
                                    vol_index,
                                    &vol_name,
                                    Some(&entry_key),
                                    fin.written,
                                    fin.unpacked_size,
                                    &msg,
                                    Some(&detail),
                                );
                                return Ok(false);
                            }
                            completed_bytes = fin.written;
                        }
                        Err(e) => {
                            let msg = format!(
                                "Direct Unpack RAR5 finish failed on '{}': {e}",
                                ch.filename
                            );
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                fin.written,
                                fin.unpacked_size,
                                &msg,
                                None,
                            );
                            return Ok(false);
                        }
                    }
                } else {
                    drop(fin.out_file.take());
                    let mut dec_state = RarArchiveDecoderState::new();
                    std::mem::swap(&mut dec_state.key_cache, &mut self.key_cache);
                    let spec = RarFileStreamSpec {
                        is_rar5: fin.is_rar5,
                        unpacked_size: fin.unpacked_size,
                        unp_unknown: fin.unp_unknown,
                        expected_crc32: fin.expected_crc32,
                        has_crc32: fin.has_crc32,
                        expected_blake2sp: fin.expected_blake2sp,
                        method: fin.method,
                        unp_ver: fin.unp_ver,
                        is_solid: fin.is_solid,
                        use_large_dc: fin.use_large_dc,
                        dict_size: fin.dict_size,
                        encrypted: fin.encrypted,
                        rar4_salt: fin.rar4_salt,
                        rar5_crypt: fin.rar5_crypt.as_ref(),
                        confirmed_rar350_mode: self.confirmed_rar350_mode,
                    };
                    let decode_res = decode_rar_file_to_file(
                        &fin.rar4_disk_chunks,
                        &spec,
                        self.used_password.as_ref().map(|p| p.value.as_str()),
                        &fin.target,
                        &mut dec_state,
                    );
                    std::mem::swap(&mut dec_state.key_cache, &mut self.key_cache);
                    if let Err(e) = decode_res {
                        let written = std::fs::metadata(&fin.target).map(|m| m.len()).unwrap_or(0);
                        let msg = format!(
                            "Direct Unpack compressed decode failed on '{}': {e:?}",
                            ch.filename
                        );
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            written,
                            fin.unpacked_size,
                            &msg,
                            None,
                        );
                        return Ok(false);
                    }
                    completed_bytes = std::fs::metadata(&fin.target)
                        .map(|m| m.len())
                        .unwrap_or(fin.unpacked_size);
                }
                tracing::debug!(
                    component = "unpack",
                    vol_index,
                    filename = %vol_name,
                    member = %entry_key,
                    bytes = completed_bytes,
                    expected_bytes = fin.unpacked_size,
                    "DirectUnpack member completed"
                );
                self.finished_files.push(fin.target);
            }
        }

        if let Some((dangling_key, _)) = self
            .open_splits
            .iter()
            .find(|(_, last_vol)| *last_vol < vol_index)
            .cloned()
        {
            let (written_bytes, expected_bytes) = self
                .active_files
                .get(&dangling_key)
                .map(|a| (a.written, a.unpacked_size))
                .unwrap_or((0, 0));
            self.abort_with_context(
                vol_index,
                &vol_name,
                Some(&dangling_key),
                written_bytes,
                expected_bytes,
                "Incomplete multi-volume RAR stream: missing continuation chunk",
                None,
            );
            return Ok(false);
        }

        if info.is_rar5 && info.is_multivolume {
            self.last_rar5_vol_number = info.volume_number;
        }
        self.expecting_more_volumes = !self.open_splits.is_empty();
        self.consumed_volumes.push(volume_path.to_path_buf());
        self.progress
            .store(self.consumed_volumes.len(), Ordering::Relaxed);
        Ok(true)
    }

    pub fn abort(&mut self, reason: &str) {
        let vol_index = self.consumed_volumes.len();
        let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
        self.abort_with_context(
            vol_index,
            "<external>",
            active_member.as_deref(),
            written_bytes,
            expected_bytes,
            reason,
            None,
        );
    }

    pub fn finish(mut self) -> Option<ExtractReport> {
        self.progress.store(0, Ordering::Relaxed);
        if !self.started
            || self.aborted
            || self.expecting_more_volumes
            || !self.active_files.is_empty()
        {
            if self.started && !self.aborted {
                let vol_index = self.consumed_volumes.len();
                let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
                tracing::warn!(
                    component = "unpack",
                    vol_index,
                    filename = "<finish>",
                    active_member = %active_member.unwrap_or_else(|| "<none>".to_string()),
                    written_bytes,
                    expected_bytes,
                    expecting_more_volumes = self.expecting_more_volumes,
                    reason = "incomplete_stream_at_finish",
                    "DirectUnpack discarded incomplete output on finish"
                );
            }
            self.active_files.clear();
            if self.unpack_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.unpack_dir);
            }
            return None;
        }
        self.committed = true;
        let mut source_volumes = std::mem::take(&mut self.consumed_volumes);
        for dup in std::mem::take(&mut self.duplicate_source_volumes) {
            if !source_volumes.contains(&dup) {
                source_volumes.push(dup);
            }
        }
        Some(ExtractReport {
            format: self.format,
            extracted_files: std::mem::take(&mut self.finished_files),
            corrupt_files: Vec::new(),
            collision_renames: self.collision_renames,
            source_volumes,
            used_password_source: self.used_password.take().map(|p| p.source),
            encrypted: self.any_encrypted,
        })
    }
}

impl Drop for DirectUnpacker {
    fn drop(&mut self) {
        self.progress.store(0, Ordering::Relaxed);
        if !self.committed && self.started {
            self.active_files.clear();
            let _ = std::fs::remove_dir_all(&self.unpack_dir);
        }
    }
}
