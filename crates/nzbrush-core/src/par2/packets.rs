use super::md5_lanes;
use crate::error::Result;
use md5::{Digest, Md5};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub(super) const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
pub(super) const TYPE_MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
pub(super) const TYPE_FILEDESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
pub(super) const TYPE_IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
pub(super) const TYPE_RECV_SLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";
pub(super) const TYPE_CREATOR: &[u8; 16] = b"PAR 2.0\0Creator\0";

#[derive(Debug, Clone)]
pub struct Par2FileDesc {
    pub file_id: [u8; 16],
    pub hash_full: [u8; 16],
    pub hash_16k: [u8; 16],
    pub length: u64,
    pub filename: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Par2SliceChecksum {
    pub md5: [u8; 16],
    pub crc32: u32,
}

#[derive(Debug, Clone)]
pub struct Par2RecoverySlice {
    pub exponent: u32,
    pub data: Vec<u8>,
}

/// Storage backing for a verified PAR2 recovery slice.
#[derive(Debug, Clone)]
pub enum Par2RecoverySliceData {
    /// In-memory recovery slice bytes (used when parsed from an in-memory buffer).
    Inline(Vec<u8>),
    /// File-backed recovery slice payload stored at `offset..offset + len` in `path`.
    File {
        path: PathBuf,
        offset: u64,
        len: usize,
    },
}

impl Par2RecoverySliceData {
    pub fn len(&self) -> usize {
        match self {
            Self::Inline(v) => v.len(),
            Self::File { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Complete parsed PAR2 Recovery Set.
#[derive(Debug, Clone)]
pub struct Par2Set {
    pub set_id: [u8; 16],
    pub slice_size: u64,
    pub recovery_file_ids: Vec<[u8; 16]>,
    pub non_recovery_file_ids: Vec<[u8; 16]>,
    pub files: HashMap<[u8; 16], Par2FileDesc>,
    pub checksums: HashMap<[u8; 16], Vec<Par2SliceChecksum>>,
    pub recovery_slices: BTreeMap<u32, Par2RecoverySliceData>,
    pub creator: Option<String>,
}

impl Par2Set {
    pub(super) fn new_empty(set_id: [u8; 16]) -> Self {
        Self {
            set_id,
            slice_size: 0,
            recovery_file_ids: Vec::new(),
            non_recovery_file_ids: Vec::new(),
            files: HashMap::new(),
            checksums: HashMap::new(),
            recovery_slices: BTreeMap::new(),
            creator: None,
        }
    }

    pub fn set_id_hex(&self) -> String {
        hex::encode(self.set_id)
    }

    pub fn total_input_slices(&self) -> usize {
        if self.slice_size == 0 {
            return 0;
        }
        self.recovery_file_ids
            .iter()
            .filter_map(|fid| self.files.get(fid))
            .map(|f| f.length.div_ceil(self.slice_size) as usize)
            .sum()
    }

    pub fn recovery_slice_count(&self) -> usize {
        self.recovery_slices.len()
    }
}

pub(super) fn apply_par2_metadata_packet(
    entry: &mut Par2Set,
    pkt_type: &[u8; 16],
    body: &[u8],
) -> bool {
    if pkt_type == TYPE_MAIN && body.len() >= 12 {
        let slice_size = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let rec_count = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
        let mut off = 12;
        let mut rec_ids = Vec::with_capacity(rec_count);
        for _ in 0..rec_count {
            if off + 16 <= body.len() {
                rec_ids.push(body[off..off + 16].try_into().unwrap());
                off += 16;
            }
        }
        let mut non_rec_ids = Vec::new();
        while off + 16 <= body.len() {
            non_rec_ids.push(body[off..off + 16].try_into().unwrap());
            off += 16;
        }
        entry.slice_size = slice_size;
        entry.recovery_file_ids = rec_ids;
        entry.non_recovery_file_ids = non_rec_ids;
        true
    } else if pkt_type == TYPE_FILEDESC && body.len() >= 56 {
        let file_id: [u8; 16] = body[0..16].try_into().unwrap();
        let hash_full: [u8; 16] = body[16..32].try_into().unwrap();
        let hash_16k: [u8; 16] = body[32..48].try_into().unwrap();
        let length = u64::from_le_bytes(body[48..56].try_into().unwrap());
        let raw_name = &body[56..];
        let trimmed = raw_name
            .iter()
            .position(|&b| b == 0)
            .map(|i| &raw_name[..i])
            .unwrap_or(raw_name);
        let filename = String::from_utf8_lossy(trimmed).into_owned();
        entry.files.insert(
            file_id,
            Par2FileDesc {
                file_id,
                hash_full,
                hash_16k,
                length,
                filename,
            },
        );
        true
    } else if pkt_type == TYPE_IFSC && body.len() >= 16 {
        let file_id: [u8; 16] = body[0..16].try_into().unwrap();
        let mut slices = Vec::new();
        let mut off = 16;
        while off + 20 <= body.len() {
            let md5: [u8; 16] = body[off..off + 16].try_into().unwrap();
            let crc32 = u32::from_le_bytes(body[off + 16..off + 20].try_into().unwrap());
            slices.push(Par2SliceChecksum { md5, crc32 });
            off += 20;
        }
        entry.checksums.insert(file_id, slices);
        true
    } else if pkt_type == TYPE_CREATOR {
        let trimmed = body
            .iter()
            .position(|&b| b == 0)
            .map(|i| &body[..i])
            .unwrap_or(body);
        entry.creator = Some(String::from_utf8_lossy(trimmed).into_owned());
        true
    } else {
        false
    }
}

/// Parse all PAR2 packets from a buffer and merge into sets keyed by `set_id`.
pub fn parse_par2_bytes(data: &[u8], sets: &mut HashMap<[u8; 16], Par2Set>) -> Result<usize> {
    let mut pos = 0usize;
    let mut parsed_packets = 0usize;

    while pos + 64 <= data.len() {
        // Scan for PAR2 magic
        if &data[pos..pos + 8] != PAR2_MAGIC {
            if let Some(rel) = find_magic(&data[pos + 1..]) {
                pos += 1 + rel;
                continue;
            } else {
                break;
            }
        }

        let pkt_len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
        if pkt_len < 64 || pos + pkt_len > data.len() {
            pos += 8;
            continue;
        }

        let expected_hash: [u8; 16] = data[pos + 16..pos + 32].try_into().unwrap();
        let actual_hash: [u8; 16] = Md5::digest(&data[pos + 32..pos + pkt_len]).into();
        if actual_hash != expected_hash {
            // Corrupted packet, skip ahead
            pos += 8;
            continue;
        }

        let set_id: [u8; 16] = data[pos + 32..pos + 48].try_into().unwrap();
        let pkt_type: [u8; 16] = data[pos + 48..pos + 64].try_into().unwrap();
        let body = &data[pos + 64..pos + pkt_len];

        let entry = sets
            .entry(set_id)
            .or_insert_with(|| Par2Set::new_empty(set_id));

        if &pkt_type == TYPE_RECV_SLIC && body.len() >= 4 {
            let exponent = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let slice_data = body[4..].to_vec();
            entry
                .recovery_slices
                .entry(exponent)
                .or_insert_with(|| Par2RecoverySliceData::Inline(slice_data));
            parsed_packets += 1;
        } else if apply_par2_metadata_packet(entry, &pkt_type, body) {
            parsed_packets += 1;
        }

        pos += pkt_len;
    }

    Ok(parsed_packets)
}

/// Scan `file` forward starting at `start` for `PAR2_MAGIC` using a bounded rolling buffer.
/// Returns the first offset `found >= start` with `found + 64 <= file_len` and `found < limit`.
fn find_next_par2_magic_in_file(
    file: &mut File,
    start: u64,
    limit: u64,
    file_len: u64,
    scan_buf: &mut [u8],
) -> std::io::Result<Option<u64>> {
    if start >= limit || start + 64 > file_len || scan_buf.len() < PAR2_MAGIC.len() * 2 {
        return Ok(None);
    }
    let search_end = limit
        .saturating_add((PAR2_MAGIC.len() - 1) as u64)
        .min(file_len);
    file.seek(SeekFrom::Start(start))?;
    let mut buf_start = start;
    let mut carry = 0usize;
    let mut remaining = search_end.saturating_sub(start);

    while remaining > 0 {
        let want = (scan_buf.len() - carry).min(remaining as usize);
        let n = file.read(&mut scan_buf[carry..carry + want])?;
        if n == 0 {
            break;
        }
        remaining -= n as u64;
        let valid = carry + n;
        if let Some(rel) = find_magic(&scan_buf[..valid]) {
            let found = buf_start + rel as u64;
            if found < limit && found + 64 <= file_len {
                return Ok(Some(found));
            }
            return Ok(None);
        }
        let keep = valid.min(PAR2_MAGIC.len() - 1);
        let advance = valid - keep;
        scan_buf.copy_within(advance..valid, 0);
        buf_start += advance as u64;
        carry = keep;
    }
    Ok(None)
}

/// Compute MD5 over `file[start..start + len]` using a bounded reusable buffer.
fn stream_md5_file_range(
    file: &mut File,
    start: u64,
    len: u64,
    buf: &mut [u8],
) -> std::io::Result<[u8; 16]> {
    file.seek(SeekFrom::Start(start))?;
    let mut hasher = Md5::new();
    let mut rem = len;
    while rem > 0 {
        let n = rem.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        hasher.update(&buf[..n]);
        rem -= n as u64;
    }
    Ok(hasher.finalize().into())
}

#[cfg(unix)]
fn stream_md5_file_range_at(
    file: &File,
    start: u64,
    len: u64,
    buf: &mut [u8],
) -> std::io::Result<[u8; 16]> {
    use std::os::unix::fs::FileExt;
    let mut hasher = Md5::new();
    let mut off = 0u64;
    while off < len {
        let n = (len - off).min(buf.len() as u64) as usize;
        file.read_exact_at(&mut buf[..n], start + off)?;
        hasher.update(&buf[..n]);
        off += n as u64;
    }
    Ok(hasher.finalize().into())
}

type RecvSliceCandidate = (u64, u64, [u8; 16], u32, [u8; 16]);
type VerifiedRecvSlice = (u64, u64, [u8; 16], u32);
type VerifiedRecvPartition = (Vec<VerifiedRecvSlice>, Vec<(u64, u64)>);

/// Verify a batch of recovery slice packets in `path` using bounded-RAM streaming MD5
/// (multi-buffer SIMD `MultiMd5` when >= 4 equal-sized packets are grouped), returning verified
/// packet descriptors and any failed `(pos, pkt_len)` ranges for interior rescanning.
fn verify_recovery_candidates_in_file(
    path: &Path,
    file: &mut File,
    candidates: &[RecvSliceCandidate],
) -> VerifiedRecvPartition {
    const VERIFY_CHUNK: usize = 128 * 1024;
    if candidates.is_empty() {
        return (Vec::new(), Vec::new());
    }

    if candidates.len() < 4 {
        let max_hash_len = candidates
            .iter()
            .map(|c| c.1.saturating_sub(32))
            .max()
            .unwrap_or(0);
        let mut buf = vec![0u8; (max_hash_len as usize).clamp(64, VERIFY_CHUNK)];
        let mut verified = Vec::with_capacity(candidates.len());
        let mut failed = Vec::new();
        for &(pos, pkt_len, set_id, exp, expected_hash) in candidates {
            match stream_md5_file_range(file, pos + 32, pkt_len - 32, &mut buf) {
                Ok(actual) if actual == expected_hash => {
                    verified.push((pos, pkt_len, set_id, exp));
                }
                _ => failed.push((pos, pkt_len)),
            }
        }
        return (verified, failed);
    }

    // Group as many equal-sized packets as one multi-buffer MD5 pass hashes, but keep enough
    // groups to occupy the workers. Cap worker count at 8 and scale the read chunk with the
    // group size so peak verification RAM stays <= 8 * 512 KiB = 4 MiB.
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let gw = md5_lanes::group_width().min(candidates.len().div_ceil(avail).max(4));
    let group_chunk = (VERIFY_CHUNK * 4 / gw).max(4096);
    let n_threads = avail.min(candidates.len().div_ceil(gw)).max(1);
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    #[cfg(unix)]
    let file_ref: &File = file;
    let parts: Vec<VerifiedRecvPartition> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let next_ref = &next_idx;
            handles.push(s.spawn(move || {
                #[cfg(not(unix))]
                let mut local_file = File::open(path).ok();
                let mut bufs: Vec<Vec<u8>> = (0..gw).map(|_| Vec::new()).collect();
                let mut verified = Vec::new();
                let mut failed = Vec::new();
                loop {
                    let i = next_ref.fetch_add(gw, Ordering::Relaxed);
                    if i >= candidates.len() {
                        break;
                    }
                    let group = &candidates[i..(i + gw).min(candidates.len())];
                    if group.len() >= 4 && group.iter().all(|c| c.1 == group[0].1) {
                        let hash_len = group[0].1 - 32;
                        let chunk_cap = (hash_len as usize).clamp(64, group_chunk);
                        for b in &mut bufs {
                            if b.len() < chunk_cap {
                                b.resize(chunk_cap, 0);
                            }
                        }
                        let mut multi = md5_lanes::MultiMd5::new(group.len());
                        let mut off = 0u64;
                        let mut io_ok = true;
                        while off < hash_len {
                            let n = (hash_len - off).min(chunk_cap as u64) as usize;
                            for (j, cand) in group.iter().enumerate() {
                                let read_res = {
                                    #[cfg(unix)]
                                    {
                                        use std::os::unix::fs::FileExt;
                                        file_ref.read_exact_at(&mut bufs[j][..n], cand.0 + 32 + off)
                                    }
                                    #[cfg(not(unix))]
                                    {
                                        match local_file.as_mut() {
                                            Some(lf) => lf
                                                .seek(SeekFrom::Start(cand.0 + 32 + off))
                                                .and_then(|_| lf.read_exact(&mut bufs[j][..n])),
                                            None => Err(std::io::Error::other(
                                                "failed to open PAR2 file",
                                            )),
                                        }
                                    }
                                };
                                if read_res.is_err() {
                                    io_ok = false;
                                    break;
                                }
                            }
                            if !io_ok {
                                break;
                            }
                            let lanes: [&[u8]; md5_lanes::MAX_LANES] = std::array::from_fn(|j| {
                                if j < group.len() {
                                    &bufs[j][..n]
                                } else {
                                    &[][..]
                                }
                            });
                            multi.update(&lanes[..group.len()]);
                            off += n as u64;
                        }
                        if io_ok {
                            let hashes = multi.finish();
                            for (j, &(pos, pkt_len, set_id, exp, expected_hash)) in
                                group.iter().enumerate()
                            {
                                if hashes[j] == expected_hash {
                                    verified.push((pos, pkt_len, set_id, exp));
                                } else {
                                    failed.push((pos, pkt_len));
                                }
                            }
                        } else {
                            for &(pos, pkt_len, ..) in group {
                                failed.push((pos, pkt_len));
                            }
                        }
                    } else {
                        for &(pos, pkt_len, set_id, exp, expected_hash) in group {
                            let hash_len = pkt_len - 32;
                            let chunk_cap = (hash_len as usize).clamp(64, VERIFY_CHUNK);
                            if bufs[0].len() < chunk_cap {
                                bufs[0].resize(chunk_cap, 0);
                            }
                            let res = {
                                #[cfg(unix)]
                                {
                                    stream_md5_file_range_at(
                                        file_ref,
                                        pos + 32,
                                        hash_len,
                                        &mut bufs[0][..chunk_cap],
                                    )
                                }
                                #[cfg(not(unix))]
                                {
                                    match local_file.as_mut() {
                                        Some(lf) => stream_md5_file_range(
                                            lf,
                                            pos + 32,
                                            hash_len,
                                            &mut bufs[0][..chunk_cap],
                                        ),
                                        None => {
                                            Err(std::io::Error::other("failed to open PAR2 file"))
                                        }
                                    }
                                }
                            };
                            match res {
                                Ok(actual) if actual == expected_hash => {
                                    verified.push((pos, pkt_len, set_id, exp));
                                }
                                _ => failed.push((pos, pkt_len)),
                            }
                        }
                    }
                }
                #[cfg(unix)]
                let _ = path;
                (verified, failed)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("PAR2 recovery MD5 worker panicked"))
            .collect()
    });

    let mut all_verified = Vec::with_capacity(candidates.len());
    let mut all_failed = Vec::new();
    for (v, f) in parts {
        all_verified.extend(v);
        all_failed.extend(f);
    }
    (all_verified, all_failed)
}

fn is_known_metadata_packet_type(pkt_type: &[u8; 16]) -> bool {
    pkt_type == TYPE_MAIN
        || pkt_type == TYPE_FILEDESC
        || pkt_type == TYPE_IFSC
        || pkt_type == TYPE_CREATOR
}

/// Stream-scan a single `.par2` file without loading the entire file into memory.
/// Metadata packets are verified and parsed immediately; recovery slice packets are verified
/// in parallel with bounded RAM and recorded as `Par2RecoverySliceData::File` entries.
///
/// With `verify_recovery_slices == false`, `RecvSlic` bodies are skipped by their unverified
/// `pkt_len`. Returns `true` when that skip cannot be trusted (the skipped packet does not end at
/// EOF or at another packet magic, or skips consumed the file without yielding any metadata), so
/// the caller can rerun the full pass whose failed-candidate rescan recovers metadata packets
/// hidden inside a bogus length. Always returns `false` in full verification mode.
fn load_par2_file_streaming(
    path: &Path,
    sets: &mut HashMap<[u8; 16], Par2Set>,
    verify_recovery_slices: bool,
) -> std::io::Result<bool> {
    const SCAN_BUF_LEN: usize = 64 * 1024;
    const MAX_DIRECT_META_PKT: u64 = 16 * 1024 * 1024;

    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 64 {
        return Ok(false);
    }

    let mut scan_buf = vec![0u8; SCAN_BUF_LEN];
    let mut meta_buf: Vec<u8> = Vec::new();
    let mut hdr = [0u8; 68];
    let mut recv_candidates: Vec<RecvSliceCandidate> = Vec::new();
    // Metadata-only mode: whether any unverified `RecvSlic` skip was taken, whether one of those
    // skips landed somewhere other than EOF / the next packet magic, and whether any metadata
    // packet was accepted from this file.
    let mut skipped_recv_slices = false;
    let mut untrusted_skip = false;
    let mut accepted_metadata = false;

    let mut pos = 0u64;
    while pos + 64 <= file_len {
        file.seek(SeekFrom::Start(pos))?;
        let want = if pos + 68 <= file_len { 68 } else { 64 };
        file.read_exact(&mut hdr[..want])?;

        if &hdr[0..8] != PAR2_MAGIC {
            match find_next_par2_magic_in_file(
                &mut file,
                pos + 1,
                file_len,
                file_len,
                &mut scan_buf,
            )? {
                Some(found) => {
                    pos = found;
                    continue;
                }
                None => break,
            }
        }

        let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        if pkt_len < 64 || pos.saturating_add(pkt_len) > file_len {
            pos = pos.saturating_add(8);
            continue;
        }

        let expected_hash: [u8; 16] = hdr[16..32].try_into().unwrap();
        let set_id: [u8; 16] = hdr[32..48].try_into().unwrap();
        let pkt_type: [u8; 16] = hdr[48..64].try_into().unwrap();

        if &pkt_type == TYPE_RECV_SLIC && pkt_len >= 68 {
            if verify_recovery_slices {
                let exponent = u32::from_le_bytes(hdr[64..68].try_into().unwrap());
                let already_have = sets
                    .get(&set_id)
                    .is_some_and(|s| s.recovery_slices.contains_key(&exponent));
                if !already_have {
                    recv_candidates.push((pos, pkt_len, set_id, exponent, expected_hash));
                }
            } else {
                skipped_recv_slices = true;
                let end = pos + pkt_len;
                if !untrusted_skip && end < file_len {
                    let mut next_magic = [0u8; 8];
                    untrusted_skip = end + 8 > file_len
                        || file
                            .seek(SeekFrom::Start(end))
                            .and_then(|_| file.read_exact(&mut next_magic))
                            .is_err()
                        || &next_magic != PAR2_MAGIC;
                }
            }
            pos = pos.saturating_add(pkt_len);
            continue;
        }

        if is_known_metadata_packet_type(&pkt_type) && pkt_len <= MAX_DIRECT_META_PKT {
            let hash_len = (pkt_len - 32) as usize;
            meta_buf.resize(hash_len, 0);
            file.seek(SeekFrom::Start(pos + 32))?;
            file.read_exact(&mut meta_buf)?;
            let actual_hash: [u8; 16] = Md5::digest(&meta_buf).into();
            if actual_hash != expected_hash {
                pos = pos.saturating_add(8);
                continue;
            }
            let entry = sets
                .entry(set_id)
                .or_insert_with(|| Par2Set::new_empty(set_id));
            apply_par2_metadata_packet(entry, &pkt_type, &meta_buf[32..]);
            accepted_metadata = true;
            pos = pos.saturating_add(pkt_len);
        } else {
            let actual_hash =
                stream_md5_file_range(&mut file, pos + 32, pkt_len - 32, &mut scan_buf)?;
            if actual_hash != expected_hash {
                pos = pos.saturating_add(8);
                continue;
            }
            let _ = sets
                .entry(set_id)
                .or_insert_with(|| Par2Set::new_empty(set_id));
            accepted_metadata = true;
            pos = pos.saturating_add(pkt_len);
        }
    }

    if !verify_recovery_slices {
        return Ok(untrusted_skip || (skipped_recv_slices && !accepted_metadata));
    }

    let (verified, failed) = verify_recovery_candidates_in_file(path, &mut file, &recv_candidates);
    for (vpos, vlen, set_id, exponent) in verified {
        let entry = sets
            .entry(set_id)
            .or_insert_with(|| Par2Set::new_empty(set_id));
        entry
            .recovery_slices
            .entry(exponent)
            .or_insert_with(|| Par2RecoverySliceData::File {
                path: path.to_path_buf(),
                offset: vpos + 68,
                len: (vlen - 68) as usize,
            });
    }

    // If any recovery candidate failed MD5, rescan its interior in case a bogus header
    // had an in-bounds `pkt_len` that spanned over a genuine packet.
    for (fpos, flen) in failed {
        let range_end = fpos.saturating_add(flen);
        let mut cur = fpos.saturating_add(8);
        while cur < range_end && cur + 64 <= file_len {
            let Some(found) =
                find_next_par2_magic_in_file(&mut file, cur, range_end, file_len, &mut scan_buf)?
            else {
                break;
            };
            file.seek(SeekFrom::Start(found))?;
            let want = if found + 68 <= file_len { 68 } else { 64 };
            file.read_exact(&mut hdr[..want])?;
            let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            if pkt_len < 64 || found.saturating_add(pkt_len) > file_len {
                cur = found.saturating_add(8);
                continue;
            }
            let expected_hash: [u8; 16] = hdr[16..32].try_into().unwrap();
            let set_id: [u8; 16] = hdr[32..48].try_into().unwrap();
            let pkt_type: [u8; 16] = hdr[48..64].try_into().unwrap();
            if is_known_metadata_packet_type(&pkt_type) && pkt_len <= MAX_DIRECT_META_PKT {
                let hash_len = (pkt_len - 32) as usize;
                meta_buf.resize(hash_len, 0);
                file.seek(SeekFrom::Start(found + 32))?;
                file.read_exact(&mut meta_buf)?;
                let actual_hash: [u8; 16] = Md5::digest(&meta_buf).into();
                if actual_hash != expected_hash {
                    cur = found.saturating_add(8);
                    continue;
                }
                let entry = sets
                    .entry(set_id)
                    .or_insert_with(|| Par2Set::new_empty(set_id));
                apply_par2_metadata_packet(entry, &pkt_type, &meta_buf[32..]);
                cur = found.saturating_add(pkt_len);
            } else {
                let actual_hash =
                    stream_md5_file_range(&mut file, found + 32, pkt_len - 32, &mut scan_buf)?;
                if actual_hash != expected_hash {
                    cur = found.saturating_add(8);
                    continue;
                }
                let entry = sets
                    .entry(set_id)
                    .or_insert_with(|| Par2Set::new_empty(set_id));
                if &pkt_type == TYPE_RECV_SLIC && pkt_len >= 68 {
                    let exponent = u32::from_le_bytes(hdr[64..68].try_into().unwrap());
                    entry.recovery_slices.entry(exponent).or_insert_with(|| {
                        Par2RecoverySliceData::File {
                            path: path.to_path_buf(),
                            offset: found + 68,
                            len: (pkt_len - 68) as usize,
                        }
                    });
                }
                cur = found.saturating_add(pkt_len);
            }
        }
    }

    Ok(false)
}

pub fn load_par2_files(paths: &[PathBuf]) -> Result<HashMap<[u8; 16], Par2Set>> {
    let mut sets = HashMap::new();
    for p in paths {
        let _ = load_par2_file_streaming(p, &mut sets, true);
    }
    Ok(sets)
}

/// Scan `.par2` files for metadata packets (`Main`, `FileDesc`, `IFSC`, `Creator`) while skipping
/// `RecvSlic` payload verification via `seek`. Ideal for download-phase `StreamingPar2Verifier`
/// registration where recovery slice payloads are not needed.
///
/// A skipped `RecvSlic` length is not MD5-verified, so a damaged header could hide genuine
/// metadata packets. When the fast pass reports an untrusted skip for a file, that file is
/// rescanned with the full loader, whose failed-candidate rescan recovers those packets.
pub fn load_par2_metadata_files(paths: &[PathBuf]) -> Result<HashMap<[u8; 16], Par2Set>> {
    let mut sets = HashMap::new();
    for p in paths {
        if let Ok(true) = load_par2_file_streaming(p, &mut sets, false) {
            let _ = load_par2_file_streaming(p, &mut sets, true);
        }
    }
    Ok(sets)
}

/// Fast header-only `.par2` metadata scan (`Main`, `FileDesc`, `IFSC`, `Creator`) that skips
/// `RecvSlic` bodies without falling back to a full recovery-slice rescan.
pub(crate) fn load_par2_metadata_fast(paths: &[PathBuf]) -> Result<HashMap<[u8; 16], Par2Set>> {
    let mut sets = HashMap::new();
    for p in paths {
        let _ = load_par2_file_streaming(p, &mut sets, false);
    }
    Ok(sets)
}

pub fn count_recovery_slices_for_set(paths: &[PathBuf], target_set_id: [u8; 16]) -> usize {
    let mut exponents = std::collections::HashSet::new();
    for p in paths {
        let Ok(mut f) = File::open(p) else {
            continue;
        };
        let Ok(meta) = f.metadata() else {
            continue;
        };
        let file_len = meta.len();
        let mut pos = 0u64;
        let mut hdr = [0u8; 68];
        let mut needs_fallback = false;
        while pos + 64 <= file_len {
            if f.seek(SeekFrom::Start(pos)).is_err() {
                needs_fallback = true;
                break;
            }
            let want = if pos + 68 <= file_len { 68 } else { 64 };
            if f.read_exact(&mut hdr[..want]).is_err() {
                needs_fallback = true;
                break;
            }
            if &hdr[0..8] != PAR2_MAGIC {
                needs_fallback = true;
                break;
            }
            let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            if pkt_len < 64 || pos.saturating_add(pkt_len) > file_len {
                needs_fallback = true;
                break;
            }
            if hdr[32..48] == target_set_id && &hdr[48..64] == TYPE_RECV_SLIC && pkt_len >= 68 {
                let exp = u32::from_le_bytes(hdr[64..68].try_into().unwrap());
                exponents.insert(exp);
            }
            pos = pos.saturating_add(pkt_len);
        }
        if needs_fallback {
            if let Ok(sets) = load_par2_files(std::slice::from_ref(p)) {
                if let Some(s) = sets.get(&target_set_id) {
                    exponents.extend(s.recovery_slices.keys().copied());
                }
            }
        }
    }
    exponents.len()
}

/// Count MD5-verified recovery slice packets belonging to `target_set_id` across `paths`.
///
/// Unlike [`count_recovery_slices_for_set`] (header-only fast scan intended for finalized complete
/// volumes), this verifies every recovery packet MD5 so partial/sparse-holed `.vol` files cannot
/// falsely report usable recovery blocks.
pub fn count_verified_recovery_slices_for_set(paths: &[PathBuf], target_set_id: [u8; 16]) -> usize {
    let mut tmp = Par2Set::new_empty(target_set_id);
    load_recovery_slices_and_metadata_from_files(&mut tmp, paths, false)
        .map(|(n, _)| n)
        .unwrap_or(0)
}

/// Parse PAR2 recovery packets for `set.set_id` from `paths` and merge any newly discovered
/// recovery slices (and missing metadata packets) into `set` as file-backed descriptors, skipping
/// already-loaded recovery exponents.
/// Verifies packet MD5 checksums in parallel with bounded RAM when multiple new recovery packets
/// are present. Returns the number of newly added recovery slices.
pub fn load_recovery_slices_from_files(set: &mut Par2Set, paths: &[PathBuf]) -> Result<usize> {
    load_recovery_slices_and_metadata_from_files(set, paths, true).map(|(added, _)| added)
}

fn set_missing_metadata_packet(
    set: &Par2Set,
    pkt_type: &[u8; 16],
    hdr: &[u8],
    want: usize,
) -> bool {
    if pkt_type == TYPE_MAIN {
        set.slice_size == 0 || set.recovery_file_ids.is_empty()
    } else if pkt_type == TYPE_FILEDESC {
        want < 80
            || <[u8; 16]>::try_from(&hdr[64..80])
                .map(|fid| !set.files.contains_key(&fid))
                .unwrap_or(true)
    } else if pkt_type == TYPE_IFSC {
        want < 80
            || <[u8; 16]>::try_from(&hdr[64..80])
                .map(|fid| !set.checksums.contains_key(&fid))
                .unwrap_or(true)
    } else if pkt_type == TYPE_CREATOR {
        set.creator.is_none()
    } else {
        false
    }
}

pub(super) fn load_recovery_slices_and_metadata_from_files(
    set: &mut Par2Set,
    paths: &[PathBuf],
    merge_missing_metadata: bool,
) -> Result<(usize, bool)> {
    const SCAN_BUF_LEN: usize = 64 * 1024;
    const MAX_DIRECT_META_PKT: u64 = 16 * 1024 * 1024;
    let before = set.recovery_slices.len();
    let mut merged_structural_meta = false;
    let mut scan_buf = vec![0u8; SCAN_BUF_LEN];
    let mut meta_buf: Vec<u8> = Vec::new();
    let mut hdr = [0u8; 80];

    for p in paths {
        let Ok(mut file) = File::open(p) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        let file_len = meta.len();
        if file_len < 64 {
            continue;
        }

        let mut candidates: Vec<RecvSliceCandidate> = Vec::new();
        let mut pos = 0u64;
        while pos + 64 <= file_len {
            if file.seek(SeekFrom::Start(pos)).is_err() {
                break;
            }
            let want = (file_len - pos).min(80) as usize;
            if file.read_exact(&mut hdr[..want]).is_err() {
                break;
            }
            if &hdr[0..8] != PAR2_MAGIC {
                match find_next_par2_magic_in_file(
                    &mut file,
                    pos + 1,
                    file_len,
                    file_len,
                    &mut scan_buf,
                ) {
                    Ok(Some(found)) => {
                        pos = found;
                        continue;
                    }
                    _ => break,
                }
            }
            let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            if pkt_len < 64 || pos.saturating_add(pkt_len) > file_len {
                pos = pos.saturating_add(8);
                continue;
            }
            let set_id: [u8; 16] = hdr[32..48].try_into().unwrap();
            if set_id != set.set_id {
                pos = pos.saturating_add(pkt_len);
                continue;
            }
            let pkt_type: [u8; 16] = hdr[48..64].try_into().unwrap();
            if &pkt_type == TYPE_RECV_SLIC && pkt_len >= 68 {
                let exponent = u32::from_le_bytes(hdr[64..68].try_into().unwrap());
                if !set.recovery_slices.contains_key(&exponent) {
                    let expected_hash: [u8; 16] = hdr[16..32].try_into().unwrap();
                    candidates.push((pos, pkt_len, set_id, exponent, expected_hash));
                }
            } else if merge_missing_metadata
                && is_known_metadata_packet_type(&pkt_type)
                && pkt_len <= MAX_DIRECT_META_PKT
                && set_missing_metadata_packet(set, &pkt_type, &hdr, want)
            {
                let expected_hash: [u8; 16] = hdr[16..32].try_into().unwrap();
                let hash_len = (pkt_len - 32) as usize;
                meta_buf.resize(hash_len, 0);
                if file.seek(SeekFrom::Start(pos + 32)).is_err()
                    || file.read_exact(&mut meta_buf).is_err()
                {
                    break;
                }
                let actual_hash: [u8; 16] = Md5::digest(&meta_buf).into();
                if actual_hash != expected_hash {
                    pos = pos.saturating_add(8);
                    continue;
                }
                if apply_par2_metadata_packet(set, &pkt_type, &meta_buf[32..])
                    && &pkt_type != TYPE_CREATOR
                {
                    merged_structural_meta = true;
                }
            }
            pos = pos.saturating_add(pkt_len);
        }

        if candidates.is_empty() {
            continue;
        }

        let (verified, failed) = verify_recovery_candidates_in_file(p, &mut file, &candidates);
        for (vpos, vlen, _, exponent) in verified {
            set.recovery_slices
                .entry(exponent)
                .or_insert_with(|| Par2RecoverySliceData::File {
                    path: p.clone(),
                    offset: vpos + 68,
                    len: (vlen - 68) as usize,
                });
        }

        // Rescan interiors of any failed recovery packets in case a bogus header hid valid packets.
        for (fpos, flen) in failed {
            let range_end = fpos.saturating_add(flen);
            let mut cur = fpos.saturating_add(8);
            while cur < range_end && cur + 64 <= file_len {
                let Ok(Some(found)) = find_next_par2_magic_in_file(
                    &mut file,
                    cur,
                    range_end,
                    file_len,
                    &mut scan_buf,
                ) else {
                    break;
                };
                if file.seek(SeekFrom::Start(found)).is_err() {
                    break;
                }
                let want = (file_len - found).min(80) as usize;
                if file.read_exact(&mut hdr[..want]).is_err() {
                    break;
                }
                let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                if pkt_len < 64 || found.saturating_add(pkt_len) > file_len {
                    cur = found.saturating_add(8);
                    continue;
                }
                let set_id: [u8; 16] = hdr[32..48].try_into().unwrap();
                let pkt_type: [u8; 16] = hdr[48..64].try_into().unwrap();
                if set_id == set.set_id && &pkt_type == TYPE_RECV_SLIC && pkt_len >= 68 {
                    let exponent = u32::from_le_bytes(hdr[64..68].try_into().unwrap());
                    let expected_hash: [u8; 16] = hdr[16..32].try_into().unwrap();
                    if !set.recovery_slices.contains_key(&exponent) {
                        if let Ok(actual) = stream_md5_file_range(
                            &mut file,
                            found + 32,
                            pkt_len - 32,
                            &mut scan_buf,
                        ) {
                            if actual == expected_hash {
                                set.recovery_slices.entry(exponent).or_insert_with(|| {
                                    Par2RecoverySliceData::File {
                                        path: p.clone(),
                                        offset: found + 68,
                                        len: (pkt_len - 68) as usize,
                                    }
                                });
                                cur = found.saturating_add(pkt_len);
                                continue;
                            }
                        }
                    }
                } else if merge_missing_metadata
                    && set_id == set.set_id
                    && is_known_metadata_packet_type(&pkt_type)
                    && pkt_len <= MAX_DIRECT_META_PKT
                    && set_missing_metadata_packet(set, &pkt_type, &hdr, want)
                {
                    let expected_hash: [u8; 16] = hdr[16..32].try_into().unwrap();
                    let hash_len = (pkt_len - 32) as usize;
                    meta_buf.resize(hash_len, 0);
                    if file.seek(SeekFrom::Start(found + 32)).is_ok()
                        && file.read_exact(&mut meta_buf).is_ok()
                    {
                        let actual_hash: [u8; 16] = Md5::digest(&meta_buf).into();
                        if actual_hash == expected_hash {
                            if apply_par2_metadata_packet(set, &pkt_type, &meta_buf[32..])
                                && &pkt_type != TYPE_CREATOR
                            {
                                merged_structural_meta = true;
                            }
                            cur = found.saturating_add(pkt_len);
                            continue;
                        }
                    }
                }
                cur = found.saturating_add(8);
            }
        }
    }
    Ok((
        set.recovery_slices.len().saturating_sub(before),
        merged_structural_meta,
    ))
}

pub(super) fn find_magic(haystack: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, PAR2_MAGIC)
}
