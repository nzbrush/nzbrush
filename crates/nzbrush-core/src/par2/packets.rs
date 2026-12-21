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

const SCAN_BUF_LEN: usize = 64 * 1024;
const MAX_DIRECT_META_PKT: u64 = 16 * 1024 * 1024;
pub(super) const STREAM_MD5_CHUNK_LEN: usize = 256 * 1024;

#[derive(Clone, Copy)]
struct ParsedPacketHeader {
    pos: u64,
    pkt_len: u64,
    expected_hash: [u8; 16],
    set_id: [u8; 16],
    pkt_type: [u8; 16],
    hdr_len: usize,
}

impl ParsedPacketHeader {
    #[inline]
    fn parse(pos: u64, total_len: u64, hdr: &[u8], hdr_len: usize) -> Option<Self> {
        if hdr_len < 64 || &hdr[0..8] != PAR2_MAGIC {
            return None;
        }
        let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        if pkt_len < 64 || pos.checked_add(pkt_len).is_none_or(|end| end > total_len) {
            return None;
        }
        Some(Self {
            pos,
            pkt_len,
            expected_hash: hdr[16..32].try_into().unwrap(),
            set_id: hdr[32..48].try_into().unwrap(),
            pkt_type: hdr[48..64].try_into().unwrap(),
            hdr_len,
        })
    }
}

fn parse_par2_bytes_inner(
    data: &[u8],
    sets: &mut HashMap<[u8; 16], Par2Set>,
    include_recovery_slices: bool,
) -> usize {
    let mut pos = 0usize;
    let mut parsed_packets = 0usize;
    let total_len = data.len() as u64;

    while pos + 64 <= data.len() {
        if &data[pos..pos + 8] != PAR2_MAGIC {
            if let Some(rel) = find_magic(&data[pos + 1..]) {
                pos += 1 + rel;
                continue;
            }
            break;
        }

        let rem = &data[pos..];
        let Some(hdr) = ParsedPacketHeader::parse(pos as u64, total_len, rem, rem.len().min(64))
        else {
            pos += 8;
            continue;
        };
        let pkt_len = hdr.pkt_len as usize;
        let actual_hash: [u8; 16] = Md5::digest(&data[pos + 32..pos + pkt_len]).into();
        if actual_hash != hdr.expected_hash {
            pos += 8;
            continue;
        }

        let body = &data[pos + 64..pos + pkt_len];
        if &hdr.pkt_type == TYPE_RECV_SLIC {
            if include_recovery_slices && body.len() >= 4 {
                let exponent = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let slice_data = body[4..].to_vec();
                sets.entry(hdr.set_id)
                    .or_insert_with(|| Par2Set::new_empty(hdr.set_id))
                    .recovery_slices
                    .entry(exponent)
                    .or_insert_with(|| Par2RecoverySliceData::Inline(slice_data));
                parsed_packets += 1;
            }
        } else {
            let entry = sets
                .entry(hdr.set_id)
                .or_insert_with(|| Par2Set::new_empty(hdr.set_id));
            if apply_par2_metadata_packet(entry, &hdr.pkt_type, body) {
                parsed_packets += 1;
            }
        }

        pos += pkt_len;
    }

    parsed_packets
}

/// Parse all PAR2 packets from a buffer and merge into sets keyed by `set_id`.
pub fn parse_par2_bytes(data: &[u8], sets: &mut HashMap<[u8; 16], Par2Set>) -> Result<usize> {
    Ok(parse_par2_bytes_inner(data, sets, true))
}

/// Parse only PAR2 metadata packets (`Main`, `FileDesc`, `IFSC`, `Creator`) from `data`,
/// verifying every packet's MD5 while skipping `RecvSlic` bodies without heap allocation.
pub(super) fn parse_par2_metadata_bytes(
    data: &[u8],
    sets: &mut HashMap<[u8; 16], Par2Set>,
) -> usize {
    parse_par2_bytes_inner(data, sets, false)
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

/// Compute MD5 over `file[start..start + len]` using a bounded reusable buffer and optional cancellation.
pub(super) fn stream_md5_file_range_cancellable(
    file: &mut File,
    start: u64,
    len: u64,
    buf: &mut [u8],
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<[u8; 16]> {
    file.seek(SeekFrom::Start(start))?;
    let mut hasher = Md5::new();
    let mut rem = len;
    while rem > 0 {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(crate::error::NzbError::Cancelled);
        }
        let n = rem.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        hasher.update(&buf[..n]);
        crate::logging::work_progress::advance(n as u64);
        rem -= n as u64;
    }
    Ok(hasher.finalize().into())
}

/// Compute MD5 over `file[start..start + len]` using a bounded reusable buffer.
fn stream_md5_file_range(
    file: &mut File,
    start: u64,
    len: u64,
    buf: &mut [u8],
) -> std::io::Result<[u8; 16]> {
    match stream_md5_file_range_cancellable(file, start, len, buf, None) {
        Ok(digest) => Ok(digest),
        Err(crate::error::NzbError::Io(e)) => Err(e),
        Err(_) => unreachable!("cancel is None"),
    }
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

struct Par2ScanBuffers {
    scan_buf: Vec<u8>,
    meta_buf: Vec<u8>,
    hdr: [u8; 80],
}

impl Par2ScanBuffers {
    fn new() -> Self {
        Self {
            scan_buf: vec![0u8; SCAN_BUF_LEN],
            meta_buf: Vec::new(),
            hdr: [0u8; 80],
        }
    }
}

struct Par2FileScanner<'a> {
    file: &'a mut File,
    file_len: u64,
    pos: u64,
    range_end: u64,
    at_packet_boundary: bool,
    bufs: &'a mut Par2ScanBuffers,
}

impl<'a> Par2FileScanner<'a> {
    fn new(
        file: &'a mut File,
        file_len: u64,
        start: u64,
        range_end: u64,
        at_packet_boundary: bool,
        bufs: &'a mut Par2ScanBuffers,
    ) -> Self {
        Self {
            file,
            file_len,
            pos: start,
            range_end,
            at_packet_boundary,
            bufs,
        }
    }

    #[inline]
    fn advance_past_packet(&mut self, hdr: &ParsedPacketHeader) {
        self.pos = hdr.pos.saturating_add(hdr.pkt_len);
        self.at_packet_boundary = true;
    }

    #[inline]
    fn reject_packet(&mut self, hdr: &ParsedPacketHeader) {
        self.pos = hdr.pos.saturating_add(8);
        self.at_packet_boundary = false;
    }

    #[inline]
    fn recv_slice_exponent(&self, hdr: &ParsedPacketHeader) -> Option<u32> {
        (&hdr.pkt_type == TYPE_RECV_SLIC && hdr.pkt_len >= 68 && hdr.hdr_len >= 68)
            .then(|| u32::from_le_bytes(self.bufs.hdr[64..68].try_into().unwrap()))
    }

    fn packet_end_lacks_valid_magic(&mut self, hdr: &ParsedPacketHeader) -> bool {
        let end = hdr.pos + hdr.pkt_len;
        if end >= self.file_len {
            return false;
        }
        let mut next_magic = [0u8; 8];
        end + 8 > self.file_len
            || self
                .file
                .seek(SeekFrom::Start(end))
                .and_then(|_| self.file.read_exact(&mut next_magic))
                .is_err()
            || &next_magic != PAR2_MAGIC
    }

    #[inline]
    fn raw_hdr(&self) -> &[u8] {
        &self.bufs.hdr
    }

    fn next_header(&mut self) -> std::io::Result<Option<ParsedPacketHeader>> {
        while self.pos < self.range_end && self.pos + 64 <= self.file_len {
            if !self.at_packet_boundary {
                let Some(found) = find_next_par2_magic_in_file(
                    self.file,
                    self.pos,
                    self.range_end,
                    self.file_len,
                    &mut self.bufs.scan_buf,
                )?
                else {
                    return Ok(None);
                };
                self.pos = found;
            }

            self.file.seek(SeekFrom::Start(self.pos))?;
            let want = (self.file_len - self.pos).min(80) as usize;
            self.file.read_exact(&mut self.bufs.hdr[..want])?;

            if &self.bufs.hdr[0..8] != PAR2_MAGIC {
                let Some(found) = find_next_par2_magic_in_file(
                    self.file,
                    self.pos + 1,
                    self.range_end,
                    self.file_len,
                    &mut self.bufs.scan_buf,
                )?
                else {
                    return Ok(None);
                };
                self.pos = found;
                self.at_packet_boundary = true;
                continue;
            }

            if let Some(parsed) =
                ParsedPacketHeader::parse(self.pos, self.file_len, &self.bufs.hdr, want)
            {
                return Ok(Some(parsed));
            }
            self.pos = self.pos.saturating_add(8);
            self.at_packet_boundary = false;
        }
        Ok(None)
    }

    fn read_verified_metadata_body(
        &mut self,
        hdr: &ParsedPacketHeader,
    ) -> std::io::Result<Option<&[u8]>> {
        let hash_len = (hdr.pkt_len - 32) as usize;
        self.bufs.meta_buf.resize(hash_len, 0);
        self.file.seek(SeekFrom::Start(hdr.pos + 32))?;
        self.file.read_exact(&mut self.bufs.meta_buf)?;
        let actual_hash: [u8; 16] = Md5::digest(&self.bufs.meta_buf).into();
        if actual_hash != hdr.expected_hash {
            self.reject_packet(hdr);
            return Ok(None);
        }
        self.advance_past_packet(hdr);
        Ok(Some(&self.bufs.meta_buf[32..]))
    }

    fn verify_packet_stream_md5(&mut self, hdr: &ParsedPacketHeader) -> std::io::Result<bool> {
        let actual_hash = stream_md5_file_range(
            self.file,
            hdr.pos + 32,
            hdr.pkt_len - 32,
            &mut self.bufs.scan_buf,
        )?;
        if actual_hash != hdr.expected_hash {
            self.reject_packet(hdr);
            return Ok(false);
        }
        self.advance_past_packet(hdr);
        Ok(true)
    }
    fn verify_and_apply_packet(
        &mut self,
        hdr: &ParsedPacketHeader,
        path: &Path,
        sets: &mut HashMap<[u8; 16], Par2Set>,
        record_recv_slice: bool,
    ) -> std::io::Result<bool> {
        if is_known_metadata_packet_type(&hdr.pkt_type) && hdr.pkt_len <= MAX_DIRECT_META_PKT {
            if let Some(body) = self.read_verified_metadata_body(hdr)? {
                let entry = sets
                    .entry(hdr.set_id)
                    .or_insert_with(|| Par2Set::new_empty(hdr.set_id));
                apply_par2_metadata_packet(entry, &hdr.pkt_type, body);
                return Ok(true);
            }
            return Ok(false);
        }
        let recv_exp = record_recv_slice
            .then(|| self.recv_slice_exponent(hdr))
            .flatten();
        if !self.verify_packet_stream_md5(hdr)? {
            return Ok(false);
        }
        let entry = sets
            .entry(hdr.set_id)
            .or_insert_with(|| Par2Set::new_empty(hdr.set_id));
        if let Some(exponent) = recv_exp {
            entry
                .recovery_slices
                .entry(exponent)
                .or_insert_with(|| Par2RecoverySliceData::File {
                    path: path.to_path_buf(),
                    offset: hdr.pos + 68,
                    len: (hdr.pkt_len - 68) as usize,
                });
        }
        Ok(true)
    }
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
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 64 {
        return Ok(false);
    }

    let mut bufs = Par2ScanBuffers::new();
    let mut recv_candidates: Vec<RecvSliceCandidate> = Vec::new();
    let mut skipped_recv_slices = false;
    let mut untrusted_skip = false;
    let mut accepted_metadata = false;

    {
        let mut scanner = Par2FileScanner::new(&mut file, file_len, 0, file_len, true, &mut bufs);
        while let Some(hdr) = scanner.next_header()? {
            if let Some(exponent) = scanner.recv_slice_exponent(&hdr) {
                if verify_recovery_slices {
                    if !sets
                        .get(&hdr.set_id)
                        .is_some_and(|s| s.recovery_slices.contains_key(&exponent))
                    {
                        recv_candidates.push((
                            hdr.pos,
                            hdr.pkt_len,
                            hdr.set_id,
                            exponent,
                            hdr.expected_hash,
                        ));
                    }
                } else {
                    skipped_recv_slices = true;
                    if !untrusted_skip && scanner.packet_end_lacks_valid_magic(&hdr) {
                        untrusted_skip = true;
                    }
                }
                scanner.advance_past_packet(&hdr);
            } else if scanner.verify_and_apply_packet(&hdr, path, sets, false)? {
                accepted_metadata = true;
            }
        }
    }

    if !verify_recovery_slices {
        return Ok(untrusted_skip || (skipped_recv_slices && !accepted_metadata));
    }

    let (verified, failed) = verify_recovery_candidates_in_file(path, &mut file, &recv_candidates);
    for (vpos, vlen, set_id, exponent) in verified {
        sets.entry(set_id)
            .or_insert_with(|| Par2Set::new_empty(set_id))
            .recovery_slices
            .entry(exponent)
            .or_insert_with(|| Par2RecoverySliceData::File {
                path: path.to_path_buf(),
                offset: vpos + 68,
                len: (vlen - 68) as usize,
            });
    }

    for (fpos, flen) in failed {
        let mut scanner = Par2FileScanner::new(
            &mut file,
            file_len,
            fpos.saturating_add(8),
            fpos.saturating_add(flen),
            false,
            &mut bufs,
        );
        while let Some(hdr) = scanner.next_header()? {
            scanner.verify_and_apply_packet(&hdr, path, sets, true)?;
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
            let want = if pos + 68 <= file_len { 68 } else { 64 };
            if f.seek(SeekFrom::Start(pos)).is_err() || f.read_exact(&mut hdr[..want]).is_err() {
                needs_fallback = true;
                break;
            }
            let Some(parsed) = ParsedPacketHeader::parse(pos, file_len, &hdr, want) else {
                needs_fallback = true;
                break;
            };
            if parsed.set_id == target_set_id
                && &parsed.pkt_type == TYPE_RECV_SLIC
                && parsed.pkt_len >= 68
            {
                let exp = u32::from_le_bytes(hdr[64..68].try_into().unwrap());
                exponents.insert(exp);
            }
            pos = pos.saturating_add(parsed.pkt_len);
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
    let before = set.recovery_slices.len();
    let mut merged_structural_meta = false;
    let mut bufs = Par2ScanBuffers::new();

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
        {
            let mut scanner =
                Par2FileScanner::new(&mut file, file_len, 0, file_len, true, &mut bufs);
            while let Ok(Some(hdr)) = scanner.next_header() {
                if hdr.set_id != set.set_id {
                    scanner.advance_past_packet(&hdr);
                    continue;
                }
                if let Some(exponent) = scanner.recv_slice_exponent(&hdr) {
                    if !set.recovery_slices.contains_key(&exponent) {
                        candidates.push((
                            hdr.pos,
                            hdr.pkt_len,
                            hdr.set_id,
                            exponent,
                            hdr.expected_hash,
                        ));
                    }
                    scanner.advance_past_packet(&hdr);
                } else if merge_missing_metadata
                    && is_known_metadata_packet_type(&hdr.pkt_type)
                    && hdr.pkt_len <= MAX_DIRECT_META_PKT
                    && set_missing_metadata_packet(
                        set,
                        &hdr.pkt_type,
                        scanner.raw_hdr(),
                        hdr.hdr_len,
                    )
                {
                    match scanner.read_verified_metadata_body(&hdr) {
                        Ok(Some(body)) => {
                            if apply_par2_metadata_packet(set, &hdr.pkt_type, body)
                                && &hdr.pkt_type != TYPE_CREATOR
                            {
                                merged_structural_meta = true;
                            }
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                } else {
                    scanner.advance_past_packet(&hdr);
                }
            }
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
            let mut scanner = Par2FileScanner::new(
                &mut file,
                file_len,
                fpos.saturating_add(8),
                fpos.saturating_add(flen),
                false,
                &mut bufs,
            );
            while let Ok(Some(hdr)) = scanner.next_header() {
                if hdr.set_id == set.set_id {
                    if let Some(exponent) = scanner.recv_slice_exponent(&hdr) {
                        if !set.recovery_slices.contains_key(&exponent)
                            && scanner.verify_packet_stream_md5(&hdr).unwrap_or(false)
                        {
                            set.recovery_slices.entry(exponent).or_insert_with(|| {
                                Par2RecoverySliceData::File {
                                    path: p.clone(),
                                    offset: hdr.pos + 68,
                                    len: (hdr.pkt_len - 68) as usize,
                                }
                            });
                            continue;
                        }
                    } else if merge_missing_metadata
                        && is_known_metadata_packet_type(&hdr.pkt_type)
                        && hdr.pkt_len <= MAX_DIRECT_META_PKT
                        && set_missing_metadata_packet(
                            set,
                            &hdr.pkt_type,
                            scanner.raw_hdr(),
                            hdr.hdr_len,
                        )
                    {
                        match scanner.read_verified_metadata_body(&hdr) {
                            Ok(Some(body)) => {
                                if apply_par2_metadata_packet(set, &hdr.pkt_type, body)
                                    && &hdr.pkt_type != TYPE_CREATOR
                                {
                                    merged_structural_meta = true;
                                }
                                continue;
                            }
                            Ok(None) => continue,
                            Err(_) => {}
                        }
                    }
                }
                scanner.reject_packet(&hdr);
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
