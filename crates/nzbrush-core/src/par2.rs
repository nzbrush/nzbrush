use crate::error::{NzbError, Result};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
const TYPE_MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
const TYPE_FILEDESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
const TYPE_IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
const TYPE_RECV_SLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";
const TYPE_CREATOR: &[u8; 16] = b"PAR 2.0\0Creator\0";

/// GF(2^16) arithmetic tables for PAR 2.0 (primitive polynomial 0x1100B).
struct Gf16Tables {
    log: Vec<u16>,
    antilog: Vec<u16>,
}

fn gf16_tables() -> &'static Gf16Tables {
    static TABLES: OnceLock<Gf16Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut log = vec![0u16; 65536];
        let mut antilog = vec![0u16; 65536];
        let mut b: u32 = 1;
        for i in 0..65535u32 {
            log[b as usize] = i as u16;
            antilog[i as usize] = b as u16;
            b <<= 1;
            if (b & 0x10000) != 0 {
                b ^= 0x1100B;
            }
        }
        antilog[65535] = antilog[0];
        Gf16Tables { log, antilog }
    })
}

#[inline]
fn gf_mul(a: u16, b: u16) -> u16 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = gf16_tables();
    let sum = (t.log[a as usize] as u32) + (t.log[b as usize] as u32);
    let idx = if sum >= 65535 { sum - 65535 } else { sum };
    t.antilog[idx as usize]
}

#[inline]
fn gf_div(a: u16, b: u16) -> u16 {
    assert!(b != 0, "GF(2^16) division by zero");
    if a == 0 {
        return 0;
    }
    let t = gf16_tables();
    let diff = (t.log[a as usize] as i32) - (t.log[b as usize] as i32);
    let idx = if diff < 0 { diff + 65535 } else { diff };
    t.antilog[idx as usize]
}

#[inline]
fn gf_pow(base: u16, exp: u32) -> u16 {
    if exp == 0 {
        return 1;
    }
    if base == 0 {
        return 0;
    }
    let t = gf16_tables();
    let prod = ((t.log[base as usize] as u64) * (exp as u64)) % 65535;
    t.antilog[prod as usize]
}

/// Generate the PAR 2.0 input slice constant for global slice index `k` (0-based).
/// Per PAR 2.0 spec: `2^n` where `n` runs through integers with `gcd(n, 65535) == 1`.
fn input_slice_constants(count: usize) -> Vec<u16> {
    let t = gf16_tables();
    let mut out = Vec::with_capacity(count);
    let mut n: u32 = 1;
    while out.len() < count {
        if !n.is_multiple_of(3)
            && !n.is_multiple_of(5)
            && !n.is_multiple_of(17)
            && !n.is_multiple_of(257)
        {
            out.push(t.antilog[(n % 65535) as usize]);
        }
        n += 1;
    }
    out
}

/// Multiply-accumulate slice `src` by GF(2^16) factor `coeff` into `dst` (little-endian u16 words).
#[inline]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u16) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let t = gf16_tables();
    let log_c = t.log[coeff as usize] as u32;
    let pairs = dst.len().min(src.len()) / 2;
    for i in 0..pairs {
        let s_word = u16::from_le_bytes([src[2 * i], src[2 * i + 1]]);
        if s_word != 0 {
            let sum = (t.log[s_word as usize] as u32) + log_c;
            let idx = if sum >= 65535 { sum - 65535 } else { sum };
            let prod = t.antilog[idx as usize];
            let d_word = u16::from_le_bytes([dst[2 * i], dst[2 * i + 1]]) ^ prod;
            let bytes = d_word.to_le_bytes();
            dst[2 * i] = bytes[0];
            dst[2 * i + 1] = bytes[1];
        }
    }
}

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

/// Complete parsed PAR2 Recovery Set.
#[derive(Debug, Clone)]
pub struct Par2Set {
    pub set_id: [u8; 16],
    pub slice_size: u64,
    pub recovery_file_ids: Vec<[u8; 16]>,
    pub non_recovery_file_ids: Vec<[u8; 16]>,
    pub files: HashMap<[u8; 16], Par2FileDesc>,
    pub checksums: HashMap<[u8; 16], Vec<Par2SliceChecksum>>,
    pub recovery_slices: BTreeMap<u32, Vec<u8>>,
    pub creator: Option<String>,
}

impl Par2Set {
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

        let entry = sets.entry(set_id).or_insert_with(|| Par2Set {
            set_id,
            slice_size: 0,
            recovery_file_ids: Vec::new(),
            non_recovery_file_ids: Vec::new(),
            files: HashMap::new(),
            checksums: HashMap::new(),
            recovery_slices: BTreeMap::new(),
            creator: None,
        });

        if &pkt_type == TYPE_MAIN && body.len() >= 12 {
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
            parsed_packets += 1;
        } else if &pkt_type == TYPE_FILEDESC && body.len() >= 56 {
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
            parsed_packets += 1;
        } else if &pkt_type == TYPE_IFSC && body.len() >= 16 {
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
            parsed_packets += 1;
        } else if &pkt_type == TYPE_RECV_SLIC && body.len() >= 4 {
            let exponent = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let slice_data = body[4..].to_vec();
            entry.recovery_slices.entry(exponent).or_insert(slice_data);
            parsed_packets += 1;
        } else if &pkt_type == TYPE_CREATOR {
            let trimmed = body
                .iter()
                .position(|&b| b == 0)
                .map(|i| &body[..i])
                .unwrap_or(body);
            entry.creator = Some(String::from_utf8_lossy(trimmed).into_owned());
            parsed_packets += 1;
        }

        pos += pkt_len;
    }

    Ok(parsed_packets)
}

pub fn load_par2_files(paths: &[PathBuf]) -> Result<HashMap<[u8; 16], Par2Set>> {
    let mut sets = HashMap::new();
    for p in paths {
        if let Ok(bytes) = std::fs::read(p) {
            parse_par2_bytes(&bytes, &mut sets)?;
        }
    }
    Ok(sets)
}

fn find_magic(haystack: &[u8]) -> Option<usize> {
    haystack.windows(8).position(|w| w == PAR2_MAGIC)
}

/// Compute padded PAR2 slice checksum (zero-padded to `slice_size` for the final partial slice).
fn compute_slice_checksum(data: &[u8], slice_size: usize) -> Par2SliceChecksum {
    let mut crc_hasher = crc32fast::Hasher::new();
    let mut md5_hasher = Md5::new();
    crc_hasher.update(data);
    md5_hasher.update(data);
    if data.len() < slice_size {
        let pad = vec![0u8; slice_size - data.len()];
        crc_hasher.update(&pad);
        md5_hasher.update(&pad);
    }
    Par2SliceChecksum {
        md5: md5_hasher.finalize().into(),
        crc32: crc_hasher.finalize(),
    }
}

type Par2FileSpec = ([u8; 16], [u8; 16], u64, Vec<Par2SliceChecksum>);

/// Streaming PAR2 verifier used during download to avoid post-download whole-file re-reads.
#[derive(Debug, Default)]
pub struct StreamingPar2Verifier {
    /// Map lowercase filename -> (set_id, file_id, slice_size, expected checksums)
    file_specs: HashMap<String, Par2FileSpec>,
    /// Verified slices per filename: slice_index -> valid (bool)
    verified: HashMap<String, BTreeMap<usize, bool>>,
    /// Count of slices verified directly from in-memory download stream (0 disk rereads).
    pub streaming_verified_slices: usize,
}

impl StreamingPar2Verifier {
    pub fn register_set(&mut self, set: &Par2Set) {
        if set.slice_size == 0 {
            return;
        }
        for fid in &set.recovery_file_ids {
            if let (Some(desc), Some(csums)) = (set.files.get(fid), set.checksums.get(fid)) {
                self.file_specs.insert(
                    desc.filename.clone(),
                    (set.set_id, *fid, set.slice_size, csums.clone()),
                );
            }
        }
    }

    pub fn has_file(&self, filename: &str) -> bool {
        self.file_specs.contains_key(filename)
    }

    /// Feed a full contiguous file buffer or aligned slices from download memory.
    /// Any complete PAR2 slice within `[offset, offset + data.len())` is verified immediately!
    pub fn feed_contiguous_range(&mut self, filename: &str, offset: u64, data: &[u8], file_len: u64) {
        let Some((_, _, slice_size, csums)) = self.file_specs.get(filename) else {
            return;
        };
        let slice_size = *slice_size;
        if slice_size == 0 {
            return;
        }
        let end = offset + data.len() as u64;
        let first_slice = (offset / slice_size) as usize;
        let last_slice = if end == 0 {
            0
        } else {
            ((end - 1) / slice_size) as usize
        };

        let entry = self.verified.entry(filename.to_string()).or_default();
        for sidx in first_slice..=last_slice {
            if sidx >= csums.len() || entry.contains_key(&sidx) {
                continue;
            }
            let s_start = (sidx as u64) * slice_size;
            let s_end = ((sidx as u64 + 1) * slice_size).min(file_len);
            if s_start >= offset && s_end <= end {
                let rel_start = (s_start - offset) as usize;
                let rel_end = (s_end - offset) as usize;
                let actual = compute_slice_checksum(&data[rel_start..rel_end], slice_size as usize);
                let ok = actual == csums[sidx];
                entry.insert(sidx, ok);
                self.streaming_verified_slices += 1;
            }
        }
    }

    pub fn get_cached_slice_status(&self, filename: &str) -> Option<&BTreeMap<usize, bool>> {
        self.verified.get(filename)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2FileVerifyStatus {
    pub filename: String,
    pub present: bool,
    pub total_slices: usize,
    pub valid_slices: usize,
    pub damaged_slices: Vec<usize>,
    pub verified_without_reread: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2VerifyReport {
    pub set_id: String,
    pub total_slices: usize,
    pub valid_slices: usize,
    pub missing_or_damaged_slices: usize,
    pub available_recovery_slices: usize,
    pub repairable: bool,
    pub needs_repair: bool,
    pub disk_reread_bytes: u64,
    pub files: Vec<Par2FileVerifyStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2RepairReport {
    pub set_id: String,
    pub repaired_slices: usize,
    pub repaired_files: Vec<String>,
    pub in_place: bool,
    pub verified_after_repair: bool,
}

/// Verify all recovery files in a PAR2 set, reusing any streaming verification results.
pub fn verify_par2_set(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
) -> Result<Par2VerifyReport> {
    if set.slice_size == 0 {
        return Err(NzbError::Par2("PAR2 set missing Main packet / slice_size".into()));
    }
    let slice_size = set.slice_size as usize;
    let mut total_slices = 0usize;
    let mut valid_slices = 0usize;
    let mut missing_or_damaged = 0usize;
    let mut disk_reread_bytes = 0u64;
    let mut file_statuses = Vec::new();

    for fid in &set.recovery_file_ids {
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        let expected = set.checksums.get(fid);
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        total_slices += num_slices;

        let fpath = work_dir.join(&desc.filename);
        if !fpath.exists() {
            missing_or_damaged += num_slices;
            file_statuses.push(Par2FileVerifyStatus {
                filename: desc.filename.clone(),
                present: false,
                total_slices: num_slices,
                valid_slices: 0,
                damaged_slices: (0..num_slices).collect(),
                verified_without_reread: false,
            });
            continue;
        }

        // Check if streaming verifier already checked every slice
        if let Some(sv) = streaming {
            if let Some(cached) = sv.get_cached_slice_status(&desc.filename) {
                if cached.len() == num_slices {
                    let mut damaged = Vec::new();
                    let mut ok_cnt = 0usize;
                    for sidx in 0..num_slices {
                        if cached.get(&sidx).copied().unwrap_or(false) {
                            ok_cnt += 1;
                        } else {
                            damaged.push(sidx);
                        }
                    }
                    valid_slices += ok_cnt;
                    missing_or_damaged += damaged.len();
                    file_statuses.push(Par2FileVerifyStatus {
                        filename: desc.filename.clone(),
                        present: true,
                        total_slices: num_slices,
                        valid_slices: ok_cnt,
                        damaged_slices: damaged,
                        verified_without_reread: true,
                    });
                    continue;
                }
            }
        }

        // Scan file on disk slice-by-slice
        let mut f = File::open(&fpath)?;
        let file_len = f.metadata()?.len();
        let mut damaged = Vec::new();
        let mut ok_cnt = 0usize;
        let mut buf = vec![0u8; slice_size];

        for sidx in 0..num_slices {
            let offset = (sidx as u64) * set.slice_size;
            let want_len = ((desc.length - offset).min(set.slice_size)) as usize;
            if offset >= file_len {
                damaged.push(sidx);
                continue;
            }
            let readable = ((file_len - offset).min(want_len as u64)) as usize;
            if readable < want_len {
                damaged.push(sidx);
                continue;
            }
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf[..want_len])?;
            disk_reread_bytes += want_len as u64;

            if let Some(csums) = expected {
                if sidx < csums.len() {
                    let actual = compute_slice_checksum(&buf[..want_len], slice_size);
                    if actual == csums[sidx] {
                        ok_cnt += 1;
                    } else {
                        damaged.push(sidx);
                    }
                } else {
                    damaged.push(sidx);
                }
            } else {
                ok_cnt += 1;
            }
        }

        // Also check trailing junk bytes beyond desc.length
        if file_len != desc.length && damaged.is_empty() {
            // File has extra bytes; treat as needing truncation/repair of last slice or metadata fix
            if file_len > desc.length {
                let mut md5 = Md5::new();
                f.seek(SeekFrom::Start(0))?;
                let mut left = desc.length as usize;
                while left > 0 {
                    let n = left.min(buf.len());
                    f.read_exact(&mut buf[..n])?;
                    disk_reread_bytes += n as u64;
                    md5.update(&buf[..n]);
                    left -= n;
                }
                let actual_full: [u8; 16] = md5.finalize().into();
                if actual_full != desc.hash_full && num_slices > 0 {
                    damaged.push(num_slices - 1);
                    ok_cnt = ok_cnt.saturating_sub(1);
                }
            }
        }

        valid_slices += ok_cnt;
        missing_or_damaged += damaged.len();
        file_statuses.push(Par2FileVerifyStatus {
            filename: desc.filename.clone(),
            present: true,
            total_slices: num_slices,
            valid_slices: ok_cnt,
            damaged_slices: damaged,
            verified_without_reread: false,
        });
    }

    let available_recovery_slices = set.recovery_slices.len();
    let needs_repair = missing_or_damaged > 0;
    let repairable = !needs_repair || available_recovery_slices >= missing_or_damaged;

    Ok(Par2VerifyReport {
        set_id: set.set_id_hex(),
        total_slices,
        valid_slices,
        missing_or_damaged_slices: missing_or_damaged,
        available_recovery_slices,
        repairable,
        needs_repair,
        disk_reread_bytes,
        files: file_statuses,
    })
}

/// Repair damaged or missing slices in a PAR2 set using GF(2^16) Reed-Solomon,
/// writing repaired slices **in-place** to existing target files.
pub fn repair_par2_set(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
) -> Result<Par2RepairReport> {
    repair_par2_set_with_limits(set, work_dir, verify, in_place, 4, 256)
}

/// Repair damaged or missing slices in a PAR2 set honoring configured `max_threads`
/// and `max_memory_mb` stripe bounds.
pub fn repair_par2_set_with_limits(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
    max_threads: usize,
    max_memory_mb: usize,
) -> Result<Par2RepairReport> {
    if !verify.needs_repair {
        return Ok(Par2RepairReport {
            set_id: set.set_id_hex(),
            repaired_slices: 0,
            repaired_files: Vec::new(),
            in_place,
            verified_after_repair: true,
        });
    }
    if !verify.repairable {
        return Err(NzbError::Par2(format!(
            "Not enough recovery slices: need {}, have {}",
            verify.missing_or_damaged_slices, verify.available_recovery_slices
        )));
    }

    let slice_size = set.slice_size as usize;
    let threads = max_threads.max(1);
    let mem_budget = (max_memory_mb.max(1)) * 1024 * 1024;

    struct GlobalSlice {
        filename: String,
        file_len: u64,
        local_idx: usize,
        valid: bool,
    }
    let mut global_slices = Vec::new();
    let status_map: HashMap<&str, &Par2FileVerifyStatus> = verify
        .files
        .iter()
        .map(|f| (f.filename.as_str(), f))
        .collect();

    for fid in &set.recovery_file_ids {
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        let damaged_set: std::collections::HashSet<usize> = status_map
            .get(desc.filename.as_str())
            .map(|st| st.damaged_slices.iter().copied().collect())
            .unwrap_or_default();
        for lidx in 0..num_slices {
            global_slices.push(GlobalSlice {
                filename: desc.filename.clone(),
                file_len: desc.length,
                local_idx: lidx,
                valid: !damaged_set.contains(&lidx),
            });
        }
    }

    let total_input = global_slices.len();
    let constants = input_slice_constants(total_input);

    let missing_indices: Vec<usize> = global_slices
        .iter()
        .enumerate()
        .filter(|(_, gs)| !gs.valid)
        .map(|(i, _)| i)
        .collect();
    let m = missing_indices.len();

    let chosen_recovery: Vec<(u32, &Vec<u8>)> = set
        .recovery_slices
        .iter()
        .take(m)
        .map(|(&exp, data)| (exp, data))
        .collect();

    if chosen_recovery.len() < m {
        return Err(NzbError::Par2(format!(
            "Insufficient recovery blocks ({} < {})",
            chosen_recovery.len(),
            m
        )));
    }

    // Build & invert m x m Vandermonde matrix over GF(2^16)
    let mut mat = vec![vec![0u16; 2 * m]; m];
    for r in 0..m {
        let exp = chosen_recovery[r].0;
        for c in 0..m {
            mat[r][c] = gf_pow(constants[missing_indices[c]], exp);
        }
        mat[r][m + r] = 1;
    }

    for col in 0..m {
        let pivot_row = (col..m)
            .find(|&r| mat[r][col] != 0)
            .ok_or_else(|| NzbError::Par2("Singular Reed-Solomon recovery matrix".into()))?;
        if pivot_row != col {
            mat.swap(col, pivot_row);
        }
        let inv_pivot = gf_div(1, mat[col][col]);
        for cell in mat[col].iter_mut().take(2 * m) {
            *cell = gf_mul(*cell, inv_pivot);
        }
        for r in 0..m {
            if r != col && mat[r][col] != 0 {
                let factor = mat[r][col];
                for j in 0..2 * m {
                    let sub = gf_mul(factor, mat[col][j]);
                    mat[r][j] ^= sub;
                }
            }
        }
    }

    // Bound stripe size so `2 * m * stripe_bytes <= mem_budget` (respects `par2_memory_mb`!)
    // Always keep stripe_bytes even for 16-bit GF(2^16) words.
    let max_stripe = (mem_budget / (m.max(1) * 2 + 1)).max(4096) & !1usize;
    let stripe_size = slice_size.min(max_stripe).max(2);

    let mut repaired_files_set = std::collections::BTreeSet::new();
    let mut rw_files: HashMap<String, File> = HashMap::new();
    let mut open_ro_files: HashMap<String, File> = HashMap::new();

    let mut stripe_off = 0usize;
    while stripe_off < slice_size {
        let stripe_len = (slice_size - stripe_off).min(stripe_size);
        let mut rhs: Vec<Vec<u8>> = chosen_recovery
            .iter()
            .map(|(_, data)| {
                let mut v = vec![0u8; stripe_len];
                if stripe_off < data.len() {
                    let take = (data.len() - stripe_off).min(stripe_len);
                    v[..take].copy_from_slice(&data[stripe_off..stripe_off + take]);
                }
                v
            })
            .collect();

        let mut slice_buf = vec![0u8; stripe_len];
        for (gidx, gs) in global_slices.iter().enumerate() {
            if !gs.valid {
                continue;
            }
            let file = match open_ro_files.get_mut(&gs.filename) {
                Some(f) => f,
                None => {
                    let f = File::open(work_dir.join(&gs.filename))?;
                    open_ro_files.insert(gs.filename.clone(), f);
                    open_ro_files.get_mut(&gs.filename).unwrap()
                }
            };
            let base_off = (gs.local_idx as u64) * set.slice_size + (stripe_off as u64);
            slice_buf.fill(0);
            if base_off < gs.file_len {
                let read_len = ((gs.file_len - base_off).min(stripe_len as u64)) as usize;
                file.seek(SeekFrom::Start(base_off))?;
                file.read_exact(&mut slice_buf[..read_len])?;
            }

            let base = constants[gidx];
            if threads > 1 && m >= 2 {
                // Parallelize across `rhs` rows using bounded `threads`
                let chunk_rows = m.div_ceil(threads);
                std::thread::scope(|s| {
                    for (t_idx, rhs_chunk) in rhs.chunks_mut(chunk_rows).enumerate() {
                        let start_r = t_idx * chunk_rows;
                        let exps: Vec<u32> = (0..rhs_chunk.len())
                            .map(|k| chosen_recovery[start_r + k].0)
                            .collect();
                        let sb = &slice_buf;
                        s.spawn(move || {
                            for (dst, exp) in rhs_chunk.iter_mut().zip(exps) {
                                let coeff = gf_pow(base, exp);
                                gf_mul_add_slice(dst, sb, coeff);
                            }
                        });
                    }
                });
            } else {
                for (r, (exp, _)) in chosen_recovery.iter().enumerate() {
                    let coeff = gf_pow(base, *exp);
                    gf_mul_add_slice(&mut rhs[r], &slice_buf, coeff);
                }
            }
        }

        // Reconstruct each missing slice stripe in parallel across `threads`
        let mut recovered_stripes = vec![vec![0u8; stripe_len]; m];
        if threads > 1 && m >= 2 {
            let chunk_cols = m.div_ceil(threads);
            let rhs_ref = &rhs;
            let mat_ref = &mat;
            std::thread::scope(|s| {
                for (t_idx, rec_chunk) in recovered_stripes.chunks_mut(chunk_cols).enumerate() {
                    let start_c = t_idx * chunk_cols;
                    s.spawn(move || {
                        for (k, dst) in rec_chunk.iter_mut().enumerate() {
                            let c = start_c + k;
                            for r in 0..m {
                                let inv_coeff = mat_ref[c][m + r];
                                gf_mul_add_slice(dst, &rhs_ref[r], inv_coeff);
                            }
                        }
                    });
                }
            });
        } else {
            for c in 0..m {
                for r in 0..m {
                    let inv_coeff = mat[c][m + r];
                    gf_mul_add_slice(&mut recovered_stripes[c], &rhs[r], inv_coeff);
                }
            }
        }

        for (c, &gidx) in missing_indices.iter().enumerate() {
            let gs = &global_slices[gidx];
            let fpath = work_dir.join(&gs.filename);
            let file = match rw_files.get_mut(&gs.filename) {
                Some(f) => f,
                None => {
                    let f = if in_place && fpath.exists() {
                        OpenOptions::new().read(true).write(true).open(&fpath)?
                    } else {
                        OpenOptions::new()
                            .create(true)
                            .truncate(false)
                            .read(true)
                            .write(true)
                            .open(&fpath)?
                    };
                    rw_files.insert(gs.filename.clone(), f);
                    rw_files.get_mut(&gs.filename).unwrap()
                }
            };
            let abs_off = (gs.local_idx as u64) * set.slice_size + (stripe_off as u64);
            if abs_off < gs.file_len {
                let write_len = ((gs.file_len - abs_off).min(stripe_len as u64)) as usize;
                file.seek(SeekFrom::Start(abs_off))?;
                file.write_all(&recovered_stripes[c][..write_len])?;
                repaired_files_set.insert(gs.filename.clone());
            }
        }

        stripe_off += stripe_len;
    }

    drop(open_ro_files);

    // Ensure exact target lengths & flush
    for fid in &set.recovery_file_ids {
        if let Some(desc) = set.files.get(fid) {
            if let Some(f) = rw_files.get_mut(&desc.filename) {
                f.set_len(desc.length)?;
                f.sync_data()?;
            }
        }
    }
    drop(rw_files);

    // Post-repair verification (full MD5 check)
    let mut verified_after = true;
    for fid in &set.recovery_file_ids {
        if let Some(desc) = set.files.get(fid) {
            let fpath = work_dir.join(&desc.filename);
            if !fpath.exists() {
                verified_after = false;
                break;
            }
            let bytes = std::fs::read(&fpath)?;
            let actual_md5: [u8; 16] = Md5::digest(&bytes).into();
            if actual_md5 != desc.hash_full || bytes.len() as u64 != desc.length {
                verified_after = false;
                break;
            }
        }
    }

    if !verified_after {
        return Err(NzbError::Par2(
            "Post-repair MD5 verification failed".into(),
        ));
    }

    Ok(Par2RepairReport {
        set_id: set.set_id_hex(),
        repaired_slices: m,
        repaired_files: repaired_files_set.into_iter().collect(),
        in_place,
        verified_after_repair: verified_after,
    })
}

/// Pure-Rust PAR2 creator (generates spec-compliant index `.par2` + recovery volumes `.volXX+YY.par2`).
/// Allows 100% self-contained generation of genuine PAR2 sets without external `par2create`!
pub fn create_par2_set(
    files: &[PathBuf],
    output_dir: &Path,
    base_name: &str,
    slice_size: u64,
    recovery_volumes: &[(u32, u32)], // Vec of (start_exponent, slice_count)
) -> Result<Vec<PathBuf>> {
    // PAR2 requires slice_size to be a multiple of 4
    let slice_size = slice_size.max(4).div_ceil(4) * 4;
    std::fs::create_dir_all(output_dir)?;

    struct FileMeta {
        path: PathBuf,
        filename: String,
        length: u64,
        hash_full: [u8; 16],
        hash_16k: [u8; 16],
        file_id: [u8; 16],
        checksums: Vec<Par2SliceChecksum>,
    }

    let mut metas = Vec::new();
    for p in files {
        let filename = p
            .file_name()
            .ok_or_else(|| NzbError::Par2("Invalid file path".into()))?
            .to_string_lossy()
            .into_owned();
        let data = std::fs::read(p)?;
        let length = data.len() as u64;
        let hash_full: [u8; 16] = Md5::digest(&data).into();
        let hash_16k: [u8; 16] = Md5::digest(&data[..data.len().min(16384)]).into();
        let mut id_hasher = Md5::new();
        id_hasher.update(hash_16k);
        id_hasher.update(length.to_le_bytes());
        id_hasher.update(filename.as_bytes());
        let file_id: [u8; 16] = id_hasher.finalize().into();

        let num_slices = length.div_ceil(slice_size) as usize;
        let mut checksums = Vec::with_capacity(num_slices);
        for sidx in 0..num_slices {
            let start = (sidx as u64 * slice_size) as usize;
            let end = ((sidx as u64 + 1) * slice_size).min(length) as usize;
            checksums.push(compute_slice_checksum(&data[start..end], slice_size as usize));
        }

        metas.push(FileMeta {
            path: p.clone(),
            filename,
            length,
            hash_full,
            hash_16k,
            file_id,
            checksums,
        });
    }

    // Sort by file_id per PAR2 spec
    metas.sort_by_key(|m| m.file_id);

    // Build Main packet body & derive set_id = MD5(main_body)
    let mut main_body = Vec::new();
    main_body.extend_from_slice(&slice_size.to_le_bytes());
    main_body.extend_from_slice(&(metas.len() as u32).to_le_bytes());
    for m in &metas {
        main_body.extend_from_slice(&m.file_id);
    }
    let set_id: [u8; 16] = Md5::digest(&main_body).into();

    let make_packet = |pkt_type: &[u8; 16], body: &[u8]| -> Vec<u8> {
        // Pad body to multiple of 4
        let pad_len = (4 - (body.len() % 4)) % 4;
        let total_len = (64 + body.len() + pad_len) as u64;
        let mut content = Vec::with_capacity(32 + body.len() + pad_len);
        content.extend_from_slice(&set_id);
        content.extend_from_slice(pkt_type);
        content.extend_from_slice(body);
        content.resize(content.len() + pad_len, 0);
        let hash: [u8; 16] = Md5::digest(&content).into();

        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.extend_from_slice(PAR2_MAGIC);
        pkt.extend_from_slice(&total_len.to_le_bytes());
        pkt.extend_from_slice(&hash);
        pkt.extend_from_slice(&content);
        pkt
    };

    let main_pkt = make_packet(TYPE_MAIN, &main_body);
    let creator_pkt = make_packet(TYPE_CREATOR, b"NZBrush Pure-Rust PAR2");
    let mut meta_packets = Vec::new();
    meta_packets.extend_from_slice(&main_pkt);
    for m in &metas {
        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&m.file_id);
        fd_body.extend_from_slice(&m.hash_full);
        fd_body.extend_from_slice(&m.hash_16k);
        fd_body.extend_from_slice(&m.length.to_le_bytes());
        fd_body.extend_from_slice(m.filename.as_bytes());
        meta_packets.extend_from_slice(&make_packet(TYPE_FILEDESC, &fd_body));

        let mut ifsc_body = Vec::new();
        ifsc_body.extend_from_slice(&m.file_id);
        for cs in &m.checksums {
            ifsc_body.extend_from_slice(&cs.md5);
            ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
        }
        meta_packets.extend_from_slice(&make_packet(TYPE_IFSC, &ifsc_body));
    }
    meta_packets.extend_from_slice(&creator_pkt);

    let mut created_paths = Vec::new();
    let index_path = output_dir.join(format!("{base_name}.par2"));
    std::fs::write(&index_path, &meta_packets)?;
    created_paths.push(index_path);

    // Load all input slices in order
    let mut all_slices: Vec<Vec<u8>> = Vec::new();
    for m in &metas {
        let data = std::fs::read(&m.path)?;
        let num_slices = m.length.div_ceil(slice_size) as usize;
        for sidx in 0..num_slices {
            let start = (sidx as u64 * slice_size) as usize;
            let end = ((sidx as u64 + 1) * slice_size).min(m.length) as usize;
            let mut s = vec![0u8; slice_size as usize];
            s[..end - start].copy_from_slice(&data[start..end]);
            all_slices.push(s);
        }
    }
    let constants = input_slice_constants(all_slices.len());

    for &(start_exp, count) in recovery_volumes {
        let mut vol_bytes = Vec::new();
        for offset in 0..count {
            let exp = start_exp + offset;
            let mut rec_data = vec![0u8; slice_size as usize];
            for (k, slice) in all_slices.iter().enumerate() {
                let coeff = gf_pow(constants[k], exp);
                gf_mul_add_slice(&mut rec_data, slice, coeff);
            }
            let mut body = Vec::with_capacity(4 + slice_size as usize);
            body.extend_from_slice(&exp.to_le_bytes());
            body.extend_from_slice(&rec_data);
            vol_bytes.extend_from_slice(&make_packet(TYPE_RECV_SLIC, &body));
        }
        // Include metadata copies in recovery volume just like par2cmdline
        vol_bytes.extend_from_slice(&meta_packets);
        let vol_path = output_dir.join(format!(
            "{base_name}.vol{start_exp:02}+{count:02}.par2"
        ));
        std::fs::write(&vol_path, &vol_bytes)?;
        created_paths.push(vol_path);
    }

    Ok(created_paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_pure_rust_par2_create_verify_and_inplace_repair() {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("alpha.bin");
        let f2 = dir.path().join("unicode_测试.bin");
        let data1: Vec<u8> = (0..2500).map(|i| (i * 31 % 256) as u8).collect();
        let data2: Vec<u8> = (0..1800).map(|i| (i * 17 % 256) as u8).collect();
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let par2_paths =
            create_par2_set(&[f1.clone(), f2.clone()], dir.path(), "test", 512, &[(0, 2), (2, 2)])
                .unwrap();

        let sets = load_par2_files(&par2_paths).unwrap();
        assert_eq!(sets.len(), 1);
        let set = sets.values().next().unwrap();

        // Streaming verification test (0 disk re-reads)
        let mut sv = StreamingPar2Verifier::default();
        sv.register_set(set);
        sv.feed_contiguous_range("alpha.bin", 0, &data1, data1.len() as u64);
        sv.feed_contiguous_range("unicode_测试.bin", 0, &data2, data2.len() as u64);

        let v_stream = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
        assert!(!v_stream.needs_repair);
        assert_eq!(v_stream.disk_reread_bytes, 0);

        // Corrupt 2 slices across both files and verify inode is preserved on in-place repair
        let mut bad1 = data1.clone();
        bad1[100] ^= 0xFF;
        bad1[600] ^= 0xAA;
        std::fs::write(&f1, &bad1).unwrap();

        #[cfg(unix)]
        let orig_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&f1).unwrap().ino()
        };

        let v_bad = verify_par2_set(set, dir.path(), None).unwrap();
        assert!(v_bad.needs_repair);
        assert_eq!(v_bad.missing_or_damaged_slices, 2);
        assert!(v_bad.repairable);

        let rep = repair_par2_set(set, dir.path(), &v_bad, true).unwrap();
        assert_eq!(rep.repaired_slices, 2);
        assert!(rep.verified_after_repair);
        assert_eq!(std::fs::read(&f1).unwrap(), data1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&f1).unwrap().ino(), orig_ino);
        }
    }
}
