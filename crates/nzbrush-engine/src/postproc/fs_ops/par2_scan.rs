use nzbrush_core::error::Result;
use nzbrush_core::state::{FileSegmentSummary, JobFileRecord, StateStore};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Named extensions whose files are never sniffed for the PAR2 magic.
///
/// Numeric or split-volume style suffixes (`.001`, `.r00`, `.s00`, `.t00`, `.r41`, ...) are
/// deliberately absent: obfuscated posts reuse them for every file, including PAR2 volumes, and
/// sniffing costs only an `open` plus an 8-byte read.
fn has_known_non_par2_extension(lower_name: &str) -> bool {
    let Some((_, ext)) = lower_name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "rar"
            | "zip"
            | "7z"
            | "rev"
            | "sfv"
            | "nfo"
            | "nzb"
            | "mkv"
            | "mp4"
            | "avi"
            | "ts"
            | "m2ts"
            | "iso"
            | "img"
            | "mp3"
            | "flac"
            | "wav"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "srt"
            | "ass"
            | "sub"
            | "idx"
            | "txt"
            | "xml"
            | "json"
            | "exe"
            | "dll"
            | "tar"
            | "gz"
            | "bz2"
            | "xz"
    )
}

fn is_all_zero(slice: &[u8]) -> bool {
    let (chunks, remainder) = slice.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && remainder.iter().all(|&b| b == 0)
}

const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
const PAR2_HDR_LEN: usize = 64;
const MAX_PAR2_PKT_LEN: u64 = 512 * 1024 * 1024;
// 132 KiB covers max-size ZIP local file headers (30 + 65535 + 65535 = 131,100 bytes),
// max-size RAR4 `HEAD_FILE` headers (65,535 bytes), and long-path / large-extra-area
// RAR5 `HEAD_FILE` headers up to 132 KiB.
const CONTAINER_HDR_WINDOW_MAX: usize = 132 * 1024;
const KNOWN_PAR2_PACKET_TYPES: &[[u8; 16]] = &[
    *b"PAR 2.0\0Main\0\0\0\0",
    *b"PAR 2.0\0FileDesc",
    *b"PAR 2.0\0IFSC\0\0\0\0",
    *b"PAR 2.0\0RecvSlic",
    *b"PAR 2.0\0Creator\0",
    *b"PAR 2.0\0UniFileN",
    *b"PAR 2.0\0CommASCI",
    *b"PAR 2.0\0CommUni\0",
    *b"PAR 2.0\0InputFil",
    *b"PAR 2.0\0PackedMa",
    *b"PAR 2.0\0PackedRe",
];

fn is_known_par2_packet_type(t: &[u8]) -> bool {
    KNOWN_PAR2_PACKET_TYPES.iter().any(|k| k.as_slice() == t)
}

fn is_known_par2_packet_type_prefix(prefix: &[u8]) -> bool {
    KNOWN_PAR2_PACKET_TYPES
        .iter()
        .any(|k| k.starts_with(prefix))
}

fn is_truncated_par2_header_prefix(t: &[u8], expected_set_id: &[u8; 16]) -> bool {
    let rem = t.len();
    if rem == 0 || rem >= PAR2_HDR_LEN {
        return false;
    }
    if rem <= 8 {
        return t == &PAR2_MAGIC[..rem];
    }
    if &t[..8] != PAR2_MAGIC {
        return false;
    }
    if rem < 16 {
        // Low byte of little-endian `pkt_len` is present; all PAR2 packet lengths are 4-byte aligned.
        if (t[8] & 3) != 0 {
            return false;
        }
    } else {
        let pkt_len = u64::from_le_bytes(t[8..16].try_into().unwrap());
        if pkt_len < PAR2_HDR_LEN as u64 || !pkt_len.is_multiple_of(4) || pkt_len > MAX_PAR2_PKT_LEN
        {
            return false;
        }
    }
    if rem > 32 {
        let set_end = rem.min(48);
        if t[32..set_end] != expected_set_id[..set_end - 32] {
            return false;
        }
    }
    rem <= 48 || is_known_par2_packet_type_prefix(&t[48..rem])
}

fn leading_zero_masked_par2_pkt_len(hdr: &[u8; PAR2_HDR_LEN]) -> Option<u64> {
    if hdr[0] != 0 || !is_known_par2_packet_type(&hdr[48..64]) {
        return None;
    }
    let first_nz = hdr[..8].iter().position(|&b| b != 0)?;
    if hdr[first_nz..8] != PAR2_MAGIC[first_nz..8] {
        return None;
    }
    let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    if pkt_len < PAR2_HDR_LEN as u64 || !pkt_len.is_multiple_of(4) || pkt_len > MAX_PAR2_PKT_LEN {
        return None;
    }
    Some(pkt_len)
}

fn parse_tar_octal_checksum(field: &[u8; 8]) -> Option<i64> {
    let mut i = 0usize;
    while i < 8 && (field[i] == b' ' || field[i] == 0) {
        i += 1;
    }
    let mut val = 0i64;
    let mut digits = 0usize;
    while i < 8 && (b'0'..=b'7').contains(&field[i]) {
        val = val.checked_mul(8)?.checked_add((field[i] - b'0') as i64)?;
        digits += 1;
        i += 1;
    }
    if digits == 0 {
        return None;
    }
    if field[i..].iter().all(|&b| b == b' ' || b == 0) {
        Some(val)
    } else {
        None
    }
}

fn is_valid_tar_header(hdr: &[u8; 512]) -> bool {
    if is_all_zero(hdr) {
        return false;
    }
    let chk_field: &[u8; 8] = hdr[148..156].try_into().unwrap();
    if let Some(stored) = parse_tar_octal_checksum(chk_field) {
        let mut unsigned_sum = 8i64 * (b' ' as i64);
        let mut signed_sum = 8i64 * (b' ' as i64);
        for (idx, &b) in hdr.iter().enumerate() {
            if (148..156).contains(&idx) {
                continue;
            }
            unsigned_sum += b as i64;
            signed_sum += (b as i8) as i64;
        }
        if stored == unsigned_sum || stored == signed_sum {
            return true;
        }
    }
    // Fallback if a tiny missing segment 0 zeroed [0..256) (including the checksum field) while
    // leaving the POSIX ustar / GNU tar magic intact at [257..265).
    is_all_zero(&hdr[..256])
        && ((&hdr[257..263] == b"ustar\0" && &hdr[263..265] == b"00")
            || &hdr[257..265] == b"ustar  \0")
}

#[inline]
fn read_rar5_vint(data: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let limit = data.len().min(10);
    let mut i = 0usize;
    while i < limit {
        let b = data[i];
        val |= ((b & 0x7F) as u64) << shift;
        i += 1;
        if (b & 0x80) == 0 {
            return Some((val, i));
        }
        shift += 7;
    }
    None
}

/// Return `true` when `pkt_off` is immediately preceded by a TAR, RAR5 `HEAD_FILE`, RAR4
/// `HEAD_FILE`, or ZIP `PK\x03\x04` local file header, proving the `PAR2\0PKT` bytes belong to an
/// uncompressed `.par2` stored inside a container archive rather than a standalone PAR2 volume.
fn is_preceded_by_container_header(
    f: &mut std::fs::File,
    pkt_off: u64,
    win_buf: &mut Vec<u8>,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    let win_len = pkt_off.min(CONTAINER_HDR_WINDOW_MAX as u64) as usize;
    if win_len < 15 {
        return false;
    }
    let window_start = pkt_off - win_len as u64;
    win_buf.resize(win_len, 0);
    let win = &mut win_buf[..win_len];
    if f.seek(SeekFrom::Start(window_start)).is_err() || f.read_exact(win).is_err() {
        return false;
    }

    // 1) TAR 512-byte header immediately before a 512-byte-aligned payload offset.
    if pkt_off >= 512 && pkt_off.is_multiple_of(512) {
        let tar_hdr: &[u8; 512] = win[win_len - 512..win_len].try_into().unwrap();
        if is_valid_tar_header(tar_hdr) {
            return true;
        }
    }

    // 2) RAR5 `HEAD_FILE` (type 2, HFL_DATA set) ending at exact `pkt_off` with valid CRC32.
    for c in 0..=win_len.saturating_sub(15) {
        let rem = win_len - c - 4;
        // Fast rejection before decoding the header-size vint: a 1-byte vint encodes at most
        // 127 (total <= 128) and a 2-byte vint at most 16,383 (total <= 16,385).
        if rem > 128 && win[c + 4] < 0x80 {
            continue;
        }
        if rem > 16_385 && win[c + 5] < 0x80 {
            continue;
        }
        let Some((hdr_size, size_len)) = read_rar5_vint(&win[c + 4..]) else {
            continue;
        };
        if hdr_size < 2 || hdr_size > win_len as u64 {
            continue;
        }
        let body_start = c + 4 + size_len;
        if body_start + hdr_size as usize != win_len {
            continue;
        }
        let body = &win[body_start..];
        let Some((head_type, type_len)) = read_rar5_vint(body) else {
            continue;
        };
        if head_type != 2 {
            continue;
        }
        let Some((head_flags, _)) = read_rar5_vint(&body[type_len..]) else {
            continue;
        };
        if (head_flags & 0x0002) == 0 {
            continue;
        }
        let expected_crc = u32::from_le_bytes(win[c..c + 4].try_into().unwrap());
        if crc32fast::hash(&win[c + 4..]) == expected_crc {
            return true;
        }
    }

    // 3) RAR4 `HEAD_FILE` (type 0x74) ending at exact `pkt_off` with valid 16-bit CRC.
    if win_len >= 32 {
        let rar4_start = win_len.saturating_sub(u16::MAX as usize);
        for c in rar4_start..=win_len - 32 {
            if win[c + 2] != 0x74 {
                continue;
            }
            let head_size = u16::from_le_bytes([win[c + 5], win[c + 6]]) as usize;
            if head_size < 32 || c + head_size != win_len {
                continue;
            }
            let name_size = u16::from_le_bytes([win[c + 26], win[c + 27]]) as usize;
            if name_size == 0 || 32 + name_size > head_size {
                continue;
            }
            if !(0x30..=0x35).contains(&win[c + 25]) {
                continue;
            }
            let expected_crc = u16::from_le_bytes([win[c], win[c + 1]]);
            let actual_crc = (crc32fast::hash(&win[c + 2..]) & 0xFFFF) as u16;
            if actual_crc == expected_crc {
                return true;
            }
        }
    }

    // 4) ZIP local file header (`PK\x03\x04`) ending at exact `pkt_off`.
    if win_len >= 30 {
        let limit = win_len - 30;
        let mut rel = 0usize;
        while rel <= limit {
            let Some(off) = win[rel..=limit].iter().position(|&b| b == b'P') else {
                break;
            };
            let c = rel + off;
            if &win[c..c + 4] == b"PK\x03\x04" {
                let fname_len = u16::from_le_bytes([win[c + 26], win[c + 27]]) as usize;
                let extra_len = u16::from_le_bytes([win[c + 28], win[c + 29]]) as usize;
                if fname_len > 0 && 30 + fname_len + extra_len == win_len - c {
                    return true;
                }
            }
            rel = c + 1;
        }
    }

    false
}

/// Return `true` when a zero-prefixed file carries a known disk-image or filesystem superblock
/// signature:
/// - GPT header (`EFI PART` + revision 1.0) at `0x200` (512B LBA1) or `0x1000` (4096B LBA1),
/// - ext2/3/4 superblock (`0xEF53` + valid non-zero inode/block/group geometry) at `0x400`,
/// - ISO 9660 or UDF / ECMA-167 Volume Descriptor at standard 2048-byte (`0x8000`..=`0x9800`)
///   or raw 2352-byte CD (`0x9310`/`0x9318`) sector offsets,
/// - Btrfs primary superblock (`_BHRfS_M`) at `0x10040`.
///
/// Restores the file cursor to offset `8` when returning `false`.
fn has_disk_image_or_fs_signature(f: &mut std::fs::File, file_len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    // 1) GPT header at LBA 1 (512-byte or 4096-byte sectors).
    for off in [0x200u64, 0x1000u64] {
        if file_len < off + 12 {
            continue;
        }
        let mut g = [0u8; 12];
        if f.seek(SeekFrom::Start(off)).is_ok()
            && f.read_exact(&mut g).is_ok()
            && &g[..8] == b"EFI PART"
            && &g[8..12] == b"\x00\x00\x01\x00"
        {
            return true;
        }
    }

    // 2) ext2/3/4 superblock (magic 0xEF53 at +0x38) or HFS+/HFSX volume header (`H+`/`HX`
    //    with version 4/5 and valid power-of-two block size at +0x28) at byte offset 0x400.
    if file_len >= 0x460 {
        let mut sb = [0u8; 0x60];
        if f.seek(SeekFrom::Start(0x400)).is_ok() && f.read_exact(&mut sb).is_ok() {
            let hfs_ver = u16::from_be_bytes([sb[0x02], sb[0x03]]);
            let hfs_block_size = u32::from_be_bytes([sb[0x28], sb[0x29], sb[0x2A], sb[0x2B]]);
            let hfs_total_blocks = u32::from_be_bytes([sb[0x2C], sb[0x2D], sb[0x2E], sb[0x2F]]);
            if (&sb[0..2] == b"H+" || &sb[0..2] == b"HX")
                && matches!(hfs_ver, 4 | 5)
                && hfs_block_size >= 512
                && hfs_block_size.is_power_of_two()
                && hfs_total_blocks > 0
            {
                return true;
            }
            let s_magic = u16::from_le_bytes([sb[0x38], sb[0x39]]);
            let s_inodes_count = u32::from_le_bytes([sb[0x00], sb[0x01], sb[0x02], sb[0x03]]);
            let s_blocks_count_lo = u32::from_le_bytes([sb[0x04], sb[0x05], sb[0x06], sb[0x07]]);
            let s_log_block_size = u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1A], sb[0x1B]]);
            let s_blocks_per_group = u32::from_le_bytes([sb[0x20], sb[0x21], sb[0x22], sb[0x23]]);
            let s_inodes_per_group = u32::from_le_bytes([sb[0x28], sb[0x29], sb[0x2A], sb[0x2B]]);
            if s_magic == 0xEF53
                && s_inodes_count > 0
                && s_blocks_count_lo > 0
                && s_log_block_size <= 6
                && s_blocks_per_group > 0
                && s_inodes_per_group > 0
            {
                return true;
            }
        }
    }

    // 3) ISO 9660 & UDF / ECMA-167 volume descriptors.
    const OFFSETS: [u64; 6] = [0x8000, 0x8800, 0x9000, 0x9800, 0x9310, 0x9318];
    let mut d = [0u8; 7];
    for off in OFFSETS {
        if file_len < off + 7 {
            continue;
        }
        if f.seek(SeekFrom::Start(off)).is_err() || f.read_exact(&mut d).is_err() {
            continue;
        }
        let is_iso = &d[1..6] == b"CD001" && d[6] == 0x01 && (d[0] <= 2 || d[0] == 0xFF);
        let is_udf = d[0] == 0x00
            && d[6] == 0x01
            && matches!(
                &d[1..6],
                b"BEA01" | b"NSR02" | b"NSR03" | b"BOOT2" | b"TEA01"
            );
        if is_iso || is_udf {
            return true;
        }
    }

    // 4) Btrfs primary superblock magic at 0x10040 (64 KiB + 0x40).
    if file_len >= 0x10048 {
        let mut b = [0u8; 8];
        if f.seek(SeekFrom::Start(0x10040)).is_ok()
            && f.read_exact(&mut b).is_ok()
            && &b == b"_BHRfS_M"
        {
            return true;
        }
    }

    let _ = f.seek(SeekFrom::Start(8));
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainVerifyResult {
    Valid,
    Invalid,
    ContainerDetected,
    BudgetExhausted,
    SetIdMismatch,
}

struct Par2ScanState {
    remaining_wasted_resync_budget: u64,
    remaining_total_resync_budget: u64,
    remaining_container_probe_budget: u64,
    remaining_chain_steps: u64,
    dead_chain_offsets: HashSet<u64>,
    chain_buf: Vec<u8>,
    chain_win_start: u64,
    chain_win_len: usize,
    container_win_buf: Vec<u8>,
    hole_buf: Vec<u8>,
    hole_work: Vec<u8>,
}

/// Bounded checkpoint collector for failed packet chains. Uses power-of-2 thinning so even a
/// multi-million-packet chain never allocates more than `cap` entries while still preserving
/// uniformly spaced checkpoints spanning the entire chain plus the final visited offset.
struct VisitedCheckpoints {
    offsets: Vec<u64>,
    stride: usize,
    count: usize,
    last: Option<u64>,
    cap: usize,
}

impl VisitedCheckpoints {
    fn new(cap: usize) -> Self {
        Self {
            offsets: Vec::new(),
            stride: 1,
            count: 0,
            last: None,
            cap,
        }
    }

    fn record(&mut self, offset: u64) {
        self.last = Some(offset);
        if self.cap == 0 {
            self.count += 1;
            return;
        }
        if self.count.is_multiple_of(self.stride) {
            if self.offsets.len() >= self.cap {
                let mut write = 0usize;
                for read in (0..self.offsets.len()).step_by(2) {
                    self.offsets[write] = self.offsets[read];
                    write += 1;
                }
                self.offsets.truncate(write);
                self.stride = self.stride.saturating_mul(2);
            }
            if self.count.is_multiple_of(self.stride) {
                self.offsets.push(offset);
            }
        }
        self.count += 1;
    }

    fn commit_into(self, dead: &mut HashSet<u64>, max_entries: usize) {
        let avail = max_entries.saturating_sub(dead.len());
        if avail == 0 {
            return;
        }
        if self.offsets.len() < avail {
            dead.extend(self.offsets);
            if let Some(last) = self.last {
                dead.insert(last);
            }
        } else if avail == 1 {
            if let Some(last) = self.last.or_else(|| self.offsets.last().copied()) {
                dead.insert(last);
            }
        } else {
            let budget = avail - 1;
            let step = (self.offsets.len() / budget).max(1);
            for &off in self.offsets.iter().step_by(step).take(budget) {
                dead.insert(off);
            }
            if let Some(last) = self.last {
                dead.insert(last);
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    static CHAIN_READS_LEFT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Count logical reads independently of the scanner's step budget. Fail immediately
/// on excess work so a quadratic regression can't run for hours.
#[cfg(test)]
pub(in crate::postproc) fn count_par2_chain_reads(path: &Path, limit: u64) -> (bool, u64) {
    CHAIN_READS_LEFT.set(Some(limit));
    let detected = is_par2_file_path(path);
    (detected, limit - CHAIN_READS_LEFT.take().unwrap())
}

/// Lightweight 64 KiB buffered sequential forward reader for packet headers and tiny EOF tails.
/// Persists its buffered window in `Par2ScanState` across candidate verifications so adjacent
/// candidates are served from memory with zero syscalls; any direct `File` access via `file_mut()`
/// invalidates the window and marks `touched_file = true`.
struct ChainReader<'a> {
    file: &'a mut std::fs::File,
    file_len: u64,
    buf: &'a mut Vec<u8>,
    win_start: &'a mut u64,
    win_len: &'a mut usize,
    touched_file: bool,
}

impl<'a> ChainReader<'a> {
    const BUF_LEN: usize = 64 * 1024;

    fn new(
        file: &'a mut std::fs::File,
        file_len: u64,
        buf: &'a mut Vec<u8>,
        win_start: &'a mut u64,
        win_len: &'a mut usize,
    ) -> Self {
        if buf.len() != Self::BUF_LEN {
            buf.resize(Self::BUF_LEN, 0);
            *win_start = 0;
            *win_len = 0;
        }
        Self {
            file,
            file_len,
            buf,
            win_start,
            win_len,
            touched_file: false,
        }
    }

    fn invalidate(&mut self) {
        *self.win_start = 0;
        *self.win_len = 0;
    }

    fn file_mut(&mut self) -> &mut std::fs::File {
        self.touched_file = true;
        self.invalidate();
        self.file
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> bool {
        use std::io::{Read, Seek, SeekFrom};

        #[cfg(test)]
        if let Some(left) = CHAIN_READS_LEFT.take() {
            assert!(
                left > 0,
                "PAR2 chain read limit exceeded at offset {offset}"
            );
            CHAIN_READS_LEFT.set(Some(left - 1));
        }

        if out.is_empty() {
            return true;
        }
        if out.len() > self.buf.len() {
            return false;
        }
        if offset >= *self.win_start {
            let rel = offset - *self.win_start;
            if rel <= *self.win_len as u64 {
                let rel = rel as usize;
                if *self.win_len - rel >= out.len() {
                    out.copy_from_slice(&self.buf[rel..rel + out.len()]);
                    return true;
                }
            }
        }
        self.invalidate();
        let want = self
            .file_len
            .saturating_sub(offset)
            .min(self.buf.len() as u64) as usize;
        if want < out.len() {
            return false;
        }
        self.touched_file = true;
        if self.file.seek(SeekFrom::Start(offset)).is_err() {
            return false;
        }
        let mut filled = 0usize;
        while filled < want {
            match self.file.read(&mut self.buf[filled..want]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if filled < out.len() {
            return false;
        }
        *self.win_start = offset;
        *self.win_len = filled;
        out.copy_from_slice(&self.buf[..out.len()]);
        true
    }
}

/// Verify that valid `PAR2\0PKT` packets starting at `start_off` chain contiguously all the way
/// to `file_len` with a consistent 16-byte `recovery_set_id` (tolerating interior/trailing
/// all-zero missing-segment holes and a truncated final packet or header when the final segment is
/// also missing before `set_len`). Rejects uncompressed `-m0` RAR/TAR/ZIP archives that happen to
/// contain an embedded `.par2` file.
///
/// Assumes the caller already handled container lookback for `start_off` (or will check on
/// `Valid`). Uses separated wasted-resync (256 MiB), total-resync (2 GiB), and total packet-step
/// (`max(file_len / 32, 262_144)`) budgets in `state`, and records strided failed-chain
/// checkpoints in `dead_chain_offsets` (bounded to 262,144 entries / ~4 MiB) so chained candidates
/// never cause quadratic blowups regardless of chain length.
///
/// Returns `(result, touched_file)` where `touched_file` is `true` iff the underlying `File`
/// cursor was moved (allowing callers to skip redundant re-seeks on cache hits).
fn verify_par2_packet_chain_to_eof(
    f: &mut std::fs::File,
    file_len: u64,
    start_off: u64,
    state: &mut Par2ScanState,
) -> (ChainVerifyResult, bool) {
    use std::io::{Read, Seek, SeekFrom};

    const HOLE_SCAN_CHUNK: usize = 64 * 1024;
    const MAX_PER_HOLE_RESYNC_NONZERO: u64 = 256 * 1024 * 1024;
    const MAX_DEAD_CHAIN_OFFSETS: usize = 262_144;

    let mut reader = ChainReader::new(
        f,
        file_len,
        &mut state.chain_buf,
        &mut state.chain_win_start,
        &mut state.chain_win_len,
    );
    let mut pos = start_off;
    let mut hdr = [0u8; PAR2_HDR_LEN];
    let mut packets_seen = 0usize;
    let mut expected_set_id = [0u8; 16];
    let mut visited = VisitedCheckpoints::new(MAX_DEAD_CHAIN_OFFSETS);

    let result = 'verify: {
        while pos < file_len {
            if state.dead_chain_offsets.contains(&pos) {
                break 'verify ChainVerifyResult::Invalid;
            }
            if state.remaining_chain_steps == 0 {
                break 'verify ChainVerifyResult::BudgetExhausted;
            }
            state.remaining_chain_steps -= 1;
            if file_len - pos < PAR2_HDR_LEN as u64 {
                if packets_seen == 0 {
                    break 'verify ChainVerifyResult::Invalid;
                }
                let rem = (file_len - pos) as usize;
                let mut tail = [0u8; PAR2_HDR_LEN];
                if !reader.read_at(pos, &mut tail[..rem]) {
                    break 'verify ChainVerifyResult::Invalid;
                }
                let t = &tail[..rem];
                break 'verify if is_all_zero(t)
                    || is_truncated_par2_header_prefix(t, &expected_set_id)
                {
                    ChainVerifyResult::Valid
                } else {
                    ChainVerifyResult::Invalid
                };
            }
            if !reader.read_at(pos, &mut hdr) {
                break 'verify ChainVerifyResult::Invalid;
            }
            if &hdr[0..8] == PAR2_MAGIC && is_known_par2_packet_type(&hdr[48..64]) {
                let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                let Some(next_pos) = pos.checked_add(pkt_len) else {
                    break 'verify ChainVerifyResult::Invalid;
                };
                if pkt_len < PAR2_HDR_LEN as u64
                    || !pkt_len.is_multiple_of(4)
                    || pkt_len > MAX_PAR2_PKT_LEN
                {
                    break 'verify ChainVerifyResult::Invalid;
                }
                if packets_seen == 0 {
                    expected_set_id.copy_from_slice(&hdr[32..48]);
                } else if hdr[32..48] != expected_set_id {
                    break 'verify ChainVerifyResult::SetIdMismatch;
                }
                if next_pos <= file_len {
                    visited.record(pos);
                    pos = next_pos;
                    packets_seen += 1;
                    continue;
                }
                // Truncated final packet at EOF (missing final segment before `set_len`).
                if packets_seen >= 1 {
                    break 'verify ChainVerifyResult::Valid;
                }
                // Very first surviving packet after missing seg 0 was also truncated by a missing
                // final segment: accept when it carries non-zero packet MD5 and recovery set ID,
                // rejecting synthetic/zeroed bogus headers.
                if hdr[16..32] != [0u8; 16] && hdr[32..48] != [0u8; 16] {
                    break 'verify ChainVerifyResult::Valid;
                }
                visited.record(pos);
                break 'verify ChainVerifyResult::Invalid;
            }
            // Tolerate an interior missing segment ending 1..=7 bytes into a PAR2 packet header once
            // at least one complete PAR2 packet has already been verified.
            if packets_seen >= 1 {
                if let Some(pkt_len) = leading_zero_masked_par2_pkt_len(&hdr) {
                    if hdr[32..48] != expected_set_id {
                        break 'verify ChainVerifyResult::SetIdMismatch;
                    }
                    let Some(next_pos) = pos.checked_add(pkt_len) else {
                        break 'verify ChainVerifyResult::Invalid;
                    };
                    if next_pos <= file_len {
                        visited.record(pos);
                        pos = next_pos;
                        packets_seen += 1;
                        continue;
                    }
                    // Truncated final packet at EOF (missing final segment before `set_len`).
                    break 'verify ChainVerifyResult::Valid;
                }
            }
            // Tolerate either a zero-filled missing-segment hole at `pos`, or a 64-byte packet header
            // split by a missing segment (valid truncated PAR2 header prefix zero-padded to byte 64)
            // once at least one complete PAR2 packet has already been verified.
            let hole_scan_start = if hdr[0..8] == [0u8; 8] {
                pos
            } else if packets_seen >= 1 {
                let nz_len = hdr.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                if nz_len > 0 && nz_len < PAR2_HDR_LEN {
                    if is_truncated_par2_header_prefix(&hdr[..nz_len], &expected_set_id) {
                        pos + PAR2_HDR_LEN as u64
                    } else if nz_len >= 48
                        && is_truncated_par2_header_prefix(
                            &hdr[..nz_len],
                            hdr[32..48].try_into().unwrap(),
                        )
                    {
                        break 'verify ChainVerifyResult::SetIdMismatch;
                    } else {
                        // Non-zero non-PAR2 data (e.g., RAR HEAD_ENDARC or next archive entry)
                        // immediately follows the embedded PAR2 packet: not a PAR2 volume.
                        break 'verify ChainVerifyResult::Invalid;
                    }
                } else {
                    break 'verify ChainVerifyResult::Invalid;
                }
            } else {
                break 'verify ChainVerifyResult::Invalid;
            };
            // Tolerate an interior or trailing zero-filled missing-segment hole: skip zeros and
            // confirm either EOF or another valid `PAR2\0PKT` packet matching `expected_set_id`
            // resuming after the hole.
            let hole_file = reader.file_mut();
            if hole_file.seek(SeekFrom::Start(hole_scan_start)).is_err() {
                break 'verify ChainVerifyResult::Invalid;
            }
            if state.hole_buf.len() != HOLE_SCAN_CHUNK {
                state.hole_buf.resize(HOLE_SCAN_CHUNK, 0);
            }
            let work_len = HOLE_SCAN_CHUNK + PAR2_HDR_LEN - 1;
            if state.hole_work.len() != work_len {
                state.hole_work.resize(work_len, 0);
            }
            let per_hole_cap =
                MAX_PER_HOLE_RESYNC_NONZERO.min(state.remaining_wasted_resync_budget);
            let mut hole_nonzero = 0u64;
            let mut scan_pos = hole_scan_start;
            let mut found_next_pkt: Option<u64> = None;
            let mut saw_nonzero_after_hole = false;
            let mut carry = 0usize;
            let mut work_start = scan_pos;

            while scan_pos < file_len {
                let to_read = (file_len - scan_pos).min(HOLE_SCAN_CHUNK as u64) as usize;
                let n = match hole_file.read(&mut state.hole_buf[..to_read]) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break 'verify ChainVerifyResult::Invalid,
                };
                let chunk_is_zero = is_all_zero(&state.hole_buf[..n]);
                if carry == 0 && chunk_is_zero {
                    scan_pos += n as u64;
                    work_start = scan_pos;
                    continue;
                }
                state.hole_work[carry..carry + n].copy_from_slice(&state.hole_buf[..n]);
                let valid = carry + n;
                if !chunk_is_zero {
                    saw_nonzero_after_hole = true;
                    if state.remaining_total_resync_budget == 0 || per_hole_cap == 0 {
                        break 'verify ChainVerifyResult::BudgetExhausted;
                    }
                    hole_nonzero = hole_nonzero.saturating_add(n as u64);
                    state.remaining_total_resync_budget =
                        state.remaining_total_resync_budget.saturating_sub(n as u64);
                }
                if valid >= PAR2_HDR_LEN {
                    let limit = valid - PAR2_HDR_LEN + 1;
                    let mut rel = 0usize;
                    while rel < limit {
                        let Some(off) = state.hole_work[rel..limit].iter().position(|&b| b == b'P')
                        else {
                            break;
                        };
                        let cand = rel + off;
                        let h = &state.hole_work[cand..cand + PAR2_HDR_LEN];
                        if &h[0..8] == PAR2_MAGIC && is_known_par2_packet_type(&h[48..64]) {
                            let plen = u64::from_le_bytes(h[8..16].try_into().unwrap());
                            let poff = work_start + cand as u64;
                            if poff.is_multiple_of(4)
                                && plen >= PAR2_HDR_LEN as u64
                                && plen.is_multiple_of(4)
                                && plen <= MAX_PAR2_PKT_LEN
                            {
                                if h[32..48] != expected_set_id {
                                    break 'verify ChainVerifyResult::SetIdMismatch;
                                }
                                found_next_pkt = Some(poff);
                                break;
                            }
                        }
                        rel = cand + 1;
                    }
                    if found_next_pkt.is_some() {
                        break;
                    }
                }
                if !chunk_is_zero {
                    if state.remaining_total_resync_budget == 0 {
                        break 'verify ChainVerifyResult::BudgetExhausted;
                    }
                    if hole_nonzero >= per_hole_cap {
                        state.remaining_wasted_resync_budget = state
                            .remaining_wasted_resync_budget
                            .saturating_sub(hole_nonzero);
                        if state.remaining_wasted_resync_budget == 0 {
                            break 'verify ChainVerifyResult::BudgetExhausted;
                        }
                        break 'verify ChainVerifyResult::Invalid;
                    }
                }
                let keep = valid.min(PAR2_HDR_LEN - 1);
                if is_all_zero(&state.hole_work[valid - keep..valid]) {
                    carry = 0;
                    work_start = scan_pos + n as u64;
                } else {
                    let advance = valid - keep;
                    if advance > 0 {
                        state.hole_work.copy_within(advance..valid, 0);
                        work_start += advance as u64;
                    }
                    carry = keep;
                }
                scan_pos += n as u64;
            }
            if let Some(next_pkt) = found_next_pkt {
                if state.dead_chain_offsets.contains(&next_pkt) {
                    state.remaining_wasted_resync_budget = state
                        .remaining_wasted_resync_budget
                        .saturating_sub(hole_nonzero);
                    if state.remaining_wasted_resync_budget == 0 {
                        break 'verify ChainVerifyResult::BudgetExhausted;
                    }
                    break 'verify ChainVerifyResult::Invalid;
                }
                let win_len = next_pkt.min(CONTAINER_HDR_WINDOW_MAX as u64);
                if win_len >= 15 && state.remaining_container_probe_budget >= win_len {
                    state.remaining_container_probe_budget -= win_len;
                    if is_preceded_by_container_header(
                        hole_file,
                        next_pkt,
                        &mut state.container_win_buf,
                    ) {
                        break 'verify ChainVerifyResult::ContainerDetected;
                    }
                }
                pos = next_pkt;
                continue;
            }
            // Reached EOF through pure zeros (missing trailing segment) after >= 1 valid PAR2 packet.
            if !saw_nonzero_after_hole && packets_seen > 0 {
                break 'verify ChainVerifyResult::Valid;
            }
            state.remaining_wasted_resync_budget = state
                .remaining_wasted_resync_budget
                .saturating_sub(hole_nonzero);
            if state.remaining_wasted_resync_budget == 0 {
                break 'verify ChainVerifyResult::BudgetExhausted;
            }
            break 'verify ChainVerifyResult::Invalid;
        }

        if packets_seen > 0 && pos == file_len {
            ChainVerifyResult::Valid
        } else {
            ChainVerifyResult::Invalid
        }
    };

    let touched_file = reader.touched_file;

    if result == ChainVerifyResult::Invalid {
        visited.commit_into(&mut state.dead_chain_offsets, MAX_DEAD_CHAIN_OFFSETS);
    }
    (result, touched_file)
}

/// Stream-scan a zero-prefixed file (starting at offset 8) in overlapping 64 KiB chunks for a
/// valid 4-byte-aligned 64-byte PAR2 packet header (`PAR2\0PKT`, known 16-byte PAR 2.0 packet
/// type, aligned bounded length) that chains contiguously to EOF with a consistent
/// `recovery_set_id`. All-zero chunks are skipped without scanning or copying. Budgets are
/// separated cleanly:
/// - Outer scan: 256 MiB non-zero bytes (finding the first surviving packet after missing seg 0).
/// - Wasted hole resyncs: 256 MiB non-zero bytes (only charged when a hole resync fails).
/// - Total hole resyncs: 2 GiB hard linear safety ceiling across all holes (including successful
///   multi-hole large-slice volumes).
/// - Total chain verification steps: `max(file_len / 32, 262_144)` (2x the theoretical maximum
///   number of 64-byte packets in `file_len`).
/// - Container header lookback: 16 MiB total lookback bytes with buffer reuse, plus a single
///   final guard before accepting any candidate whose pre-probe was skipped.
fn scan_zero_prefixed_par2_file(f: &mut std::fs::File, file_len: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    const CHUNK_LEN: usize = 64 * 1024;
    const MAX_OUTER_NONZERO_SCAN: u64 = 256 * 1024 * 1024;
    const MAX_WASTED_RESYNC_NONZERO: u64 = 256 * 1024 * 1024;
    const MAX_TOTAL_RESYNC_NONZERO: u64 = 2 * 1024 * 1024 * 1024;
    const MAX_CONTAINER_PROBE_BYTES: u64 = 16 * 1024 * 1024;

    if file_len < 8 + PAR2_HDR_LEN as u64 {
        return false;
    }

    if has_disk_image_or_fs_signature(f, file_len) {
        return false;
    }
    if f.seek(SeekFrom::Start(8)).is_err() {
        return false;
    }

    let mut buf = vec![0u8; CHUNK_LEN + PAR2_HDR_LEN - 1];
    let mut buf_start = 8u64;
    let mut read_pos = 8u64;
    let mut carry = 0usize;
    let mut remaining_outer_nonzero = MAX_OUTER_NONZERO_SCAN;
    let mut state = Par2ScanState {
        remaining_wasted_resync_budget: MAX_WASTED_RESYNC_NONZERO,
        remaining_total_resync_budget: MAX_TOTAL_RESYNC_NONZERO,
        remaining_container_probe_budget: MAX_CONTAINER_PROBE_BYTES,
        remaining_chain_steps: (file_len / 32).max(262_144),
        dead_chain_offsets: HashSet::new(),
        chain_buf: Vec::new(),
        chain_win_start: 0,
        chain_win_len: 0,
        container_win_buf: Vec::new(),
        hole_buf: Vec::new(),
        hole_work: Vec::new(),
    };

    loop {
        let n = match f.read(&mut buf[carry..carry + CHUNK_LEN]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        read_pos += n as u64;
        let valid = carry + n;
        if is_all_zero(&buf[..valid]) {
            buf_start += valid as u64;
            carry = 0;
            continue;
        }
        if !is_all_zero(&buf[carry..valid]) {
            remaining_outer_nonzero = remaining_outer_nonzero.saturating_sub(n as u64);
        }
        if valid >= PAR2_HDR_LEN {
            let limit = valid - PAR2_HDR_LEN + 1;
            let mut rel = 0usize;
            while rel < limit {
                let Some(off) = buf[rel..limit].iter().position(|&b| b == b'P') else {
                    break;
                };
                let cand = rel + off;
                let hdr = &buf[cand..cand + PAR2_HDR_LEN];
                if &hdr[0..8] == PAR2_MAGIC && is_known_par2_packet_type(&hdr[48..64]) {
                    let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                    let pkt_off = buf_start + cand as u64;
                    if pkt_len >= PAR2_HDR_LEN as u64
                        && pkt_len.is_multiple_of(4)
                        && pkt_len <= MAX_PAR2_PKT_LEN
                    {
                        if state.dead_chain_offsets.contains(&pkt_off) {
                            rel = cand + 1;
                            continue;
                        }
                        let mut need_reseek = false;
                        let mut probed = false;
                        let win_len = pkt_off.min(CONTAINER_HDR_WINDOW_MAX as u64);
                        if win_len >= 15 && state.remaining_container_probe_budget >= win_len {
                            state.remaining_container_probe_budget -= win_len;
                            probed = true;
                            need_reseek = true;
                            if is_preceded_by_container_header(
                                f,
                                pkt_off,
                                &mut state.container_win_buf,
                            ) {
                                return false;
                            }
                        }
                        if pkt_off.is_multiple_of(4) {
                            let (verify_res, chain_touched_file) =
                                verify_par2_packet_chain_to_eof(f, file_len, pkt_off, &mut state);
                            if chain_touched_file {
                                need_reseek = true;
                            }
                            match verify_res {
                                ChainVerifyResult::Valid => {
                                    if !probed
                                        && win_len >= 15
                                        && is_preceded_by_container_header(
                                            f,
                                            pkt_off,
                                            &mut state.container_win_buf,
                                        )
                                    {
                                        return false;
                                    }
                                    return true;
                                }
                                ChainVerifyResult::ContainerDetected
                                | ChainVerifyResult::BudgetExhausted
                                | ChainVerifyResult::SetIdMismatch => return false,
                                ChainVerifyResult::Invalid => {}
                            }
                        }
                        if need_reseek && f.seek(SeekFrom::Start(read_pos)).is_err() {
                            return false;
                        }
                    }
                }
                rel = cand + 1;
            }
        }
        if remaining_outer_nonzero == 0 {
            return false;
        }
        let keep = valid.min(PAR2_HDR_LEN - 1);
        if is_all_zero(&buf[valid - keep..valid]) {
            buf_start += valid as u64;
            carry = 0;
        } else {
            let advance = valid - keep;
            if advance > 0 {
                buf.copy_within(advance..valid, 0);
                buf_start += advance as u64;
            }
            carry = keep;
        }
    }

    false
}

/// Returns `true` iff `path` is a primary PAR2 file: explicit `.par2` extension (case-insensitive)
/// OR a regular file (without a known non-PAR2 extension) whose leading 8 bytes at offset 0 match
/// exact `PAR2\0PKT`. Never runs zero-prefixed heuristic scanning.
pub(crate) fn is_primary_par2_file_path(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if nzbrush_core::par2::is_par2_filename(&lower) {
        return true;
    }
    if has_known_non_par2_extension(&lower) {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() < 64 {
        return false;
    }
    let mut magic = [0u8; 8];
    std::io::Read::read_exact(&mut f, &mut magic).is_ok() && &magic == PAR2_MAGIC
}

pub(crate) fn is_par2_file_path(path: &Path) -> bool {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if nzbrush_core::par2::is_par2_filename(&lower) {
        return true;
    }
    if has_known_non_par2_extension(&lower) {
        return false;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let file_len = meta.len();
    if file_len < 64 {
        return false;
    }
    let mut magic = [0u8; 8];
    if std::io::Read::read_exact(&mut f, &mut magic).is_err() {
        return false;
    }
    if &magic == PAR2_MAGIC {
        return true;
    }
    if magic == [0u8; 8] {
        return scan_zero_prefixed_par2_file(&mut f, file_len);
    }
    false
}

/// Collect paths of active job files in `work_dir` whose leading bytes `[0..8)` are known to be
/// authentically downloaded and intact on disk (either the file finalized completely with zero
/// missing segments, or — when `allow_partial_verified_prefix` is true after clean download flush
/// — a verified segment covering `[0..8)` was committed). A real Usenet PAR2 file with an intact
/// segment 0 always starts with `PAR2\0PKT`, never `[0u8; 8]`, so zero-prefixed heuristic PAR2
/// scanning must never run on these paths.
pub(in crate::postproc) fn collect_intact_prefix_paths_with_summaries(
    work_dir: &Path,
    files: &[JobFileRecord],
    seg_summaries: Option<&HashMap<usize, FileSegmentSummary>>,
    allow_partial_verified_prefix: bool,
) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    for f in files {
        if f.deleted {
            continue;
        }
        let path = work_dir.join(&f.filename);
        if f.completed {
            if !allow_partial_verified_prefix {
                let expected_len = f.actual_total_size;
                let disk_ok = std::fs::metadata(&path)
                    .map(|m| m.is_file() && expected_len.map_or(m.len() > 0, |sz| m.len() == sz))
                    .unwrap_or(false);
                if !disk_ok {
                    continue;
                }
            }
            let segs_ok = match seg_summaries.and_then(|m| m.get(&f.file_index)) {
                Some(sum) if sum.total_count > 0 => {
                    sum.all_verified() || sum.has_verified_prefix_8b
                }
                _ => true,
            };
            if segs_ok {
                out.insert(path);
            }
        } else if allow_partial_verified_prefix
            && seg_summaries
                .and_then(|m| m.get(&f.file_index))
                .is_some_and(|sum| sum.has_verified_prefix_8b)
        {
            out.insert(path);
        }
    }
    out
}

pub(crate) fn collect_intact_prefix_paths_for_files(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    files: &[JobFileRecord],
    allow_partial_verified_prefix: bool,
) -> HashSet<PathBuf> {
    let seg_summaries = store.get_job_file_segment_summaries(nzo_id).ok();
    collect_intact_prefix_paths_with_summaries(
        work_dir,
        files,
        seg_summaries.as_ref(),
        allow_partial_verified_prefix,
    )
}

pub(crate) fn collect_intact_prefix_paths(
    store: &StateStore,
    nzo_id: &str,
    work_dir: &Path,
    allow_partial_verified_prefix: bool,
) -> HashSet<PathBuf> {
    let Ok(files) = store.get_job_files(nzo_id) else {
        return HashSet::new();
    };
    collect_intact_prefix_paths_for_files(
        store,
        nzo_id,
        work_dir,
        &files,
        allow_partial_verified_prefix,
    )
}

pub(in crate::postproc) fn find_par2_files_with_intact(
    dir: &Path,
    intact_downloaded_paths: &HashSet<PathBuf>,
) -> Result<Vec<PathBuf>> {
    Ok(scan_par2_candidates(dir, intact_downloaded_paths, &[])?.0)
}

pub(in crate::postproc) fn scan_par2_candidates(
    dir: &Path,
    intact_downloaded_paths: &HashSet<PathBuf>,
    consumed_volumes: &[PathBuf],
) -> Result<(Vec<PathBuf>, usize)> {
    let consumed: HashSet<&Path> = consumed_volumes.iter().map(PathBuf::as_path).collect();
    let mut reused = 0;
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok((out, reused));
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if !p.is_file() {
            continue;
        }
        let is_par2 = if intact_downloaded_paths.contains(&p) {
            // A split suffix alone is ambiguous: a disguised PAR2 can be .r00.
            // Trust successful consumption even for random names. Explicit
            // PAR2 names retain their normal discovery precedence.
            if consumed.contains(p.as_path()) && !nzbrush_core::par2::has_par2_name(&p) {
                reused += 1;
                continue;
            }
            is_primary_par2_file_path(&p)
        } else {
            is_par2_file_path(&p)
        };
        if is_par2 {
            out.push(p);
        }
    }
    out.sort();
    Ok((out, reused))
}

#[allow(dead_code)]
pub(in crate::postproc) fn find_par2_files(dir: &Path) -> Result<Vec<PathBuf>> {
    find_par2_files_with_intact(dir, &HashSet::new())
}

#[test]
fn reuse_consumed_split_volumes_but_probe_disguised_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let mut known = Vec::new();
    for i in 0..609 {
        let path = dir.path().join(format!(
            "test.{}{:02}",
            (b'r' + (i / 100) as u8) as char,
            i % 100
        ));
        std::fs::write(&path, [1; 64]).unwrap();
        known.push(path);
    }
    let hidden = dir.path().join("other.r01");
    let mut hdr = [0; 64];
    hdr[..8].copy_from_slice(b"PAR2\0PKT");
    std::fs::write(&hidden, hdr).unwrap();
    let intact = known.iter().chain([&hidden]).cloned().collect();
    let reference = find_par2_files_with_intact(dir.path(), &intact).unwrap();
    assert_eq!(reference, [hidden]);
    let (found, skipped) = scan_par2_candidates(dir.path(), &intact, &known).unwrap();
    assert_eq!(found, reference);
    assert_eq!(skipped, 609);
}

#[test]
fn consumed_obfuscated_volume_preserves_explicit_and_unknown_par2_candidates() {
    let tmp = tempfile::tempdir().unwrap();
    let rar = tmp.path().join("d82ed7f01");
    let index = tmp.path().join("data.PAR2");
    let hidden = tmp.path().join("ab94c6f78");
    let mut hdr = [0u8; 64];
    hdr[..8].copy_from_slice(b"PAR2\0PKT");
    std::fs::write(&hidden, hdr).unwrap();
    std::fs::write(&index, hdr).unwrap();
    std::fs::write(&rar, b"Rar!\x1a\x07\x00").unwrap();
    let intact = HashSet::from([rar.clone(), index.clone(), hidden.clone()]);
    let (found, skipped) =
        scan_par2_candidates(tmp.path(), &intact, &[rar, index.clone()]).unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(found, [hidden, index]);
}
