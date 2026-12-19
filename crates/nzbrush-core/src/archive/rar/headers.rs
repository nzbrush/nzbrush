use super::codec::{rar5_dict_size, RAR4_DICT_SIZE};
use super::crypto::{
    aes_cbc_decrypt, is_cancelled, rar4_derive_aes128_key_iv_cached, rar5_derive_keys_cached,
    RarKeyCache,
};
use super::lz::decode_rar4_unicode_name;
use crate::error::{NzbError, Result};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

mod legacy;
mod time;
use time::MemberTime;
pub const RAR4_SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";
pub const RAR5_SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

pub(super) const RAR5_HEAD_MAIN: u64 = 1;
pub(super) const RAR5_HEAD_FILE: u64 = 2;
const RAR5_HEAD_CRYPT: u64 = 4;
pub(super) const RAR5_HEAD_ENDARC: u64 = 5;

pub(super) const RAR5_HFL_EXTRA: u64 = 0x0001;
pub(super) const RAR5_HFL_DATA: u64 = 0x0002;
pub(super) const RAR5_HFL_SPLITBEFORE: u64 = 0x0008;
pub(super) const RAR5_HFL_SPLITAFTER: u64 = 0x0010;

pub(super) const RAR5_MHFL_VOLUME: u64 = 0x0001;
pub(super) const RAR5_MHFL_VOLNUMBER: u64 = 0x0002;
pub(super) const RAR5_EARC_NEXT_VOLUME: u64 = 0x0001;

const RAR5_FHFL_DIRECTORY: u64 = 0x0001;
const RAR5_FHFL_UTIME: u64 = 0x0002;
pub(super) const RAR5_FHFL_CRC32: u64 = 0x0004;
const RAR5_FHFL_UNPUNKNOWN: u64 = 0x0008;

pub(super) const RAR5_FHEXTRA_CRYPT: u64 = 0x01;
const RAR5_FHEXTRA_HASH: u64 = 0x02;
const RAR5_HTYPE_BLAKE2: u64 = 0x00;
pub(super) const RAR5_FHCRYPT_PSWCHECK: u64 = 0x0001;
pub(super) const RAR5_FHCRYPT_CHKSUM: u64 = 0x0002;
const MAX_RAR5_HEADER_BYTES: usize = 16 * 1024 * 1024;
const FILE_HEADER_WINDOW_BYTES: usize = 4096;

pub(super) const RAR4_HEAD_MAIN: u8 = 0x73;
pub(super) const RAR4_HEAD_FILE: u8 = 0x74;
pub(super) const RAR4_HEAD_ENDARC: u8 = 0x7B;
pub(super) const RAR4_MHD_VOLUME: u16 = 0x0001;
pub(super) const RAR4_MHD_NEWNUMBERING: u16 = 0x0010;
const RAR4_MHD_PASSWORD: u16 = 0x0080;
pub(super) const RAR4_MHD_FIRSTVOLUME: u16 = 0x0100;
const RAR4_MHD_ENCRYPTVER: u16 = 0x0200;
pub(super) const RAR4_EARC_NEXT_VOLUME: u16 = 0x0001;
pub(super) const RAR4_EARC_DATACRC: u16 = 0x0002;
pub(super) const RAR4_EARC_REVSPACE: u16 = 0x0004;
pub(super) const RAR4_EARC_VOLNUMBER: u16 = 0x0008;
pub(super) const RAR4_HEAD_SUB: u8 = 0x7A;
pub(super) const RAR4_LHD_SPLIT_BEFORE: u16 = 0x0001;
pub(super) const RAR4_LHD_SPLIT_AFTER: u16 = 0x0002;
pub(super) const RAR4_LHD_PASSWORD: u16 = 0x0004;
const RAR4_LHD_SOLID: u16 = 0x0010;
const RAR4_LHD_DIRECTORY: u16 = 0x00E0;
pub(super) const RAR4_LHD_LARGE: u16 = 0x0100;
const RAR4_LHD_UNICODE: u16 = 0x0200;
pub(super) const RAR4_LHD_SALT: u16 = 0x0400;
pub(super) const RAR4_LHD_LONG_BLOCK: u16 = 0x8000;

#[derive(Debug, Clone)]
pub struct Rar5EncryptionInfo {
    pub lg2_count: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
    pub pw_check: Option<([u8; 8], [u8; 4])>,
    pub use_hash_key: bool,
}

/// Shared decompression, checksum, and encryption metadata for a RAR4 or RAR5 file member.
#[derive(Debug, Clone)]
pub struct RarMemberSpec {
    pub(in crate::archive) mtime: Option<MemberTime>,
    pub is_rar5: bool,
    pub unpacked_size: u64,
    pub unp_unknown: bool,
    pub file_crc32: u32,
    pub has_crc32: bool,
    pub blake2sp: Option<[u8; 32]>,
    /// Compression method: 0 = store (RAR5) / 0x30 = store (RAR4); >0 = compressed
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
    /// Dictionary size in bytes the archiver declared for this file (RAR4: 4 MiB format maximum).
    pub dict_size: u64,
    pub encrypted: bool,
    pub rar4_salt: Option<[u8; 8]>,
    pub rar5_crypt: Option<Rar5EncryptionInfo>,
}

impl RarMemberSpec {
    #[inline]
    pub fn is_stored(&self) -> bool {
        (self.is_rar5 && self.method == 0) || (!self.is_rar5 && self.method == 0x30)
    }

    /// Merge authoritative checksum, MAC flag, and final unpacked size from a multi-volume
    /// continuation chunk. Returns `true` when `unpacked_size` increased.
    pub(in crate::archive) fn merge_continuation(
        &mut self,
        cont: &Self,
        split_after: bool,
    ) -> bool {
        self.mtime = self.mtime.or(cont.mtime);
        if cont.has_crc32 || cont.blake2sp.is_some() || !split_after {
            self.file_crc32 = cont.file_crc32;
            self.has_crc32 = cont.has_crc32;
            self.blake2sp = cont.blake2sp;
            if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                (&mut self.rar5_crypt, &cont.rar5_crypt)
            {
                dst_ci.use_hash_key = src_ci.use_hash_key;
            }
        }
        if !cont.unp_unknown && cont.unpacked_size > self.unpacked_size {
            self.unpacked_size = cont.unpacked_size;
            self.unp_unknown = false;
            return true;
        }
        false
    }

    /// Returns true when an exact-filename `split_before` continuation chunk matches the format,
    /// compression method, encryption flag, and solid flag of an active in-flight split entry.
    #[inline]
    pub(in crate::archive) fn is_compatible_exact_split_continuation(&self, cont: &Self) -> bool {
        self.is_rar5 == cont.is_rar5
            && self.method == cont.method
            && self.encrypted == cont.encrypted
            && self.is_solid == cont.is_solid
    }

    /// Returns true when a `split_before` continuation chunk whose header filename differs from the
    /// active in-flight split entry is structurally compatible with this member (matching UnRAR).
    pub(in crate::archive) fn is_compatible_renamed_split_continuation(&self, cont: &Self) -> bool {
        if !self.is_compatible_exact_split_continuation(cont) {
            return false;
        }
        if !self.unp_unknown
            && !cont.unp_unknown
            && self.unpacked_size > 0
            && cont.unpacked_size > 0
            && self.unpacked_size != cont.unpacked_size
        {
            return false;
        }
        if self.rar4_salt != cont.rar4_salt {
            return false;
        }
        if let (Some(ref a), Some(ref b)) = (&self.rar5_crypt, &cont.rar5_crypt) {
            if a.salt != b.salt || a.iv != b.iv || a.lg2_count != b.lg2_count {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct UnifiedRarChunk {
    pub filename: String,
    pub split_before: bool,
    pub split_after: bool,
    pub spec: RarMemberSpec,
    pub data: Vec<u8>,
}

impl Deref for UnifiedRarChunk {
    type Target = RarMemberSpec;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.spec
    }
}

impl DerefMut for UnifiedRarChunk {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.spec
    }
}

#[derive(Debug, Clone)]
pub struct UnifiedRarVolume {
    pub is_rar5: bool,
    pub is_multivolume: bool,
    pub is_first_volume: bool,
    pub has_next_volume: bool,
    pub volume_number: Option<u64>,
    pub header_encrypted: bool,
    pub header_decrypted_ok: bool,
    pub chunks: Vec<UnifiedRarChunk>,
}

/// Disk location of one packed chunk belonging to a RAR entry.
#[derive(Debug, Clone)]
pub struct RarChunkDiskSlice {
    pub volume_path: PathBuf,
    pub data_offset: u64,
    pub pack_size: u64,
}

/// Header-only metadata for one chunk inside a RAR4 or RAR5 volume (zero payload bytes buffered).
#[derive(Debug, Clone)]
pub struct RarChunkHeaderRef {
    pub volume_path: PathBuf,
    pub data_offset: u64,
    pub pack_size: u64,
    pub filename: String,
    pub split_before: bool,
    pub split_after: bool,
    pub spec: RarMemberSpec,
}

impl RarChunkHeaderRef {
    #[inline]
    pub fn disk_slice(&self) -> RarChunkDiskSlice {
        RarChunkDiskSlice {
            volume_path: self.volume_path.clone(),
            data_offset: self.data_offset,
            pack_size: self.pack_size,
        }
    }
}

impl Deref for RarChunkHeaderRef {
    type Target = RarMemberSpec;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.spec
    }
}

impl DerefMut for RarChunkHeaderRef {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.spec
    }
}

/// Header-only summary of a RAR4 or RAR5 volume scanned from disk via `File` + `Seek`.
#[derive(Debug, Clone)]
pub struct RarVolumeHeaderInfo {
    pub is_rar5: bool,
    pub is_multivolume: bool,
    pub is_first_volume: bool,
    pub has_next_volume: bool,
    pub volume_number: Option<u64>,
    pub header_encrypted: bool,
    pub header_decrypted_ok: bool,
    pub confirmed_rar350_mode: Option<bool>,
    pub chunks: Vec<RarChunkHeaderRef>,
}

fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *pos >= data.len() {
            return Err(NzbError::Archive("Truncated RAR5 vint".into()));
        }
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(NzbError::Archive("RAR5 vint overflow".into()))
}

pub(super) fn write_vint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

pub(crate) fn is_plausible_rar4_file_chunk_fields(unp_ver: u8, method: u8, filename: &str) -> bool {
    (15..=50).contains(&unp_ver)
        && (0x30..=0x35).contains(&method)
        && !filename.is_empty()
        && !filename.contains('\0')
}

fn is_plausible_decrypted_rar4_header(
    candidate: &[u8],
    data_start_abs: u64,
    file_len: u64,
    saw_prior_block: bool,
) -> bool {
    if candidate.len() < 7 {
        return false;
    }
    let head_type = candidate[2];
    let head_flags = u16::from_le_bytes([candidate[3], candidate[4]]);
    let head_size = u16::from_le_bytes([candidate[5], candidate[6]]) as usize;
    if head_size != candidate.len() || !(0x74..=0x7B).contains(&head_type) {
        return false;
    }
    if head_type == RAR4_HEAD_FILE {
        if head_size < 32 {
            return false;
        }
        let pack_low = u32::from_le_bytes(candidate[7..11].try_into().unwrap()) as u64;
        let unp_ver = candidate[24];
        let method = candidate[25];
        let name_size = u16::from_le_bytes([candidate[26], candidate[27]]) as usize;
        if name_size == 0 {
            return false;
        }
        let (pack_size, name_start) = if (head_flags & RAR4_LHD_LARGE) != 0 {
            if head_size < 40 {
                return false;
            }
            let pack_hi = u32::from_le_bytes(candidate[32..36].try_into().unwrap()) as u64;
            ((pack_hi << 32) | pack_low, 40usize)
        } else {
            (pack_low, 32usize)
        };
        let salt_extra = if (head_flags & RAR4_LHD_SALT) != 0 {
            8usize
        } else {
            0usize
        };
        let Some(name_end) = name_start.checked_add(name_size) else {
            return false;
        };
        if name_end
            .checked_add(salt_extra)
            .is_none_or(|end| end > head_size)
        {
            return false;
        }
        let raw_name = &candidate[name_start..name_end];
        let is_unicode = (head_flags & RAR4_LHD_UNICODE) != 0;
        if !is_unicode && raw_name.contains(&0) {
            return false;
        }
        if is_unicode && raw_name[0] == 0 {
            return false;
        }
        let filename = decode_rar4_unicode_name(raw_name, is_unicode);
        if !is_plausible_rar4_file_chunk_fields(unp_ver, method, &filename) {
            return false;
        }
        return data_start_abs
            .checked_add(pack_size)
            .is_some_and(|end| end <= file_len);
    }
    if head_type == RAR4_HEAD_ENDARC {
        if (head_flags & RAR4_LHD_LONG_BLOCK) != 0 || head_size > 64 {
            return false;
        }
        if !saw_prior_block && data_start_abs.saturating_add(32) < file_len {
            return false;
        }
        return true;
    }
    if (head_flags & RAR4_LHD_LONG_BLOCK) != 0 {
        if head_size < 11 {
            return false;
        }
        let lo = u32::from_le_bytes(candidate[7..11].try_into().unwrap()) as u64;
        let add_size = if head_type == RAR4_HEAD_SUB
            && (head_flags & RAR4_LHD_LARGE) != 0
            && head_size >= 36
        {
            let hi = u32::from_le_bytes(candidate[32..36].try_into().unwrap()) as u64;
            (hi << 32) | lo
        } else {
            lo
        };
        return data_start_abs
            .checked_add(add_size)
            .is_some_and(|end| end <= file_len);
    }
    true
}

/// Monomorphized RAR4/RAR5 header source: zero-copy/zero-syscall on in-memory `&[u8]` slices,
/// and 4 KiB block-windowed + `File::seek` payload-skipping on `&mut File` handles.
trait RarHeaderSource {
    type ChunkOut;

    fn total_len(&self) -> u64;

    fn read_slice_at(&mut self, offset: u64, len: usize, err_msg: &'static str) -> Result<&[u8]>;

    fn build_chunk(
        &mut self,
        filename: String,
        split_before: bool,
        split_after: bool,
        spec: RarMemberSpec,
        data_offset: u64,
        pack_size: u64,
    ) -> Self::ChunkOut;
}

struct SliceHeaderSource<'a> {
    data: &'a [u8],
}

impl<'a> RarHeaderSource for SliceHeaderSource<'a> {
    type ChunkOut = UnifiedRarChunk;

    #[inline]
    fn total_len(&self) -> u64 {
        self.data.len() as u64
    }

    #[inline]
    fn read_slice_at(&mut self, offset: u64, len: usize, err_msg: &'static str) -> Result<&[u8]> {
        let start = usize::try_from(offset).map_err(|_| NzbError::Archive(err_msg.into()))?;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| NzbError::Archive(err_msg.into()))?;
        Ok(&self.data[start..end])
    }

    #[inline]
    fn build_chunk(
        &mut self,
        filename: String,
        split_before: bool,
        split_after: bool,
        spec: RarMemberSpec,
        data_offset: u64,
        pack_size: u64,
    ) -> Self::ChunkOut {
        let start = data_offset as usize;
        let end = (data_offset + pack_size) as usize;
        UnifiedRarChunk {
            filename,
            split_before,
            split_after,
            spec,
            data: self.data[start..end].to_vec(),
        }
    }
}

struct FileHeaderSource<'a> {
    file: &'a mut File,
    file_len: u64,
    path: &'a Path,
    buf: Vec<u8>,
    buf_offset: u64,
    buf_valid: usize,
    file_pos: u64,
}

impl<'a> FileHeaderSource<'a> {
    fn new(file: &'a mut File, file_len: u64, path: &'a Path) -> Self {
        let cap = (file_len.min(FILE_HEADER_WINDOW_BYTES as u64) as usize).max(16);
        Self {
            file,
            file_len,
            path,
            buf: vec![0u8; cap],
            buf_offset: 0,
            buf_valid: 0,
            file_pos: 0,
        }
    }
}

impl RarHeaderSource for FileHeaderSource<'_> {
    type ChunkOut = RarChunkHeaderRef;

    #[inline]
    fn total_len(&self) -> u64 {
        self.file_len
    }

    fn read_slice_at(&mut self, offset: u64, len: usize, err_msg: &'static str) -> Result<&[u8]> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.file_len)
        {
            return Err(NzbError::Archive(err_msg.into()));
        }
        if offset >= self.buf_offset {
            let rel = offset - self.buf_offset;
            if rel
                .checked_add(len as u64)
                .is_some_and(|rel_end| rel_end <= self.buf_valid as u64)
            {
                let start = rel as usize;
                return Ok(&self.buf[start..start + len]);
            }
        }

        let buf_end = self.buf_offset + self.buf_valid as u64;
        let max_avail = (self.file_len - offset).min(MAX_RAR5_HEADER_BYTES as u64 + 64) as usize;
        let target_window = len.max(FILE_HEADER_WINDOW_BYTES).min(max_avail);
        if self.buf.len() < target_window {
            self.buf.resize(target_window, 0);
        }

        if offset >= self.buf_offset && offset <= buf_end && self.file_pos == buf_end {
            let rel = (offset - self.buf_offset) as usize;
            let keep = self.buf_valid - rel;
            if keep > 0 && rel > 0 {
                self.buf.copy_within(rel..self.buf_valid, 0);
            }
            self.buf_offset = offset;
            self.buf_valid = keep;
        } else {
            self.file.seek(SeekFrom::Start(offset))?;
            self.file_pos = offset;
            self.buf_offset = offset;
            self.buf_valid = 0;
        }

        while self.buf_valid < target_window {
            let n = match self.file.read(&mut self.buf[self.buf_valid..target_window]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                break;
            }
            self.buf_valid += n;
            self.file_pos += n as u64;
        }

        if self.buf_valid < len {
            return Err(NzbError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                err_msg,
            )));
        }
        Ok(&self.buf[..len])
    }

    #[inline]
    fn build_chunk(
        &mut self,
        filename: String,
        split_before: bool,
        split_after: bool,
        spec: RarMemberSpec,
        data_offset: u64,
        pack_size: u64,
    ) -> Self::ChunkOut {
        RarChunkHeaderRef {
            volume_path: self.path.to_path_buf(),
            data_offset,
            pack_size,
            filename,
            split_before,
            split_after,
            spec,
        }
    }
}

struct ParsedRarHeaders<C> {
    is_rar5: bool,
    is_multivolume: bool,
    is_first_volume: bool,
    has_next_volume: bool,
    volume_number: Option<u64>,
    header_encrypted: bool,
    header_decrypted_ok: bool,
    confirmed_rar350_mode: Option<bool>,
    chunks: Vec<C>,
}

impl ParsedRarHeaders<UnifiedRarChunk> {
    fn into_unified_volume(self) -> UnifiedRarVolume {
        UnifiedRarVolume {
            is_rar5: self.is_rar5,
            is_multivolume: self.is_multivolume,
            is_first_volume: self.is_first_volume,
            has_next_volume: self.has_next_volume,
            volume_number: self.volume_number,
            header_encrypted: self.header_encrypted,
            header_decrypted_ok: self.header_decrypted_ok,
            chunks: self.chunks,
        }
    }
}

impl ParsedRarHeaders<RarChunkHeaderRef> {
    fn into_header_info(self) -> RarVolumeHeaderInfo {
        RarVolumeHeaderInfo {
            is_rar5: self.is_rar5,
            is_multivolume: self.is_multivolume,
            is_first_volume: self.is_first_volume,
            has_next_volume: self.has_next_volume,
            volume_number: self.volume_number,
            header_encrypted: self.header_encrypted,
            header_decrypted_ok: self.header_decrypted_ok,
            confirmed_rar350_mode: self.confirmed_rar350_mode,
            chunks: self.chunks,
        }
    }
}

fn parse_rar5_from_source<S: RarHeaderSource>(
    src: &mut S,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
    mut key_cache: Option<&mut RarKeyCache>,
) -> Result<ParsedRarHeaders<S::ChunkOut>> {
    let total_len = src.total_len();
    let mut pos = 8u64;
    let mut is_multivolume = false;
    let mut is_first_volume = true;
    let mut has_next_volume = false;
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut hdr_aes_key: Option<[u8; 32]> = None;
    let mut chunks = Vec::new();

    let locked_result = |is_multivolume: bool,
                         is_first_volume: bool,
                         volume_number: Option<u64>|
     -> ParsedRarHeaders<S::ChunkOut> {
        ParsedRarHeaders {
            is_rar5: true,
            is_multivolume,
            is_first_volume,
            has_next_volume: false,
            volume_number,
            header_encrypted: true,
            header_decrypted_ok: false,
            confirmed_rar350_mode: None,
            chunks: Vec::new(),
        }
    };

    while pos.checked_add(4).is_some_and(|end| end <= total_len) {
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        let decrypted_hdr_buf: Vec<u8>;

        let next_data_start: u64;
        let hdr_slice: &[u8] = if let Some(ref key) = hdr_aes_key {
            // Encrypted RAR5 block: 16-byte IV followed by AES-256-CBC encrypted header (multiple of 16B)
            if pos.checked_add(32).is_none_or(|e| e > total_len) {
                break;
            }
            let iv_and_first: [u8; 32] = src
                .read_slice_at(pos, 32, "Truncated RAR5 header")?
                .try_into()
                .unwrap();
            let iv: [u8; 16] = iv_and_first[0..16].try_into().unwrap();
            let first_pt = aes_cbc_decrypt(key, &iv, &iv_and_first[16..32]);
            let mut probe = 4usize;
            let head_size = match read_vint(&first_pt, &mut probe) {
                Ok(v) if v <= MAX_RAR5_HEADER_BYTES as u64 => v as usize,
                _ => {
                    return Ok(locked_result(
                        is_multivolume,
                        is_first_volume,
                        volume_number,
                    ))
                }
            };
            let raw_hdr_len = probe + head_size;
            let enc_hdr_len = raw_hdr_len.div_ceil(16) * 16;
            let Some(enc_end) = pos
                .checked_add(16)
                .and_then(|p| p.checked_add(enc_hdr_len as u64))
                .filter(|&e| e <= total_len)
            else {
                return Ok(locked_result(
                    is_multivolume,
                    is_first_volume,
                    volume_number,
                ));
            };
            let mut pt = if enc_hdr_len == 16 {
                first_pt
            } else {
                let enc_slice =
                    src.read_slice_at(pos + 16, enc_hdr_len, "Truncated RAR5 header")?;
                aes_cbc_decrypt(key, &iv, enc_slice)
            };
            pt.truncate(raw_hdr_len);
            decrypted_hdr_buf = pt;
            next_data_start = enc_end;
            &decrypted_hdr_buf
        } else {
            let probe_len = (total_len - pos).min(16) as usize;
            let (cur_after_vint, head_size) = {
                let probe = src.read_slice_at(pos, probe_len, "Truncated RAR5 header")?;
                let mut cur = 4usize;
                let head_size_u64 = read_vint(probe, &mut cur)?;
                if head_size_u64 > MAX_RAR5_HEADER_BYTES as u64 {
                    return Err(NzbError::Archive("RAR5 header size exceeds limit".into()));
                }
                let hs = usize::try_from(head_size_u64)
                    .map_err(|_| NzbError::Archive("RAR5 header size overflow".into()))?;
                (cur, hs)
            };
            let raw_hdr_len = cur_after_vint
                .checked_add(head_size)
                .ok_or_else(|| NzbError::Archive("RAR5 header size overflow".into()))?;
            next_data_start = pos
                .checked_add(raw_hdr_len as u64)
                .filter(|&e| e <= total_len)
                .ok_or_else(|| NzbError::Archive("Truncated RAR5 header".into()))?;
            src.read_slice_at(pos, raw_hdr_len, "Truncated RAR5 header")?
        };

        let head_crc = u32::from_le_bytes(hdr_slice[0..4].try_into().unwrap());
        let mut cur = 4usize;
        let head_size = usize::try_from(read_vint(hdr_slice, &mut cur)?)
            .map_err(|_| NzbError::Archive("RAR5 header size overflow".into()))?;
        let head_end = cur
            .checked_add(head_size)
            .filter(|&e| e <= hdr_slice.len())
            .ok_or_else(|| NzbError::Archive("Truncated RAR5 header".into()))?;
        let actual_crc = crc32fast::hash(&hdr_slice[4..head_end]);
        let hdr_slice = &hdr_slice[..head_end];
        if actual_crc != head_crc {
            if hdr_aes_key.is_some() {
                return Ok(locked_result(
                    is_multivolume,
                    is_first_volume,
                    volume_number,
                ));
            }
            return Err(NzbError::Archive(format!(
                "RAR5 header CRC32 mismatch at offset {pos}: expected {head_crc:08x}, got {actual_crc:08x}"
            )));
        }

        let head_type = read_vint(hdr_slice, &mut cur)?;
        let head_flags = read_vint(hdr_slice, &mut cur)?;
        let extra_size = if (head_flags & RAR5_HFL_EXTRA) != 0 {
            usize::try_from(read_vint(hdr_slice, &mut cur)?)
                .map_err(|_| NzbError::Archive("RAR5 extra size overflow".into()))?
        } else {
            0
        };
        let data_size = if (head_flags & RAR5_HFL_DATA) != 0 {
            read_vint(hdr_slice, &mut cur)?
        } else {
            0
        };
        if extra_size > head_end.saturating_sub(cur) {
            return Err(NzbError::Archive("RAR5 extra area exceeds header".into()));
        }

        let data_end = next_data_start
            .checked_add(data_size)
            .ok_or_else(|| NzbError::Archive("RAR5 data size overflow".into()))?;
        if data_end > total_len {
            return Err(NzbError::Archive("Truncated RAR5 data area".into()));
        }

        let mut pending_file_chunk: Option<(String, bool, bool, RarMemberSpec)> = None;
        match head_type {
            RAR5_HEAD_CRYPT => {
                header_encrypted = true;
                let _enc_ver = read_vint(hdr_slice, &mut cur)?;
                let enc_flags = read_vint(hdr_slice, &mut cur)?;
                if head_end.saturating_sub(cur) < 17 {
                    break;
                }
                let lg2_count = hdr_slice[cur];
                cur += 1;
                let salt: [u8; 16] = hdr_slice[cur..cur + 16].try_into().unwrap();
                cur += 16;
                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                    && head_end.saturating_sub(cur) >= 12
                {
                    let chk: [u8; 8] = hdr_slice[cur..cur + 8].try_into().unwrap();
                    let csum: [u8; 4] = hdr_slice[cur + 8..cur + 12].try_into().unwrap();
                    Some((chk, csum))
                } else {
                    None
                };
                if let Some(pw) = password {
                    let (aes_key, _, derived_chk, derived_csum) = rar5_derive_keys_cached(
                        pw,
                        &salt,
                        lg2_count,
                        cancel,
                        key_cache.as_deref_mut(),
                    )?;
                    if let Some((exp_chk, exp_csum)) = pw_check {
                        if derived_chk != exp_chk || derived_csum != exp_csum {
                            return Ok(locked_result(
                                is_multivolume,
                                is_first_volume,
                                volume_number,
                            ));
                        }
                    }
                    hdr_aes_key = Some(aes_key);
                    header_decrypted_ok = true;
                } else {
                    break;
                }
            }
            RAR5_HEAD_MAIN => {
                let arch_flags = read_vint(hdr_slice, &mut cur)?;
                is_multivolume = (arch_flags & RAR5_MHFL_VOLUME) != 0;
                if (arch_flags & RAR5_MHFL_VOLNUMBER) != 0 {
                    let vn = read_vint(hdr_slice, &mut cur)?;
                    volume_number = Some(vn);
                    is_first_volume = vn == 0;
                } else {
                    volume_number = Some(0);
                    is_first_volume = true;
                }
            }
            RAR5_HEAD_FILE => {
                let file_flags = read_vint(hdr_slice, &mut cur)?;
                let unpacked_size = read_vint(hdr_slice, &mut cur)?;
                let unp_unknown = (file_flags & RAR5_FHFL_UNPUNKNOWN) != 0;
                let _attrs = read_vint(hdr_slice, &mut cur)?;
                let mut mtime = None;
                if (file_flags & RAR5_FHFL_UTIME) != 0 {
                    if head_end.saturating_sub(cur) < 4 {
                        return Err(NzbError::Archive("Truncated RAR5 file mtime".into()));
                    }
                    mtime = Some(MemberTime::Unix(
                        u32::from_le_bytes(hdr_slice[cur..cur + 4].try_into().unwrap()),
                        0,
                    ));
                    cur += 4;
                }
                let has_crc32 = (file_flags & RAR5_FHFL_CRC32) != 0;
                let file_crc32 = if has_crc32 {
                    if head_end.saturating_sub(cur) < 4 {
                        return Err(NzbError::Archive("Truncated RAR5 file CRC32".into()));
                    }
                    let c = u32::from_le_bytes(hdr_slice[cur..cur + 4].try_into().unwrap());
                    cur += 4;
                    c
                } else {
                    0
                };
                let comp_info = read_vint(hdr_slice, &mut cur)?;
                let unp_ver = (comp_info & 0x3F) as u8;
                let is_solid = (comp_info & 0x0040) != 0;
                let method = ((comp_info >> 7) & 0x07) as u8;
                let dict_size = rar5_dict_size(comp_info);
                // RAR 7 can describe a fractional dictionary while retaining the
                // RAR 5 bitstream (bit 20). Only the bitstream selects DC=80.
                let use_large_dc = match unp_ver {
                    0 => false,
                    1 => comp_info & 0x10_0000 == 0,
                    _ => {
                        return Err(NzbError::Archive(format!(
                            "Unsupported RAR5 compression version {unp_ver}"
                        )));
                    }
                };
                let _host_os = read_vint(hdr_slice, &mut cur)?;
                let name_len = usize::try_from(read_vint(hdr_slice, &mut cur)?)
                    .map_err(|_| NzbError::Archive("RAR5 filename exceeds header".into()))?;
                let name_end = cur
                    .checked_add(name_len)
                    .filter(|&e| e <= head_end)
                    .ok_or_else(|| NzbError::Archive("RAR5 filename exceeds header".into()))?;
                let filename =
                    String::from_utf8_lossy(&hdr_slice[cur..name_end]).replace('\\', "/");
                cur = name_end;

                // Parse Extra Area for Encryption Record (0x01) and Hash Record (0x02)
                let mut crypt_info = None;
                let mut blake2sp: Option<[u8; 32]> = None;
                if extra_size > 0 {
                    let extra_start = head_end
                        .checked_sub(extra_size)
                        .filter(|&s| s >= cur)
                        .ok_or_else(|| {
                            NzbError::Archive("RAR5 extra area exceeds header".into())
                        })?;
                    let mut ex = extra_start;
                    while ex < head_end {
                        let rec_size =
                            usize::try_from(read_vint(hdr_slice, &mut ex)?).map_err(|_| {
                                NzbError::Archive("RAR5 extra record size overflow".into())
                            })?;
                        if rec_size == 0 {
                            return Err(NzbError::Archive("Empty RAR5 extra record".into()));
                        }
                        let rec_end = ex
                            .checked_add(rec_size)
                            .filter(|&e| e <= head_end)
                            .ok_or_else(|| {
                                NzbError::Archive("RAR5 extra record exceeds header".into())
                            })?;
                        let rec_slice = &hdr_slice[..rec_end];
                        let rec_type = read_vint(rec_slice, &mut ex)?;
                        if rec_type == RAR5_FHEXTRA_CRYPT {
                            let _enc_ver = read_vint(rec_slice, &mut ex)?;
                            let enc_flags = read_vint(rec_slice, &mut ex)?;
                            if rec_end.saturating_sub(ex) >= 33 {
                                let lg2_count = rec_slice[ex];
                                ex += 1;
                                let salt: [u8; 16] = rec_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let iv: [u8; 16] = rec_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                                    && rec_end.saturating_sub(ex) >= 12
                                {
                                    let chk: [u8; 8] = rec_slice[ex..ex + 8].try_into().unwrap();
                                    let csum: [u8; 4] =
                                        rec_slice[ex + 8..ex + 12].try_into().unwrap();
                                    Some((chk, csum))
                                } else {
                                    None
                                };
                                crypt_info = Some(Rar5EncryptionInfo {
                                    lg2_count,
                                    salt,
                                    iv,
                                    pw_check,
                                    use_hash_key: (enc_flags & RAR5_FHCRYPT_CHKSUM) != 0,
                                });
                            }
                        } else if rec_type == 3 {
                            mtime = MemberTime::extra(&rec_slice[ex..]).or(mtime);
                        } else if rec_type == RAR5_FHEXTRA_HASH {
                            let hash_type = read_vint(rec_slice, &mut ex)?;
                            if hash_type == RAR5_HTYPE_BLAKE2 && rec_end.saturating_sub(ex) >= 32 {
                                let digest: [u8; 32] = rec_slice[ex..ex + 32].try_into().unwrap();
                                blake2sp = Some(digest);
                            } else {
                                return Err(NzbError::Archive(format!(
                                    "Unsupported or truncated RAR5 file hash record (type={hash_type})"
                                )));
                            }
                        }
                        ex = rec_end;
                    }
                }

                if (file_flags & RAR5_FHFL_DIRECTORY) == 0 {
                    let spec = RarMemberSpec {
                        mtime,
                        is_rar5: true,
                        unpacked_size,
                        unp_unknown,
                        file_crc32,
                        has_crc32,
                        blake2sp,
                        method,
                        unp_ver,
                        is_solid,
                        use_large_dc,
                        dict_size,
                        encrypted: crypt_info.is_some(),
                        rar4_salt: None,
                        rar5_crypt: crypt_info,
                    };
                    pending_file_chunk = Some((
                        filename,
                        (head_flags & RAR5_HFL_SPLITBEFORE) != 0,
                        (head_flags & RAR5_HFL_SPLITAFTER) != 0,
                        spec,
                    ));
                }
            }
            RAR5_HEAD_ENDARC => {
                if cur < head_end {
                    if let Ok(endarc_flags) = read_vint(hdr_slice, &mut cur) {
                        has_next_volume = (endarc_flags & RAR5_EARC_NEXT_VOLUME) != 0;
                    }
                }
                break;
            }
            _ => {}
        }

        if let Some((filename, split_before, split_after, spec)) = pending_file_chunk {
            chunks.push(src.build_chunk(
                filename,
                split_before,
                split_after,
                spec,
                next_data_start,
                data_size,
            ));
        }

        pos = data_end;
    }

    Ok(ParsedRarHeaders {
        is_rar5: true,
        is_multivolume,
        is_first_volume,
        has_next_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        confirmed_rar350_mode: None,
        chunks,
    })
}

fn parse_rar4_from_source<S: RarHeaderSource>(
    src: &mut S,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: Option<&mut RarKeyCache>,
) -> Result<ParsedRarHeaders<S::ChunkOut>> {
    let mut local_cache = RarKeyCache::default();
    let cache_ref: &mut RarKeyCache = match key_cache {
        Some(c) => c,
        None => &mut local_cache,
    };
    let total_len = src.total_len();
    let mut pos = 7u64;
    let mut is_multivolume = false;
    let mut is_first_volume = false;
    let mut has_next_volume = false;
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut saw_decrypted_file_or_endarc = false;
    let mut saw_any_decrypted_block = false;
    let mut decrypt_headers = false;
    let mut legacy_solid = false;
    let mut main_encrypt_ver: u8 = 29;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut chunks = Vec::new();

    let locked_result =
        |is_multivolume: bool, is_first_volume: bool| -> ParsedRarHeaders<S::ChunkOut> {
            ParsedRarHeaders {
                is_rar5: false,
                is_multivolume,
                is_first_volume,
                has_next_volume: false,
                volume_number: None,
                header_encrypted: true,
                header_decrypted_ok: false,
                confirmed_rar350_mode: None,
                chunks: Vec::new(),
            }
        };

    while pos.checked_add(7).is_some_and(|end| end <= total_len) {
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        let decrypted_hdr_buf: Vec<u8>;

        let data_start_abs: u64;
        let hdr_buf: &[u8] = if decrypt_headers {
            let Some(pw) = password else {
                break;
            };
            // RAR4 encrypted block: 8-byte salt followed by AES-128-CBC encrypted header (multiple of 16B)
            if pos.checked_add(24).is_none_or(|e| e > total_len) {
                break;
            }
            let salt_and_first: [u8; 24] = src
                .read_slice_at(pos, 24, "Truncated RAR4 header")?
                .try_into()
                .unwrap();
            let salt: [u8; 8] = salt_and_first[0..8].try_into().unwrap();
            let first_ct = &salt_and_first[8..24];

            let pw_long = pw.encode_utf16().count() >= 28;
            let primary_mode = confirmed_rar350_mode.unwrap_or(main_encrypt_ver < 36);
            let modes_to_try: &[bool] = if pw_long && confirmed_rar350_mode.is_none() {
                if primary_mode {
                    &[true, false]
                } else {
                    &[false, true]
                }
            } else if primary_mode {
                &[true]
            } else {
                &[false]
            };

            let mut decrypted_hdr: Option<(Vec<u8>, u64, bool)> = None;
            for &mode in modes_to_try {
                let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                    pw,
                    Some(&salt),
                    mode,
                    cancel,
                    Some(&mut *cache_ref),
                )?;
                let first16 = aes_cbc_decrypt(&aes_key, &iv, first_ct);
                let head_size = u16::from_le_bytes([first16[5], first16[6]]) as usize;
                if head_size < 7 {
                    continue;
                }
                let enc_len = head_size.div_ceil(16) * 16;
                let Some(next_off) = pos
                    .checked_add(8)
                    .and_then(|p| p.checked_add(enc_len as u64))
                    .filter(|&e| e <= total_len)
                else {
                    continue;
                };
                let mut full_pt = if enc_len == 16 {
                    first16
                } else {
                    let enc_slice = src.read_slice_at(pos + 8, enc_len, "Truncated RAR4 header")?;
                    aes_cbc_decrypt(&aes_key, &iv, enc_slice)
                };
                full_pt.truncate(head_size);
                let head_crc = u16::from_le_bytes([full_pt[0], full_pt[1]]);
                let calc_crc = (crc32fast::hash(&full_pt[2..head_size]) & 0xFFFF) as u16;
                if calc_crc == head_crc
                    && is_plausible_decrypted_rar4_header(
                        &full_pt,
                        next_off,
                        total_len,
                        saw_any_decrypted_block,
                    )
                {
                    decrypted_hdr = Some((full_pt, next_off, mode));
                    break;
                }
            }

            match decrypted_hdr {
                Some((buf, next_off, used_mode)) => {
                    saw_any_decrypted_block = true;
                    confirmed_rar350_mode = Some(used_mode);
                    decrypted_hdr_buf = buf;
                    data_start_abs = next_off;
                    &decrypted_hdr_buf
                }
                None => {
                    if saw_decrypted_file_or_endarc || !chunks.is_empty() {
                        // Trailing padding / unencrypted ENDARC after already-decrypted headers
                        break;
                    }
                    return Ok(locked_result(is_multivolume, is_first_volume));
                }
            }
        } else {
            let head_size = {
                let base = src.read_slice_at(pos, 7, "Truncated RAR4 header")?;
                u16::from_le_bytes([base[5], base[6]]) as usize
            };
            data_start_abs = (head_size >= 7)
                .then(|| pos.checked_add(head_size as u64))
                .flatten()
                .filter(|&e| e <= total_len)
                .ok_or_else(|| NzbError::Archive("Truncated RAR4 header".into()))?;
            src.read_slice_at(pos, head_size, "Truncated RAR4 header")?
        };

        let head_crc = u16::from_le_bytes([hdr_buf[0], hdr_buf[1]]);
        let head_type = hdr_buf[2];
        let head_flags = u16::from_le_bytes([hdr_buf[3], hdr_buf[4]]);
        let head_size = u16::from_le_bytes([hdr_buf[5], hdr_buf[6]]) as usize;

        let calc_crc = (crc32fast::hash(&hdr_buf[2..head_size]) & 0xFFFF) as u16;
        if calc_crc != head_crc && !legacy_comment_crc_matches(&hdr_buf[..head_size], head_crc) {
            if decrypt_headers {
                if saw_decrypted_file_or_endarc || !chunks.is_empty() {
                    break;
                }
                return Ok(locked_result(is_multivolume, is_first_volume));
            }
            return Err(NzbError::Archive(format!(
                "RAR4 header CRC mismatch at offset {pos}"
            )));
        }

        let mut add_size: u64 = if (head_flags & RAR4_LHD_LONG_BLOCK) != 0
            || head_type == RAR4_HEAD_FILE
        {
            if head_size < 11 {
                return Err(NzbError::Archive("Truncated RAR4 ADD_SIZE".into()));
            }
            let lo = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
            if head_type == RAR4_HEAD_SUB && (head_flags & RAR4_LHD_LARGE) != 0 && head_size >= 36 {
                let hi = u32::from_le_bytes(hdr_buf[32..36].try_into().unwrap()) as u64;
                (hi << 32) | lo
            } else {
                lo
            }
        } else {
            0
        };

        let mut pending_file_chunk: Option<(String, bool, bool, RarMemberSpec, u64)> = None;
        if head_type == RAR4_HEAD_MAIN {
            legacy_solid = head_flags & 8 != 0;
            is_multivolume = (head_flags & RAR4_MHD_VOLUME) != 0;
            is_first_volume = (head_flags & RAR4_MHD_FIRSTVOLUME) != 0;
            header_encrypted = (head_flags & RAR4_MHD_PASSWORD) != 0;
            if (head_flags & RAR4_MHD_ENCRYPTVER) != 0 && head_size >= 14 {
                main_encrypt_ver = hdr_buf[13];
            }
            if header_encrypted {
                if password.is_none() {
                    break;
                }
                decrypt_headers = true;
            }
        } else if head_type == RAR4_HEAD_FILE {
            if head_size < 32 {
                return Err(NzbError::Archive("Invalid RAR4 file header size".into()));
            }
            let pack_low = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
            let unp_low = u32::from_le_bytes(hdr_buf[11..15].try_into().unwrap()) as u64;
            let file_crc = u32::from_le_bytes(hdr_buf[16..20].try_into().unwrap());
            let unp_ver = hdr_buf[24];
            let method = hdr_buf[25];
            let name_size = u16::from_le_bytes([hdr_buf[26], hdr_buf[27]]) as usize;

            let (pack_size, unp_size, name_start) = if (head_flags & RAR4_LHD_LARGE) != 0 {
                if head_size < 40 {
                    return Err(NzbError::Archive("Truncated RAR4 LHD_LARGE header".into()));
                }
                let pack_hi = u32::from_le_bytes(hdr_buf[32..36].try_into().unwrap()) as u64;
                let unp_hi = u32::from_le_bytes(hdr_buf[36..40].try_into().unwrap()) as u64;
                let full_pack = (pack_hi << 32) | pack_low;
                add_size = full_pack;
                (full_pack, (unp_hi << 32) | unp_low, 40usize)
            } else {
                (pack_low, unp_low, 32usize)
            };

            let name_end = name_start
                .checked_add(name_size)
                .filter(|&e| e <= head_size)
                .ok_or_else(|| NzbError::Archive("RAR4 filename exceeds header".into()))?;
            let filename = decode_rar4_unicode_name(
                &hdr_buf[name_start..name_end],
                (head_flags & RAR4_LHD_UNICODE) != 0,
            );
            let salt_off = name_end;
            let rar4_salt = if (head_flags & RAR4_LHD_SALT) != 0
                && salt_off.checked_add(8).is_some_and(|e| e <= head_size)
            {
                Some(hdr_buf[salt_off..salt_off + 8].try_into().unwrap())
            } else {
                None
            };

            let data_end = data_start_abs
                .checked_add(pack_size)
                .ok_or_else(|| NzbError::Archive("RAR4 payload size overflow".into()))?;
            if data_end > total_len {
                return Err(NzbError::Archive("Truncated RAR4 file payload".into()));
            }

            let is_dir = (head_flags & RAR4_LHD_DIRECTORY) == RAR4_LHD_DIRECTORY;
            if decrypt_headers {
                saw_decrypted_file_or_endarc = true;
                header_decrypted_ok = true;
            }
            if !is_dir {
                let spec = RarMemberSpec {
                    mtime: Some(MemberTime::Dos(u32::from_le_bytes(
                        hdr_buf[20..24].try_into().unwrap(),
                    ))),
                    is_rar5: false,
                    unpacked_size: unp_size,
                    unp_unknown: false,
                    file_crc32: file_crc,
                    has_crc32: true,
                    blake2sp: None,
                    method,
                    unp_ver,
                    is_solid: (head_flags & RAR4_LHD_SOLID) != 0
                        || (unp_ver == 15 && legacy_solid && !chunks.is_empty()),
                    use_large_dc: false,
                    dict_size: RAR4_DICT_SIZE,
                    encrypted: (head_flags & RAR4_LHD_PASSWORD) != 0,
                    rar4_salt,
                    rar5_crypt: None,
                };
                pending_file_chunk = Some((
                    filename,
                    (head_flags & RAR4_LHD_SPLIT_BEFORE) != 0,
                    (head_flags & RAR4_LHD_SPLIT_AFTER) != 0,
                    spec,
                    pack_size,
                ));
            }
        } else if head_type == RAR4_HEAD_ENDARC {
            has_next_volume = (head_flags & RAR4_EARC_NEXT_VOLUME) != 0;
            if decrypt_headers {
                saw_decrypted_file_or_endarc = true;
                header_decrypted_ok = true;
            }
            let mut off = 7usize;
            if (head_flags & RAR4_EARC_DATACRC) != 0 {
                off += 4;
            }
            if (head_flags & RAR4_EARC_VOLNUMBER) != 0
                && off.checked_add(2).is_some_and(|e| e <= hdr_buf.len())
            {
                volume_number = Some(u16::from_le_bytes([hdr_buf[off], hdr_buf[off + 1]]) as u64);
            }
            break;
        }

        if let Some((filename, split_before, split_after, spec, pack_size)) = pending_file_chunk {
            chunks.push(src.build_chunk(
                filename,
                split_before,
                split_after,
                spec,
                data_start_abs,
                pack_size,
            ));
        }

        let next_pos = data_start_abs
            .checked_add(add_size)
            .ok_or_else(|| NzbError::Archive("RAR4 block size overflow".into()))?;
        if next_pos > total_len {
            return Err(NzbError::Archive("Truncated RAR4 block payload".into()));
        }
        pos = next_pos;
    }

    if decrypt_headers && !saw_decrypted_file_or_endarc {
        header_decrypted_ok = false;
        confirmed_rar350_mode = None;
    }

    Ok(ParsedRarHeaders {
        is_rar5: false,
        is_multivolume,
        is_first_volume,
        has_next_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        confirmed_rar350_mode,
        chunks,
    })
}

/// Parse a RAR5 volume (`Rar!\x1a\x07\x01\x00`) with full CRC32 verification and encryption extra records.
pub fn parse_rar5_volume(data: &[u8]) -> Result<UnifiedRarVolume> {
    parse_rar5_volume_with_password(data, None)
}

/// Parse a RAR5 volume, optionally decrypting `-hp` encrypted archive headers (`RAR5_HEAD_CRYPT`).
pub fn parse_rar5_volume_with_password(
    data: &[u8],
    password: Option<&str>,
) -> Result<UnifiedRarVolume> {
    if data.len() < 8 || &data[..8] != RAR5_SIGNATURE {
        return Err(NzbError::Archive("Not a valid RAR5 volume".into()));
    }
    let mut src = SliceHeaderSource { data };
    parse_rar5_from_source(&mut src, password, None, None)
        .map(ParsedRarHeaders::into_unified_volume)
}

/// Auto-detect and parse either RAR4 or RAR5 volume into `UnifiedRarVolume`.
pub fn parse_any_rar_volume(data: &[u8]) -> Result<UnifiedRarVolume> {
    parse_any_rar_volume_with_password(data, None)
}

/// Auto-detect and parse either RAR4 or RAR5 volume, optionally decrypting `-hp` encrypted headers.
pub fn parse_any_rar_volume_with_password(
    data: &[u8],
    password: Option<&str>,
) -> Result<UnifiedRarVolume> {
    if data.len() >= 8 && &data[..8] == RAR5_SIGNATURE {
        return parse_rar5_volume_with_password(data, password);
    }
    if data.starts_with(legacy::MAGIC) {
        return legacy::parse(&mut SliceHeaderSource { data }, None)
            .map(ParsedRarHeaders::into_unified_volume);
    }
    if data.len() >= 7 && &data[..7] == RAR4_SIGNATURE {
        return parse_rar4_unified_with_password(data, password);
    }
    Err(NzbError::Archive("Unrecognized RAR signature".into()))
}

pub fn parse_rar4_unified(data: &[u8]) -> Result<UnifiedRarVolume> {
    parse_rar4_unified_with_password(data, None)
}

pub fn parse_rar4_unified_with_password(
    data: &[u8],
    password: Option<&str>,
) -> Result<UnifiedRarVolume> {
    if data.len() < 7 || &data[..7] != RAR4_SIGNATURE {
        return Err(NzbError::Archive("Not a valid RAR4 volume".into()));
    }
    let mut src = SliceHeaderSource { data };
    parse_rar4_from_source(&mut src, password, None, None)
        .map(ParsedRarHeaders::into_unified_volume)
}

/// Minimum RAR slice size before advising `POSIX_FADV_DONTNEED` after a volume slice is consumed.
const RAR_VOLUME_EVICT_MIN_BYTES: u64 = 4 * 1024 * 1024;

/// Streaming `std::io::Read` over a sequence of packed chunk slices spanning multiple volume files.
/// Opens at most one volume `File` at a time and never buffers whole volumes in RAM.
pub struct MultiVolumeChunkReader {
    slices: Vec<RarChunkDiskSlice>,
    cur_idx: usize,
    cur_file: Option<File>,
    cur_remaining: u64,
    evict_read_pages: bool,
    disk_fault: Arc<Mutex<Option<String>>>,
}

impl MultiVolumeChunkReader {
    pub fn new(slices: Vec<RarChunkDiskSlice>) -> Self {
        Self::with_evict_read_pages(slices, false)
    }

    pub(crate) fn with_evict_read_pages(
        slices: Vec<RarChunkDiskSlice>,
        evict_read_pages: bool,
    ) -> Self {
        Self {
            slices,
            cur_idx: 0,
            cur_file: None,
            cur_remaining: 0,
            evict_read_pages,
            disk_fault: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn disk_fault_handle(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.disk_fault)
    }

    fn record_fault(&self, msg: String) {
        let mut guard = self.disk_fault.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(msg);
        }
    }
}

impl Read for MultiVolumeChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.cur_file.is_none() {
            while self.cur_idx < self.slices.len() && self.slices[self.cur_idx].pack_size == 0 {
                self.cur_idx += 1;
            }
            if self.cur_idx >= self.slices.len() {
                return Ok(0);
            }
            let sl = &self.slices[self.cur_idx];
            let mut f = match File::open(&sl.volume_path) {
                Ok(f) => f,
                Err(e) => {
                    self.record_fault(format!(
                        "Failed opening RAR volume '{}': {e}",
                        sl.volume_path.display()
                    ));
                    return Err(e);
                }
            };
            let _ = crate::storage::advise_sequential(&f);
            if let Err(e) = f.seek(SeekFrom::Start(sl.data_offset)) {
                self.record_fault(format!(
                    "Failed seeking RAR volume '{}': {e}",
                    sl.volume_path.display()
                ));
                return Err(e);
            }
            self.cur_remaining = sl.pack_size;
            self.cur_file = Some(f);
        }

        let to_read = (buf.len() as u64).min(self.cur_remaining) as usize;
        let vol_path = &self.slices[self.cur_idx].volume_path;
        let f = self.cur_file.as_mut().unwrap();
        let n = match f.read(&mut buf[..to_read]) {
            Ok(n) => n,
            Err(e) => {
                self.record_fault(format!(
                    "Read error on RAR volume '{}': {e}",
                    vol_path.display()
                ));
                return Err(e);
            }
        };
        if n == 0 {
            let msg = format!(
                "Truncated RAR volume chunk on disk: '{}'",
                vol_path.display()
            );
            self.record_fault(msg.clone());
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, msg));
        }
        self.cur_remaining -= n as u64;
        if self.cur_remaining == 0 {
            if self.evict_read_pages {
                let sl = &self.slices[self.cur_idx];
                if sl.pack_size >= RAR_VOLUME_EVICT_MIN_BYTES {
                    if let Some(ref f) = self.cur_file {
                        let _ =
                            crate::storage::advise_dontneed_safe(f, sl.data_offset, sl.pack_size);
                    }
                }
            }
            self.cur_file = None;
            self.cur_idx += 1;
        }
        Ok(n)
    }
}

/// Parse only the headers of a RAR4 or RAR5 volume directly from disk using `File` + `Seek`,
/// seeking over packed payloads without ever reading payload bytes into RAM.
pub fn parse_rar_volume_headers_from_file(
    path: &Path,
    password: Option<&str>,
) -> Result<RarVolumeHeaderInfo> {
    parse_rar_volume_headers_from_file_cancellable(path, password, None)
}

/// Parse only the headers of a RAR4 or RAR5 volume directly from disk with cooperative cancellation.
pub fn parse_rar_volume_headers_from_file_cancellable(
    path: &Path,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<RarVolumeHeaderInfo> {
    parse_rar_volume_headers_from_file_cached(path, password, cancel, None)
}

pub(crate) fn parse_rar_volume_headers_from_file_cached(
    path: &Path,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: Option<&mut RarKeyCache>,
) -> Result<RarVolumeHeaderInfo> {
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 7 {
        return Err(NzbError::Archive("Unrecognized RAR signature".into()));
    }
    let mut src = FileHeaderSource::new(&mut f, file_len, path);
    let sig_len = file_len.min(8) as usize;
    if src.read_slice_at(0, 4, "Truncated RAR signature")? == legacy::MAGIC {
        return legacy::parse(&mut src, cancel).map(ParsedRarHeaders::into_header_info);
    }
    let (is_rar5, is_rar4) = {
        let sig = src.read_slice_at(0, sig_len, "Unrecognized RAR signature")?;
        (
            sig.len() >= 8 && &sig[..8] == RAR5_SIGNATURE,
            &sig[..7] == RAR4_SIGNATURE,
        )
    };
    if is_rar5 {
        return parse_rar5_from_source(&mut src, password, cancel, key_cache)
            .map(ParsedRarHeaders::into_header_info);
    }
    if is_rar4 {
        return parse_rar4_from_source(&mut src, password, cancel, key_cache)
            .map(ParsedRarHeaders::into_header_info);
    }
    Err(NzbError::Archive("Unrecognized RAR signature".into()))
}

/// In early archives the embedded comment is a separate header. The parent
/// CRC still covers every filename byte, but excludes the comment itself.
fn legacy_comment_crc_matches(h: &[u8], expected: u16) -> bool {
    let prefix = match h[2] {
        RAR4_HEAD_MAIN if h[3] & 2 != 0 => 13,
        RAR4_HEAD_FILE if h[3] & 8 != 0 && h.len() >= 32 && h[4] & 0x15 == 0 => {
            32 + usize::from(u16::from_le_bytes([h[26], h[27]]))
        }
        _ => return false,
    };
    let Some(comment) = h.get(prefix..) else {
        return false;
    };
    comment.len() >= 13
        && comment[2] == 0x75
        && usize::from(u16::from_le_bytes([comment[5], comment[6]])) == comment.len()
        && crc32fast::hash(&h[2..prefix]) as u16 == expected
}
