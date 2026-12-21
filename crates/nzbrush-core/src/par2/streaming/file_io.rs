use super::super::md5_lanes;
use super::super::packets::Par2SliceChecksum;
use super::checksums::{verify_slice_group, MAX_GROUP_SCRATCH_BYTES};
use crate::error::{NzbError, Result};
use md5::{Digest, Md5};
use std::path::{Path, PathBuf};

fn sanitize_par2_path_segment(idx: usize, raw_seg: &str) -> std::borrow::Cow<'_, str> {
    if raw_seg == ".." {
        std::borrow::Cow::Borrowed("%2E%2E")
    } else if idx == 0 {
        let b = raw_seg.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            std::borrow::Cow::Owned(raw_seg.replacen(':', "%3A", 1))
        } else {
            std::borrow::Cow::Borrowed(raw_seg)
        }
    } else {
        std::borrow::Cow::Borrowed(raw_seg)
    }
}

fn push_normal_par2_component(clean_rel: &mut PathBuf, seg: &str, filename: &str) -> Result<()> {
    let mut comps = Path::new(seg).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(c)), None) => {
            clean_rel.push(c);
            Ok(())
        }
        _ => Err(NzbError::Par2(format!(
            "Unsafe PAR2 filename rejected: {filename:?}"
        ))),
    }
}

/// Sanitize and resolve a PAR2 descriptor filename strictly inside `work_dir`.
///
/// - Normalizes Windows `\` separators to `/`.
/// - Preserves normal relative subdirectories (e.g. `sub/C.bin`) and filenames with
///   consecutive dots (e.g. `Show..S01E01.bin`, `Name...mkv`).
/// - Rewrites any `..` path component to `%2E%2E` (matching standard `par2cmdline`
///   sanitization), strips leading/trailing/redundant `/` and `.` components, and encodes
///   Windows drive colons (`C:` -> `C%3A`) so the resolved path can NEVER escape `work_dir`.
/// - Rejects only unrepresentable inputs (empty strings, NUL bytes, or paths with no
///   normal components remaining such as `"."` or `"/"`).
pub fn safe_par2_target_path(work_dir: &Path, filename: &str) -> Result<PathBuf> {
    if filename.is_empty() || filename.contains('\0') {
        return Err(NzbError::Par2(format!(
            "Unsafe PAR2 filename rejected: {filename:?}"
        )));
    }
    let normalized = filename.replace('\\', "/");
    // Pure slash path (e.g. `/` or `///`) encodes to `%2F` inside `work_dir` (matching par2cmdline).
    if normalized.bytes().all(|b| b == b'/') {
        return Ok(work_dir.join("%2F"));
    }

    let mut clean_rel = PathBuf::new();
    for (idx, raw_seg) in normalized.split('/').enumerate() {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        let seg = sanitize_par2_path_segment(idx, raw_seg);
        push_normal_par2_component(&mut clean_rel, seg.as_ref(), filename)?;
    }

    if clean_rel.as_os_str().is_empty() || !clean_rel.is_relative() {
        return Err(NzbError::Par2(format!(
            "Unsafe PAR2 filename rejected: {filename:?}"
        )));
    }

    Ok(work_dir.join(clean_rel))
}

/// Sibling staging temp file path for atomic PAR2 file reconstruction in the same directory
/// as `target_path` (ensuring atomic rename works on the same filesystem even for subdirectories).
pub(in crate::par2) fn par2_temp_path_for_target(target_path: &Path, work_dir: &Path) -> PathBuf {
    let parent = target_path.parent().unwrap_or(work_dir);
    let leaf = target_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("file"));
    parent.join(format!("._nzbrush_par2_tmp_{leaf}"))
}

fn is_case_only_same_dir_rename(src: &Path, dst: &Path) -> bool {
    src.parent() == dst.parent()
        && match (
            src.file_name().and_then(|s| s.to_str()),
            dst.file_name().and_then(|s| s.to_str()),
        ) {
            (Some(a), Some(b)) => a != b && a.eq_ignore_ascii_case(b),
            _ => false,
        }
}

/// Atomically rename `src` to `dst`, creating `dst`'s parent directory if needed and performing
/// a 2-step rename via a sibling temp name when `src` and `dst` differ only by ASCII case
/// in the same directory (required on case-insensitive filesystems such as APFS).
pub(in crate::par2) fn atomic_rename_file(src: &Path, dst: &Path, work_dir: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if is_case_only_same_dir_rename(src, dst) {
        let mid = par2_temp_path_for_target(dst, work_dir);
        std::fs::rename(src, &mid)?;
        if let Err(e) = std::fs::rename(&mid, dst) {
            let _ = std::fs::rename(&mid, src);
            return Err(e.into());
        }
        return Ok(());
    }
    std::fs::rename(src, dst)?;
    Ok(())
}

/// RAII cleanup guard removing any unfinished sibling temp files on early error or cancellation.
pub(in crate::par2) struct TempFileGuard {
    paths: Vec<PathBuf>,
}

impl TempFileGuard {
    pub(in crate::par2) fn new() -> Self {
        Self { paths: Vec::new() }
    }

    pub(in crate::par2) fn track(&mut self, path: PathBuf) {
        if !self.paths.contains(&path) {
            self.paths.push(path);
        }
    }

    pub(in crate::par2) fn defuse(&mut self) {
        self.paths.clear();
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Best-effort OS page-cache sequential read-ahead hint (`POSIX_FADV_SEQUENTIAL` on Linux;
/// safe no-op on other platforms). Kept local to `par2` so `par2` does not depend on `storage`.
#[inline]
pub(in crate::par2) fn advise_sequential_file(file: &std::fs::File) {
    let _ = {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: `file` owns a live open descriptor for the duration of the call, and
            // `posix_fadvise` is a pure kernel page-cache advisory syscall.
            unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL) }
        }
        #[cfg(not(target_os = "linux"))]
        {
            file
        }
    };
}

/// Best-effort OS page-cache eviction hint (`POSIX_FADV_DONTNEED` on Linux; safe no-op elsewhere).
/// Kept local to `par2` so `par2` does not depend on `storage`.
#[inline]
#[cfg(unix)]
pub(in crate::par2) fn advise_dontneed_file(file: &std::fs::File, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Ok(off) = libc::off_t::try_from(offset) {
            let max_len = (libc::off_t::MAX as u64).saturating_sub(offset);
            if let Ok(len_off) = libc::off_t::try_from(len.min(max_len)) {
                if len_off > 0 {
                    // SAFETY: `file` owns a live open descriptor for the duration of the call, and
                    // `posix_fadvise` is a pure kernel page-cache advisory syscall.
                    unsafe {
                        libc::posix_fadvise(
                            file.as_raw_fd(),
                            off,
                            len_off,
                            libc::POSIX_FADV_DONTNEED,
                        );
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, len);
    }
}

/// Best-effort contiguous extent preallocation for staging files (kept local to `par2` to avoid
/// a circular dependency on `storage`).
#[inline]
pub(in crate::par2) fn preallocate_file(file: &std::fs::File, len: u64) {
    if len < 64 * 1024 {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Ok(size) = libc::off_t::try_from(len) {
            // SAFETY: `file` owns a live open writable descriptor; `posix_fallocate` only reserves
            // backing blocks without mutating existing file contents.
            unsafe {
                let _ = libc::posix_fallocate(file.as_raw_fd(), 0, size);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, len);
    }
}

/// Hash `[0..len)` of an already-open `file` using a bounded 256 KiB buffer and optional cancellation.
pub(in crate::par2) fn hash_open_file_prefix_md5(
    file: &mut std::fs::File,
    len: u64,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<[u8; 16]> {
    let cap = (len as usize).clamp(1, super::super::packets::STREAM_MD5_CHUNK_LEN);
    let mut buf = vec![0u8; cap];
    let _progress = crate::logging::work_progress::track("hash", Some(len));
    super::super::packets::stream_md5_file_range_cancellable(file, 0, len, &mut buf, cancel)
}

/// Open `path`, verify its length (`require_exact_len == true` checks `actual_len == target_len`;
/// `false` checks `actual_len >= target_len`), and compare `MD5(file[..target_len])` against
/// `expected_md5` using a bounded 256 KiB buffer.
pub(in crate::par2) fn verify_path_md5_streaming_inner(
    path: &Path,
    target_len: u64,
    expected_md5: &[u8; 16],
    require_exact_len: bool,
) -> Result<(bool, u64)> {
    let mut file = std::fs::File::open(path)?;
    advise_sequential_file(&file);
    let actual_len = file.metadata()?.len();
    let len_ok = if require_exact_len {
        actual_len == target_len
    } else {
        actual_len >= target_len
    };
    if !len_ok {
        return Ok((false, 0));
    }
    let actual_md5 = hash_open_file_prefix_md5(&mut file, target_len, None)?;
    Ok((actual_md5 == *expected_md5, target_len))
}

/// Read and hash the first `min(file_len, 16_384)` bytes of an open `file` positioned at offset 0.
pub(in crate::par2) fn read_open_file_prefix_16k_md5(
    file: &mut std::fs::File,
    file_len: u64,
) -> std::io::Result<[u8; 16]> {
    use std::io::Read;
    let want = file_len.min(16_384) as usize;
    let mut buf = [0u8; 16_384];
    if want > 0 {
        file.read_exact(&mut buf[..want])?;
    }
    Ok(Md5::digest(&buf[..want]).into())
}

/// Open regular file `path`, read its metadata and hash its first `min(len, 16_384)` bytes.
pub(in crate::par2) fn read_file_prefix_16k_md5(
    path: &Path,
) -> std::io::Result<(std::fs::Metadata, [u8; 16])> {
    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let digest = read_open_file_prefix_16k_md5(&mut file, meta.len())?;
    Ok((meta, digest))
}

/// Extract `(mtime_sec, mtime_nsec)` from filesystem `Metadata`.
pub(in crate::par2) fn extract_file_mtime(meta: &std::fs::Metadata) -> Option<(i64, u32)> {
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

/// Positioned file reader abstracting lock-free `pread` on Unix and `seek + read_exact` elsewhere.
pub(in crate::par2) struct PositionedReader<'a> {
    #[cfg(unix)]
    file: &'a std::fs::File,
    #[cfg(not(unix))]
    file: &'a mut std::fs::File,
}

impl<'a> PositionedReader<'a> {
    #[cfg(unix)]
    #[inline]
    pub(in crate::par2) fn new(file: &'a std::fs::File) -> Self {
        Self { file }
    }

    #[cfg(not(unix))]
    #[inline]
    pub(in crate::par2) fn new(file: &'a mut std::fs::File) -> Self {
        Self { file }
    }

    #[inline]
    pub(in crate::par2) fn read_exact_at(
        &mut self,
        offset: u64,
        dst: &mut [u8],
    ) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(dst, offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(dst)
        }
    }
}

fn verify_slice_group_at_chunked(
    reader: &mut PositionedReader<'_>,
    base_offset: u64,
    slice_size: usize,
    expected: &[Par2SliceChecksum],
    scratch: &mut Vec<u8>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(Vec<bool>, u64, bool)> {
    let g = expected.len();
    let chunk_cap = ((MAX_GROUP_SCRATCH_BYTES / g) & !63usize)
        .max(64 * 1024)
        .min(slice_size);
    let need_scratch = g * chunk_cap;
    if scratch.len() < need_scratch {
        scratch.resize(need_scratch, 0);
    }

    let mut multi_md5 = md5_lanes::MultiMd5::new(g);
    let mut crcs: [crc32fast::Hasher; md5_lanes::MAX_LANES] =
        std::array::from_fn(|_| crc32fast::Hasher::new());
    let mut chunk_off = 0usize;
    let mut bytes_read = 0u64;

    while chunk_off < slice_size {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        let step = (slice_size - chunk_off).min(chunk_cap);
        for (lane, crc) in crcs.iter_mut().take(g).enumerate() {
            let file_off = base_offset + (lane * slice_size + chunk_off) as u64;
            let dst = &mut scratch[lane * step..(lane + 1) * step];
            reader.read_exact_at(file_off, dst)?;
            bytes_read += step as u64;
            crc.update(dst);
        }
        let mut lane_slices: [&[u8]; md5_lanes::MAX_LANES] = [&[]; md5_lanes::MAX_LANES];
        for (lane, slot) in lane_slices.iter_mut().take(g).enumerate() {
            *slot = &scratch[lane * step..(lane + 1) * step];
        }
        multi_md5.update(&lane_slices[..g]);
        chunk_off += step;
    }

    let md5_digests = multi_md5.finish();
    let mut out = Vec::with_capacity(g);
    for lane in 0..g {
        let crc_ok = crcs[lane].clone().finalize() == expected[lane].crc32;
        out.push(md5_digests[lane] == expected[lane].md5 && crc_ok);
    }
    Ok((out, bytes_read, false))
}

/// Verify `expected.len()` (`4..=md5_lanes::MAX_LANES`) full, adjacent equal-sized slices starting
/// at `base_offset` using SIMD multi-lane MD5 + CRC32 while keeping `scratch` bounded to 4 MiB
/// regardless of `slice_size`.
///
/// Returns `(per_lane_valid, bytes_read, scratch_holds_contiguous_slices)`.
pub(in crate::par2) fn verify_slice_group_at(
    reader: &mut PositionedReader<'_>,
    base_offset: u64,
    slice_size: usize,
    expected: &[Par2SliceChecksum],
    scratch: &mut Vec<u8>,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(Vec<bool>, u64, bool)> {
    let g = expected.len();
    debug_assert!((1..=md5_lanes::MAX_LANES).contains(&g));
    let total_bytes = g * slice_size;
    if total_bytes <= MAX_GROUP_SCRATCH_BYTES {
        if scratch.len() < total_bytes {
            scratch.resize(total_bytes, 0);
        }
        reader.read_exact_at(base_offset, &mut scratch[..total_bytes])?;
        let res = verify_slice_group(&scratch[..total_bytes], slice_size, expected);
        return Ok((res, total_bytes as u64, true));
    }

    verify_slice_group_at_chunked(reader, base_offset, slice_size, expected, scratch, cancel)
}
