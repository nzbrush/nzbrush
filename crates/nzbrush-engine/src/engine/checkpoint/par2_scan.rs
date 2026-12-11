use super::super::*;

const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
const PAR2_TYPE_RECV_SLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";

/// Fast check whether `path` contains at least one PAR2 recovery slice (`RecvSlic`) packet.
///
/// Walks 64-byte packet headers using `seek` (skipping multi-MB slice bodies), returning `true`
/// on the first in-bounds `RecvSlic` header (`pkt_len >= 68`). Falls back to `load_par2_files`
/// only when a partial/damaged PAR2 file needs interior magic rescanning.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::engine) fn file_has_par2_recovery_slices(path: &Path) -> bool {
    file_has_par2_recovery_slices_intact(path, false)
}

/// Same as `file_has_par2_recovery_slices`, except when `is_intact` is `true` (segment 0 was
/// verified and flushed on disk), zero-prefixed files are never rescanned via `load_par2_files`.
pub(in crate::engine) fn file_has_par2_recovery_slices_intact(
    path: &Path,
    is_intact: bool,
) -> bool {
    let has_par2_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
    file_has_par2_recovery_slices_with_scan(path, has_par2_ext, !is_intact)
}

pub(in crate::engine) fn file_has_par2_recovery_slices_with_scan(
    path: &Path,
    allow_interior_scan: bool,
    allow_zero_prefix_scan: bool,
) -> bool {
    use std::io::{Read, Seek, SeekFrom};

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
    if file_len < 68 {
        return false;
    }

    let mut pos = 0u64;
    let mut hdr = [0u8; 64];
    let mut saw_par2_magic = false;
    let mut needs_fallback = false;

    while file_len.saturating_sub(pos) >= 64 {
        if f.seek(SeekFrom::Start(pos)).is_err() || f.read_exact(&mut hdr).is_err() {
            needs_fallback = saw_par2_magic || allow_interior_scan;
            break;
        }
        if &hdr[0..8] != PAR2_MAGIC {
            // An obfuscated/extensionless PAR2 recovery volume whose first segment was missing
            // (430) starts with zero-filled bytes at offset 0 while later segments still hold
            // intact `PAR2\0PKT` + `RecvSlic` packets; allow interior scanning in that case only
            // when segment 0 is NOT known to be intact.
            needs_fallback = saw_par2_magic
                || allow_interior_scan
                || (allow_zero_prefix_scan && pos == 0 && hdr[0..8] == [0u8; 8]);
            break;
        }
        saw_par2_magic = true;
        let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let Some(next_pos) = pos.checked_add(pkt_len) else {
            needs_fallback = true;
            break;
        };
        if pkt_len < 64 || next_pos > file_len {
            needs_fallback = true;
            break;
        }
        if &hdr[48..64] == PAR2_TYPE_RECV_SLIC && pkt_len >= 68 {
            return true;
        }
        pos = next_pos;
    }

    if needs_fallback {
        return nzbrush_core::par2::load_par2_files(std::slice::from_ref(&path.to_path_buf()))
            .map(|sets| sets.values().any(|s| !s.recovery_slices.is_empty()))
            .unwrap_or(false);
    }
    false
}

/// Returns `true` if `f` (when non-deleted) could turn out to be a PAR2 or RAR recovery volume
/// once downloaded and inspected on disk.
///
/// Covers explicit recovery volumes (`.volNN+MM.par2`, `.rev`), obfuscated `.par2` recovery
/// volumes lacking a `.vol` suffix (`<random>.par2`), extensionless obfuscated files, and files
/// with unknown extensions — while excluding clearly recognized non-PAR2 archive/media/metadata
/// extensions so ordinary non-repairable jobs still fail fast on missing articles.
pub(in crate::engine) fn may_hide_obfuscated_recovery(f: &JobFileRecord) -> bool {
    if f.deleted {
        return false;
    }
    let path = Path::new(&f.filename);
    if f.is_par2_recovery || nzbrush_core::rar_recovery::is_rar_rev_file(path) || f.is_par2 {
        return true;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&f.filename);
    if nzbrush_core::archive::parse_rar_volume_name(fname).is_some()
        || nzbrush_core::archive::parse_7z_volume_name(fname).is_some()
    {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return true;
    };
    if ext.is_empty() {
        return true;
    }
    let ext_lower = ext.to_ascii_lowercase();
    !matches!(
        ext_lower.as_str(),
        "7z" | "zip"
            | "tar"
            | "gz"
            | "tgz"
            | "bz2"
            | "tbz2"
            | "xz"
            | "mkv"
            | "mp4"
            | "avi"
            | "mov"
            | "wmv"
            | "m4v"
            | "ts"
            | "m2ts"
            | "vob"
            | "ifo"
            | "bup"
            | "iso"
            | "img"
            | "mp3"
            | "flac"
            | "aac"
            | "ogg"
            | "wav"
            | "m4a"
            | "nfo"
            | "sfv"
            | "srr"
            | "srs"
            | "nzb"
            | "txt"
            | "srt"
            | "sub"
            | "idx"
            | "ass"
            | "sup"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "pdf"
            | "epub"
            | "exe"
            | "dll"
            | "msi"
            | "dmg"
            | "pkg"
            | "deb"
            | "rpm"
            | "bin"
            | "dat"
            | "part"
    )
}
