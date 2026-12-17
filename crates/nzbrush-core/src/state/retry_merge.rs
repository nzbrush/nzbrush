use super::secret_lifecycle::{protect_nzb_xml_reusing, protect_password_reusing, resolve_nzb_xml};
use super::sql::{
    db_err, leaf_has_ext_in, normalize_message_id, normalized_filename_key, query_rows,
    row_to_job_file, trimmed_filename_leaf, upsert_job_payload, ExistingSegmentInfo,
    JOB_FILE_SELECT_COLS,
};
use super::{resolve_password_opt, JobFileRecord, JobSource, SegmentState};
use crate::config::secret_store::{is_secret_ref, SecretStore};
use crate::error::Result;
use crate::nzb::{NzbDocument, NzbFile, NzbSegment};
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const DELIVERABLE_PACKAGE_EXTS: &[&str] = &[
    "cbz", "cbr", "cb7", "cbt", "epub", "jar", "war", "ear", "apk", "ipa", "aab", "whl", "egg",
    "xpi", "crx", "vsix", "nupkg", "docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "pptx", "pptm",
    "potx", "odt", "ods", "odp", "odg", "ott", "ots", "otp",
];

const KNOWN_NON_ARCHIVE_EXTS: &[&str] = &[
    // Video
    "mkv", "mp4", "m4v", "avi", "mov", "wmv", "webm", "ts", "m2ts", "mpg", "mpeg", "vob", "flv",
    "ogv", "3gp", // Audio
    "mp3", "flac", "aac", "ogg", "opus", "wav", "m4a", "wma", "alac", "aiff", "ape", "wv", "ac3",
    "dts", "mka", // Metadata / text / subtitles / checksums / parity
    "nfo", "txt", "diz", "sfv", "md5", "sha1", "sha256", "crc", "srt", "sub", "idx", "ass", "ssa",
    "vtt", "sup", "xml", "json", "yml", "yaml", "ini", "cfg", "log", "md", "csv", "html", "htm",
    "pdf", "rtf", "doc", "xls", "ppt", "cue", "m3u", "m3u8", "pls", "nzb", "srr", "srs", "par",
    "par2", "rev", // Images
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "svg", "ico", "heic", "avif",
    // Disk images / binaries / installers / ebooks
    "iso", "img", "bin", "dmg", "vhd", "vhdx", "vmdk", "qcow2", "exe", "msi", "dll", "so", "dylib",
    "deb", "rpm", "pkg", "appimage", "rom", "nsp", "xci", "cia", "3ds", "nds", "gba", "chd", "cso",
    "pbp", "wad", "mobi", "azw", "azw3", "fb2", "djvu", "lit",
];

const SIDECAR_EXTS: &[&str] = &[
    "nfo", "sfv", "txt", "srr", "srs", "nzb", "diz", "url", "jpg", "jpeg", "png", "gif", "webp",
    "bmp", "srt", "sub", "idx", "ass", "ssa", "sup", "vtt", "cue", "log", "m3u", "m3u8", "md5",
    "sha1", "sha256", "sha512",
];

/// Returns `true` for common non-payload sidecar files (NFO, SFV, subtitles, artwork, checksums)
/// whose bare stem (e.g. `movie` from `movie.nfo`) must not evict `movie.par2` via stem matching.
pub(super) fn is_sidecar_filename(filename: &str) -> bool {
    leaf_has_ext_in(filename, SIDECAR_EXTS)
}

/// Returns `true` for deliverable archive-backed package formats (comics, ebooks, mobile/JVM/Office
/// bundles) that are delivered as standalone files and must never be grouped as multi-volume archives.
pub(super) fn is_deliverable_package_filename(filename: &str) -> bool {
    leaf_has_ext_in(filename, DELIVERABLE_PACKAGE_EXTS)
}

fn is_obfuscated_archive_candidate_filename(filename: &str) -> bool {
    if is_deliverable_package_filename(filename)
        || archive_set_stem(filename).is_some()
        || par2_set_stem(filename).is_some()
    {
        return false;
    }
    let leaf = trimmed_filename_leaf(filename);
    !leaf.is_empty() && !leaf_has_ext_in(leaf, KNOWN_NON_ARCHIVE_EXTS)
}

fn normalized_full_and_leaf_keys(filename: &str) -> [String; 2] {
    [
        normalized_filename_key(filename),
        normalized_filename_key(trimmed_filename_leaf(filename)),
    ]
}

/// Canonical archive volume identity normalizing zero-padded volume numbers and case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum ArchiveMemberKey {
    PartRar {
        stem: String,
        num: u32,
    },
    OldRarMain {
        stem: String,
    },
    OldRarVol {
        stem: String,
        letter: char,
        num: u32,
    },
    SevenZSplit {
        stem: String,
        num: u32,
    },
    SevenZMain {
        stem: String,
    },
    ZipSplit {
        stem: String,
        num: u32,
    },
    ZipVol {
        stem: String,
        num: u32,
    },
    ZipMain {
        stem: String,
    },
    NumericSplit {
        stem: String,
        num: u32,
    },
    Exact(String),
}

impl ArchiveMemberKey {
    pub(super) fn is_structured(&self) -> bool {
        !matches!(self, Self::Exact(_))
    }

    fn into_stem(self) -> Option<String> {
        match self {
            Self::PartRar { stem, .. }
            | Self::OldRarMain { stem }
            | Self::OldRarVol { stem, .. }
            | Self::SevenZSplit { stem, .. }
            | Self::SevenZMain { stem }
            | Self::ZipSplit { stem, .. }
            | Self::ZipVol { stem, .. }
            | Self::ZipMain { stem }
            | Self::NumericSplit { stem, .. } => Some(stem),
            Self::Exact(_) => None,
        }
    }
}

/// Parse `filename` into a canonical [`ArchiveMemberKey`] so zero-padding changes such as
/// `movie.part1.rar` vs `movie.part01.rar` or `pack.7z.001` vs `pack.7z.1` map to the same slot.
pub(super) fn archive_member_key(filename: &str) -> ArchiveMemberKey {
    let exact = || ArchiveMemberKey::Exact(normalized_filename_key(filename));
    if is_deliverable_package_filename(filename) {
        return exact();
    }
    let leaf = trimmed_filename_leaf(filename);
    if leaf.is_empty() {
        return exact();
    }
    let lower = leaf.to_lowercase();

    if let Some(before_rar) = lower.strip_suffix(".rar") {
        if let Some((stem, part_digits)) = before_rar.rsplit_once(".part") {
            if !stem.is_empty()
                && !part_digits.is_empty()
                && part_digits.bytes().all(|b| b.is_ascii_digit())
            {
                return match part_digits.parse::<u32>() {
                    Ok(num) => ArchiveMemberKey::PartRar {
                        stem: stem.to_string(),
                        num,
                    },
                    Err(_) => exact(),
                };
            }
        }
        if !before_rar.is_empty() {
            return ArchiveMemberKey::OldRarMain {
                stem: before_rar.to_string(),
            };
        }
        return exact();
    }
    if let Some(stem) = lower.strip_suffix(".7z") {
        return if !stem.is_empty() {
            ArchiveMemberKey::SevenZMain {
                stem: stem.to_string(),
            }
        } else {
            exact()
        };
    }
    if let Some(stem) = lower.strip_suffix(".zip") {
        return if !stem.is_empty() {
            ArchiveMemberKey::ZipMain {
                stem: stem.to_string(),
            }
        } else {
            exact()
        };
    }

    let Some((stem, ext)) = lower.rsplit_once('.') else {
        return exact();
    };
    if stem.is_empty() || ext.is_empty() {
        return exact();
    }
    let ext_bytes = ext.as_bytes();
    if ext_bytes.iter().all(u8::is_ascii_digit) {
        if let Some(base) = stem.strip_suffix(".7z") {
            if !base.is_empty() {
                if let Ok(num) = ext.parse::<u32>() {
                    return ArchiveMemberKey::SevenZSplit {
                        stem: base.to_string(),
                        num,
                    };
                }
            }
            return exact();
        }
        if let Some(base) = stem.strip_suffix(".zip") {
            if !base.is_empty() {
                if let Ok(num) = ext.parse::<u32>() {
                    return ArchiveMemberKey::ZipSplit {
                        stem: base.to_string(),
                        num,
                    };
                }
            }
            return exact();
        }
        if ext_bytes.len() == 3 {
            if let Ok(num) = ext.parse::<u32>() {
                return ArchiveMemberKey::NumericSplit {
                    stem: stem.to_string(),
                    num,
                };
            }
        }
        return exact();
    }
    if (3..=4).contains(&ext_bytes.len())
        && matches!(ext_bytes[0], b'r' | b's' | b't' | b'z')
        && ext_bytes[1..].iter().all(u8::is_ascii_digit)
    {
        if let Ok(num) = ext[1..].parse::<u32>() {
            return if ext_bytes[0] == b'z' {
                ArchiveMemberKey::ZipVol {
                    stem: stem.to_string(),
                    num,
                }
            } else {
                ArchiveMemberKey::OldRarVol {
                    stem: stem.to_string(),
                    letter: ext_bytes[0] as char,
                    num,
                }
            };
        }
    }
    exact()
}

/// Extract the lowercase archive-set stem from a basename when the filename belongs to a
/// recognized archive or split-volume naming family.
pub(super) fn archive_set_stem(filename: &str) -> Option<String> {
    archive_member_key(filename).into_stem()
}

/// Extract the lowercase PAR2 set stem from a basename, stripping `.par2` and any
/// trailing `.vol<digits>+<digits>` or `.vol<digits>-<digits>` recovery volume suffix.
pub(super) fn par2_set_stem(filename: &str) -> Option<String> {
    let leaf_lower = trimmed_filename_leaf(filename).to_lowercase();
    crate::par2::par2_base_stem(&leaf_lower)
}

fn par2_matches_named_stem(par2_filename: &str, archive_stem: &str) -> bool {
    let Some(pstem) = par2_set_stem(par2_filename) else {
        return false;
    };
    pstem == archive_stem || archive_set_stem(&pstem).as_deref() == Some(archive_stem)
}

fn read_file_magic(path: &Path) -> ([u8; 8], usize) {
    let Ok(mut f) = std::fs::File::open(path) else {
        return ([0u8; 8], 0);
    };
    let mut buf = [0u8; 8];
    let mut total = 0usize;
    while total < buf.len() {
        match std::io::Read::read(&mut f, &mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return ([0u8; 8], 0),
        }
    }
    (buf, total)
}

fn is_par2_magic(buf: &[u8]) -> bool {
    buf.len() >= 8 && &buf[..8] == b"PAR2\x00PKT"
}

fn is_archive_magic(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    if matches!(&buf[..4], b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08") {
        return true;
    }
    if buf.len() >= 6 && buf[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return true;
    }
    if buf.len() >= 7 && &buf[..7] == b"Rar!\x1a\x07\x00" {
        return true;
    }
    buf.len() >= 8 && &buf[..8] == b"Rar!\x1a\x07\x01\x00"
}

#[cfg(test)]
pub(super) fn file_has_archive_or_par2_magic(path: &Path) -> bool {
    let (buf, n) = read_file_magic(path);
    is_archive_magic(&buf[..n]) || is_par2_magic(&buf[..n])
}

/// Pre-scanned on-disk magic-byte and PAR2 metadata context collected outside the SQLite lock.
#[derive(Debug, Default)]
pub(super) struct DiskRetryContext {
    pub(super) work_dir: PathBuf,
    pub(super) file_is_par2: HashMap<usize, bool>,
    pub(super) file_has_archive_magic: HashMap<usize, bool>,
    pub(super) par2_fidx_to_sets: HashMap<usize, Vec<[u8; 16]>>,
    pub(super) set_id_to_protected: HashMap<[u8; 16], HashSet<String>>,
}

impl DiskRetryContext {
    pub(super) fn empty() -> Self {
        Self::default()
    }

    pub(super) fn is_par2(&self, ef: &JobFileRecord) -> bool {
        self.file_is_par2
            .get(&ef.file_index)
            .copied()
            .unwrap_or(ef.is_par2)
    }

    pub(super) fn has_archive_magic(&self, fidx: usize) -> bool {
        self.file_has_archive_magic
            .get(&fidx)
            .copied()
            .unwrap_or(false)
    }
}

/// Read `(work_dir, existing_files)` for `nzo_id` under a brief SQLite lock before scanning disk.
pub(super) fn load_retry_disk_inputs(
    conn: &rusqlite::Connection,
    nzo_id: &str,
) -> Result<Option<(PathBuf, Vec<JobFileRecord>)>> {
    let work_dir: Option<String> = conn
        .query_row(
            "SELECT work_dir FROM jobs WHERE nzo_id = ?1",
            params![nzo_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?;
    let Some(work_dir) = work_dir else {
        return Ok(None);
    };
    let sql = format!(
        "SELECT {JOB_FILE_SELECT_COLS} FROM job_files
         WHERE nzo_id = ?1 ORDER BY file_order ASC, file_index ASC"
    );
    let files: Vec<JobFileRecord> = query_rows(conn, &sql, params![nzo_id], row_to_job_file)?;
    Ok(Some((PathBuf::from(work_dir), files)))
}

/// Inspect `work_dir` for archive/PAR2 magic headers and fast header-only PAR2 protected-file
/// sets without holding any SQLite connection lock.
pub(super) fn scan_retry_disk_context(
    work_dir: &Path,
    existing_files: &[JobFileRecord],
) -> DiskRetryContext {
    let active_count = existing_files.iter().filter(|f| !f.deleted).count();
    let mut ctx = DiskRetryContext {
        work_dir: work_dir.to_path_buf(),
        file_is_par2: HashMap::with_capacity(active_count),
        file_has_archive_magic: HashMap::with_capacity(active_count),
        par2_fidx_to_sets: HashMap::new(),
        set_id_to_protected: HashMap::new(),
    };
    let has_work_dir = !ctx.work_dir.as_os_str().is_empty();

    for ef in existing_files {
        if ef.deleted {
            continue;
        }
        let (buf, n) = if has_work_dir {
            read_file_magic(&ctx.work_dir.join(&ef.filename))
        } else {
            ([0u8; 8], 0)
        };
        let is_par2 = ef.is_par2 || is_par2_magic(&buf[..n]);
        let has_arch_magic = !is_par2 && is_archive_magic(&buf[..n]);
        ctx.file_is_par2.insert(ef.file_index, is_par2);
        ctx.file_has_archive_magic
            .insert(ef.file_index, has_arch_magic);

        if is_par2 && has_work_dir {
            let path = ctx.work_dir.join(&ef.filename);
            if path.is_file() {
                if let Ok(sets) = crate::par2::load_par2_metadata_fast(std::slice::from_ref(&path))
                {
                    for (set_id, par2_set) in sets {
                        ctx.par2_fidx_to_sets
                            .entry(ef.file_index)
                            .or_default()
                            .push(set_id);
                        let prot = ctx.set_id_to_protected.entry(set_id).or_default();
                        for fd in par2_set.files.values() {
                            prot.extend(normalized_full_and_leaf_keys(&fd.filename));
                        }
                    }
                }
            }
        }
    }
    ctx
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ArchiveGroupId {
    Named(String),
    Par2Set([u8; 16]),
    SingleArchive(String),
}

pub(super) struct RetryEvictionPlan {
    pub(super) evicted_fidxs: HashSet<usize>,
    pub(super) all_active_existing_replaced: bool,
    pub(super) all_archive_groups_replaced: bool,
}

impl RetryEvictionPlan {
    fn none() -> Self {
        Self {
            evicted_fidxs: HashSet::new(),
            all_active_existing_replaced: false,
            all_archive_groups_replaced: false,
        }
    }
}

fn expand_par2_closure(
    candidates: &[&JobFileRecord],
    allowed: Option<&HashSet<usize>>,
    disk_ctx: &DiskRetryContext,
    selected: &mut HashSet<usize>,
) {
    if selected.is_empty() {
        return;
    }
    loop {
        let mut seed_set_ids: HashSet<[u8; 16]> = HashSet::new();
        let mut seed_stems: HashSet<String> = HashSet::new();
        for p in candidates {
            if !selected.contains(&p.file_index) {
                continue;
            }
            if let Some(ids) = disk_ctx.par2_fidx_to_sets.get(&p.file_index) {
                seed_set_ids.extend(ids.iter().copied());
            }
            if let Some(stem) = par2_set_stem(&p.filename) {
                seed_stems.insert(stem);
            }
        }
        let mut added_any = false;
        for p in candidates {
            if selected.contains(&p.file_index)
                || allowed.is_some_and(|a| !a.contains(&p.file_index))
            {
                continue;
            }
            let shares_set_id = disk_ctx
                .par2_fidx_to_sets
                .get(&p.file_index)
                .is_some_and(|ids| ids.iter().any(|sid| seed_set_ids.contains(sid)));
            let shares_stem = par2_set_stem(&p.filename).is_some_and(|s| seed_stems.contains(&s));
            if shares_set_id || shares_stem {
                selected.insert(p.file_index);
                added_any = true;
            }
        }
        if !added_any {
            break;
        }
    }
}

/// Plan per-archive-set evictions for a supplemental/replacement retry NZB.
///
/// Each existing archive group (`Named`, `Par2Set`, or `SingleArchive`) is evaluated
/// independently: deliverable packages and standalone files are never grouped, untouched groups
/// are preserved, groups sharing any Message-ID within the group stay in additive Mode A, and
/// incompatible archive replacements compare canonical [`ArchiveMemberKey`] slots (normalizing
/// zero-padding) without letting PAR2 overlap alone evict completed archive volumes.
pub(super) fn plan_archive_group_evictions(
    disk_ctx: &DiskRetryContext,
    existing_files: &[JobFileRecord],
    existing_segs_by_fidx: &HashMap<usize, Vec<ExistingSegmentInfo>>,
    new_nzb: &NzbDocument,
    kept_new_indices: &[usize],
) -> RetryEvictionPlan {
    if kept_new_indices.is_empty() {
        return RetryEvictionPlan::none();
    }
    let active_existing: Vec<&JobFileRecord> =
        existing_files.iter().filter(|f| !f.deleted).collect();
    if active_existing.is_empty() {
        return RetryEvictionPlan::none();
    }

    // Identify on-disk PAR2 sets that protect at least one non-deliverable obfuscated archive
    // candidate with archive magic bytes on disk.
    let obfuscated_magic_keys: HashSet<String> = active_existing
        .iter()
        .filter(|ef| {
            !disk_ctx.is_par2(ef)
                && disk_ctx.has_archive_magic(ef.file_index)
                && is_obfuscated_archive_candidate_filename(&ef.filename)
        })
        .flat_map(|ef| normalized_full_and_leaf_keys(&ef.filename))
        .collect();
    let mut archive_par2_sets: Vec<[u8; 16]> = disk_ctx
        .set_id_to_protected
        .iter()
        .filter(|(_, prot)| prot.iter().any(|k| obfuscated_magic_keys.contains(k)))
        .map(|(&sid, _)| sid)
        .collect();
    archive_par2_sets.sort_unstable();

    let mut existing_groups: HashMap<ArchiveGroupId, Vec<&JobFileRecord>> = HashMap::new();
    let mut existing_non_named_member_to_group: HashMap<String, ArchiveGroupId> = HashMap::new();
    let mut existing_par2_files: Vec<&JobFileRecord> = Vec::new();

    for ef in &active_existing {
        if disk_ctx.is_par2(ef) {
            existing_par2_files.push(ef);
            continue;
        }
        if is_deliverable_package_filename(&ef.filename) {
            continue;
        }
        let [norm_key, leaf_key] = normalized_full_and_leaf_keys(&ef.filename);
        let group_id = if let Some(stem) = archive_set_stem(&ef.filename) {
            Some(ArchiveGroupId::Named(stem))
        } else if is_obfuscated_archive_candidate_filename(&ef.filename) {
            if let Some(&sid) = archive_par2_sets.iter().find(|sid| {
                disk_ctx
                    .set_id_to_protected
                    .get(*sid)
                    .is_some_and(|prot| prot.contains(&norm_key) || prot.contains(&leaf_key))
            }) {
                let gid = ArchiveGroupId::Par2Set(sid);
                existing_non_named_member_to_group.insert(norm_key, gid.clone());
                existing_non_named_member_to_group.insert(leaf_key, gid.clone());
                Some(gid)
            } else if disk_ctx.has_archive_magic(ef.file_index) {
                let gid = ArchiveGroupId::SingleArchive(norm_key.clone());
                existing_non_named_member_to_group.insert(norm_key, gid.clone());
                existing_non_named_member_to_group.insert(leaf_key, gid.clone());
                Some(gid)
            } else {
                None
            }
        } else if disk_ctx.has_archive_magic(ef.file_index) {
            let gid = ArchiveGroupId::SingleArchive(norm_key.clone());
            existing_non_named_member_to_group.insert(norm_key, gid.clone());
            existing_non_named_member_to_group.insert(leaf_key, gid.clone());
            Some(gid)
        } else {
            None
        };
        if let Some(gid) = group_id {
            existing_groups.entry(gid).or_default().push(ef);
        }
    }

    if existing_groups.is_empty() {
        return RetryEvictionPlan::none();
    }

    let mut incoming_groups: HashMap<ArchiveGroupId, Vec<&NzbFile>> = HashMap::new();
    let mut incoming_par2_files: Vec<&NzbFile> = Vec::new();
    for &idx in kept_new_indices {
        let nf = &new_nzb.files[idx];
        if nf.is_par2() {
            incoming_par2_files.push(nf);
            continue;
        }
        if is_deliverable_package_filename(&nf.filename) {
            continue;
        }
        let norm_key = normalized_filename_key(&nf.filename);
        let group_id = if let Some(stem) = archive_set_stem(&nf.filename) {
            Some(ArchiveGroupId::Named(stem))
        } else {
            existing_non_named_member_to_group.get(&norm_key).cloned()
        };
        if let Some(gid) = group_id {
            incoming_groups.entry(gid).or_default().push(nf);
        }
    }

    let is_completed_or_verified = |ef: &JobFileRecord| -> bool {
        if ef.completed {
            return true;
        }
        existing_segs_by_fidx
            .get(&ef.file_index)
            .is_some_and(|segs| {
                !segs.is_empty() && segs.iter().all(|s| s.state == SegmentState::Verified)
            })
    };

    let mut evicted_fidxs: HashSet<usize> = HashSet::new();
    let mut replaced_group_count = 0usize;

    for (gid, e_files) in &existing_groups {
        let Some(n_files) = incoming_groups.get(gid) else {
            continue;
        };
        if n_files.is_empty() {
            continue;
        }

        // Associate existing PAR2 files P_old(G): direct matches + transitive closure
        // over shared on-disk set_id and par2_set_stem.
        let mut e_keys: HashSet<String> = HashSet::with_capacity(e_files.len() * 2);
        for ef in e_files {
            e_keys.extend(normalized_full_and_leaf_keys(&ef.filename));
        }

        let mut p_old_fidxs: HashSet<usize> = HashSet::new();
        for p in &existing_par2_files {
            let protects_group = disk_ctx
                .par2_fidx_to_sets
                .get(&p.file_index)
                .is_some_and(|ids| {
                    ids.iter().any(|sid| {
                        disk_ctx
                            .set_id_to_protected
                            .get(sid)
                            .is_some_and(|prot| prot.iter().any(|k| e_keys.contains(k)))
                    })
                });
            let matches_group = match gid {
                ArchiveGroupId::Named(stem) => par2_matches_named_stem(&p.filename, stem),
                ArchiveGroupId::Par2Set(sid) => disk_ctx
                    .par2_fidx_to_sets
                    .get(&p.file_index)
                    .is_some_and(|ids| ids.contains(sid)),
                ArchiveGroupId::SingleArchive(key) => {
                    par2_set_stem(&p.filename).is_some_and(|s| s == *key)
                }
            };
            if protects_group || matches_group {
                p_old_fidxs.insert(p.file_index);
            }
        }
        expand_par2_closure(&existing_par2_files, None, disk_ctx, &mut p_old_fidxs);

        let p_old: Vec<&JobFileRecord> = existing_par2_files
            .iter()
            .copied()
            .filter(|p| p_old_fidxs.contains(&p.file_index))
            .collect();
        let p_old_keys: HashSet<String> = p_old
            .iter()
            .map(|p| normalized_filename_key(&p.filename))
            .collect();
        let p_old_stems: HashSet<String> = p_old
            .iter()
            .filter_map(|p| par2_set_stem(&p.filename))
            .collect();

        // Associate incoming PAR2 files P_new(G).
        let p_new: Vec<&NzbFile> = incoming_par2_files
            .iter()
            .copied()
            .filter(|p| {
                let matches_group = match gid {
                    ArchiveGroupId::Named(stem) => par2_matches_named_stem(&p.filename, stem),
                    ArchiveGroupId::Par2Set(_) => false,
                    ArchiveGroupId::SingleArchive(key) => {
                        par2_set_stem(&p.filename).is_some_and(|s| s == *key)
                    }
                };
                matches_group
                    || p_old_keys.contains(&normalized_filename_key(&p.filename))
                    || par2_set_stem(&p.filename).is_some_and(|s| p_old_stems.contains(&s))
            })
            .collect();

        // Require ZERO shared normalized Message-IDs within group G.
        let mut old_group_msg_ids: HashSet<&str> = HashSet::new();
        for f in e_files.iter().chain(p_old.iter()) {
            if let Some(segs) = existing_segs_by_fidx.get(&f.file_index) {
                for seg in segs {
                    let norm = normalize_message_id(&seg.message_id);
                    if !norm.is_empty() {
                        old_group_msg_ids.insert(norm);
                    }
                }
            }
        }
        let shares_msg_id = n_files.iter().chain(p_new.iter()).any(|nf| {
            nf.segments.iter().any(|seg| {
                let norm = normalize_message_id(&seg.message_id);
                !norm.is_empty() && old_group_msg_ids.contains(norm)
            })
        });
        if shares_msg_id {
            continue;
        }

        let new_member_keys: HashSet<ArchiveMemberKey> = n_files
            .iter()
            .map(|nf| archive_member_key(&nf.filename))
            .collect();

        let overlaps_completed = e_files.iter().any(|ef| {
            is_completed_or_verified(ef)
                && new_member_keys.contains(&archive_member_key(&ef.filename))
        });
        let covers_all_existing = e_files
            .iter()
            .all(|ef| new_member_keys.contains(&archive_member_key(&ef.filename)));

        if overlaps_completed || covers_all_existing {
            replaced_group_count += 1;
            for ef in e_files {
                evicted_fidxs.insert(ef.file_index);
            }
            for p in p_old {
                evicted_fidxs.insert(p.file_index);
            }
        }
    }

    let all_active_existing_replaced = !evicted_fidxs.is_empty()
        && active_existing
            .iter()
            .all(|ef| evicted_fidxs.contains(&ef.file_index));
    let all_archive_groups_replaced =
        replaced_group_count > 0 && replaced_group_count == existing_groups.len();

    RetryEvictionPlan {
        evicted_fidxs,
        all_active_existing_replaced,
        all_archive_groups_replaced,
    }
}

/// Record normalized filenames and candidate PAR2 stems for an incompatibly replaced non-PAR2 file.
pub(super) fn record_replaced_non_par2(
    filename: &str,
    names: &mut HashSet<String>,
    stems: &mut HashSet<String>,
) {
    let full = normalized_filename_key(filename);
    if !full.is_empty() {
        names.insert(full);
    }
    let leaf = trimmed_filename_leaf(filename);
    let leaf_lower = leaf.to_lowercase();
    if leaf_lower.is_empty() {
        return;
    }
    names.insert(leaf_lower.clone());
    stems.insert(leaf_lower.clone());
    if !is_sidecar_filename(leaf) {
        if let Some((stem, ext)) = leaf_lower.rsplit_once('.') {
            if !stem.is_empty() && !ext.is_empty() {
                stems.insert(stem.to_string());
            }
        }
        if let Some(astem) = archive_set_stem(leaf) {
            stems.insert(astem);
        }
    }
}

/// Decoupled PAR2 invalidation run between Pass 1 (non-PAR2 files) and Pass 2 (PAR2 files).
///
/// Evicts any surviving pre-existing PAR2 files (and their transitive `set_id` / `par2_set_stem`
/// siblings) that protect or match any incompatibly replaced non-PAR2 file, unless the PAR2 set
/// shares a normalized Message-ID with an incoming PAR2 file (same-source guard).
#[allow(clippy::too_many_arguments)]
pub(super) fn evict_stale_par2_for_replaced_files_in_tx(
    tx: &Transaction<'_>,
    nzo_id: &str,
    existing_files: &[JobFileRecord],
    disk_ctx: &DiskRetryContext,
    replaced_non_par2_names: &HashSet<String>,
    replaced_non_par2_stems: &HashSet<String>,
    incoming_par2_msg_ids: &HashSet<&str>,
    existing_files_by_fidx: &mut HashMap<usize, JobFileRecord>,
    existing_segs_by_fidx: &mut HashMap<usize, Vec<ExistingSegmentInfo>>,
) -> Result<(HashSet<usize>, Vec<String>)> {
    if replaced_non_par2_names.is_empty() && replaced_non_par2_stems.is_empty() {
        return Ok((HashSet::new(), Vec::new()));
    }

    let surviving_par2: Vec<&JobFileRecord> = existing_files
        .iter()
        .filter(|ef| {
            !ef.deleted
                && existing_files_by_fidx.contains_key(&ef.file_index)
                && disk_ctx.is_par2(ef)
        })
        .collect();
    if surviving_par2.is_empty() {
        return Ok((HashSet::new(), Vec::new()));
    }

    let mut stale_fidxs: HashSet<usize> = HashSet::new();
    for p in &surviving_par2 {
        let protects_replaced = disk_ctx
            .par2_fidx_to_sets
            .get(&p.file_index)
            .is_some_and(|ids| {
                ids.iter().any(|sid| {
                    disk_ctx.set_id_to_protected.get(sid).is_some_and(|prot| {
                        prot.iter().any(|k| replaced_non_par2_names.contains(k))
                    })
                })
            });
        let matches_stem = par2_set_stem(&p.filename).is_some_and(|pstem| {
            replaced_non_par2_stems.contains(&pstem)
                || archive_set_stem(&pstem)
                    .is_some_and(|astem| replaced_non_par2_stems.contains(&astem))
        });
        if protects_replaced || matches_stem {
            stale_fidxs.insert(p.file_index);
        }
    }
    if stale_fidxs.is_empty() {
        return Ok((HashSet::new(), Vec::new()));
    }

    expand_par2_closure(&surviving_par2, None, disk_ctx, &mut stale_fidxs);

    if !incoming_par2_msg_ids.is_empty() {
        let mut protected_fidxs: HashSet<usize> = HashSet::new();
        for p in &surviving_par2 {
            if !stale_fidxs.contains(&p.file_index) {
                continue;
            }
            let shares = existing_segs_by_fidx
                .get(&p.file_index)
                .is_some_and(|segs| {
                    segs.iter().any(|seg| {
                        let norm = normalize_message_id(&seg.message_id);
                        !norm.is_empty() && incoming_par2_msg_ids.contains(norm)
                    })
                });
            if shares {
                protected_fidxs.insert(p.file_index);
            }
        }
        expand_par2_closure(
            &surviving_par2,
            Some(&stale_fidxs),
            disk_ctx,
            &mut protected_fidxs,
        );
        for pf in protected_fidxs {
            stale_fidxs.remove(&pf);
        }
    }

    if stale_fidxs.is_empty() {
        return Ok((HashSet::new(), Vec::new()));
    }

    let evicted_names = evict_planned_files_in_tx(
        tx,
        nzo_id,
        existing_files,
        &stale_fidxs,
        existing_files_by_fidx,
        existing_segs_by_fidx,
    )?;
    Ok((stale_fidxs, evicted_names))
}

/// Evict planned file indices from SQLite (`job_segments`, `job_files`, `clean_restart_files`,
/// `clean_restart_par2`, `postproc_checkpoints`) and from in-memory merge state, returning the
/// evicted filenames for post-commit on-disk cleanup.
pub(super) fn evict_planned_files_in_tx(
    tx: &Transaction<'_>,
    nzo_id: &str,
    existing_files: &[JobFileRecord],
    evicted_fidxs: &HashSet<usize>,
    existing_files_by_fidx: &mut HashMap<usize, JobFileRecord>,
    existing_segs_by_fidx: &mut HashMap<usize, Vec<ExistingSegmentInfo>>,
) -> Result<Vec<String>> {
    if evicted_fidxs.is_empty() {
        return Ok(Vec::new());
    }

    let mut replaced_filenames: Vec<String> = Vec::new();
    for ef in existing_files {
        if !evicted_fidxs.contains(&ef.file_index) {
            continue;
        }
        if !ef.deleted && !replaced_filenames.contains(&ef.filename) {
            replaced_filenames.push(ef.filename.clone());
        }
        let fidx_i64 = ef.file_index as i64;
        tx.execute(
            "DELETE FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, fidx_i64],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM job_files WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, fidx_i64],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM clean_restart_files WHERE nzo_id = ?1 AND file_index = ?2",
            params![nzo_id, fidx_i64],
        )
        .map_err(db_err)?;
        existing_files_by_fidx.remove(&ef.file_index);
        existing_segs_by_fidx.remove(&ef.file_index);
    }

    tx.execute(
        "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
        params![nzo_id],
    )
    .map_err(db_err)?;
    tx.execute(
        "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
        params![nzo_id],
    )
    .map_err(db_err)?;

    Ok(replaced_filenames)
}

pub(super) struct PreRetryJobMeta {
    pub(super) old_password: Option<String>,
    pub(super) old_password_raw: Option<String>,
    pub(super) old_nzb_xml: Option<String>,
    pub(super) old_nzb_xml_raw: Option<String>,
    pub(super) old_original_filename: Option<String>,
    pub(super) old_indexer_password: Option<String>,
    pub(super) old_indexer_password_raw: Option<String>,
}

pub(super) fn load_pre_retry_job_meta(
    tx: &Transaction<'_>,
    nzo_id: &str,
    secret_store: Option<&SecretStore>,
) -> Result<PreRetryJobMeta> {
    let row = tx
        .query_row(
            "SELECT j.password, COALESCE(jp.nzb_xml, j.nzb_xml), j.source_json, j.indexer_password
             FROM jobs j
             LEFT JOIN job_payloads jp ON jp.nzo_id = j.nzo_id
             WHERE j.nzo_id = ?1",
            params![nzo_id],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<super::payload::Xml>>(1)?.map(|v| v.0),
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(db_err)?;

    let Some((old_password_raw, old_nzb_xml_raw, source_json, old_indexer_password_raw)) = row
    else {
        return Ok(PreRetryJobMeta {
            old_password: None,
            old_password_raw: None,
            old_nzb_xml: None,
            old_nzb_xml_raw: None,
            old_original_filename: None,
            old_indexer_password: None,
            old_indexer_password_raw: None,
        });
    };
    let old_password = resolve_password_opt(secret_store, old_password_raw.clone());
    let old_indexer_password = resolve_password_opt(secret_store, old_indexer_password_raw.clone());
    let old_nzb_xml = old_nzb_xml_raw
        .as_deref()
        .map(|xml| resolve_nzb_xml(secret_store, xml))
        .filter(|s| !s.is_empty());
    let old_original_filename = serde_json::from_str::<JobSource>(&source_json)
        .ok()
        .and_then(|s| s.original_filename);
    Ok(PreRetryJobMeta {
        old_password,
        old_password_raw,
        old_nzb_xml,
        old_nzb_xml_raw,
        old_original_filename,
        old_indexer_password,
        old_indexer_password_raw,
    })
}

fn remainder_has_title_content(rest: &str) -> bool {
    let mut s = rest.trim();
    for ext in [
        ".nzb.gz", ".nzb.bz2", ".nzb", ".zip", ".rar", ".7z", ".gz", ".bz2",
    ] {
        let bytes = s.as_bytes();
        let ext_bytes = ext.as_bytes();
        if bytes.len() >= ext_bytes.len()
            && bytes[bytes.len() - ext_bytes.len()..].eq_ignore_ascii_case(ext_bytes)
        {
            s = s[..bytes.len() - ext_bytes.len()].trim();
            break;
        }
    }
    !s.is_empty()
}

fn extract_braced_password_after_cat_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("{{") {
        if let Some((cat, rest)) = after_open.split_once("}}") {
            let cat = cat.trim();
            let rest = rest.trim();
            if !cat.is_empty() && !cat.contains('}') && remainder_has_title_content(rest) {
                return crate::nzb::extract_braced_password(rest);
            }
        }
    }
    crate::nzb::extract_braced_password(trimmed)
}

fn record_retry_password_meta(meta: &mut crate::nzb::NzbMeta, pw: &str) {
    if pw.is_empty() {
        return;
    }
    if meta.password.as_deref().is_none_or(str::is_empty) {
        meta.password = Some(pw.to_string());
        return;
    }
    if meta.password.as_deref() == Some(pw) {
        return;
    }
    let already_recorded = meta
        .extra
        .iter()
        .any(|(k, v)| crate::nzb::is_retry_password_meta_key(k) && v == pw);
    if already_recorded {
        return;
    }
    let key = if !meta
        .extra
        .keys()
        .any(|k| k.eq_ignore_ascii_case("retry_password"))
    {
        "retry_password".to_string()
    } else {
        let mut n = 2usize;
        loop {
            let cand = format!("retry_password_{n}");
            if !meta.extra.keys().any(|k| k.eq_ignore_ascii_case(&cand)) {
                break cand;
            }
            n += 1;
        }
    };
    meta.extra.insert(key, pw.to_string());
}

fn rebuild_active_nzb_xml_in_tx(
    tx: &Transaction<'_>,
    nzo_id: &str,
    old_nzb_xml: Option<&str>,
    new_nzb: &NzbDocument,
    new_auto_pw: Option<&str>,
    all_archive_groups_replaced: bool,
) -> Result<String> {
    let files_sql = format!(
        "SELECT {JOB_FILE_SELECT_COLS} FROM job_files
         WHERE nzo_id = ?1 AND deleted = 0
         ORDER BY file_order ASC, file_index ASC"
    );
    let active_files: Vec<JobFileRecord> =
        query_rows(tx, &files_sql, params![nzo_id], row_to_job_file)?;
    let seg_rows: Vec<(usize, NzbSegment)> = query_rows(
        tx,
        "SELECT file_index, seg_number, message_id, declared_bytes
         FROM job_segments
         WHERE nzo_id = ?1
         ORDER BY file_index ASC, seg_number ASC",
        params![nzo_id],
        |r| {
            Ok((
                r.get::<_, i64>(0)? as usize,
                NzbSegment {
                    number: r.get::<_, i64>(1)? as u32,
                    message_id: r.get(2)?,
                    bytes: r.get::<_, i64>(3)? as u64,
                },
            ))
        },
    )?;
    let mut segs_by_fidx: HashMap<usize, Vec<NzbSegment>> = HashMap::new();
    for (fidx, seg) in seg_rows {
        segs_by_fidx.entry(fidx).or_default().push(seg);
    }

    let files: Vec<NzbFile> = active_files
        .into_iter()
        .map(|f| NzbFile {
            poster: f.poster,
            date: f.post_date,
            subject: f.subject,
            filename: f.filename,
            groups: f.groups,
            segments: segs_by_fidx.remove(&f.file_index).unwrap_or_default(),
        })
        .collect();

    let mut meta = old_nzb_xml
        .and_then(|xml| crate::nzb::parse_nzb(xml.as_bytes(), true).ok())
        .map(|p| p.document.meta)
        .unwrap_or_default();

    if new_nzb.meta.title.as_deref().is_some_and(|s| !s.is_empty()) {
        meta.title = new_nzb.meta.title.clone();
    }
    if all_archive_groups_replaced {
        meta.password = new_auto_pw.map(str::to_string);
        meta.extra
            .retain(|k, _| !crate::nzb::is_retry_password_meta_key(k));
    } else if let Some(pw) = new_auto_pw {
        record_retry_password_meta(&mut meta, pw);
    }
    if new_nzb
        .meta
        .category
        .as_deref()
        .is_some_and(|s| !s.is_empty())
    {
        meta.category = new_nzb.meta.category.clone();
    }
    if !new_nzb.meta.categories.is_empty() {
        meta.categories = new_nzb.meta.categories.clone();
    }
    if !new_nzb.meta.tags.is_empty() {
        meta.tags = new_nzb.meta.tags.clone();
    }
    let mut incoming_retry_pws: Vec<(usize, &str, &str)> = Vec::new();
    for (k, v) in &new_nzb.meta.extra {
        if v.is_empty() {
            continue;
        }
        if let Some(idx) = crate::nzb::retry_password_meta_index(k) {
            incoming_retry_pws.push((idx, k.as_str(), v.as_str()));
        } else {
            meta.extra.insert(k.clone(), v.clone());
        }
    }
    incoming_retry_pws.sort_by_key(|(idx, k, _)| (*idx, *k));
    for (_, _, pw) in incoming_retry_pws {
        record_retry_password_meta(&mut meta, pw);
    }

    let content_hash = NzbDocument::compute_content_hash(&files);
    let doc = NzbDocument {
        meta,
        files,
        content_hash,
    };
    Ok(doc.to_xml())
}

pub(super) struct RetryPasswordReconcileCtx<'a> {
    pub(super) nzo_id: &'a str,
    pub(super) pre_meta: &'a PreRetryJobMeta,
    pub(super) new_nzb: &'a NzbDocument,
    pub(super) explicit_password: Option<&'a str>,
    pub(super) plan: &'a RetryEvictionPlan,
    pub(super) any_replaced_or_evicted: bool,
    pub(super) secret_store: Option<&'a SecretStore>,
}

/// Reconcile `jobs.password`, `jobs.indexer_password`, and `jobs.nzb_xml` after a retry merge.
pub(super) fn reconcile_retry_password_and_nzb_in_tx(
    tx: &Transaction<'_>,
    ctx: &RetryPasswordReconcileCtx<'_>,
    reclaim_candidates: &mut Vec<String>,
) -> Result<()> {
    let RetryPasswordReconcileCtx {
        nzo_id,
        pre_meta,
        new_nzb,
        explicit_password,
        plan,
        any_replaced_or_evicted,
        secret_store,
    } = *ctx;
    let mut old_auto_passwords: Vec<String> = Vec::new();
    if let Some(pw) = pre_meta
        .old_nzb_xml
        .as_deref()
        .and_then(crate::nzb::extract_nzb_meta_password)
        .filter(|s| !s.is_empty())
    {
        old_auto_passwords.push(pw);
    }
    if let Some(orig_name) = pre_meta.old_original_filename.as_deref() {
        if let Some(pw) =
            extract_braced_password_after_cat_prefix(orig_name).filter(|s| !s.is_empty())
        {
            old_auto_passwords.push(pw);
        }
        if let Some(pw) = crate::nzb::extract_braced_password(orig_name).filter(|s| !s.is_empty()) {
            old_auto_passwords.push(pw);
        }
    }
    if let Some(pw) = pre_meta
        .old_indexer_password
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        old_auto_passwords.push(pw.to_string());
    }
    if let Some(xml) = pre_meta.old_nzb_xml.as_deref() {
        if let Ok(parsed) = crate::nzb::parse_nzb(xml.as_bytes(), true) {
            if let Some(pw) = parsed
                .document
                .meta
                .title
                .as_deref()
                .and_then(extract_braced_password_after_cat_prefix)
                .filter(|s| !s.is_empty())
            {
                old_auto_passwords.push(pw);
            }
        }
    }

    let old_pw_is_empty = pre_meta.old_password.as_deref().is_none_or(str::is_empty);
    let old_pw_is_auto = pre_meta
        .old_password
        .as_deref()
        .is_some_and(|pw| old_auto_passwords.iter().any(|ap| ap == pw));

    let new_auto_pw: Option<String> = new_nzb
        .meta
        .password
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            new_nzb
                .meta
                .title
                .as_deref()
                .and_then(extract_braced_password_after_cat_prefix)
        });

    let mut active_pw_ref = pre_meta.old_password_raw.clone();
    if let Some(pw) = explicit_password {
        let protected = protect_password_reusing(
            secret_store,
            pre_meta.old_password_raw.as_deref(),
            Some(pw),
            reclaim_candidates,
        )?;
        active_pw_ref = protected.clone();
        tx.execute(
            "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
            params![nzo_id, protected],
        )
        .map_err(db_err)?;
    } else if plan.all_archive_groups_replaced {
        if old_pw_is_empty || old_pw_is_auto {
            let protected = protect_password_reusing(
                secret_store,
                pre_meta.old_password_raw.as_deref(),
                new_auto_pw.as_deref(),
                reclaim_candidates,
            )?;
            active_pw_ref = protected.clone();
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, protected],
            )
            .map_err(db_err)?;
        }
    } else if old_pw_is_empty {
        if let Some(ref npw) = new_auto_pw {
            let protected = protect_password_reusing(
                secret_store,
                pre_meta.old_password_raw.as_deref(),
                Some(npw.as_str()),
                reclaim_candidates,
            )?;
            active_pw_ref = protected.clone();
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, protected],
            )
            .map_err(db_err)?;
        }
    }

    if plan.all_archive_groups_replaced {
        if let Some(ref old_idx) = pre_meta.old_indexer_password_raw {
            if is_secret_ref(old_idx) {
                reclaim_candidates.push(old_idx.clone());
            }
        }
        tx.execute(
            "UPDATE jobs SET indexer_password = NULL WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(db_err)?;
    }

    let mut existing_meta_passwords = pre_meta
        .old_nzb_xml
        .as_deref()
        .map(crate::nzb::extract_nzb_meta_passwords)
        .unwrap_or_default();
    if let Some(old_pw) = pre_meta.old_password.as_deref().filter(|s| !s.is_empty()) {
        if !existing_meta_passwords.iter().any(|p| p == old_pw) {
            existing_meta_passwords.push(old_pw.to_string());
        }
    }
    let has_new_distinct_password = new_auto_pw
        .as_deref()
        .is_some_and(|npw| !existing_meta_passwords.iter().any(|p| p == npw))
        || new_nzb.meta.extra.iter().any(|(k, v)| {
            crate::nzb::is_retry_password_meta_key(k)
                && !v.is_empty()
                && !existing_meta_passwords.iter().any(|p| p == v)
        });

    let hint_refs: Vec<&str> = active_pw_ref
        .as_deref()
        .filter(|s| is_secret_ref(s))
        .into_iter()
        .collect();
    if plan.all_active_existing_replaced {
        let xml = protect_nzb_xml_reusing(
            secret_store,
            pre_meta.old_nzb_xml_raw.as_deref(),
            &hint_refs,
            &new_nzb.to_xml(),
            reclaim_candidates,
        )?;
        upsert_job_payload(tx, nzo_id, &xml)?;
        tx.execute(
            "UPDATE jobs SET nzb_xml = NULL WHERE nzo_id = ?1 AND nzb_xml IS NOT NULL",
            params![nzo_id],
        )
        .map_err(db_err)?;
    } else if !plan.evicted_fidxs.is_empty() || any_replaced_or_evicted || has_new_distinct_password
    {
        let rebuilt_xml = rebuild_active_nzb_xml_in_tx(
            tx,
            nzo_id,
            pre_meta.old_nzb_xml.as_deref(),
            new_nzb,
            new_auto_pw.as_deref(),
            plan.all_archive_groups_replaced,
        )?;
        let protected_xml = protect_nzb_xml_reusing(
            secret_store,
            pre_meta.old_nzb_xml_raw.as_deref(),
            &hint_refs,
            &rebuilt_xml,
            reclaim_candidates,
        )?;
        upsert_job_payload(tx, nzo_id, &protected_xml)?;
        tx.execute(
            "UPDATE jobs SET nzb_xml = NULL WHERE nzo_id = ?1 AND nzb_xml IS NOT NULL",
            params![nzo_id],
        )
        .map_err(db_err)?;
    }

    Ok(())
}
