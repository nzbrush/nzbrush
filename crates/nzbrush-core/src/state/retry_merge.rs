use super::sql::{db_err, normalize_message_id, normalized_filename_key, query_rows, row_to_job_file, ExistingSegmentInfo};
use super::{JobFileRecord, JobSource, SegmentState};
use crate::error::Result;
use crate::nzb::{NzbDocument, NzbFile, NzbSegment};
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Extract the lowercase archive-set stem from a basename when the filename belongs to a
/// recognized archive or split-volume naming family.
pub(super) fn archive_set_stem(filename: &str) -> Option<String> {
    let leaf = filename.rsplit(['/', '\\']).next().unwrap_or(filename).trim();
    if leaf.is_empty() {
        return None;
    }
    let lower = leaf.to_lowercase();

    if let Some(before_rar) = lower.strip_suffix(".rar") {
        if let Some((stem, part_digits)) = before_rar.rsplit_once(".part") {
            if !stem.is_empty()
                && !part_digits.is_empty()
                && part_digits.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(stem.to_string());
            }
        }
        return (!before_rar.is_empty()).then(|| before_rar.to_string());
    }
    if let Some(stem) = lower.strip_suffix(".7z") {
        return (!stem.is_empty()).then(|| stem.to_string());
    }
    if let Some(stem) = lower.strip_suffix(".zip") {
        return (!stem.is_empty()).then(|| stem.to_string());
    }

    let (stem, ext) = lower.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    let ext_bytes = ext.as_bytes();
    if ext_bytes.iter().all(u8::is_ascii_digit) {
        if let Some(base) = stem.strip_suffix(".7z") {
            return (!base.is_empty()).then(|| base.to_string());
        }
        if let Some(base) = stem.strip_suffix(".zip") {
            return (!base.is_empty()).then(|| base.to_string());
        }
        if ext_bytes.len() == 3 {
            return Some(stem.to_string());
        }
        return None;
    }
    if (3..=4).contains(&ext_bytes.len())
        && matches!(ext_bytes[0], b'r' | b's' | b't' | b'z')
        && ext_bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return Some(stem.to_string());
    }
    None
}

/// Extract the lowercase PAR2 set stem from a basename, stripping `.par2` and any
/// trailing `.vol<digits>+<digits>` or `.vol<digits>-<digits>` recovery volume suffix.
pub(super) fn par2_set_stem(filename: &str) -> Option<String> {
    let leaf = filename.rsplit(['/', '\\']).next().unwrap_or(filename).trim();
    if leaf.is_empty() {
        return None;
    }
    let lower = leaf.to_lowercase();
    let without_par2 = lower.strip_suffix(".par2")?;
    if without_par2.is_empty() {
        return None;
    }
    if let Some((base, vol_part)) = without_par2.rsplit_once(".vol") {
        if !base.is_empty() {
            let valid_vol = vol_part
                .split_once('+')
                .or_else(|| vol_part.split_once('-'))
                .is_some_and(|(a, b)| {
                    !a.is_empty()
                        && !b.is_empty()
                        && a.bytes().all(|c| c.is_ascii_digit())
                        && b.bytes().all(|c| c.is_ascii_digit())
                });
            if valid_vol {
                return Some(base.to_string());
            }
        }
    }
    Some(without_par2.to_string())
}

fn par2_matches_named_stem(par2_filename: &str, archive_stem: &str) -> bool {
    let Some(pstem) = par2_set_stem(par2_filename) else {
        return false;
    };
    pstem == archive_stem || archive_set_stem(&pstem).as_deref() == Some(archive_stem)
}

fn is_extensionless_basename(filename: &str) -> bool {
    let leaf = filename.rsplit(['/', '\\']).next().unwrap_or(filename).trim();
    !leaf.is_empty() && !leaf.contains('.')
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ArchiveGroupId {
    Named(String),
    Obfuscated,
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

/// Plan per-archive-set evictions for a supplemental/replacement retry NZB.
///
/// Each existing archive group (named stem or obfuscated archive family) is evaluated
/// independently: untouched groups are preserved, groups sharing any Message-ID within the
/// group stay in additive Mode A, and incompatible archive replacements evict only that
/// group's volumes and associated PAR2 files (including joint on-disk PAR2 sets).
pub(super) fn plan_archive_group_evictions(
    work_dir: &Path,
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

    let has_work_dir = !work_dir.as_os_str().is_empty();
    let mut existing_is_par2: HashMap<usize, bool> = HashMap::with_capacity(active_existing.len());
    let mut existing_has_archive_magic: HashMap<usize, bool> =
        HashMap::with_capacity(active_existing.len());
    let mut par2_set_ids_by_fidx: HashMap<usize, Vec<[u8; 16]>> = HashMap::new();
    let mut protected_files_by_set_id: HashMap<[u8; 16], HashSet<String>> = HashMap::new();

    for ef in &active_existing {
        let (buf, n) = if has_work_dir {
            read_file_magic(&work_dir.join(&ef.filename))
        } else {
            ([0u8; 8], 0)
        };
        let is_par2 = ef.is_par2 || is_par2_magic(&buf[..n]);
        let has_arch_magic = !is_par2 && is_archive_magic(&buf[..n]);
        existing_is_par2.insert(ef.file_index, is_par2);
        existing_has_archive_magic.insert(ef.file_index, has_arch_magic);

        if is_par2 && has_work_dir {
            let path = work_dir.join(&ef.filename);
            if path.is_file() {
                if let Ok(sets) = crate::par2::load_par2_metadata_files(std::slice::from_ref(&path))
                {
                    for (set_id, par2_set) in sets {
                        par2_set_ids_by_fidx
                            .entry(ef.file_index)
                            .or_default()
                            .push(set_id);
                        let prot = protected_files_by_set_id.entry(set_id).or_default();
                        for fd in par2_set.files.values() {
                            prot.insert(normalized_filename_key(&fd.filename));
                            let leaf = fd.filename.rsplit(['/', '\\']).next().unwrap_or(&fd.filename);
                            prot.insert(normalized_filename_key(leaf));
                        }
                    }
                }
            }
        }
    }

    let any_extensionless_archive_magic = active_existing.iter().any(|ef| {
        !existing_is_par2[&ef.file_index]
            && existing_has_archive_magic[&ef.file_index]
            && is_extensionless_basename(&ef.filename)
    });
    let magic_file_keys: HashSet<String> = active_existing
        .iter()
        .filter(|ef| existing_has_archive_magic[&ef.file_index])
        .flat_map(|ef| {
            let full = normalized_filename_key(&ef.filename);
            let leaf = normalized_filename_key(
                ef.filename.rsplit(['/', '\\']).next().unwrap_or(&ef.filename),
            );
            [full, leaf]
        })
        .collect();
    let files_protected_by_archive_par2: HashSet<String> = protected_files_by_set_id
        .values()
        .filter(|prot| prot.iter().any(|k| magic_file_keys.contains(k)))
        .flat_map(|prot| prot.iter().cloned())
        .collect();

    let mut existing_groups: HashMap<ArchiveGroupId, Vec<&JobFileRecord>> = HashMap::new();
    let mut existing_obfuscated_keys: HashSet<String> = HashSet::new();
    let mut existing_par2_files: Vec<&JobFileRecord> = Vec::new();

    for ef in &active_existing {
        if existing_is_par2[&ef.file_index] {
            existing_par2_files.push(ef);
            continue;
        }
        let norm_key = normalized_filename_key(&ef.filename);
        let group_id = if let Some(stem) = archive_set_stem(&ef.filename) {
            Some(ArchiveGroupId::Named(stem))
        } else if existing_has_archive_magic[&ef.file_index]
            || (is_extensionless_basename(&ef.filename)
                && (any_extensionless_archive_magic
                    || files_protected_by_archive_par2.contains(&norm_key)))
        {
            existing_obfuscated_keys.insert(norm_key);
            Some(ArchiveGroupId::Obfuscated)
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
        let group_id = if let Some(stem) = archive_set_stem(&nf.filename) {
            Some(ArchiveGroupId::Named(stem))
        } else if existing_obfuscated_keys.contains(&normalized_filename_key(&nf.filename)) {
            Some(ArchiveGroupId::Obfuscated)
        } else {
            None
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
            e_keys.insert(normalized_filename_key(&ef.filename));
            let leaf = ef.filename.rsplit(['/', '\\']).next().unwrap_or(&ef.filename);
            e_keys.insert(normalized_filename_key(leaf));
        }

        let mut p_old_fidxs: HashSet<usize> = HashSet::new();
        for p in &existing_par2_files {
            let protects_group = par2_set_ids_by_fidx.get(&p.file_index).is_some_and(|ids| {
                ids.iter().any(|sid| {
                    protected_files_by_set_id
                        .get(sid)
                        .is_some_and(|prot| prot.iter().any(|k| e_keys.contains(k)))
                })
            });
            let matches_stem = match gid {
                ArchiveGroupId::Named(stem) => par2_matches_named_stem(&p.filename, stem),
                ArchiveGroupId::Obfuscated => false,
            };
            if protects_group || matches_stem {
                p_old_fidxs.insert(p.file_index);
            }
        }

        loop {
            let mut seed_set_ids: HashSet<[u8; 16]> = HashSet::new();
            let mut seed_stems: HashSet<String> = HashSet::new();
            for p in &existing_par2_files {
                if !p_old_fidxs.contains(&p.file_index) {
                    continue;
                }
                if let Some(ids) = par2_set_ids_by_fidx.get(&p.file_index) {
                    seed_set_ids.extend(ids.iter().copied());
                }
                if let Some(stem) = par2_set_stem(&p.filename) {
                    seed_stems.insert(stem);
                }
            }
            let mut added_any = false;
            for p in &existing_par2_files {
                if p_old_fidxs.contains(&p.file_index) {
                    continue;
                }
                let shares_set_id = par2_set_ids_by_fidx
                    .get(&p.file_index)
                    .is_some_and(|ids| ids.iter().any(|sid| seed_set_ids.contains(sid)));
                let shares_stem =
                    par2_set_stem(&p.filename).is_some_and(|s| seed_stems.contains(&s));
                if shares_set_id || shares_stem {
                    p_old_fidxs.insert(p.file_index);
                    added_any = true;
                }
            }
            if !added_any {
                break;
            }
        }

        let p_old: Vec<&JobFileRecord> = existing_par2_files
            .iter()
            .copied()
            .filter(|p| p_old_fidxs.contains(&p.file_index))
            .collect();
        let p_old_keys: HashSet<String> = p_old
            .iter()
            .map(|p| normalized_filename_key(&p.filename))
            .collect();

        // Associate incoming PAR2 files P_new(G).
        let p_new: Vec<&NzbFile> = incoming_par2_files
            .iter()
            .copied()
            .filter(|p| {
                let matches_stem = match gid {
                    ArchiveGroupId::Named(stem) => par2_matches_named_stem(&p.filename, stem),
                    ArchiveGroupId::Obfuscated => false,
                };
                matches_stem || p_old_keys.contains(&normalized_filename_key(&p.filename))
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

        let new_non_par2_keys: HashSet<String> = n_files
            .iter()
            .map(|nf| normalized_filename_key(&nf.filename))
            .collect();
        let new_par2_keys: HashSet<String> = p_new
            .iter()
            .map(|p| normalized_filename_key(&p.filename))
            .collect();

        let overlaps_completed = e_files.iter().any(|ef| {
            is_completed_or_verified(ef)
                && new_non_par2_keys.contains(&normalized_filename_key(&ef.filename))
        });
        let covers_all_existing = e_files
            .iter()
            .all(|ef| new_non_par2_keys.contains(&normalized_filename_key(&ef.filename)));
        let overlaps_par2 = p_old
            .iter()
            .any(|p| new_par2_keys.contains(&normalized_filename_key(&p.filename)));
        let has_completed_outside_new = e_files.iter().any(|ef| {
            is_completed_or_verified(ef)
                && !new_non_par2_keys.contains(&normalized_filename_key(&ef.filename))
        });
        let replaces_incomplete_from_first = !has_completed_outside_new
            && new_non_par2_keys.len() >= 2
            && e_files
                .first()
                .is_some_and(|first| new_non_par2_keys.contains(&normalized_filename_key(&first.filename)));

        if overlaps_completed || covers_all_existing || overlaps_par2 || replaces_incomplete_from_first
        {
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
    pub(super) work_dir: std::path::PathBuf,
    pub(super) old_password: Option<String>,
    pub(super) old_nzb_xml: Option<String>,
    pub(super) old_original_filename: Option<String>,
    pub(super) old_indexer_password: Option<String>,
}

pub(super) fn load_pre_retry_job_meta(
    tx: &Transaction<'_>,
    nzo_id: &str,
) -> Result<PreRetryJobMeta> {
    let row = tx
        .query_row(
            "SELECT work_dir, password, nzb_xml, source_json, indexer_password
             FROM jobs WHERE nzo_id = ?1",
            params![nzo_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(db_err)?;

    let Some((work_dir, old_password, old_nzb_xml, source_json, old_indexer_password)) = row else {
        return Ok(PreRetryJobMeta {
            work_dir: std::path::PathBuf::new(),
            old_password: None,
            old_nzb_xml: None,
            old_original_filename: None,
            old_indexer_password: None,
        });
    };
    let old_original_filename = serde_json::from_str::<JobSource>(&source_json)
        .ok()
        .and_then(|s| s.original_filename);
    Ok(PreRetryJobMeta {
        work_dir: std::path::PathBuf::from(work_dir),
        old_password,
        old_nzb_xml,
        old_original_filename,
        old_indexer_password,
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

fn rebuild_active_nzb_xml_in_tx(
    tx: &Transaction<'_>,
    nzo_id: &str,
    old_nzb_xml: Option<&str>,
    new_nzb: &NzbDocument,
    new_auto_pw: Option<&str>,
    all_archive_groups_replaced: bool,
) -> Result<String> {
    let active_files: Vec<JobFileRecord> = query_rows(
        tx,
        "SELECT nzo_id, file_index, filename, subject, poster, post_date, declared_bytes,
                actual_total_size, declared_crc32, groups_json, is_par2, is_par2_recovery,
                completed, deleted
         FROM job_files
         WHERE nzo_id = ?1 AND deleted = 0
         ORDER BY file_order ASC, file_index ASC",
        params![nzo_id],
        row_to_job_file,
    )?;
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
    } else if let Some(pw) = new_auto_pw {
        meta.password = Some(pw.to_string());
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
    for (k, v) in &new_nzb.meta.extra {
        if !v.is_empty() {
            meta.extra.insert(k.clone(), v.clone());
        }
    }

    let content_hash = NzbDocument::compute_content_hash(&files);
    let doc = NzbDocument {
        meta,
        files,
        content_hash,
    };
    Ok(doc.to_xml())
}

/// Reconcile `jobs.password`, `jobs.indexer_password`, and `jobs.nzb_xml` after a retry merge.
pub(super) fn reconcile_retry_password_and_nzb_in_tx(
    tx: &Transaction<'_>,
    nzo_id: &str,
    pre_meta: &PreRetryJobMeta,
    new_nzb: &NzbDocument,
    explicit_password: Option<&str>,
    plan: &RetryEvictionPlan,
) -> Result<()> {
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
        if let Some(pw) = extract_braced_password_after_cat_prefix(orig_name).filter(|s| !s.is_empty())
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

    if let Some(pw) = explicit_password {
        tx.execute(
            "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
            params![nzo_id, pw],
        )
        .map_err(db_err)?;
    } else if plan.all_archive_groups_replaced {
        if old_pw_is_empty || old_pw_is_auto {
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, new_auto_pw.as_deref()],
            )
            .map_err(db_err)?;
        }
    } else if old_pw_is_empty {
        if let Some(ref npw) = new_auto_pw {
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, npw],
            )
            .map_err(db_err)?;
        }
    }

    if plan.all_archive_groups_replaced {
        tx.execute(
            "UPDATE jobs SET indexer_password = NULL WHERE nzo_id = ?1",
            params![nzo_id],
        )
        .map_err(db_err)?;
    }

    if plan.all_active_existing_replaced {
        let xml = new_nzb.to_xml();
        tx.execute(
            "UPDATE jobs SET nzb_xml = ?2 WHERE nzo_id = ?1",
            params![nzo_id, xml],
        )
        .map_err(db_err)?;
    } else if !plan.evicted_fidxs.is_empty() {
        let rebuilt_xml = rebuild_active_nzb_xml_in_tx(
            tx,
            nzo_id,
            pre_meta.old_nzb_xml.as_deref(),
            new_nzb,
            new_auto_pw.as_deref(),
            plan.all_archive_groups_replaced,
        )?;
        tx.execute(
            "UPDATE jobs SET nzb_xml = ?2 WHERE nzo_id = ?1",
            params![nzo_id, rebuilt_xml],
        )
        .map_err(db_err)?;
    }

    Ok(())
}
