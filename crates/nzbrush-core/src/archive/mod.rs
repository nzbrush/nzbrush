mod extract_observer;
mod formats;
mod io_helpers;
pub mod rar;
mod rar_extract;
pub mod rar_recovery;
mod sevenz;
#[cfg(test)]
mod tests;
mod zip_split;

pub use extract_observer::{
    register_unpack_par2_cache, with_nested_par2_extract_observer, ScopedUnpackPar2CacheGuard,
};
pub use io_helpers::{
    detect_archive_format, parse_zip_volume_path, resolve_password_candidates,
    safe_join_extract_path, strip_split_volume_dedup_suffix, ArchiveFormat,
    DirectUnpackCompletedSet, DirectUnpackMultiSetMeta, ExtractOptions, ExtractOutcome,
    ExtractReport, PasswordCandidate,
};
pub(crate) use io_helpers::{is_appledouble, parse_z_split_volume_path};
pub use rar::{create_rar4_volumes_real, create_rar5_volumes};
pub use rar_extract::{
    create_rar4_volumes, discover_rar_volumes, discover_rar_volumes_with_passwords,
    effective_rar_set_key, is_first_rar_volume, parse_rar_volume_name, rar_volume_order,
    read_rar_stored_entries, select_rar_entrypoints_with_passwords, sort_rar_volumes_within_sets,
    strip_dedup_numeric_suffix, DirectUnpacker, ParsedRarVolume, RarVolumeScheme,
};
#[cfg(any(test, feature = "test-support"))]
pub use sevenz::create_7z_volumes;
pub use sevenz::{
    discover_7z_volumes, is_7z_continuation_volume, parse_7z_volume_name, parse_7z_volume_path,
    select_7z_entrypoints, ParsedSevenZVolume, SevenZVolumeSetError,
};

use crate::error::{NzbError, Result};
use crate::par2::{
    is_par2_filename, is_par2_recovery_filename, normalize_lexical_path, NestedPar2Cache,
};
use bzip2::read::BzDecoder;
use extract_observer::{lookup_unpack_par2_cache, ExtractWriteObserverGuard};
use flate2::read::GzDecoder;
use formats::{extract_tar, extract_zip};
use io_helpers::{check_cancelled, is_cancelled, CancellableReader};
use rar_extract::{discover_rar_set_with_passwords, extract_rar_set_volumes};
use sevenz::{extract_7z_volumes, MultiVolumeReader};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use zip_split::{discover_zip_volume_plan, SplitZipReader};

const MAX_PRESCAN_PAR2_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PRESCAN_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PRESCAN_7Z_SOLID_FOLDER_BYTES: u64 = 32 * 1024 * 1024;

pub fn extract_archive_set(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
) -> Result<ExtractOutcome> {
    extract_archive_set_with_options(
        first_volume,
        all_dir_files,
        dest_dir,
        ExtractOptions {
            flat,
            keep_broken: false,
        },
        passwords,
        None,
    )
}

/// Extract an archive with cooperative cancellation via `cancel`.
/// Returns `Err(NzbError::Cancelled)` promptly when `cancel` becomes `true`.
pub fn extract_archive_set_cancellable(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    extract_archive_set_with_options(
        first_volume,
        all_dir_files,
        dest_dir,
        ExtractOptions {
            flat,
            keep_broken: false,
        },
        passwords,
        cancel,
    )
}

/// Extract an archive into an isolated parallel staging slot directory while capturing each
/// created output file's original pre-collision desired target path inside `slot_dir`, so
/// [`ExtractReport::relocate_from_slot_dir_with_desired`] resolves collisions identically to
/// sequential extraction into the shared destination directory.
pub fn extract_archive_set_into_slot(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    slot_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<(ExtractOutcome, std::collections::HashMap<PathBuf, PathBuf>)> {
    let obs_guard = lookup_unpack_par2_cache(slot_dir).map(|(unpack_root, cache)| {
        let norm_slot = normalize_lexical_path(slot_dir);
        let dest_root = norm_slot
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(unpack_root);
        ExtractWriteObserverGuard::maybe_activate(cache, Some((norm_slot, dest_root)))
    });
    let (res, desired_targets) = io_helpers::capture_slot_desired_targets(|| {
        extract_archive_set_with_options(
            first_volume,
            all_dir_files,
            slot_dir,
            options,
            passwords,
            cancel,
        )
    });
    let commit_ok = matches!(
        res,
        Ok(ExtractOutcome::Success(_) | ExtractOutcome::PartialCorrupt { .. })
    );
    if let Some(g) = obs_guard {
        g.finish(commit_ok);
    }
    res.map(|outcome| (outcome, desired_targets))
}

/// Extract an archive with full extraction options (`flat`, `keep_broken`) and cooperative
/// cancellation via `cancel`.
pub fn extract_archive_set_with_options(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    std::fs::create_dir_all(dest_dir)?;
    let fmt = detect_archive_format(first_volume).ok_or_else(|| {
        NzbError::Archive(format!("Unrecognized archive: {}", first_volume.display()))
    })?;

    let obs_guard = lookup_unpack_par2_cache(dest_dir)
        .map(|(_, cache)| ExtractWriteObserverGuard::maybe_activate(cache, None));

    let res = match fmt {
        ArchiveFormat::Tar => extract_tar(
            CancellableReader::new(File::open(first_volume)?, cancel),
            first_volume,
            dest_dir,
            options,
            fmt,
            cancel,
        ),
        ArchiveFormat::TarGz => {
            let dec = GzDecoder::new(CancellableReader::new(File::open(first_volume)?, cancel));
            extract_tar(dec, first_volume, dest_dir, options, fmt, cancel)
        }
        ArchiveFormat::TarBz2 => {
            let dec = BzDecoder::new(CancellableReader::new(File::open(first_volume)?, cancel));
            extract_tar(dec, first_volume, dest_dir, options, fmt, cancel)
        }
        ArchiveFormat::Zip => extract_zip(
            first_volume,
            all_dir_files,
            dest_dir,
            options,
            passwords,
            cancel,
        ),
        ArchiveFormat::SevenZ => extract_7z_volumes(
            first_volume,
            all_dir_files,
            dest_dir,
            options,
            passwords,
            cancel,
        ),
        ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
            let discovered =
                discover_rar_set_with_passwords(first_volume, all_dir_files, passwords, cancel)?;
            extract_rar_set_volumes(&discovered, dest_dir, options, passwords, fmt, cancel)
        }
    };

    let commit_ok = matches!(
        res,
        Ok(ExtractOutcome::Success(_) | ExtractOutcome::PartialCorrupt { .. })
    );
    if let Some(g) = obs_guard {
        g.finish(commit_ok);
    }
    res
}

fn resolve_prescan_par2_dir(
    dest_dir: &Path,
    entry_name: &str,
    flat: bool,
) -> Option<(PathBuf, bool)> {
    let base = entry_name.rsplit(['/', '\\']).next().unwrap_or(entry_name);
    if !is_par2_filename(base) {
        return None;
    }
    let is_rec = is_par2_recovery_filename(base);
    let target_path = safe_join_extract_path(dest_dir, entry_name, flat).ok()?;
    let target_dir = target_path.parent().unwrap_or(dest_dir).to_path_buf();
    Some((target_dir, is_rec))
}

fn read_bounded_entry<R: Read>(reader: R, expected_size: u64) -> Option<Vec<u8>> {
    if expected_size == 0 || expected_size > MAX_PRESCAN_PAR2_ENTRY_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(expected_size as usize);
    let n = reader
        .take(MAX_PRESCAN_PAR2_ENTRY_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    (n as u64 == expected_size).then_some(buf)
}

fn prescan_tar_par2(
    first_volume: &Path,
    dest_dir: &Path,
    flat: bool,
    cache: &mut NestedPar2Cache,
    cancel: Option<&AtomicBool>,
) -> usize {
    let Ok(file) = File::open(first_volume) else {
        return 0;
    };
    let mut ar = tar::Archive::new(CancellableReader::new(file, cancel));
    let Ok(entries) = ar.entries_with_seek() else {
        return 0;
    };
    let mut budget_used = 0u64;
    let mut registered = 0usize;
    let mut dirs_with_index: HashSet<PathBuf> = HashSet::new();
    let mut deferred_rec: Vec<(u64, u64, PathBuf)> = Vec::new();

    for entry_res in entries {
        if is_cancelled(cancel) {
            return registered;
        }
        let Ok(entry) = entry_res else {
            break;
        };
        if entry.header().entry_type().is_dir()
            || entry.header().entry_type().is_symlink()
            || entry.header().entry_type().is_hard_link()
        {
            continue;
        }
        let size = entry.size();
        if size == 0 || size > MAX_PRESCAN_PAR2_ENTRY_BYTES {
            continue;
        }
        let Ok(path_cow) = entry.path() else {
            continue;
        };
        let path_str = path_cow.to_string_lossy().into_owned();
        let Some((target_dir, is_rec)) = resolve_prescan_par2_dir(dest_dir, &path_str, flat) else {
            continue;
        };
        if is_rec {
            deferred_rec.push((entry.raw_file_position(), size, target_dir));
            continue;
        }
        if budget_used.saturating_add(size) > MAX_PRESCAN_TOTAL_BYTES {
            continue;
        }
        if let Some(buf) = read_bounded_entry(entry, size) {
            budget_used += size;
            let added = cache.register_par2_index_bytes(&target_dir, &buf);
            if added > 0 {
                dirs_with_index.insert(target_dir);
                registered += added;
            }
        }
    }

    if !deferred_rec.is_empty() && budget_used < MAX_PRESCAN_TOTAL_BYTES {
        if let Ok(mut raw) = File::open(first_volume) {
            for (pos, size, target_dir) in deferred_rec {
                if is_cancelled(cancel) || dirs_with_index.contains(&target_dir) {
                    continue;
                }
                if budget_used.saturating_add(size) > MAX_PRESCAN_TOTAL_BYTES {
                    break;
                }
                if raw.seek(SeekFrom::Start(pos)).is_ok() {
                    if let Some(buf) = read_bounded_entry(&mut raw, size) {
                        budget_used += size;
                        registered += cache.register_par2_index_bytes(&target_dir, &buf);
                    }
                }
            }
        }
    }
    registered
}

fn prescan_zip_par2(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    cache: &mut NestedPar2Cache,
    cancel: Option<&AtomicBool>,
) -> usize {
    let Ok(plan) = discover_zip_volume_plan(first_volume, all_dir_files) else {
        return 0;
    };
    let primary = plan.primary_volumes();
    let reader = if plan.is_pkware_multidisk() {
        let Ok(r) = SplitZipReader::open_pkware_multidisk(&primary) else {
            return 0;
        };
        r
    } else {
        let Ok(r) = SplitZipReader::open_concatenated(&primary) else {
            return 0;
        };
        r
    };
    let Ok(mut za) = zip::ZipArchive::new(CancellableReader::new(reader, cancel)) else {
        return 0;
    };

    let mut cands: Vec<(bool, u64, usize, PathBuf)> = Vec::new();
    for idx in 0..za.len() {
        if is_cancelled(cancel) {
            return 0;
        }
        let Ok(raw_entry) = za.by_index_raw(idx) else {
            continue;
        };
        if raw_entry.is_dir() {
            continue;
        }
        let size = raw_entry.size();
        if size == 0 || size > MAX_PRESCAN_PAR2_ENTRY_BYTES {
            continue;
        }
        if let Some((target_dir, is_rec)) =
            resolve_prescan_par2_dir(dest_dir, raw_entry.name(), flat)
        {
            cands.push((is_rec, size, idx, target_dir));
        }
    }
    if cands.is_empty() {
        return 0;
    }
    cands.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut budget_used = 0u64;
    let mut registered = 0usize;
    let mut dirs_with_index: HashSet<PathBuf> = HashSet::new();

    for (is_rec, size, idx, target_dir) in cands {
        if is_cancelled(cancel) {
            break;
        }
        if is_rec && dirs_with_index.contains(&target_dir) {
            continue;
        }
        if budget_used.saturating_add(size) > MAX_PRESCAN_TOTAL_BYTES {
            continue;
        }
        let mut decoded = {
            let plain_opt = za.by_index(idx).ok();
            plain_opt.and_then(|zf| read_bounded_entry(zf, size))
        };
        if decoded.is_none() {
            for pw in passwords {
                let dec_opt = za.by_index_decrypt(idx, pw.value.as_bytes()).ok();
                if let Some(zf) = dec_opt {
                    if let Some(buf) = read_bounded_entry(zf, size) {
                        decoded = Some(buf);
                        break;
                    }
                }
            }
        }
        if let Some(buf) = decoded {
            budget_used += size;
            let added = cache.register_par2_index_bytes(&target_dir, &buf);
            if added > 0 {
                if !is_rec {
                    dirs_with_index.insert(target_dir);
                }
                registered += added;
            }
        }
    }
    registered
}

fn prescan_7z_par2(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    cache: &mut NestedPar2Cache,
    cancel: Option<&AtomicBool>,
) -> usize {
    let Ok(volumes) = discover_7z_volumes(first_volume, all_dir_files) else {
        return 0;
    };
    let mut pw_list: Vec<sevenz_rust::Password> = Vec::with_capacity(passwords.len() + 1);
    pw_list.push(sevenz_rust::Password::empty());
    for pw in passwords {
        pw_list.push(sevenz_rust::Password::from(pw.value.as_str()));
    }

    for pw in pw_list {
        if is_cancelled(cancel) {
            return 0;
        }
        let Ok(multi) = MultiVolumeReader::open(&volumes) else {
            return 0;
        };
        let total_len = multi.total_len();
        let mut reader = CancellableReader::new(multi, cancel);
        let Ok(arch) = sevenz_rust::Archive::read(&mut reader, total_len, pw.as_ref()) else {
            continue;
        };

        let mut target_folders: Vec<(bool, usize)> = Vec::new();
        let mut seen_folders: HashSet<usize> = HashSet::new();
        let mut wanted_names: HashSet<String> = HashSet::new();
        for (f_idx, f) in arch.files.iter().enumerate() {
            if f.is_directory
                || !f.has_stream
                || f.size == 0
                || f.size > MAX_PRESCAN_PAR2_ENTRY_BYTES
            {
                continue;
            }
            let Some((_, is_rec)) = resolve_prescan_par2_dir(dest_dir, f.name(), flat) else {
                continue;
            };
            let Some(Some(folder_idx)) = arch.stream_map.file_folder_index.get(f_idx) else {
                continue;
            };
            let Some(folder) = arch.folders.get(*folder_idx) else {
                continue;
            };
            if folder.get_unpack_size() <= MAX_PRESCAN_7Z_SOLID_FOLDER_BYTES {
                wanted_names.insert(f.name().to_string());
                if seen_folders.insert(*folder_idx) {
                    target_folders.push((is_rec, *folder_idx));
                } else if !is_rec {
                    if let Some(pos) = target_folders.iter().position(|(_, fi)| *fi == *folder_idx)
                    {
                        target_folders[pos].0 = false;
                    }
                }
            }
        }
        if target_folders.is_empty() {
            return 0;
        }
        target_folders.sort_unstable();

        let mut registered = 0usize;
        let mut budget_used = 0u64;
        let mut dirs_with_index: HashSet<PathBuf> = HashSet::new();
        for (folder_only_rec, folder_idx) in target_folders {
            if is_cancelled(cancel) || budget_used >= MAX_PRESCAN_TOTAL_BYTES {
                break;
            }
            if folder_only_rec && !dirs_with_index.is_empty() {
                let start = arch
                    .stream_map
                    .folder_first_file_index
                    .get(folder_idx)
                    .copied()
                    .unwrap_or(0);
                let cnt = arch.folders[folder_idx].num_unpack_sub_streams;
                let all_covered = arch
                    .files
                    .get(start..start.saturating_add(cnt))
                    .is_some_and(|slice| {
                        slice.iter().all(|ef| {
                            !wanted_names.contains(ef.name())
                                || resolve_prescan_par2_dir(dest_dir, ef.name(), flat)
                                    .is_some_and(|(d, r)| r && dirs_with_index.contains(&d))
                        })
                    });
                if all_covered {
                    continue;
                }
            }

            let mut decoded_in_folder: Vec<(bool, PathBuf, Vec<u8>)> = Vec::new();
            let block_dec =
                sevenz_rust::BlockDecoder::new(folder_idx, &arch, pw.as_ref(), &mut reader);
            let _ = block_dec.for_each_entries(&mut |entry, entry_reader| {
                if is_cancelled(cancel) {
                    return Ok(false);
                }
                if !wanted_names.contains(entry.name()) {
                    let _ = std::io::copy(entry_reader, &mut std::io::sink());
                    return Ok(true);
                }
                let size = entry.size();
                if let Some((target_dir, is_rec)) =
                    resolve_prescan_par2_dir(dest_dir, entry.name(), flat)
                {
                    if !(is_rec && dirs_with_index.contains(&target_dir))
                        && budget_used.saturating_add(size) <= MAX_PRESCAN_TOTAL_BYTES
                    {
                        if let Some(buf) = read_bounded_entry(&mut *entry_reader, size) {
                            budget_used += size;
                            decoded_in_folder.push((is_rec, target_dir, buf));
                            return Ok(true);
                        }
                    }
                }
                let _ = std::io::copy(entry_reader, &mut std::io::sink());
                Ok(true)
            });

            decoded_in_folder.sort_by_key(|(is_rec, _, buf)| (*is_rec, buf.len()));
            for (is_rec, target_dir, buf) in decoded_in_folder {
                if is_rec && dirs_with_index.contains(&target_dir) {
                    continue;
                }
                let added = cache.register_par2_index_bytes(&target_dir, &buf);
                if added > 0 {
                    if !is_rec {
                        dirs_with_index.insert(target_dir);
                    }
                    registered += added;
                }
            }
        }
        if registered > 0 {
            return registered;
        }
    }
    0
}

fn prescan_rar_par2(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    cache: &mut NestedPar2Cache,
    cancel: Option<&AtomicBool>,
) -> usize {
    let Ok(volumes) =
        discover_rar_volumes_with_passwords(first_volume, all_dir_files, passwords, cancel)
    else {
        return 0;
    };
    if volumes.is_empty() {
        return 0;
    }

    let mut dec_state = rar::RarArchiveDecoderState::new();
    let Ok(probe) = rar::parse_rar_volume_headers_from_file_cached(
        &volumes[0],
        None,
        cancel,
        Some(&mut dec_state.key_cache),
    ) else {
        return 0;
    };
    let mut header_pw: Option<&str> = None;
    let mut parsed_vols = Vec::with_capacity(volumes.len());
    if probe.header_encrypted {
        for cand in passwords {
            if is_cancelled(cancel) {
                return 0;
            }
            let Ok(first_info) = rar::parse_rar_volume_headers_from_file_cached(
                &volumes[0],
                Some(&cand.value),
                cancel,
                Some(&mut dec_state.key_cache),
            ) else {
                continue;
            };
            if !(first_info.header_decrypted_ok
                || !first_info.chunks.is_empty()
                || !first_info.header_encrypted)
            {
                continue;
            }
            let mut attempt_vols = Vec::with_capacity(volumes.len());
            attempt_vols.push(first_info);
            let mut all_unlocked = true;
            for v in &volumes[1..] {
                if is_cancelled(cancel) {
                    return 0;
                }
                match rar::parse_rar_volume_headers_from_file_cached(
                    v,
                    Some(&cand.value),
                    cancel,
                    Some(&mut dec_state.key_cache),
                ) {
                    Ok(info)
                        if info.header_decrypted_ok
                            || !info.chunks.is_empty()
                            || !info.header_encrypted =>
                    {
                        attempt_vols.push(info);
                    }
                    _ => {
                        all_unlocked = false;
                        break;
                    }
                }
            }
            if all_unlocked {
                header_pw = Some(cand.value.as_str());
                parsed_vols = attempt_vols;
                break;
            } else if parsed_vols.is_empty() {
                header_pw = Some(cand.value.as_str());
                parsed_vols = attempt_vols;
            }
        }
        if parsed_vols.is_empty() {
            return 0;
        }
    } else {
        parsed_vols.push(probe);
        for v in &volumes[1..] {
            if is_cancelled(cancel) {
                return 0;
            }
            let Ok(info) = rar::parse_rar_volume_headers_from_file_cached(
                v,
                None,
                cancel,
                Some(&mut dec_state.key_cache),
            ) else {
                break;
            };
            parsed_vols.push(info);
        }
    }

    struct RarPar2Candidate {
        target_dir: PathBuf,
        is_rec: bool,
        is_rar5: bool,
        slices: Vec<rar::RarChunkDiskSlice>,
        unpacked_size: u64,
        file_crc32: u32,
        has_crc32: bool,
        method: u8,
        unp_ver: u8,
        use_large_dc: bool,
        dict_size: u64,
        encrypted: bool,
        rar4_salt: Option<[u8; 8]>,
        rar5_crypt: Option<rar::Rar5EncryptionInfo>,
        complete: bool,
    }

    let mut by_name: std::collections::HashMap<String, RarPar2Candidate> =
        std::collections::HashMap::new();
    for info in &parsed_vols {
        for ch in &info.chunks {
            if ch.is_solid || ch.unp_unknown || ch.unpacked_size == 0 {
                continue;
            }
            if ch.unpacked_size > MAX_PRESCAN_PAR2_ENTRY_BYTES {
                continue;
            }
            if !ch.split_before {
                let Some((target_dir, is_rec)) =
                    resolve_prescan_par2_dir(dest_dir, &ch.filename, flat)
                else {
                    continue;
                };
                by_name.insert(
                    ch.filename.clone(),
                    RarPar2Candidate {
                        target_dir,
                        is_rec,
                        is_rar5: ch.is_rar5,
                        slices: vec![rar::RarChunkDiskSlice {
                            volume_path: ch.volume_path.clone(),
                            data_offset: ch.data_offset,
                            pack_size: ch.pack_size,
                        }],
                        unpacked_size: ch.unpacked_size,
                        file_crc32: ch.file_crc32,
                        has_crc32: ch.has_crc32,
                        method: ch.method,
                        unp_ver: ch.unp_ver,
                        use_large_dc: ch.use_large_dc,
                        dict_size: ch.dict_size,
                        encrypted: ch.encrypted,
                        rar4_salt: ch.rar4_salt,
                        rar5_crypt: ch.rar5_crypt.clone(),
                        complete: !ch.split_after,
                    },
                );
            } else if let Some(existing) = by_name.get_mut(&ch.filename) {
                if !existing.complete {
                    existing.slices.push(rar::RarChunkDiskSlice {
                        volume_path: ch.volume_path.clone(),
                        data_offset: ch.data_offset,
                        pack_size: ch.pack_size,
                    });
                    if ch.has_crc32 || ch.blake2sp.is_some() || !ch.split_after {
                        existing.file_crc32 = ch.file_crc32;
                        existing.has_crc32 = ch.has_crc32;
                        if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                            (&mut existing.rar5_crypt, &ch.rar5_crypt)
                        {
                            dst_ci.use_hash_key = src_ci.use_hash_key;
                        }
                    }
                    if ch.unpacked_size > existing.unpacked_size {
                        existing.unpacked_size = ch.unpacked_size;
                    }
                    existing.complete = !ch.split_after;
                }
            }
        }
    }

    let mut cands: Vec<RarPar2Candidate> = by_name
        .into_values()
        .filter(|c| c.complete && c.unpacked_size <= MAX_PRESCAN_PAR2_ENTRY_BYTES)
        .collect();
    if cands.is_empty() {
        return 0;
    }
    cands.sort_by(|a, b| {
        a.is_rec
            .cmp(&b.is_rec)
            .then_with(|| a.unpacked_size.cmp(&b.unpacked_size))
    });

    let mut budget_used = 0u64;
    let mut registered = 0usize;
    let mut dirs_with_index: HashSet<PathBuf> = HashSet::new();

    for cand in cands {
        if is_cancelled(cancel) {
            break;
        }
        if cand.is_rec && dirs_with_index.contains(&cand.target_dir) {
            continue;
        }
        if budget_used.saturating_add(cand.unpacked_size) > MAX_PRESCAN_TOTAL_BYTES {
            continue;
        }
        let pack_total: u64 = cand.slices.iter().map(|s| s.pack_size).sum();
        if pack_total > MAX_PRESCAN_PAR2_ENTRY_BYTES + 1024 * 1024 {
            continue;
        }
        let mut packed = Vec::with_capacity(pack_total as usize);
        let mut chunk_reader = rar::MultiVolumeChunkReader::new(cand.slices);
        if chunk_reader.read_to_end(&mut packed).is_err() {
            continue;
        }

        let pw_tries: Vec<Option<&str>> = if !cand.encrypted {
            vec![None]
        } else if let Some(hpw) = header_pw {
            vec![Some(hpw)]
        } else {
            passwords.iter().map(|p| Some(p.value.as_str())).collect()
        };
        for pw_try in pw_tries {
            if let Ok(plain) = rar::decode_rar_file_payload_ex(
                cand.is_rar5,
                &packed,
                cand.unpacked_size,
                false,
                cand.file_crc32,
                cand.has_crc32,
                cand.method,
                cand.unp_ver,
                false,
                cand.use_large_dc,
                cand.dict_size,
                cand.encrypted,
                cand.rar4_salt,
                cand.rar5_crypt.as_ref(),
                pw_try,
                &mut dec_state,
            ) {
                budget_used += cand.unpacked_size;
                let added = cache.register_par2_index_bytes(&cand.target_dir, &plain);
                if added > 0 {
                    if !cand.is_rec {
                        dirs_with_index.insert(cand.target_dir.clone());
                    }
                    registered += added;
                }
                break;
            }
        }
    }
    registered
}

/// Fast best-effort pre-scan of small non-solid `.par2` metadata members (`<= 16 MiB`) inside an
/// archive set before full extraction so [`NestedPar2Cache`] knows inner `slice_size`, `hash_16k`,
/// and slice checksums even when `.par2` members are listed AFTER multi-GiB payloads.
pub fn prescan_archive_par2_indices(
    first_volume: &Path,
    all_dir_files: &[PathBuf],
    dest_dir: &Path,
    flat: bool,
    passwords: &[PasswordCandidate],
    cache: &mut NestedPar2Cache,
    cancel: Option<&AtomicBool>,
) -> usize {
    if is_cancelled(cancel) {
        return 0;
    }
    let Some(fmt) = detect_archive_format(first_volume) else {
        return 0;
    };
    match fmt {
        ArchiveFormat::Tar => prescan_tar_par2(first_volume, dest_dir, flat, cache, cancel),
        ArchiveFormat::Zip => prescan_zip_par2(
            first_volume,
            all_dir_files,
            dest_dir,
            flat,
            passwords,
            cache,
            cancel,
        ),
        ArchiveFormat::SevenZ => prescan_7z_par2(
            first_volume,
            all_dir_files,
            dest_dir,
            flat,
            passwords,
            cache,
            cancel,
        ),
        ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => prescan_rar_par2(
            first_volume,
            all_dir_files,
            dest_dir,
            flat,
            passwords,
            cache,
            cancel,
        ),
        ArchiveFormat::TarGz | ArchiveFormat::TarBz2 => 0,
    }
}
