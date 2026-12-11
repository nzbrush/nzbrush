use super::io_helpers::{
    check_cancelled, copy_cancellable_tracked, create_unique_extract_file, is_cancelled,
    map_write_io_error, safe_join_extract_path, ArchiveFormat, CancellableReader, CopySideError,
    ExtractOptions, ExtractOutcome, ExtractReport, PasswordCandidate, COPY_CHUNK_BYTES,
};
use super::sevenz::MultiVolumeReader;
use crate::error::{NzbError, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

pub(super) fn extract_tar<R: Read>(
    reader: R,
    source: &Path,
    dest_dir: &Path,
    options: ExtractOptions,
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    extract_tar_with_creator(reader, source, dest_dir, options, fmt, cancel, |target| {
        create_unique_extract_file(target)
    })
}

pub(super) fn extract_tar_with_creator<R, W, F>(
    reader: R,
    source: &Path,
    dest_dir: &Path,
    options: ExtractOptions,
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
    mut create_writer: F,
) -> Result<ExtractOutcome>
where
    R: Read,
    W: Write,
    F: FnMut(&Path) -> std::io::Result<(PathBuf, W)>,
{
    check_cancelled(cancel)?;
    let mut ar = tar::Archive::new(CancellableReader::new(reader, cancel));
    let mut extracted = Vec::new();
    let mut corrupt_files = Vec::new();
    let mut collision_renames = 0usize;
    let entries = match ar.entries() {
        Ok(e) => e,
        Err(e) => {
            if is_cancelled(cancel) {
                return Err(NzbError::Cancelled);
            }
            return Ok(ExtractOutcome::Corrupt(format!("TAR read error: {e}")));
        }
    };
    let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
    for entry_res in entries {
        if is_cancelled(cancel) {
            for p in extracted {
                let _ = std::fs::remove_file(p);
            }
            return Err(NzbError::Cancelled);
        }
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                if is_cancelled(cancel) {
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                let reason = format!("TAR entry error: {e}");
                if options.keep_broken && !extracted.is_empty() {
                    return Ok(ExtractOutcome::PartialCorrupt {
                        report: ExtractReport {
                            format: fmt,
                            extracted_files: extracted,
                            corrupt_files,
                            collision_renames,
                            source_volumes: vec![source.to_path_buf()],
                            used_password_source: None,
                            encrypted: false,
                        },
                        reason,
                    });
                }
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
        };
        if entry.header().entry_type().is_dir() {
            continue;
        }
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_hard_link() {
            return Err(NzbError::SecurityBoundary(
                "Refusing to extract symlink/hardlink from TAR archive".into(),
            ));
        }
        let path_str = entry
            .path()
            .map_err(|e| NzbError::Archive(e.to_string()))?
            .to_string_lossy()
            .into_owned();
        let expected_size = entry.size();
        let desired_target = safe_join_extract_path(dest_dir, &path_str, options.flat)?;
        let (target, mut out) = create_writer(&desired_target).map_err(map_write_io_error)?;
        let was_renamed = target != desired_target;
        match copy_cancellable_tracked(&mut entry, &mut out, &mut copy_buf, cancel) {
            Ok(written) => {
                if let Err(e) = out.flush() {
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    if is_cancelled(cancel) {
                        for p in extracted {
                            let _ = std::fs::remove_file(p);
                        }
                        return Err(NzbError::Cancelled);
                    }
                    return Err(map_write_io_error(e));
                }
                if written < expected_size {
                    let reason = format!(
                        "Truncated TAR entry '{path_str}': expected {expected_size} bytes, got {written}"
                    );
                    if options.keep_broken {
                        drop(out);
                        if written > 0 {
                            if was_renamed {
                                collision_renames += 1;
                            }
                            corrupt_files.push(target.clone());
                            extracted.push(target);
                        } else {
                            let _ = std::fs::remove_file(&target);
                        }
                        if !extracted.is_empty() {
                            return Ok(ExtractOutcome::PartialCorrupt {
                                report: ExtractReport {
                                    format: fmt,
                                    extracted_files: extracted,
                                    corrupt_files,
                                    collision_renames,
                                    source_volumes: vec![source.to_path_buf()],
                                    used_password_source: None,
                                    encrypted: false,
                                },
                                reason,
                            });
                        }
                        return Ok(ExtractOutcome::Corrupt(reason));
                    }
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
                if was_renamed {
                    collision_renames += 1;
                }
                extracted.push(target);
            }
            Err(CopySideError::Cancelled) => {
                drop(out);
                let _ = std::fs::remove_file(&target);
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            Err(CopySideError::Write(e)) => {
                drop(out);
                let _ = std::fs::remove_file(&target);
                return Err(map_write_io_error(e));
            }
            Err(CopySideError::Read { written, err }) => {
                let reason = format!("TAR extract error: {err}");
                if options.keep_broken {
                    if written > 0 {
                        let _ = out.flush();
                        drop(out);
                        if was_renamed {
                            collision_renames += 1;
                        }
                        corrupt_files.push(target.clone());
                        extracted.push(target);
                    } else {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                    }
                    if !extracted.is_empty() {
                        return Ok(ExtractOutcome::PartialCorrupt {
                            report: ExtractReport {
                                format: fmt,
                                extracted_files: extracted,
                                corrupt_files,
                                collision_renames,
                                source_volumes: vec![source.to_path_buf()],
                                used_password_source: None,
                                encrypted: false,
                            },
                            reason,
                        });
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
                drop(out);
                let _ = std::fs::remove_file(&target);
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
        }
    }
    Ok(ExtractOutcome::Success(ExtractReport {
        format: fmt,
        extracted_files: extracted,
        corrupt_files: Vec::new(),
        collision_renames,
        source_volumes: vec![source.to_path_buf()],
        used_password_source: None,
        encrypted: false,
    }))
}

pub(super) fn extract_zip(
    path: &Path,
    all_files: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    let volumes = if let Some((base, _)) = super::parse_zip_volume_path(path) {
        let mut by_number = std::collections::BTreeMap::new();
        for candidate in std::iter::once(path).chain(all_files.iter().map(PathBuf::as_path)) {
            let Some((name, number)) = super::parse_zip_volume_path(candidate) else {
                continue;
            };
            if path.parent() != candidate.parent() || !base.eq_ignore_ascii_case(name) {
                continue;
            }
            if by_number
                .insert(number, candidate)
                .is_some_and(|old| old != candidate)
            {
                return Ok(ExtractOutcome::Corrupt(format!(
                    "ZIP archive '{base}' has duplicate volume {number}"
                )));
            }
        }
        for (expected, &number) in (1u32..).zip(by_number.keys()) {
            if expected != number {
                return Ok(ExtractOutcome::Corrupt(format!(
                    "ZIP archive '{base}' is missing volume {expected}"
                )));
            }
        }
        by_number.into_values().map(Path::to_path_buf).collect()
    } else {
        vec![path.to_path_buf()]
    };
    let f = MultiVolumeReader::open(&volumes)?;
    let mut archive = match zip::ZipArchive::new(CancellableReader::new(f, cancel)) {
        Ok(a) => a,
        Err(e) => {
            if is_cancelled(cancel) {
                return Err(NzbError::Cancelled);
            }
            return Ok(ExtractOutcome::Corrupt(format!("ZIP open error: {e}")));
        }
    };

    // Detect whether any entry is encrypted
    let mut is_encrypted = false;
    for i in 0..archive.len() {
        check_cancelled(cancel)?;
        if let Ok(e) = archive.by_index_raw(i) {
            if e.encrypted() {
                is_encrypted = true;
                break;
            }
        }
    }

    let mut try_list: Vec<Option<&PasswordCandidate>> = Vec::new();
    if !is_encrypted {
        try_list.push(None);
    } else {
        for p in passwords {
            try_list.push(Some(p));
        }
        if try_list.is_empty() {
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    }

    let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
    for pw_opt in try_list {
        check_cancelled(cancel)?;
        let mut extracted = Vec::new();
        let mut corrupt_files = Vec::new();
        let mut collision_renames = 0usize;
        let mut pw_failed = false;
        let mut first_error: Option<String> = None;

        for i in 0..archive.len() {
            if is_cancelled(cancel) {
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            let entry_res = match pw_opt {
                Some(pw) => archive.by_index_decrypt(i, pw.value.as_bytes()),
                None => archive.by_index(i),
            };
            let mut entry = match entry_res {
                Ok(e) => e,
                Err(_) if is_cancelled(cancel) => {
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                Err(zip::result::ZipError::InvalidPassword) => {
                    pw_failed = true;
                    break;
                }
                Err(e) => {
                    if is_encrypted {
                        pw_failed = true;
                        break;
                    }
                    let reason = format!("ZIP entry error: {e}");
                    if options.keep_broken {
                        first_error.get_or_insert(reason);
                        continue;
                    }
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
            };
            if entry.is_dir() {
                continue;
            }
            let desired_target = safe_join_extract_path(dest_dir, entry.name(), options.flat)?;
            let (target, mut out) =
                create_unique_extract_file(&desired_target).map_err(map_write_io_error)?;
            let was_renamed = target != desired_target;
            match copy_cancellable_tracked(&mut entry, &mut out, &mut copy_buf, cancel) {
                Ok(_) => {
                    if let Err(e) = out.flush() {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                        if is_cancelled(cancel) {
                            for p in extracted {
                                let _ = std::fs::remove_file(p);
                            }
                            return Err(NzbError::Cancelled);
                        }
                        return Err(map_write_io_error(e));
                    }
                    if was_renamed {
                        collision_renames += 1;
                    }
                    extracted.push(target);
                }
                Err(CopySideError::Cancelled) => {
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                Err(CopySideError::Write(e)) => {
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    return Err(map_write_io_error(e));
                }
                Err(CopySideError::Read { written, err }) => {
                    if is_encrypted {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                        pw_failed = true;
                        break;
                    }
                    let reason = format!("ZIP extract IO error: {err}");
                    if options.keep_broken {
                        if written > 0 {
                            let _ = out.flush();
                            drop(out);
                            if was_renamed {
                                collision_renames += 1;
                            }
                            corrupt_files.push(target.clone());
                            extracted.push(target);
                        } else {
                            drop(out);
                            let _ = std::fs::remove_file(&target);
                        }
                        first_error.get_or_insert(reason);
                        continue;
                    }
                    drop(out);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted {
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(reason));
                }
            }
        }

        if !pw_failed {
            if let Some(reason) = first_error {
                if !extracted.is_empty() {
                    return Ok(ExtractOutcome::PartialCorrupt {
                        report: ExtractReport {
                            format: ArchiveFormat::Zip,
                            extracted_files: extracted,
                            corrupt_files,
                            collision_renames,
                            source_volumes: volumes,
                            used_password_source: pw_opt.map(|p| p.source.clone()),
                            encrypted: is_encrypted,
                        },
                        reason,
                    });
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: ArchiveFormat::Zip,
                extracted_files: extracted,
                corrupt_files: Vec::new(),
                collision_renames,
                source_volumes: volumes,
                used_password_source: pw_opt.map(|p| p.source.clone()),
                encrypted: is_encrypted,
            }));
        }
        // Clean up any partial files written before a later entry failed password check
        for p in extracted {
            let _ = std::fs::remove_file(p);
        }
    }

    Ok(ExtractOutcome::WrongPassword { encrypted: true })
}

// ============================================================================
// Unified Pure-Rust RAR4 & RAR5 Multi-Volume Extraction and Direct Unpack
// (Stored + Compressed + Real AES-128/256 CBC Encryption)
// ============================================================================
