use super::io_helpers::{
    build_alternate_volume_plans, check_cancelled, copy_cancellable_tracked,
    create_unique_extract_file, extract_with_alternate_volume_fallback, is_cancelled,
    map_write_io_error, safe_join_extract_path, ArchiveFormat, CancellableReader, CopySideError,
    ExtractOptions, ExtractOutcome, ExtractReport, PasswordCandidate, COPY_CHUNK_BYTES,
    MAX_ALT_VOLUME_RETRIES,
};
use super::sevenz::VolumeReadFault;
use super::zip_split::{discover_zip_volume_plan, SplitZipOpenError, SplitZipReader};
use crate::error::{NzbError, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Info-ZIP on Unix can store UTF-8 bytes without setting the UTF-8 flag.
/// Prefer well-formed UTF-8 like our legacy RAR reader; keep zip's CP437
/// fallback for non-UTF-8. Valid Unicode Path extra fields are already
/// reflected in name_raw() by zip. Both paths still pass through safe_join.
pub(crate) fn zip_member_name<'a, R: Read>(
    entry: &'a zip::read::ZipFile<'_, R>,
) -> Result<std::borrow::Cow<'a, str>> {
    if let Ok(name) = std::str::from_utf8(entry.name_raw()) {
        return Ok(std::borrow::Cow::Borrowed(name));
    }
    entry
        .name()
        .map_err(|err| NzbError::Archive(format!("Invalid ZIP member name: {err}")))
}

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
                            direct_unpack_multiset: None,
                            nested_par2_cache: None,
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
        let _progress = crate::logging::work_progress::track("unpack", Some(expected_size));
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
                                    direct_unpack_multiset: None,
                                    nested_par2_cache: None,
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
                                direct_unpack_multiset: None,
                                nested_par2_cache: None,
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
        direct_unpack_multiset: None,
        nested_par2_cache: None,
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
    let plan = match discover_zip_volume_plan(path, all_files) {
        Ok(p) => p,
        Err(reason) => return Ok(ExtractOutcome::Corrupt(reason)),
    };

    let primary = plan.primary_volumes();
    let all_sources = plan.all_source_volumes();
    let is_multidisk = plan.is_pkware_multidisk();
    let has_alternates = plan.slots().iter().any(|s| s.len() > 1);

    extract_with_alternate_volume_fallback(
        &primary,
        has_alternates,
        options,
        cancel,
        |outcome| matches!(outcome, ExtractOutcome::Corrupt(_)),
        || {
            Ok(build_alternate_volume_plans(
                plan.slots(),
                MAX_ALT_VOLUME_RETRIES,
            ))
        },
        |vols, opts| {
            extract_zip_plan(
                vols,
                is_multidisk,
                all_sources,
                dest_dir,
                opts,
                passwords,
                cancel,
            )
        },
        |_, _| {},
    )
}

fn extract_zip_plan(
    volumes: &[PathBuf],
    is_pkware_multidisk: bool,
    all_source_volumes: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    let reader = if is_pkware_multidisk {
        match SplitZipReader::open_pkware_multidisk(volumes) {
            Ok(r) => r,
            Err(SplitZipOpenError::Io(e)) => return Err(NzbError::Io(e)),
            Err(SplitZipOpenError::Corrupt(msg)) => return Ok(ExtractOutcome::Corrupt(msg)),
        }
    } else {
        SplitZipReader::open_concatenated(volumes)?
    };
    let fault_handle = reader.fault_handle();
    let eof_flag = reader.eof_flag_handle();

    let mut archive = match zip::ZipArchive::new(CancellableReader::new(reader, cancel)) {
        Ok(a) => a,
        Err(e) => {
            if is_cancelled(cancel) {
                return Err(NzbError::Cancelled);
            }
            match fault_handle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                Some(f @ VolumeReadFault::Io { .. }) => return Err(NzbError::Io(f.to_io_error())),
                Some(VolumeReadFault::PrematureEof(msg)) => {
                    return Ok(ExtractOutcome::Corrupt(msg));
                }
                None => {}
            }
            return Ok(ExtractOutcome::Corrupt(format!("ZIP open error: {e}")));
        }
    };

    // Detect whether any entry is encrypted and cache per-entry `(encrypted, uncompressed_size)`.
    let mut is_encrypted = false;
    let mut entry_meta: Vec<(bool, u64)> = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        check_cancelled(cancel)?;
        match archive.by_index_raw(i) {
            Ok(e) => {
                let enc = e.encrypted();
                if enc {
                    // ZipCrypto checks the password before opening the codec. Avoid
                    // asking for another password when no password can help.
                    // The crate’s supported-method list omits LZMA and legacy codecs.
                    #[allow(deprecated)]
                    if let zip::CompressionMethod::Unsupported(method) = e.compression() {
                        return Ok(ExtractOutcome::Corrupt(format!(
                            "ZIP unsupported compression method: {method}"
                        )));
                    }
                    is_encrypted = true;
                }
                entry_meta.push((enc, e.size()));
            }
            Err(_) => entry_meta.push((false, 0)),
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

    let finish_corrupt_or_partial = |reason: String,
                                     extracted: Vec<PathBuf>,
                                     corrupt_files: Vec<PathBuf>,
                                     collision_renames: usize,
                                     pw_opt: Option<&PasswordCandidate>|
     -> Result<ExtractOutcome> {
        if options.keep_broken && !extracted.is_empty() {
            return Ok(ExtractOutcome::PartialCorrupt {
                report: ExtractReport {
                    format: ArchiveFormat::Zip,
                    extracted_files: extracted,
                    corrupt_files,
                    collision_renames,
                    source_volumes: all_source_volumes.to_vec(),
                    used_password_source: pw_opt.map(|p| p.source.clone()),
                    encrypted: is_encrypted,
                    direct_unpack_multiset: None,
                    nested_par2_cache: None,
                },
                reason,
            });
        }
        for p in extracted {
            let _ = std::fs::remove_file(p);
        }
        Ok(ExtractOutcome::Corrupt(reason))
    };

    let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
    let total = entry_meta
        .iter()
        .try_fold(0u64, |n, (_, size)| n.checked_add(*size));
    for pw_opt in try_list {
        let _progress = crate::logging::work_progress::track("unpack", total);
        check_cancelled(cancel)?;
        let _ = fault_handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        let mut extracted = Vec::new();
        let mut corrupt_files = Vec::new();
        let mut collision_renames = 0usize;
        let mut pw_failed = false;
        let mut pw_confirmed = false;
        let mut first_error: Option<String> = None;

        for i in 0..archive.len() {
            if is_cancelled(cancel) {
                for p in extracted {
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            let (entry_is_encrypted, entry_expected_size) =
                entry_meta.get(i).copied().unwrap_or((is_encrypted, 0));
            eof_flag.store(false, Ordering::Relaxed);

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
                Err(e) => {
                    match fault_handle
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .take()
                    {
                        Some(f @ VolumeReadFault::Io { .. }) => {
                            for p in extracted {
                                let _ = std::fs::remove_file(p);
                            }
                            return Err(NzbError::Io(f.to_io_error()));
                        }
                        Some(VolumeReadFault::PrematureEof(msg)) => {
                            let kept = if !is_encrypted || pw_confirmed {
                                extracted
                            } else {
                                for p in extracted {
                                    let _ = std::fs::remove_file(p);
                                }
                                Vec::new()
                            };
                            return finish_corrupt_or_partial(
                                msg,
                                kept,
                                corrupt_files,
                                collision_renames,
                                pw_opt,
                            );
                        }
                        None => {}
                    }

                    match e {
                        zip::result::ZipError::UnsupportedArchive(_)
                        | zip::result::ZipError::CompressionMethodNotSupported(_) => {
                            let reason = format!("ZIP unsupported archive feature: {e}");
                            let kept = if !is_encrypted || pw_confirmed {
                                extracted
                            } else {
                                for p in extracted {
                                    let _ = std::fs::remove_file(p);
                                }
                                Vec::new()
                            };
                            return finish_corrupt_or_partial(
                                reason,
                                kept,
                                corrupt_files,
                                collision_renames,
                                pw_opt,
                            );
                        }
                        zip::result::ZipError::InvalidPassword if !pw_confirmed => {
                            pw_failed = true;
                            break;
                        }
                        other => {
                            if eof_flag.load(Ordering::Relaxed) {
                                let reason = format!("Truncated ZIP entry header/body: {other}");
                                let kept = if !is_encrypted || pw_confirmed {
                                    extracted
                                } else {
                                    for p in extracted {
                                        let _ = std::fs::remove_file(p);
                                    }
                                    Vec::new()
                                };
                                return finish_corrupt_or_partial(
                                    reason,
                                    kept,
                                    corrupt_files,
                                    collision_renames,
                                    pw_opt,
                                );
                            }
                            if is_encrypted && !pw_confirmed {
                                pw_failed = true;
                                break;
                            }
                            let reason = format!("ZIP entry error: {other}");
                            if options.keep_broken {
                                first_error.get_or_insert(reason);
                                continue;
                            }
                            for p in extracted {
                                let _ = std::fs::remove_file(p);
                            }
                            return Ok(ExtractOutcome::Corrupt(reason));
                        }
                    }
                }
            };
            if entry.is_dir() {
                continue;
            }
            let desired_target =
                safe_join_extract_path(dest_dir, &zip_member_name(&entry)?, options.flat)?;
            let (target, mut out) =
                create_unique_extract_file(&desired_target).map_err(map_write_io_error)?;
            crate::storage::try_preallocate_file(&out, entry.size());
            let was_renamed = target != desired_target;
            eof_flag.store(false, Ordering::Relaxed);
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
                    if was_renamed {
                        collision_renames += 1;
                    }
                    if entry_is_encrypted && (entry_expected_size > 0 || written > 0) {
                        pw_confirmed = true;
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
                    match fault_handle
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .take()
                    {
                        Some(f @ VolumeReadFault::Io { .. }) => {
                            drop(out);
                            let _ = std::fs::remove_file(&target);
                            for p in extracted {
                                let _ = std::fs::remove_file(p);
                            }
                            return Err(NzbError::Io(f.to_io_error()));
                        }
                        Some(VolumeReadFault::PrematureEof(msg)) => {
                            if options.keep_broken && (!is_encrypted || pw_confirmed) {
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
                                first_error.get_or_insert(msg);
                                continue;
                            }
                            drop(out);
                            let _ = std::fs::remove_file(&target);
                            let kept = if !is_encrypted || pw_confirmed {
                                extracted
                            } else {
                                for p in extracted {
                                    let _ = std::fs::remove_file(p);
                                }
                                Vec::new()
                            };
                            return finish_corrupt_or_partial(
                                msg,
                                kept,
                                corrupt_files,
                                collision_renames,
                                pw_opt,
                            );
                        }
                        None => {}
                    }

                    if eof_flag.load(Ordering::Relaxed) && is_encrypted && !pw_confirmed {
                        drop(out);
                        let _ = std::fs::remove_file(&target);
                        for p in extracted {
                            let _ = std::fs::remove_file(p);
                        }
                        return Ok(ExtractOutcome::Corrupt(format!(
                            "Truncated encrypted ZIP archive body: {err}"
                        )));
                    }

                    if is_encrypted && !pw_confirmed {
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
                            source_volumes: all_source_volumes.to_vec(),
                            used_password_source: pw_opt.map(|p| p.source.clone()),
                            encrypted: is_encrypted,
                            direct_unpack_multiset: None,
                            nested_par2_cache: None,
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
                source_volumes: all_source_volumes.to_vec(),
                used_password_source: pw_opt.map(|p| p.source.clone()),
                encrypted: is_encrypted,
                direct_unpack_multiset: None,
                nested_par2_cache: None,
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
