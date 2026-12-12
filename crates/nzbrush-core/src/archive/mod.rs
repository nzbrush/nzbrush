mod formats;
mod io_helpers;
pub mod rar;
mod rar_extract;
pub mod rar_recovery;
mod sevenz;
#[cfg(test)]
mod tests;
mod zip_split;

pub use io_helpers::{
    detect_archive_format, parse_zip_volume_path, resolve_password_candidates,
    safe_join_extract_path, strip_split_volume_dedup_suffix, ArchiveFormat, ExtractOptions,
    ExtractOutcome, ExtractReport, PasswordCandidate,
};
pub(crate) use io_helpers::{is_appledouble, parse_z_split_volume_path};
pub use rar::{create_rar4_volumes_real, create_rar5_volumes};
pub use rar_extract::{
    create_rar4_volumes, discover_rar_volumes, discover_rar_volumes_with_passwords,
    is_first_rar_volume, parse_rar_volume_name, rar_volume_order, read_rar_stored_entries,
    select_rar_entrypoints_with_passwords, sort_rar_volumes_within_sets,
    strip_dedup_numeric_suffix, DirectUnpacker, ParsedRarVolume, RarVolumeScheme,
};
#[cfg(any(test, feature = "test-support"))]
pub use sevenz::create_7z_volumes;
pub use sevenz::{
    discover_7z_volumes, is_7z_continuation_volume, parse_7z_volume_name, parse_7z_volume_path,
    select_7z_entrypoints, ParsedSevenZVolume, SevenZVolumeSetError,
};

use crate::error::{NzbError, Result};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use formats::{extract_tar, extract_zip};
use io_helpers::{check_cancelled, CancellableReader};
use rar_extract::{discover_rar_set_with_passwords, extract_rar_set_volumes};
use sevenz::extract_7z_volumes;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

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

    match fmt {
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
    }
}
