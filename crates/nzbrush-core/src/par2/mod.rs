mod gf16;
mod md5_lanes;
mod naming;
mod nested_cache;
mod packets;
mod repair;
mod streaming;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_streaming;
mod verify;
mod verify_phase1;
mod verify_phase2;

pub(crate) use gf16::gf_mul_add_slice;
pub(crate) use naming::split_dedup_stem_and_suffix;
pub use naming::{
    is_par2_filename, is_par2_recovery_filename, par2_base_stem, par2_volume_slice_count,
    parse_par2_volume_spec, Par2VolumeSpec,
};
pub(crate) use nested_cache::{normalize_lexical_path, SequentialPar2SliceVerifier};
pub use nested_cache::{NestedPar2Cache, VerifiedDiskFileGuard};
pub(crate) use packets::load_par2_metadata_fast;
pub use packets::{
    count_recovery_slices_for_set, count_verified_recovery_slices_for_set, load_par2_files,
    load_par2_metadata_files, load_recovery_slices_from_files, parse_par2_bytes, Par2FileDesc,
    Par2RecoverySlice, Par2RecoverySliceData, Par2Set, Par2SliceChecksum,
};
pub use repair::{
    create_par2_set, disambiguate_par2_target_filenames, repair_par2_set,
    repair_par2_set_cancellable, repair_par2_set_with_limits,
};
pub use streaming::{
    compute_par2_range_crc_fragments, compute_slice_crc32, safe_par2_target_path,
    verify_par2_range, verify_par2_range_fast, Par2FileSpec, Par2SliceCrcFragment,
    StreamingPar2Snapshot, StreamingPar2Verifier,
};
pub use verify::{
    apply_quick_check_ext_ignore, is_quick_check_ignored_file, par2_report_owned_paths,
    refresh_recovery_slices, update_report_recovery_slices, verify_file_md5_streaming,
    verify_par2_set, verify_par2_set_cancellable, verify_par2_set_phase1_cancellable,
    verify_par2_set_phase1_with_threads_cancellable, verify_par2_set_phase2_cancellable,
    verify_par2_set_phase2_with_streaming_cancellable,
    verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_exclusions_cancellable, verify_par2_set_with_mode,
    verify_par2_set_with_threads_cancellable, Par2FileVerifyStatus, Par2RepairReport,
    Par2SliceLocation, Par2VerifyReport, QuickCheckIgnoreResult,
};

/// Compute `(file_len, md5_of_first_16k)` for `path` (using all bytes when `file_len < 16384`),
/// matching the PAR2 `hash_16k` definition.
pub fn compute_file_prefix_16k_md5(path: &std::path::Path) -> std::io::Result<(u64, [u8; 16])> {
    use md5::{Digest, Md5};
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let len = meta.len();
    let want = len.min(16_384) as usize;
    let mut buf = vec![0u8; want];
    if want > 0 {
        file.read_exact(&mut buf)?;
    }
    let digest: [u8; 16] = Md5::digest(&buf).into();
    Ok((len, digest))
}
