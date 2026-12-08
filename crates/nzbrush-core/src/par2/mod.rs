mod gf16;
mod md5_lanes;
mod packets;
mod repair;
mod streaming;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_streaming;
mod verify;
mod verify_phase1;

pub(crate) use gf16::gf_mul_add_slice;
pub use packets::{
    count_recovery_slices_for_set, load_par2_files, load_par2_metadata_files,
    load_recovery_slices_from_files, parse_par2_bytes, Par2FileDesc, Par2RecoverySlice,
    Par2RecoverySliceData, Par2Set, Par2SliceChecksum,
};
pub use repair::{
    create_par2_set, repair_par2_set, repair_par2_set_cancellable, repair_par2_set_with_limits,
};
pub use streaming::{
    compute_par2_range_crc_fragments, compute_slice_crc32, verify_par2_range,
    verify_par2_range_fast, Par2FileSpec, Par2SliceCrcFragment, StreamingPar2Snapshot,
    StreamingPar2Verifier,
};
pub use verify::{
    par2_report_owned_paths, refresh_recovery_slices, update_report_recovery_slices,
    verify_par2_set, verify_par2_set_cancellable, verify_par2_set_phase1_cancellable,
    verify_par2_set_phase1_with_threads_cancellable, verify_par2_set_phase2_cancellable,
    verify_par2_set_with_exclusions_and_threads_cancellable,
    verify_par2_set_with_exclusions_cancellable, verify_par2_set_with_mode,
    verify_par2_set_with_threads_cancellable, Par2FileVerifyStatus, Par2RepairReport,
    Par2SliceLocation, Par2VerifyReport,
};
