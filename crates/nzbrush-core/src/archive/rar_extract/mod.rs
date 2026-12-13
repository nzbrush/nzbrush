//! RAR4 and RAR5 multi-volume discovery, extraction, and Direct Unpack streaming.

mod direct_unpack;
mod direct_unpack_multiset;
mod direct_unpack_par2;
mod discovery;
mod extract;
mod naming;
mod obfuscated;

pub use direct_unpack_multiset::{effective_rar_set_key, DirectUnpacker};
#[cfg(test)]
pub(super) use direct_unpack_par2::{
    LatePar2BackfillBuffer, RetainedDirectUnpackFile, MAX_DU_LATE_PAR2_RETENTION_BYTES,
    MAX_DU_LATE_PAR2_RETENTION_ENTRIES,
};
pub(super) use discovery::discover_rar_set_with_passwords;
pub use discovery::{
    discover_rar_volumes, discover_rar_volumes_with_passwords,
    select_rar_entrypoints_with_passwords,
};
pub(super) use extract::extract_rar_set_volumes;
pub use extract::{create_rar4_volumes, read_rar_stored_entries};
pub(super) use naming::{unlock_rar_volume_set_headers, UnlockRarVolumeSetOutcome};
pub use naming::{
    is_first_rar_volume, parse_rar_volume_name, rar_volume_order, sort_rar_volumes_within_sets,
    strip_dedup_numeric_suffix, ParsedRarVolume, RarVolumeScheme,
};
