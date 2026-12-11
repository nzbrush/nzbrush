//! Embedded RAR4 (`Protect+`) and RAR5 (`{RB}` / legacy `RR5\0`) recovery records.

mod rar4;
mod rar5_rb;
mod rar5_service;

pub use rar4::{append_rar4_recovery_record, repair_rar4_recovery_record};
pub use rar5_service::append_rar5_recovery_record;

pub(super) use rar4::{find_rar4_protect_record, inspect_rar4_archive};
#[cfg(test)]
#[allow(unused_imports)]
pub(super) use rar4::{Rar4ArchiveStructure, Rar4ProtectRecord};
pub(super) use rar5_rb::find_rar5_rb_record;
#[cfg(test)]
#[allow(unused_imports)]
pub(super) use rar5_rb::{Rar5RbRecord, RbStripeInfo};
pub(super) use rar5_service::find_rar5_rr_record;
#[cfg(test)]
#[allow(unused_imports)]
pub(super) use rar5_service::{verify_rar5_archive_structure, Rar5RrRecord};

use super::galois::check_cancel;
use crate::error::Result;
use rar5_rb::repair_rar5_rb_recovery_record;
use rar5_service::repair_rar5_rr_recovery_record;
use std::fs::File;
use std::path::Path;
use std::sync::atomic::AtomicBool;

/// Returns `true` if `path` contains a valid embedded RAR5 (`{RB}` or legacy `RR5\0`) or RAR4
/// (`Protect+` / legacy `0x78` `PROTECT_HEAD`) recovery record.
///
/// Intended as a cold-path check when an archive volume finishes downloading with missing articles
/// and no PAR2/`.rev` recovery exists, so PostProc gets a chance to repair the volume in place.
pub fn file_has_embedded_rar_recovery_record(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() < 16 {
        return false;
    }
    let file_len = meta.len();
    if matches!(find_rar5_rb_record(&mut f, file_len, None), Ok(Some(_))) {
        return true;
    }
    if matches!(find_rar5_rr_record(&mut f, file_len, None), Ok(Some(_))) {
        return true;
    }
    matches!(
        find_rar4_protect_record(&mut f, file_len, None),
        Ok(Some(_))
    )
}

/// Verifies and repairs damaged sectors in a RAR5 archive using its embedded recovery record.
///
/// Supports both official `{RB}` recovery records (GF(2^16) Cauchy Reed-Solomon, single- and
/// multi-stripe, including `-hp` encrypted-header archives) and legacy synthetic `RR5\0`
/// GF(2^8) recovery records.
///
/// Repairs are performed on a sibling temporary copy and verified against RAR5 archive headers
/// before atomic commit. Returns the number of repaired sector slices (`0` if intact,
/// unrepairable, or no recovery record exists).
pub fn repair_rar5_recovery_record(path: &Path, cancel: Option<&AtomicBool>) -> Result<usize> {
    check_cancel(cancel)?;
    let mut src_file = File::open(path)?;
    let file_len = src_file.metadata()?.len();

    if let Some(rb_rr) = find_rar5_rb_record(&mut src_file, file_len, cancel)? {
        return repair_rar5_rb_recovery_record(path, src_file, rb_rr, cancel);
    }

    let Some(rr) = find_rar5_rr_record(&mut src_file, file_len, cancel)? else {
        return Ok(0);
    };
    repair_rar5_rr_recovery_record(path, src_file, rr, cancel)
}
