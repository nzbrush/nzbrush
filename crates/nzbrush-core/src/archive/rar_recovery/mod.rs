//! Pure-Rust RAR recovery record and `.rev` recovery volume engine.
//!
//! Wire-format compatibility:
//! - Multi-volume `.rev` recovery volumes are 100% wire-compatible with official RAR / UnRAR:
//!   - RAR4 `.rev` (`RecVol3`): GF(2^8) polynomial `0x11D` systematic BCH Reed-Solomon with
//!     generator `g(x) = prod_{i=1..R} (x - alpha^i)`, new-style 7-byte footer
//!     `[data_count - 1, rec_count - 1, rev_idx, crc32_le]` matching `EARC_REVSPACE`, plus
//!     legacy RAR 3.0 `name_D_R_P.rev` support.
//!   - RAR5 `.rev` (`RecVol5`): `Rar!\x1aRev` header (`block_crc`, `header_size`, version 1,
//!     `data_count`, `rec_count`, global `rec_num = data_count + rev_idx`, `rev_crc`, and
//!     interleaved `(file_size, file_crc)` entries) with GF(2^16) polynomial `0x1100B` Cauchy
//!     Reed-Solomon (`coeff = inv((data_count + r) ^ d)`).
//! - Embedded RAR4 `Protect+` (`MHD_PROTECT`, `0x7A` `"RR"` subblock with 20-byte `SubData`
//!   inserted before `HEAD_ENDARC`, plus legacy `0x78` `PROTECT_HEAD`) and official RAR5 `{RB}`
//!   (`MHFL_PROTECT`, `HEAD_SERVICE` `"RR"` with GF(2^16) Cauchy RS and ECMA-182 CRC-64 block &
//!   sector verification, single- and multi-stripe, including `-hp` encrypted-header archives;
//!   legacy synthetic `RR5\0` GF(2^8) records remain supported as fallback).
//!
//! All mutating operations write to sibling temporary files, verify integrity, fsync, and commit
//! via atomic rename so interrupted or unverified repairs never leave corrupt volumes behind.

mod galois;
mod gf256_simd;
mod records;
mod rev;
#[cfg(test)]
mod tests;

pub use galois::{bench_gf_mul_acc, is_rar_rev_file, RarRecoveryReport};
pub use records::{
    append_rar4_recovery_record, append_rar5_recovery_record,
    file_has_embedded_rar_recovery_record, repair_rar4_recovery_record,
    repair_rar5_recovery_record,
};
pub use rev::{
    attempt_rar_recovery, create_rar4_rev_volumes, create_rar5_rev_volumes, repair_rar_rev_volumes,
};

/// Strip a numeric deduplication suffix `.N` (`N >= 1`, ASCII digits with no leading zero)
/// produced by `deduplicate_job_filename` — either before the final extension
/// (e.g. `nr.part1.1.rar` -> `("nr.part1.rar", 1)`, `foo.1.r00` -> `("foo.r00", 1)`,
/// `foo.1.rar` -> `("foo.rar", 1)`, `obf.1.bin` -> `("obf.bin", 1)`) or at the end of an
/// extensionless filename (e.g. `obf.1` -> `("obf", 1)`, `.hidden.1` -> `(".hidden", 1)`).
///
/// Rejects leading-zero tokens (`.0`, `.01`, `.001`) and RAR legacy extensions (`.r00`) so
/// numbered split sets (`.7z.001`, `.part01.rar`) are never misclassified.
pub fn strip_dedup_numeric_suffix(leaf: &str) -> Option<(String, usize)> {
    fn parse_positive_no_leading_zero(s: &str) -> Option<usize> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<usize>().ok().filter(|&n| n >= 1)
    }

    let dot_pos = leaf.rfind('.')?;
    if dot_pos == 0 || dot_pos + 1 >= leaf.len() {
        return None;
    }

    let before_ext = &leaf[..dot_pos];
    let ext = &leaf[dot_pos..];

    // Primary pattern: `<stem>.<N>.<ext>` (e.g. `nr.part1.1.rar`, `foo.1.r00`, `obf.1.bin`).
    if let Some(d2) = before_ext.rfind('.') {
        if d2 > 0 {
            if let Some(num) = parse_positive_no_leading_zero(&before_ext[d2 + 1..]) {
                return Some((format!("{}{}", &before_ext[..d2], ext), num));
            }
        }
    }

    // Secondary pattern: extensionless `<stem>.<N>` or `.hidden.<N>`.
    if let Some(num) = parse_positive_no_leading_zero(&ext[1..]) {
        return Some((before_ext.to_string(), num));
    }

    None
}
