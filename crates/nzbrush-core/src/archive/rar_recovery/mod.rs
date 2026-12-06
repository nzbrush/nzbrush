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
//!   inserted before `HEAD_ENDARC`, plus legacy `0x78` `PROTECT_HEAD`) and RAR5 `RR`
//!   (`MHFL_PROTECT`, `HEAD_SERVICE` `"RR"` with `FHEXTRA_SUBDATA (0x07)` inserted before
//!   `HEAD_ENDARC`) follow official RAR archive header flags and subblock layout; their internal
//!   sector-repair math is a pure-Rust implementation (official `unrar` detects RR headers and
//!   repairs `.rev` recovery volumes).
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
    append_rar4_recovery_record, append_rar5_recovery_record, repair_rar4_recovery_record,
    repair_rar5_recovery_record,
};
pub use rev::{
    attempt_rar_recovery, create_rar4_rev_volumes, create_rar5_rev_volumes, repair_rar_rev_volumes,
};
