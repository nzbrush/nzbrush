use super::formats::extract_tar_with_creator;
use super::io_helpers::{
    copy_cancellable, copy_cancellable_tracked, create_unique_extract_file, CancellableWriter,
    CopySideError,
};
use super::*;
use std::io::{Read, Write};
use std::sync::atomic::Ordering;
use tempfile::tempdir;

mod extraction_and_keep_broken;
mod obfuscated_rar_multifile_and_dedup;
mod obfuscated_rar_ordering;
mod rar4_direct_unpack_stream;
mod rar_volumes_and_splits;
mod regression_audit;
mod sevenz_and_passwords;

/// Helper to build genuine RAR4 `-hp` (encrypted headers + encrypted file data) multi-volume archives
/// with arbitrary (including non-16-byte-aligned) split sizes for self-contained unit testing.
fn create_rar4_hp_test_volumes(
    filename: &str,
    plain: &[u8],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Vec<PathBuf> {
    super::rar::create_rar4_hp_volumes(filename, plain, output_dir, volume_names, password).unwrap()
}

/// Helper to build genuine RAR5 `-hp` (encrypted headers via `RAR5_HEAD_CRYPT` + encrypted
/// file payloads) multi-volume archives for self-contained unit testing.
fn create_rar5_hp_test_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Vec<PathBuf> {
    super::rar::create_rar5_hp_volumes(files, output_dir, volume_names, password).unwrap()
}

fn assert_obfuscated_rar_discovery_and_extract(
    label: &str,
    expected_order: &[PathBuf],
    shuffled: &[PathBuf],
    mid_probe_idx: Option<usize>,
    pws: &[PasswordCandidate],
    out_dir: &Path,
    expected_files: &[(&str, &[u8])],
) -> ExtractReport {
    let eps = select_rar_entrypoints_with_passwords(shuffled, pws, None).unwrap();
    assert_eq!(
        eps,
        vec![expected_order[0].clone()],
        "{label}: entrypoint must be only first volume"
    );

    let discovered =
        discover_rar_volumes_with_passwords(&expected_order[0], shuffled, pws, None).unwrap();
    assert_eq!(
        discovered, expected_order,
        "{label}: discovered volume order mismatch"
    );

    if let Some(mid_idx) = mid_probe_idx {
        let discovered_from_mid =
            discover_rar_volumes_with_passwords(&expected_order[mid_idx], shuffled, pws, None)
                .unwrap();
        assert_eq!(
            discovered_from_mid, expected_order,
            "{label}: discovered volume order from middle volume {mid_idx} mismatch"
        );
    }

    match extract_archive_set_with_options(
        &eps[0],
        shuffled,
        out_dir,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken: false,
        },
        pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Success(rep) => {
            assert_eq!(
                rep.source_volumes, expected_order,
                "{label}: source_volumes mismatch"
            );
            for &(fname, expected_bytes) in expected_files {
                assert_eq!(
                    std::fs::read(out_dir.join(fname)).unwrap(),
                    expected_bytes,
                    "{label}: extracted {fname} mismatch"
                );
            }
            rep
        }
        other => panic!("{label}: expected Success, got {other:?}"),
    }
}

fn assert_locked_obfuscated_rar_wrong_password(
    tag: &str,
    shuffled: &[PathBuf],
    expected_ep: Option<&Path>,
    base_dir: &Path,
    wrong_pw: &str,
) {
    let wrong_pws = [PasswordCandidate {
        source: "manual".into(),
        value: wrong_pw.into(),
    }];
    for (label, pws) in [("empty", &[][..]), ("wrong", &wrong_pws[..])] {
        let locked_eps = select_rar_entrypoints_with_passwords(shuffled, pws, None).unwrap();
        if let Some(ep) = expected_ep {
            assert_eq!(locked_eps, vec![ep.to_path_buf()]);
        } else {
            assert_eq!(
                locked_eps.len(),
                1,
                "locked obfuscated {tag} ({label}) must emit exactly 1 representative entrypoint"
            );
        }
        let out_locked = base_dir.join(format!("out_{tag}_locked_{label}"));
        match extract_archive_set_with_options(
            &locked_eps[0],
            shuffled,
            &out_locked,
            ExtractOptions {
            preserve_rar_mtime:false,
                flat: false,
                keep_broken: false,
            },
            pws,
            None,
        )
        .unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!(
                "expected WrongPassword {{ encrypted: true }} for locked {tag} ({label}), got {other:?}"
            ),
        }
    }
}

fn feed_all_direct_unpack(
    vols: &[PathBuf],
    unpack_dir: &Path,
    flat: bool,
    pws: &[PasswordCandidate],
) -> ExtractReport {
    let mut du = DirectUnpacker::with_passwords(unpack_dir.to_path_buf(), flat, pws.to_vec());
    for vp in vols {
        assert!(
            du.feed_volume(vp).unwrap(),
            "DirectUnpacker aborted on {:?}: {:?}",
            vp,
            du.abort_reason()
        );
    }
    du.finish().expect("DirectUnpacker must finish cleanly")
}

fn assert_extract_and_direct_unpack_parity(
    label: &str,
    vols: &[PathBuf],
    base_dir: &Path,
    pws: &[PasswordCandidate],
    expected_files: &[(&str, &[u8])],
) -> (ExtractReport, ExtractReport) {
    let out_pp = base_dir.join(format!("out_pp_{label}"));
    let pp_rep = match extract_archive_set(&vols[0], vols, &out_pp, false, pws).unwrap() {
        ExtractOutcome::Success(rep) => {
            assert_eq!(rep.extracted_files.len(), expected_files.len());
            for &(fname, bytes) in expected_files {
                assert_eq!(
                    std::fs::read(out_pp.join(fname)).unwrap(),
                    bytes,
                    "{label}: extract_archive_set {fname} mismatch"
                );
            }
            rep
        }
        other => panic!("{label}: extract_archive_set expected Success, got {other:?}"),
    };

    let out_du = base_dir.join(format!("out_du_{label}"));
    let du_rep = feed_all_direct_unpack(vols, &out_du, false, pws);
    assert_eq!(du_rep.extracted_files.len(), expected_files.len());
    for &(fname, bytes) in expected_files {
        assert_eq!(
            std::fs::read(out_du.join(fname)).unwrap(),
            bytes,
            "{label}: DirectUnpacker {fname} mismatch"
        );
    }
    (pp_rep, du_rep)
}

fn assert_direct_unpack_incremental(
    vols: &[PathBuf],
    unpack_dir: &Path,
    rel_target: &str,
    expected: &[u8],
    pws: Vec<PasswordCandidate>,
) -> ExtractReport {
    let target_path = unpack_dir.join(rel_target);
    let mut du = DirectUnpacker::with_passwords(unpack_dir.to_path_buf(), false, pws);
    let mut prev_on_disk = 0usize;
    for (idx, vol) in vols[..vols.len() - 1].iter().enumerate() {
        assert!(
            du.feed_volume(vol).unwrap(),
            "volume {} should succeed",
            idx + 1
        );
        assert!(
            target_path.exists(),
            "output file must exist immediately after volume {}",
            idx + 1
        );
        let partial = std::fs::read(&target_path).unwrap();
        assert!(
            partial.len() > prev_on_disk,
            "volume {} must advance decompressed bytes on disk before final volume (prev={}, now={})",
            idx + 1,
            prev_on_disk,
            partial.len()
        );
        assert!(
            partial.len() < expected.len(),
            "intermediate volume {} must not have full unpacked size yet",
            idx + 1
        );
        assert_eq!(
            &partial[..],
            &expected[..partial.len()],
            "incrementally flushed prefix after volume {} must match exact output bytes",
            idx + 1
        );
        prev_on_disk = partial.len();
    }
    assert!(du.feed_volume(&vols[vols.len() - 1]).unwrap());
    let rep = du.finish().unwrap();
    assert_eq!(std::fs::read(&target_path).unwrap(), expected);
    rep
}

fn pw_cand(source: &str, value: &str) -> PasswordCandidate {
    PasswordCandidate {
        source: source.to_string(),
        value: value.to_string(),
    }
}

fn pw_cands(pairs: &[(&str, &str)]) -> Vec<PasswordCandidate> {
    pairs.iter().map(|&(s, v)| pw_cand(s, v)).collect()
}

fn assert_cancellable_extract_pair(
    label: &str,
    vols: &[PathBuf],
    base_dir: &Path,
    pws: &[PasswordCandidate],
    expected_format: ArchiveFormat,
    expected_payload: &[u8],
) {
    let cancel_true = AtomicBool::new(true);
    let res = extract_archive_set_cancellable(
        &vols[0],
        vols,
        &base_dir.join(format!("out_{label}_cancel")),
        false,
        pws,
        Some(&cancel_true),
    );
    assert!(
        matches!(res, Err(NzbError::Cancelled)),
        "{label}: expected Err(NzbError::Cancelled), got {res:?}"
    );

    let cancel_false = AtomicBool::new(false);
    let meter = crate::logging::work_progress::Meter::default();
    match meter
        .with_worker(|| {
            extract_archive_set_cancellable(
                &vols[0],
                vols,
                &base_dir.join(format!("out_{label}_ok")),
                false,
                pws,
                Some(&cancel_false),
            )
        })
        .unwrap()
    {
        ExtractOutcome::Success(r) => {
            assert_eq!(r.format, expected_format);
            meter.assert_finished("unpack", expected_payload.len() as u64);
            assert_eq!(r.extracted_files.len(), 1);
            assert_eq!(
                std::fs::read(&r.extracted_files[0]).unwrap(),
                expected_payload
            );
        }
        other => panic!("{label}: expected Success, got {other:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn assert_keep_broken_clean_corrupt_then_partial(
    label: &str,
    vols: &[PathBuf],
    base_dir: &Path,
    pws: &[PasswordCandidate],
    expected_format: ArchiveFormat,
    absent_when_false: &[&str],
    expected_extracted_count: usize,
    expected_corrupt_rel: &[&str],
) -> (PathBuf, ExtractReport) {
    let out_false = base_dir.join(format!("{label}_false"));
    match extract_archive_set_with_options(
        &vols[0],
        vols,
        &out_false,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken: false,
        },
        pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::Corrupt(_) => {}
        other => panic!("{label}: expected Corrupt when keep_broken=false, got {other:?}"),
    }
    for rel in absent_when_false {
        assert!(
            !out_false.join(rel).exists(),
            "{label}: {rel} must be cleaned"
        );
    }

    let out_true = base_dir.join(format!("{label}_true"));
    match extract_archive_set_with_options(
        &vols[0],
        vols,
        &out_true,
        ExtractOptions {
            preserve_rar_mtime: false,
            flat: false,
            keep_broken: true,
        },
        pws,
        None,
    )
    .unwrap()
    {
        ExtractOutcome::PartialCorrupt { report, reason } => {
            assert_eq!(report.format, expected_format);
            assert!(!reason.is_empty());
            assert_eq!(report.extracted_files.len(), expected_extracted_count);
            let expected_corrupt: Vec<PathBuf> = expected_corrupt_rel
                .iter()
                .map(|r| out_true.join(r))
                .collect();
            assert_eq!(report.corrupt_files, expected_corrupt);
            for rel in absent_when_false {
                if !expected_corrupt_rel.contains(rel) {
                    assert!(!report.corrupt_files.contains(&out_true.join(rel)));
                }
            }
            (out_true, report)
        }
        other => panic!("{label}: expected PartialCorrupt when keep_broken=true, got {other:?}"),
    }
}

fn assert_direct_unpack_aborts_cleanly(
    vols: &[PathBuf],
    unpack_dir: &Path,
    pws: &[PasswordCandidate],
    expected_reason_substr: Option<&str>,
) {
    let mut du = DirectUnpacker::with_passwords(unpack_dir.to_path_buf(), false, pws.to_vec());
    let mut aborted = false;
    for vol in vols {
        if !du.feed_volume(vol).unwrap() {
            aborted = true;
            break;
        }
    }
    assert!(aborted && du.is_aborted());
    if let Some(sub) = expected_reason_substr {
        assert!(
            du.abort_reason().unwrap_or_default().contains(sub),
            "expected abort_reason containing {sub:?}, got {:?}",
            du.abort_reason()
        );
    }
    assert!(!unpack_dir.exists());
    assert!(du.finish().is_none());
}

fn assert_extract_corrupt_msg(
    label: &str,
    ep: &Path,
    all: &[PathBuf],
    out_dir: &Path,
    pws: &[PasswordCandidate],
    expected_substr: Option<&str>,
) -> String {
    match extract_archive_set(ep, all, out_dir, false, pws).unwrap() {
        ExtractOutcome::Corrupt(msg) => {
            if let Some(sub) = expected_substr {
                assert!(
                    msg.contains(sub),
                    "{label}: expected Corrupt containing {sub:?}, got {msg:?}"
                );
            }
            msg
        }
        other => panic!("{label}: expected Corrupt, got {other:?}"),
    }
}
