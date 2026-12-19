//! Single-process extraction adapter for tools/archive/rar_diff.py. Only use trusted inputs.
use nzbrush_core::archive::{extract_archive_set, ExtractOutcome, PasswordCandidate};
use std::{env, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    let first = args.next().ok_or("expected a first volume")?;
    let destination = args.next().ok_or("expected a fresh output directory")?;
    std::fs::create_dir(&destination)?;
    let volumes = std::fs::read_dir(first.parent().ok_or("missing volume directory")?)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    let passwords = env::var("NZBRUSH_TEST_PASSWORD")
        .ok()
        .map(|value| PasswordCandidate {
            source: "probe".into(),
            value,
        })
        .into_iter()
        .collect::<Vec<_>>();
    match extract_archive_set(&first, &volumes, &destination, false, &passwords)? {
        ExtractOutcome::Success(_) => Ok(()),
        ExtractOutcome::WrongPassword { .. } => Err("wrong password".into()),
        ExtractOutcome::PartialCorrupt { reason, .. } | ExtractOutcome::Corrupt(reason) => {
            Err(reason.into())
        }
    }
}
