//! NZBrush stores NZBs by job ID. A private filename-digest sidecar allows
//! matching after history deletion without copying potentially sensitive filenames.
use std::{io::Write, path::Path};

fn eligible(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".nzb")
        && !name.contains(['/', '\\', ':'])
        && !name.eq_ignore_ascii_case("download.nzb")
        && name.len() > 4
}

fn marker(dir: &Path, name: &str) -> std::path::PathBuf {
    let hash = nzbrush_core::storage::sha256_hex(name.as_bytes());
    dir.join(format!(".nzbrush-backup-{hash}"))
}

fn regular(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_file())
}

pub(super) fn check(
    cfg: &super::Config,
    name: &str,
    decision: super::DupDecision,
) -> super::DupDecision {
    if !cfg.backup_for_duplicates
        || cfg.no_dupes == super::DupAction::Off
        || !matches!(decision, super::DupDecision::Unique)
    {
        return decision;
    }
    if cfg
        .nzb_backup_dir
        .as_ref()
        .is_some_and(|dir| contains(dir, name))
    {
        return super::DupDecision::Duplicate {
            action: cfg.no_dupes,
            matched_nzo_id: "nzb_backup".into(),
            reason: "Exact NZB backup filename match".into(),
        };
    }
    decision
}

fn contains(dir: &Path, name: &str) -> bool {
    if !eligible(name) {
        return false;
    }
    if direct_match(dir, name) {
        return true;
    }
    has_reference(dir, &marker(dir, name))
}

fn direct_match(dir: &Path, name: &str) -> bool {
    regular(&dir.join(name)) || regular(&dir.join(format!("{name}.gz")))
}

fn read_id(key: &Path) -> Option<String> {
    key
        .symlink_metadata()
        .ok()
        .filter(|m| m.is_file() && m.len() == 44)
        .and_then(|_| std::fs::read_to_string(key).ok())
}

fn has_reference(dir: &Path, key: &Path) -> bool {
    let Some(id) = read_id(key) else {
        return false;
    };
    valid_id(&id) && regular(&dir.join(format!("{id}.nzb")))
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("NZBrush_nzo_")
        .is_some_and(|suffix| suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn save(dir: &Path, id: &str, xml: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(xml.as_bytes())?;
    temp.persist(dir.join(format!("{id}.nzb")))?;
    Ok(())
}

pub(super) fn write(cfg: &super::Config, name: &str, id: &str, xml: &str) {
    if let Some(dir) = cfg.nzb_backup_dir.as_ref() {
        if save(dir, id, xml).is_ok() && cfg.backup_for_duplicates {
            remember(dir, name, id);
        }
    }
}

fn remember(dir: &Path, name: &str, id: &str) {
    if !eligible(name) {
        return;
    }
    if let Ok(mut temp) = tempfile::NamedTempFile::new_in(dir) {
        if temp.write_all(id.as_bytes()).is_ok() {
            let _ = temp.persist(marker(dir, name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_existing_backups_and_current_references_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("legacy.nzb.gz"), b"legacy").unwrap();
        assert!(contains(dir, "legacy.nzb"));
        assert!(!contains(dir, "other.nzb"));
        assert!(!contains(dir, "../legacy.nzb"));
        let id = "NZBrush_nzo_123456789abcdef0123456789abcdef0";
        let path = dir.join(format!("{id}.nzb"));
        std::fs::write(&path, b"backup").unwrap();
        remember(dir, "item.nzb", id);
        assert!(contains(dir, "item.nzb"));
        remember(dir, "download.nzb", id);
        assert!(!contains(dir, "download.nzb"));
        std::fs::remove_file(path).unwrap();
        assert!(!contains(dir, "item.nzb"));
    }
}
