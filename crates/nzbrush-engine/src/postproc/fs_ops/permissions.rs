use rustix::fs::{open, openat, Mode, OFlags};
use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Resolve each component relative to a pinned directory handle. Never follow
/// symlinks or apply a mode to a different file than the one we inspected.
fn set_mode(root: &File, rel: &Path, directory: bool, mode: u32) -> io::Result<()> {
    let mut file = root.try_clone()?;
    let mut parts = rel.components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        if directory || parts.peek().is_some() {
            flags |= OFlags::DIRECTORY;
        }
        file = File::from(openat(&file, name, flags, Mode::empty())?);
    }
    let meta = file.metadata()?;
    if directory && meta.is_dir() {
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    } else if !directory && meta.is_file() && meta.nlink() == 1 {
        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o666))
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
}

pub(in crate::postproc) fn apply(dest: &Path, files: &[PathBuf], flat: bool, mode: u32) {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let Ok(root) = open(dest, flags, Mode::empty()).map(File::from) else {
        tracing::warn!("Could not open completed directory to apply permissions");
        return;
    };
    let mut dirs = BTreeSet::new();
    let mut skipped = 0usize;
    for file in files {
        let Ok(rel) = file.strip_prefix(dest) else {
            skipped += 1;
            continue;
        };
        if set_mode(&root, rel, false, mode).is_err() {
            skipped += 1;
        }
        // In flat mode every directory may be shared with other tasks.
        if !flat {
            dirs.extend(rel.ancestors().skip(1));
        }
    }
    // Restrictive parent modes must not prevent traversal to their children.
    for dir in dirs.into_iter().rev() {
        if set_mode(&root, dir, true, mode).is_err() {
            skipped += 1;
        }
    }
    if skipped != 0 {
        tracing::warn!(
            skipped,
            "Some published entries could not safely receive permissions"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::config::parse_publish_permissions;
    use std::fs;

    #[test]
    fn publish_permissions_keep_shared_paths_and_links_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("shared");
        let other = tmp.path().join("other");
        fs::create_dir(&dest).unwrap();
        fs::create_dir(&other).unwrap();
        let old = other.join("old");
        let new = dest.join("new");
        let external = other.join("external");
        fs::write(&external, b"independent").unwrap();
        fs::set_permissions(&external, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&old, b"original").unwrap();
        fs::write(&new, b"fresh").unwrap();
        fs::hard_link(&old, dest.join("hard")).unwrap();
        std::os::unix::fs::symlink(&other, dest.join("link")).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().mode() & 0o777;
        let before = (mode(&dest), mode(&old));
        apply(
            &dest,
            &[
                new.clone(),
                dest.join("hard"),
                dest.join("link/external"),
                old.clone(),
            ],
            true,
            0o750,
        );
        assert_eq!(mode(&new), 0o640);
        assert_eq!(mode(&external), 0o600);
        assert_eq!(before, (mode(&dest), mode(&old)));
        assert_eq!(parse_publish_permissions("0775"), Some(0o775));
        assert_eq!(parse_publish_permissions("755"), Some(0o755));
        for bad in ["", "99", "7777", "888", "+77", "00000"] {
            assert_eq!(parse_publish_permissions(bad), None);
        }
    }
}
