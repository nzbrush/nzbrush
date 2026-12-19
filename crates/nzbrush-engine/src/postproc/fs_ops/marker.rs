//! Guard the media-scanner hint through publication, including cancellation
//! and rollback. Concurrent publishers to one category share a single marker.
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

struct Entry {
    users: usize,
    file: File,
    #[cfg(unix)]
    anchor: PathBuf,
}

static ACTIVE: LazyLock<Mutex<HashMap<PathBuf, Entry>>> = LazyLock::new(Default::default);

pub(in crate::postproc) struct Marker(PathBuf);

pub(in crate::postproc) fn acquire(
    dir: &Path,
    name: &str,
    flat_files: &[PathBuf],
    job_id: &str,
) -> Option<Marker> {
    if name.is_empty()
        || !nzbrush_core::config::valid_media_marker(name)
        || flat_files.iter().any(|p| p.starts_with(name))
    {
        return None;
    }
    let path = dir.canonicalize().ok()?.join(name);
    let mut active = ACTIVE.lock();
    if let Some(entry) = active.get_mut(&path) {
        entry.users += 1;
    } else {
        match create_entry(&path, job_id) {
            Ok(entry) => {
                active.insert(path.clone(), entry);
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::AlreadyExists {
                    tracing::warn!(kind = ?e.kind(), "Unable to create media scan marker");
                }
                return None;
            }
        }
    }
    Some(Marker(path))
}

#[cfg(not(unix))]
fn create_entry(path: &Path, _job_id: &str) -> std::io::Result<Entry> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_DELETE_ON_CLOSE binds removal to the original handle.
        opts.custom_flags(0x04000000);
    }
    Ok(Entry {
        users: 1,
        file: opts.open(path)?,
    })
}

#[cfg(unix)]
const ANCHOR_PREFIX: &str = "._nzbrush_marker_";

#[cfg(unix)]
fn create_entry(path: &Path, job_id: &str) -> std::io::Result<Entry> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let dir = parent.join(format!(
        "{ANCHOR_PREFIX}{}-{}",
        uuid::Uuid::new_v4().simple(),
        nzbrush_core::nzb::sanitize_filename(job_id)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let anchor = dir.join(name);
    let result = (|| -> std::io::Result<Entry> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&anchor)?;
        file.try_lock().map_err(std::io::Error::from)?;
        // Publish the name only after its ownership proof exists. Never overwrite
        // a pre-existing marker, even if another process just created one.
        std::fs::hard_link(&anchor, path)?;
        Ok(Entry {
            users: 1,
            file,
            anchor: anchor.clone(),
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&anchor);
        let _ = std::fs::remove_dir(&dir);
    }
    result
}

#[cfg(unix)]
fn remove_owned(path: &Path, anchor: &Path, file: &File) {
    use std::os::unix::fs::MetadataExt;
    let Ok(created) = file.metadata() else {
        return;
    };
    let same = |p: &Path| {
        p.symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.ino() == created.ino() && m.dev() == created.dev())
    };
    if !same(anchor) {
        return;
    }
    if created.len() == 0
        && created.nlink() == 2
        && same(path)
        && std::fs::remove_file(path).is_err()
    {
        return;
    }
    if std::fs::remove_file(anchor).is_ok() {
        if let Some(parent) = anchor.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }
}

/// After a crash only recover a locked, private anchor paired with the exact
/// same empty inode in its parent. Never infer ownership from a marker name.
#[cfg(unix)]
pub(super) fn recover(dir: &Path, name: &str, known_jobs: &HashMap<String, String>) {
    use rustix::fs::{open, Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let Some(id) = name.strip_prefix(ANCHOR_PREFIX) else {
        return;
    };
    let Some((id, owner)) = id.split_once('-') else {
        return;
    };
    if !known_jobs.contains_key(owner) || id.len() != 32 || uuid::Uuid::parse_str(id).is_err() {
        return;
    }
    let Ok(meta) = dir.symlink_metadata() else {
        return;
    };
    if !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return;
    }
    let (Some(parent), Ok(mut entries)) = (dir.parent(), std::fs::read_dir(dir)) else {
        return;
    };
    let Some(Ok(child)) = entries.next() else {
        return;
    };
    if entries.next().is_some() || !child.file_type().is_ok_and(|ft| ft.is_file()) {
        return;
    }
    let Ok(file) = open(
        child.path(),
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from) else {
        return;
    };
    if file.try_lock().is_err() {
        return;
    }
    let marker = parent.join(child.file_name());
    if let (Ok(a), Ok(b)) = (file.metadata(), marker.symlink_metadata()) {
        if a.is_file()
            && a.len() == 0
            && a.nlink() == 2
            && b.is_file()
            && a.ino() == b.ino()
            && a.dev() == b.dev()
        {
            remove_owned(&marker, &child.path(), &file);
        }
    }
}

impl Drop for Marker {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock();
        let Some(entry) = active.get_mut(&self.0) else {
            return;
        };
        entry.users -= 1;
        if entry.users != 0 {
            return;
        }
        let Some(entry) = active.remove(&self.0) else {
            return;
        };
        #[cfg(unix)]
        remove_owned(&self.0, &entry.anchor, &entry.file);
        drop(entry.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn acquire(dir: &Path, name: &str, flat_files: &[PathBuf]) -> Option<Marker> {
        super::acquire(dir, name, flat_files, "test_job")
    }

    #[test]
    fn nomedia_marker_is_scoped_shared_and_preserves_existing_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let path = root.join(".nomedia");
        for invalid in ["", ".", "..", "../escape", "x/y", r"x\y", "x:y"] {
            assert!(acquire(root, invalid, &[]).is_none());
        }
        assert!(acquire(root, ".nomedia", &[".nomedia".into()]).is_none());
        let first = acquire(root, ".nomedia", &[]).unwrap();
        let second = acquire(root, ".nomedia", &[]).unwrap();
        drop(first);
        assert!(path.is_file());
        drop(second);
        assert!(!path.exists());
        std::fs::write(&path, b"mine").unwrap();
        assert!(acquire(root, ".nomedia", &[]).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"mine");
    }

    #[cfg(unix)]
    #[test]
    fn nomedia_marker_recovers_after_process_exit_and_skips_active_leases() {
        const ENV: &str = "NZBRUSH_TEST_MARKER_CHILD";
        if let Some(dir) = std::env::var_os(ENV) {
            let _guard = acquire(Path::new(&dir), ".nomedia", &[]).unwrap();
            std::process::exit(0);
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let path = dir.join(".nomedia");
        let sweep = || {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                recover(
                    &entry.path(),
                    &entry.file_name().to_string_lossy(),
                    &HashMap::from([("test_job".into(), "test_job".into())]),
                );
            }
        };
        let guard = acquire(dir, ".nomedia", &[]).unwrap();
        sweep();
        assert!(path.exists());
        drop(guard);
        let child = || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .arg("nomedia_marker_recovers_after_process_exit_and_skips_active_leases")
                .env(ENV, dir)
                .status()
                .unwrap()
        };
        assert!(child().success());
        assert!(path.exists());
        sweep();
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
        assert!(child().success());
        std::fs::remove_file(&path).unwrap();
        File::create(&path).unwrap();
        sweep();
        assert!(path.is_file());
    }

    #[cfg(unix)]
    #[test]
    fn nomedia_marker_never_removes_replaced_files() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".nomedia");
        let guard = acquire(tmp.path(), ".nomedia", &[]).unwrap();
        std::fs::remove_file(&path).unwrap();
        File::create(&path).unwrap();
        drop(guard);
        assert!(path.exists());
    }
}
