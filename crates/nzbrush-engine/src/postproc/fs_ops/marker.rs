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
}

static ACTIVE: LazyLock<Mutex<HashMap<PathBuf, Entry>>> = LazyLock::new(Default::default);

pub(in crate::postproc) struct Marker(PathBuf);

pub(in crate::postproc) fn acquire(
    dir: &Path,
    name: &str,
    flat_files: &[PathBuf],
) -> Option<Marker> {
    if name.is_empty()
        || name.starts_with("._nzbrush_")
        || name.ends_with('.')
        || name.contains(['/', '\\', ':', '\0'])
        || name.chars().any(char::is_control)
        || flat_files.iter().any(|p| p.starts_with(name))
    {
        return None;
    }
    let path = dir.canonicalize().ok()?.join(name);
    let mut active = ACTIVE.lock();
    if let Some(entry) = active.get_mut(&path) {
        entry.users += 1;
    } else {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_DELETE_ON_CLOSE binds removal to the original handle.
            opts.custom_flags(0x04000000);
        }
        match opts.open(&path) {
            Ok(file) => {
                active.insert(path.clone(), Entry { users: 1, file });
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
        {
            use std::os::unix::fs::MetadataExt;
            if let (Ok(created), Ok(current)) = (entry.file.metadata(), self.0.symlink_metadata()) {
                if current.is_file()
                    && current.len() == 0
                    && current.ino() == created.ino()
                    && current.dev() == created.dev()
                {
                    let _ = std::fs::remove_file(&self.0);
                }
            }
        }
        drop(entry.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
