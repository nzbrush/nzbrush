//! One process per state directory. A second process must not repair or rewrite a
//! queue that a running instance still owns.

use anyhow::{bail, Context, Result};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Lock file kept inside the state directory (`admin_dir`).
pub const INSTANCE_LOCK_FILENAME: &str = "nzbrush.lock";

/// Exclusive hold on a state directory for as long as the value lives.
///
/// The file itself stays behind on exit; only the operating-system lock matters.
#[derive(Debug)]
pub struct InstanceLock {
    dir: PathBuf,
    _file: Option<File>,
}

impl InstanceLock {
    /// Take `dir`, or fail when another process holds it. On a file system without
    /// lock support this only logs a warning, so such setups keep working.
    pub fn acquire(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("Could not create state directory {}", dir.display()))?;
        let path = dir.join(INSTANCE_LOCK_FILENAME);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("Could not open {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => bail!(
                "Another NZBrush process is already using {}. Stop it first, or give this one \
                 a different data directory.",
                dir.display()
            ),
            Err(TryLockError::Error(error)) => {
                tracing::warn!(
                    component = "host",
                    dir = %dir.display(),
                    %error,
                    "Could not lock the state directory; make sure only one NZBrush process uses it"
                );
                return Ok(Self {
                    dir: dir.to_path_buf(),
                    _file: None,
                });
            }
        }
        // The process id only helps a person find the holder.
        let _ = file
            .set_len(0)
            .and_then(|()| writeln!(file, "{}", std::process::id()));
        Ok(Self {
            dir: dir.to_path_buf(),
            _file: Some(file),
        })
    }

    /// The locked state directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_holder_is_refused_until_the_first_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("admin");
        let first = InstanceLock::acquire(&dir).unwrap();
        let err = InstanceLock::acquire(&dir).unwrap_err().to_string();
        assert!(err.contains("already using"), "{err}");
        drop(first);
        let again = InstanceLock::acquire(&dir).unwrap();
        assert_eq!(again.dir(), dir);
        let pid = std::fs::read_to_string(dir.join(INSTANCE_LOCK_FILENAME)).unwrap();
        assert_eq!(pid.trim(), std::process::id().to_string());
    }
}
