//! Shared destination publication. Materialize all data on the target filesystem
//! before taking the publisher lock and keep undo links until SQLite commits.
use super::{collect_empty_subdirs, copy_file_cancellable, unique_file_path};
use nzbrush_core::config::PublishConflict;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::state::StateStore;
use parking_lot::{Mutex, MutexGuard};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;

pub(crate) fn shared_destination_key(canonical: &Path) -> String {
    let digest = nzbrush_core::storage::sha256_hex(canonical.as_os_str().as_encoded_bytes());
    format!("shared_publish_{digest}")
}

fn check_cancel(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        Err(NzbError::Cancelled)
    } else {
        Ok(())
    }
}

fn existing(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(NzbError::Storage(
            "Refusing a symbolic link in the publish path".into(),
        )),
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn check_source(root: &Path, rel: &Path) -> Result<PathBuf> {
    let mut src = root.to_owned();
    let mut parts = rel.components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(NzbError::Storage("Invalid relative publish path".into()));
        };
        src.push(name);
        let meta = fs::symlink_metadata(&src)?;
        let file = parts.peek().is_none();
        if (file && !meta.is_file()) || (!file && !meta.is_dir()) {
            return Err(NzbError::Storage(
                "Non-regular source in publish plan".into(),
            ));
        }
    }
    Ok(src)
}

fn install_new(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use rustix::fs::{renameat_with, RenameFlags, CWD};
        use rustix::io::Errno;
        match renameat_with(CWD, src, CWD, dst, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {}
            Err(e) => return Err(std::io::Error::from(e).into()),
        }
    }
    fs::hard_link(src, dst)?;
    Ok(())
}

pub(in crate::postproc) struct Publication<'a> {
    _lock: Option<MutexGuard<'a, ()>>,
    temp: Option<TempDir>,
    created_dirs: Vec<PathBuf>,
    installed: Vec<(PathBuf, Option<PathBuf>)>,
    pub skipped: usize,
    pub shared: bool,
}

impl<'a> Publication<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::postproc) fn begin(
        src_dir: &Path,
        rels: &[PathBuf],
        dest: &Path,
        flat: bool,
        policy: PublishConflict,
        folder_rename: bool,
        copy: bool,
        collect_empty: bool,
        cancel: &AtomicBool,
        lock: Option<&'a Mutex<()>>,
        store: Option<&StateStore>,
    ) -> Result<Self> {
        check_cancel(cancel)?;
        let base = if flat {
            dest
        } else {
            dest.parent()
                .ok_or_else(|| NzbError::Storage("Invalid publish directory".into()))?
        };
        if !existing(base)?.is_some_and(|m| m.is_dir())
            || !existing(src_dir)?.is_some_and(|m| m.is_dir())
        {
            return Err(NzbError::Storage("Missing publish directory".into()));
        }
        let temp = tempfile::Builder::new()
            .prefix("._nzbrush_tx_")
            .tempdir_in(base)?;
        let staged = temp.path().join("new");
        fs::create_dir(&staged)?;
        let mut empty = Vec::new();
        if collect_empty {
            collect_empty_subdirs(src_dir, src_dir, &mut empty)?;
        }
        for rel in &empty {
            fs::create_dir_all(staged.join(rel))?;
        }
        for rel in rels {
            check_cancel(cancel)?;
            let src = check_source(src_dir, rel)?;
            let dst = staged.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            if copy || fs::hard_link(&src, &dst).is_err() {
                if fs::symlink_metadata(&dst).is_ok() {
                    return Err(NzbError::Storage(
                        "Conflicting names inside publish plan".into(),
                    ));
                }
                copy_file_cancellable(&src, &dst, cancel)?;
            }
        }
        let guard = lock.map(Mutex::lock);
        check_cancel(cancel)?;
        let prior = existing(dest)?;
        if prior.as_ref().is_some_and(|m| !m.is_dir()) {
            return Err(NzbError::Storage(
                "Publish directory conflicts with a file".into(),
            ));
        }
        let mut batch = Self {
            _lock: guard,
            temp: Some(temp),
            created_dirs: vec![],
            installed: Vec::with_capacity(rels.len()),
            skipped: 0,
            shared: prior.is_some(),
        };
        if prior.is_none() && folder_rename && !flat {
            fs::rename(&staged, dest)?;
            batch.created_dirs.push(dest.to_owned());
            // Remove nested directories from the leaves up on rollback. Never
            // remove an unexpected file created after the directory became visible.
            let mut dirs = std::collections::BTreeSet::new();
            for rel in rels.iter().chain(&empty) {
                for parent in rel
                    .ancestors()
                    .skip(1)
                    .take_while(|p| !p.as_os_str().is_empty())
                {
                    if !dirs.insert(dest.join(parent)) {
                        break;
                    }
                }
            }
            dirs.extend(empty.iter().map(|rel| dest.join(rel)));
            batch.created_dirs.extend(dirs);
            for rel in rels {
                batch.installed.push((dest.join(rel), None));
            }
            check_cancel(cancel)?;
            return Ok(batch);
        }
        if prior.is_none() {
            fs::create_dir(dest)?;
            batch.created_dirs.push(dest.to_owned());
        }
        for rel in empty {
            batch.ensure_subdirs(dest, &rel)?;
        }
        let mut protected = None;
        for rel in rels {
            check_cancel(cancel)?;
            if let Some(parent) = rel.parent() {
                batch.ensure_subdirs(dest, parent)?;
            }
            let mut target = dest.join(rel);
            let mut prior_copy = None;
            if let Some(meta) = existing(&target)? {
                if !meta.is_file() {
                    return Err(NzbError::Storage(
                        "Publish file conflicts with a directory or special file".into(),
                    ));
                }
                match policy {
                    PublishConflict::Skip => {
                        batch.skipped += 1;
                        continue;
                    }
                    PublishConflict::Fail => {
                        return Err(NzbError::Storage(
                            "File already exists at publish destination".into(),
                        ))
                    }
                    PublishConflict::Rename => target = unique_file_path(&target),
                    PublishConflict::Overwrite => {
                        if let Some(store) = store {
                            if protected.is_none() {
                                let mut roots = Vec::new();
                                for job in store.list_active_jobs()? {
                                    roots.push(job.work_dir);
                                    roots.extend(job.final_dir);
                                }
                                protected = Some(roots);
                            }
                            if protected
                                .iter()
                                .flatten()
                                .any(|root| super::paths_overlap(root, &target))
                            {
                                return Err(NzbError::Storage(
                                    "Cannot overwrite a file used by an active job".into(),
                                ));
                            }
                        }
                        let backup = staged.parent().unwrap().join("old").join(rel);
                        fs::create_dir_all(backup.parent().unwrap())?;
                        if fs::hard_link(&target, &backup).is_err() {
                            copy_file_cancellable(&target, &backup, cancel)?;
                        }
                        prior_copy = Some(backup);
                    }
                }
            }
            check_cancel(cancel)?;
            if prior_copy.is_some() {
                fs::rename(staged.join(rel), &target)?;
            } else {
                install_new(&staged.join(rel), &target)?;
            }
            batch.installed.push((target, prior_copy));
        }
        check_cancel(cancel)?;
        if batch.shared {
            // A future history row must never gain exclusive ownership of a
            // pre-existing folder, even if a category is removed or renamed.
            if let Some(store) = store {
                let key = shared_destination_key(&dest.canonicalize()?);
                if store.get_state_meta_i64(&key)?.is_none() {
                    store.set_state_meta_i64(&key, 1)?;
                }
            }
        }
        Ok(batch)
    }

    fn ensure_subdirs(&mut self, root: &Path, rel: &Path) -> Result<()> {
        let mut current = root.to_owned();
        for c in rel.components() {
            let Component::Normal(name) = c else {
                return Err(NzbError::Storage("Invalid destination subdirectory".into()));
            };
            current.push(name);
            match existing(&current)? {
                Some(m) if m.is_dir() => (),
                Some(_) => {
                    return Err(NzbError::Storage(
                        "Destination parent is not a directory".into(),
                    ))
                }
                None => {
                    fs::create_dir(&current)?;
                    self.created_dirs.push(current.clone());
                }
            }
        }
        Ok(())
    }

    pub(in crate::postproc) fn published_files(&self) -> Vec<PathBuf> {
        let mut paths = self
            .installed
            .iter()
            .map(|(file, _)| file.clone())
            .collect::<Vec<_>>();
        paths.sort();
        paths
    }

    pub(in crate::postproc) fn commit(mut self) {
        self.installed.clear();
        self.created_dirs.clear();
    }
}

impl Drop for Publication<'_> {
    fn drop(&mut self) {
        for (target, backup) in self.installed.drain(..).rev() {
            if let Some(old) = backup {
                if fs::rename(&old, &target).is_err() {
                    // Preserve the old bytes even if the filesystem failed during rollback.
                    if let Some(dir) = self.temp.take() {
                        let _ = dir.keep();
                    }
                    tracing::error!(
                        "Publish rollback failed; retained previous files in transaction directory"
                    );
                }
            } else {
                let _ = fs::remove_file(target);
            }
        }
        for dir in self.created_dirs.drain(..).rev() {
            let _ = fs::remove_dir(dir);
        }
    }
}
