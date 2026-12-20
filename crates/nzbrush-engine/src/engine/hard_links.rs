//! Optional playback links. All filesystem work runs in the disk-writer's
//! event sink, never in the async scheduler. No copying or overwriting.
use nzbrush_core::config::Config;
use parking_lot::Mutex;
use std::{
    cell::RefCell,
    collections::HashMap,
    fs::{self, File},
    io::{self, BufRead, BufReader, Seek, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;
const PREFIX: &str = ".nzbrush-preview-";
type Identity = (u64, u64);

fn identity(path: &Path, dir: bool) -> io::Result<Identity> {
    let meta = fs::symlink_metadata(path)?;
    if !(if dir { meta.is_dir() } else { meta.is_file() }) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let f = File::options()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: f owns the handle throughout the call, and info is writable.
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            info.dwVolumeSerialNumber.into(),
            (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn ignored(patterns: &[String], name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let p = pattern.trim();
        if p.is_empty() {
            return false;
        }
        let suffix = p.trim_start_matches('*').trim_start_matches('.');
        let Some(idx) = name.len().checked_sub(suffix.len()) else {
            return false;
        };
        idx > 0
            && name.as_bytes()[idx - 1] == b'.'
            && suffix
                .bytes()
                .zip(&name.as_bytes()[idx..])
                .all(|(a, b)| match a {
                    b'#' => b.is_ascii_digit(),
                    b'?' => true,
                    _ => a.eq_ignore_ascii_case(b),
                })
    })
}

struct Session {
    dir: PathBuf,
    dir_id: Identity,
    journal: PathBuf,
    file: Option<File>,
}

impl Session {
    fn new(root: &Path, admin: &Path) -> io::Result<Self> {
        let name = format!("{PREFIX}{}", Uuid::new_v4().simple());
        let dir = root.join(&name);
        let journal = admin.join(format!("{name}.jsonl"));
        let mut opts = File::options();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .create_new(true)
            .read(true)
            .write(true)
            .open(&journal)?;
        let initialize = || -> io::Result<Identity> {
            file.try_lock()?;
            fs::create_dir(&dir)?;
            let id = identity(&dir, true)?;
            writeln!(&file, "{}", serde_json::to_string(&id)?)?;
            Ok(id)
        };
        let dir_id = match initialize() {
            Ok(id) => id,
            Err(error) => {
                drop(file);
                let _ = fs::remove_file(&journal);
                return Err(error);
            }
        };
        Ok(Self {
            dir,
            dir_id,
            journal,
            file: Some(file),
        })
    }
    fn expose(&mut self, src: &Path) -> io::Result<()> {
        let Some(name) = src.file_name().and_then(|s| s.to_str()) else {
            return Ok(());
        };
        let id = identity(src, false)?;
        let dest = self.dir.join(name);
        if id.0 != self.dir_id.0
            || identity(&self.dir, true)? != self.dir_id
            || dest.try_exists()?
        {
            return Ok(());
        }
        // Write ahead so an abrupt process exit cannot leave an untracked link.
        let file = self.file.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        writeln!(file, "{}", serde_json::to_string(&(name, id))?)?;
        file.sync_data()?;
        fs::hard_link(src, dest)
    }
}
fn cleanup(dir: &Path, journal: &Path, mut file: File) -> io::Result<()> {
    clean_links(dir, &mut file)?;
    drop(file);
    fs::remove_file(journal)
}

fn clean_links(dir: &Path, file: &mut File) -> io::Result<()> {
    file.rewind()?;
    let mut lines = BufReader::new(file).lines();
    let Some(first) = lines.next() else {
        return Ok(());
    };
    // No link can have been exposed before the complete header was synced.
    let Ok(expected) = serde_json::from_str::<Identity>(&first?) else {
        return Ok(());
    };
    match identity(dir, true) {
        Ok(found) if found == expected => {}
        Ok(_) => return Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
            ) =>
        {
            return Ok(())
        }
        Err(e) => return Err(e),
    }
    for line in lines {
        let Ok((name, id)) = serde_json::from_str::<(String, Identity)>(&line?) else {
            continue;
        };
        if Path::new(&name).file_name() != Some(std::ffi::OsStr::new(&name)) {
            continue;
        }
        let dest = dir.join(name);
        match identity(&dest, false) {
            Ok(found) if found == id => fs::remove_file(dest)?,
            Err(e)
                if !matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                ) =>
            {
                return Err(e)
            }
            _ => {}
        }
    }
    // Unrelated files may have been added; never recursively remove the directory.
    if identity(dir, true)? == expected {
        let _ = fs::remove_dir(dir);
    }
    Ok(())
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = cleanup(&self.dir, &self.journal, file);
        }
    }
}
pub(in crate::engine) fn recover(cfg: &Config) {
    let Ok(entries) = fs::read_dir(&cfg.admin_dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(dir) = name.to_str().and_then(|n| n.strip_suffix(".jsonl")) else {
            continue;
        };
        if !dir
            .strip_prefix(PREFIX)
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            || !e.file_type().is_ok_and(|t| t.is_file())
        {
            continue;
        }
        if let Ok(file) = File::options().read(true).write(true).open(e.path()) {
            if file.try_lock().is_ok() {
                let _ = cleanup(&cfg.complete_dir.join(dir), &e.path(), file);
            }
        }
    }
}

type Pending = Arc<Mutex<HashMap<usize, Option<PathBuf>>>>;
pub(super) struct Links {
    pending: Pending,
    ignore: Vec<String>,
    work: PathBuf,
}
pub(super) struct Sink {
    pending: Pending,
    root: PathBuf,
    admin: PathBuf,
    session: RefCell<Option<Session>>,
}
pub(super) fn pair(cfg: &Config, work: &Path) -> (Option<Links>, Option<Sink>) {
    if !cfg.hard_linking || !cfg.direct_write {
        return (None, None);
    }
    let pending = Pending::default();
    (
        Some(Links {
            pending: pending.clone(),
            ignore: cfg.hard_linking_ignore_ext.clone(),
            work: work.into(),
        }),
        Some(Sink {
            pending,
            root: cfg.complete_dir.clone(),
            admin: cfg.admin_dir.clone(),
            session: RefCell::new(None),
        }),
    )
}
impl Links {
    pub(super) fn enqueue(&self, index: usize, path: &Path) {
        self.pending.lock().entry(index).or_insert_with(|| {
            (path.parent() == Some(self.work.as_path())
                && path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|name| !ignored(&self.ignore, name)))
            .then(|| path.to_owned())
        });
    }
}
impl Sink {
    pub(super) fn flushed(&self, index: usize) {
        let Some(path) = self.pending.lock().get_mut(&index).and_then(Option::take) else {
            return;
        };
        let mut slot = self.session.borrow_mut();
        if slot.is_none() {
            *slot = Session::new(&self.root, &self.admin).ok();
        }
        if let Some(s) = slot.as_mut() {
            let _ = s.expose(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hard_links_ignore_archive_and_numbered_parts() {
        let cfg = Config::default();
        assert!(!cfg.hard_linking);
        for name in ["show.ZIP", "abc.rar", "foo.7z", "foo.7z.005", "Foo.R87"] {
            assert!(ignored(&cfg.hard_linking_ignore_ext, name))
        }
        for name in [
            "foo.rAz",
            "Foo.mp4",
            "foo.rar.mkv",
            "foo.7z.aa3",
            "foo.001",
            "a",
        ] {
            assert!(!ignored(&cfg.hard_linking_ignore_ext, name))
        }
    }

    #[test]
    fn stale_journals_retire_without_touching_replacements() {
        let root = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(root.path());
        cfg.ensure_dirs().unwrap();
        let s = Session::new(&cfg.complete_dir, &cfg.admin_dir).unwrap();
        let journal = s.journal.clone();
        fs::remove_dir(&s.dir).unwrap();
        drop(s);
        assert!(!journal.exists());
        for bytes in ["", "[0", "[0,0]"] {
            let name = format!("{PREFIX}{}", Uuid::new_v4().simple());
            let path = cfg.admin_dir.join(format!("{name}.jsonl"));
            let dir = cfg.complete_dir.join(name);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("mine"), b"user").unwrap();
            fs::write(&path, bytes).unwrap();
            recover(&cfg);
            assert!(!path.exists());
            assert_eq!(fs::read(dir.join("mine")).unwrap(), b"user");
        }
    }

    #[test]
    fn preview_tracks_source_preserves_replaced_files_and_recovers_crash() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(root.path());
        cfg.ensure_dirs().unwrap();
        let work = &cfg.download_dir;
        cfg.hard_linking = true;
        cfg.direct_write = true;
        let (links, sink) = pair(&cfg, work);
        let (links, sink) = (links.unwrap(), sink.unwrap());
        let src = work.join("movie.mkv");
        let other = work.join("archive.rar");
        fs::write(&src, b"one").unwrap();
        fs::write(&other, b"zip").unwrap();
        links.enqueue(0, &src);
        links.enqueue(1, &other);
        sink.flushed(0);
        sink.flushed(1);
        let dir = sink.session.borrow().as_ref().unwrap().dir.clone();
        let dest = dir.join("movie.mkv");
        assert_eq!(
            identity(&src, false).unwrap(),
            identity(&dest, false).unwrap()
        );
        assert!(!dir.join("archive.rar").exists());
        fs::write(&src, b"two").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"two");
        fs::remove_file(&dest).unwrap();
        fs::write(&dest, b"unrelated").unwrap();
        drop(sink);
        assert_eq!(fs::read(&dest).unwrap(), b"unrelated");

        let mut session = Session::new(&cfg.complete_dir, &cfg.admin_dir).unwrap();
        session.expose(&src).unwrap();
        let dir = session.dir.clone();
        recover(&cfg);
        assert!(dir.join("movie.mkv").exists());
        // Simulate an unlocked orphan journal after process death.
        session.file.as_ref().unwrap().unlock().unwrap();
        recover(&cfg);
        assert!(!dir.exists());
        assert_eq!(fs::read(src).unwrap(), b"two");
    }

    #[cfg(unix)]
    #[test]
    fn preview_never_follows_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("real");
        fs::write(&src, b"hello").unwrap();
        let alias = root.path().join("link");
        std::os::unix::fs::symlink(&src, &alias).unwrap();
        let mut s = Session::new(root.path(), root.path()).unwrap();
        assert!(s.expose(&alias).is_err());
        s.expose(&src).unwrap();
        let old = root.path().join("old");
        fs::rename(&s.dir, &old).unwrap();
        std::os::unix::fs::symlink(&old, &s.dir).unwrap();
        drop(s);
        assert_eq!(fs::read(old.join("real")).unwrap(), b"hello");
    }
}
