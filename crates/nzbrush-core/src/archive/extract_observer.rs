use crate::par2::{
    is_par2_filename, normalize_lexical_path, NestedPar2Cache, SequentialPar2SliceVerifier,
    VerifiedDiskFileGuard,
};
use md5::{Digest, Md5};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

const MAX_AUTO_PAR2_BYTES: usize = 32 * 1024 * 1024;
type UnpackCacheRegistry = Vec<(PathBuf, Arc<Mutex<NestedPar2Cache>>)>;

static ACTIVE_UNPACK_PAR2_CACHES: OnceLock<Mutex<UnpackCacheRegistry>> = OnceLock::new();

/// RAII registration guard associating an `unpack_staging` directory tree with a shared
/// [`NestedPar2Cache`] across sequential and parallel blocking extraction workers.
pub struct ScopedUnpackPar2CacheGuard {
    norm_root: PathBuf,
    cache_ptr: usize,
}

impl Drop for ScopedUnpackPar2CacheGuard {
    fn drop(&mut self) {
        if let Some(reg) = ACTIVE_UNPACK_PAR2_CACHES.get() {
            let mut guard = reg.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = guard.iter().rposition(|(root, arc)| {
                root == &self.norm_root && Arc::as_ptr(arc) as usize == self.cache_ptr
            }) {
                guard.remove(pos);
            }
        }
    }
}

pub fn register_unpack_par2_cache(
    unpack_root: &Path,
    cache: Arc<Mutex<NestedPar2Cache>>,
) -> ScopedUnpackPar2CacheGuard {
    let norm_root = normalize_lexical_path(unpack_root);
    let cache_ptr = Arc::as_ptr(&cache) as usize;
    let reg = ACTIVE_UNPACK_PAR2_CACHES.get_or_init(|| Mutex::new(Vec::new()));
    reg.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((norm_root.clone(), cache));
    ScopedUnpackPar2CacheGuard {
        norm_root,
        cache_ptr,
    }
}

pub(super) fn lookup_unpack_par2_cache(
    target_dir: &Path,
) -> Option<(PathBuf, Arc<Mutex<NestedPar2Cache>>)> {
    let reg = ACTIVE_UNPACK_PAR2_CACHES.get()?;
    let norm_target = normalize_lexical_path(target_dir);
    let guard = reg.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .filter(|(root, _)| norm_target.starts_with(root))
        .max_by_key(|(root, _)| root.as_os_str().len())
        .map(|(root, cache)| (root.clone(), Arc::clone(cache)))
}

struct ActiveObservedFile {
    actual_path: PathBuf,
    logical_path: PathBuf,
    is_par2_ext: bool,
    par2_too_large: bool,
    par2_buf: Vec<u8>,
    bound: bool,
    copy_started: bool,
    copy_completed_ok: bool,
    copy_aborted: bool,
    total_bytes: u64,
    prefix_16k_md5: Option<[u8; 16]>,
    matchers: Vec<SequentialPar2SliceVerifier>,
}

struct ThreadExtractObserver {
    cache: Arc<Mutex<NestedPar2Cache>>,
    slot_remap: Option<(PathBuf, PathBuf)>,
    prefix_scratch: Vec<u8>,
    active: Option<ActiveObservedFile>,
}

impl ThreadExtractObserver {
    fn new(cache: Arc<Mutex<NestedPar2Cache>>, slot_remap: Option<(PathBuf, PathBuf)>) -> Self {
        Self {
            cache,
            slot_remap,
            prefix_scratch: Vec::with_capacity(16_384),
            active: None,
        }
    }

    fn map_to_logical(&self, actual_path: &Path) -> PathBuf {
        let norm_actual = normalize_lexical_path(actual_path);
        if let Some((ref slot_dir, ref dest_root)) = self.slot_remap {
            if let Ok(rel) = norm_actual.strip_prefix(slot_dir) {
                return dest_root.join(rel);
            }
        }
        norm_actual
    }

    fn start_file(&mut self, actual_path: &Path) {
        self.finalize_active_file();
        self.prefix_scratch.clear();
        let logical_path = self.map_to_logical(actual_path);
        let is_par2_ext = logical_path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(is_par2_filename);
        self.active = Some(ActiveObservedFile {
            actual_path: actual_path.to_path_buf(),
            logical_path,
            is_par2_ext,
            par2_too_large: false,
            par2_buf: Vec::new(),
            bound: false,
            copy_started: false,
            copy_completed_ok: false,
            copy_aborted: false,
            total_bytes: 0,
            prefix_16k_md5: None,
            matchers: Vec::new(),
        });
    }

    fn on_copy_start(&mut self) {
        if let Some(ref mut act) = self.active {
            act.copy_started = true;
            act.copy_completed_ok = false;
            act.copy_aborted = false;
        }
    }

    fn on_copy_chunk(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let Some(ref mut act) = self.active else {
            return;
        };
        if act.copy_aborted {
            return;
        }
        act.total_bytes = act.total_bytes.saturating_add(chunk.len() as u64);

        if act.is_par2_ext && !act.par2_too_large {
            if act.par2_buf.len().saturating_add(chunk.len()) <= MAX_AUTO_PAR2_BYTES {
                act.par2_buf.extend_from_slice(chunk);
            } else {
                act.par2_buf.clear();
                act.par2_too_large = true;
            }
        }

        if !act.bound {
            let need = 16_384usize.saturating_sub(self.prefix_scratch.len());
            let take = chunk.len().min(need);
            if take > 0 {
                self.prefix_scratch.extend_from_slice(&chunk[..take]);
            }
            if self.prefix_scratch.len() == 16_384 {
                let digest_16k: [u8; 16] = Md5::digest(&self.prefix_scratch).into();
                act.prefix_16k_md5 = Some(digest_16k);
                let matchers = self
                    .cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .match_stream_targets(
                        &act.logical_path,
                        &self.prefix_scratch,
                        digest_16k,
                        None,
                    );
                act.matchers = matchers;
                for m in &mut act.matchers {
                    m.feed(&self.prefix_scratch);
                    if take < chunk.len() {
                        m.feed(&chunk[take..]);
                    }
                }
                act.bound = true;
            }
        } else {
            for m in &mut act.matchers {
                m.feed(chunk);
            }
        }
    }

    fn on_copy_eof(&mut self) {
        let Some(ref mut act) = self.active else {
            return;
        };
        if act.copy_aborted {
            return;
        }
        act.copy_completed_ok = true;
        if !act.bound {
            let digest: [u8; 16] = Md5::digest(&self.prefix_scratch).into();
            act.prefix_16k_md5 = Some(digest);
            let matchers = self
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .match_stream_targets(
                    &act.logical_path,
                    &self.prefix_scratch,
                    digest,
                    Some(act.total_bytes),
                );
            act.matchers = matchers;
            for m in &mut act.matchers {
                m.feed(&self.prefix_scratch);
            }
            act.bound = true;
        }
    }

    fn on_copy_error(&mut self) {
        if let Some(ref mut act) = self.active {
            act.copy_aborted = true;
        }
    }

    fn reset_rar_attempt(&mut self, actual_path: &Path) {
        let same_path = self
            .active
            .as_ref()
            .is_some_and(|a| a.actual_path == actual_path);
        if !same_path {
            self.finalize_active_file();
        } else {
            self.active = None;
        }
        self.prefix_scratch.clear();
        let logical_path = self.map_to_logical(actual_path);
        let is_par2_ext = logical_path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(is_par2_filename);
        self.active = Some(ActiveObservedFile {
            actual_path: actual_path.to_path_buf(),
            logical_path,
            is_par2_ext,
            par2_too_large: false,
            par2_buf: Vec::new(),
            bound: false,
            copy_started: true,
            copy_completed_ok: false,
            copy_aborted: false,
            total_bytes: 0,
            prefix_16k_md5: None,
            matchers: Vec::new(),
        });
    }

    fn complete_rar_attempt(&mut self, actual_path: &Path) {
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.actual_path == actual_path)
        {
            self.on_copy_eof();
            self.finalize_active_file();
        }
    }

    fn abort_and_invalidate(&mut self, actual_path: &Path) {
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.actual_path == actual_path)
        {
            self.active = None;
            self.prefix_scratch.clear();
        }
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate_path(actual_path);
    }

    fn finalize_active_file(&mut self) {
        let Some(act) = self.active.take() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&act.actual_path) else {
            return;
        };
        if !meta.is_file() {
            return;
        }

        if act.copy_started {
            if !act.copy_completed_ok || act.copy_aborted || meta.len() != act.total_bytes {
                return;
            }
            let auto_par2_dir = if act.is_par2_ext
                && !act.par2_too_large
                && act.par2_buf.len() as u64 == meta.len()
            {
                act.logical_path.parent().map(Path::to_path_buf)
            } else {
                None
            };
            let fallback_par2_dir = if act.is_par2_ext && act.par2_too_large {
                act.logical_path.parent().map(Path::to_path_buf)
            } else {
                None
            };
            let guard_opt = act
                .prefix_16k_md5
                .and_then(|md5| VerifiedDiskFileGuard::for_stream(&act.actual_path, &meta, md5));
            if auto_par2_dir.is_none()
                && fallback_par2_dir.is_none()
                && (act.matchers.is_empty() || guard_opt.is_none())
            {
                return;
            }
            let completed: Vec<_> = act
                .matchers
                .into_iter()
                .map(SequentialPar2SliceVerifier::into_completed)
                .collect();
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(dir) = auto_par2_dir {
                cache.register_par2_index_bytes(&dir, &act.par2_buf);
            } else if let Some(dir) = fallback_par2_dir {
                cache.register_par2_index_path(&dir, &act.actual_path);
            }
            if !completed.is_empty() {
                if let (Some(guard), Some(prefix_md5)) = (guard_opt, act.prefix_16k_md5) {
                    cache.commit_streamed_file(
                        &act.actual_path,
                        &act.logical_path,
                        &self.prefix_scratch,
                        prefix_md5,
                        act.total_bytes,
                        guard,
                        completed,
                    );
                }
            }
        } else if act.is_par2_ext && meta.len() <= MAX_AUTO_PAR2_BYTES as u64 {
            if let Some(dir) = act.logical_path.parent() {
                self.cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .register_par2_index_path(dir, &act.actual_path);
            }
        }
    }
}

std::thread_local! {
    static EXTRACT_WRITE_OBSERVER: std::cell::RefCell<Option<ThreadExtractObserver>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) struct ExtractWriteObserverGuard {
    active: bool,
}

impl ExtractWriteObserverGuard {
    pub(super) fn maybe_activate(
        cache: Arc<Mutex<NestedPar2Cache>>,
        slot_remap: Option<(PathBuf, PathBuf)>,
    ) -> Self {
        let activated = EXTRACT_WRITE_OBSERVER.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if borrow.is_some() {
                false
            } else {
                *borrow = Some(ThreadExtractObserver::new(cache, slot_remap));
                true
            }
        });
        Self { active: activated }
    }

    pub(super) fn finish(mut self, commit_final_file: bool) {
        if self.active {
            self.active = false;
            EXTRACT_WRITE_OBSERVER.with(|cell| {
                if let Some(mut obs) = cell.borrow_mut().take() {
                    if commit_final_file {
                        obs.finalize_active_file();
                    }
                }
            });
        }
    }
}

impl Drop for ExtractWriteObserverGuard {
    fn drop(&mut self) {
        if self.active {
            EXTRACT_WRITE_OBSERVER.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }
}

/// Execute `f` on the current thread with an active extraction write-observer feeding `cache`.
pub fn with_nested_par2_extract_observer<T, F: FnOnce() -> T>(
    cache: Arc<Mutex<NestedPar2Cache>>,
    f: F,
) -> T {
    let guard = ExtractWriteObserverGuard::maybe_activate(cache, None);
    let out = f();
    guard.finish(true);
    out
}

#[inline]
pub(super) fn notify_extract_file_created(actual: &Path) {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.start_file(actual);
        }
    });
}

#[inline]
pub(super) fn notify_extract_copy_start() -> bool {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if let Some(ref mut obs) = *borrow {
            obs.on_copy_start();
            true
        } else {
            false
        }
    })
}

#[inline]
pub(super) fn notify_extract_copy_chunk(chunk: &[u8]) {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.on_copy_chunk(chunk);
        }
    });
}

#[inline]
pub(super) fn notify_extract_copy_eof() {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.on_copy_eof();
        }
    });
}

#[inline]
pub(super) fn notify_extract_copy_error() {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.on_copy_error();
        }
    });
}

#[inline]
pub(super) fn is_extract_write_observer_active() -> bool {
    EXTRACT_WRITE_OBSERVER.with(|cell| cell.borrow().is_some())
}

#[inline]
pub(super) fn notify_rar_attempt_start(actual: &Path) {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.reset_rar_attempt(actual);
        }
    });
}

#[inline]
pub(super) fn notify_rar_write_chunk(chunk: &[u8]) {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.on_copy_chunk(chunk);
        }
    });
}

#[inline]
pub(super) fn notify_rar_verified_complete(actual: &Path) {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.complete_rar_attempt(actual);
        }
    });
}

#[inline]
pub(super) fn invalidate_extract_observer_path(actual: &Path) {
    EXTRACT_WRITE_OBSERVER.with(|cell| {
        if let Some(ref mut obs) = *cell.borrow_mut() {
            obs.abort_and_invalidate(actual);
        }
    });
}
