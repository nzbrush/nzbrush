//! One process-local idle sleep assertion shared by overlapping worker lifetimes.
//! Explicit sleep and display sleep remain under OS control.
use parking_lot::Mutex;

pub(in crate::engine) struct Controller(Mutex<State>);
struct State {
    enabled: bool,
    shutdown: bool,
    active: usize,
    blocker: Option<platform::Blocker>,
}

impl State {
    fn reconcile(&mut self) {
        if !self.enabled || self.shutdown || self.active == 0 {
            self.blocker = None;
        } else if self.blocker.is_none() {
            self.blocker = platform::Blocker::acquire();
            if cfg!(any(target_os = "macos", windows)) && self.blocker.is_none() {
                tracing::warn!("Could not prevent idle system sleep");
            }
        }
    }
}

impl Controller {
    pub(in crate::engine) fn new(enabled: bool) -> Self {
        Self(Mutex::new(State {
            enabled,
            shutdown: false,
            active: 0,
            blocker: None,
        }))
    }
    pub(in crate::engine) fn set_enabled(&self, enabled: bool) {
        let mut state = self.0.lock();
        state.enabled = enabled;
        state.reconcile();
    }
    pub(in crate::engine) fn shutdown(&self) {
        let mut state = self.0.lock();
        state.shutdown = true;
        state.reconcile();
    }
    pub(in crate::engine) fn enter(&self) -> Activity<'_> {
        let mut state = self.0.lock();
        state.active += 1;
        state.reconcile();
        Activity(self)
    }
}

pub(in crate::engine) struct Activity<'a>(&'a Controller);
impl Drop for Activity<'_> {
    fn drop(&mut self) {
        let mut state = self.0 .0.lock();
        state.active -= 1;
        state.reconcile();
    }
}

#[cfg(all(not(test), target_os = "macos"))]
mod platform {
    use std::ffi::{c_char, c_void};
    type CFString = *const c_void;
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            text: *const c_char,
            encoding: u32,
        ) -> CFString;
        fn CFRelease(obj: CFString);
    }
    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOPMAssertionCreateWithName(
            kind: CFString,
            level: u32,
            name: CFString,
            id: *mut u32,
        ) -> i32;
        fn IOPMAssertionRelease(id: u32) -> i32;
    }
    pub(super) struct Blocker(u32);
    impl Blocker {
        pub(super) fn acquire() -> Option<Self> {
            const UTF8: u32 = 0x0800_0100;
            const ASSERTION_ON: u32 = 255;
            let mut id = 0;
            // SAFETY: CF accepts the default (null) allocator and NUL-terminated
            // literals. Both owned strings outlive the call and are released once.
            let ok = unsafe {
                let kind = CFStringCreateWithCString(
                    std::ptr::null(),
                    c"PreventUserIdleSystemSleep".as_ptr(),
                    UTF8,
                );
                if kind.is_null() {
                    return None;
                }
                let name = CFStringCreateWithCString(
                    std::ptr::null(),
                    c"NZBrush downloads and post-processing".as_ptr(),
                    UTF8,
                );
                let ok = !name.is_null()
                    && IOPMAssertionCreateWithName(kind, ASSERTION_ON, name, &mut id) == 0;
                if !name.is_null() {
                    CFRelease(name);
                }
                CFRelease(kind);
                ok
            };
            if ok {
                Some(Self(id))
            } else {
                None
            }
        }
    }
    impl Drop for Blocker {
        fn drop(&mut self) {
            // SAFETY: we exclusively own this successful assertion.
            unsafe {
                IOPMAssertionRelease(self.0);
            }
        }
    }
}

#[cfg(all(not(test), windows))]
mod platform {
    use std::{sync::mpsc, thread};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetThreadExecutionState(flags: u32) -> u32;
    }
    const CONTINUOUS: u32 = 0x8000_0000;
    const SYSTEM_REQUIRED: u32 = 1;
    pub(super) struct Blocker {
        stop: mpsc::Sender<()>,
        worker: Option<thread::JoinHandle<()>>,
    }
    impl Blocker {
        pub(super) fn acquire() -> Option<Self> {
            // Execution state is thread-local; Tokio may migrate a future between polls.
            let (stop, rx) = mpsc::channel();
            let (ready, started) = mpsc::channel();
            let worker = thread::Builder::new()
                .name("nzbrush-awake".into())
                .spawn(move || {
                    // SAFETY: valid idle sleep flags, cleared by the same thread.
                    if unsafe { SetThreadExecutionState(CONTINUOUS | SYSTEM_REQUIRED) } == 0 {
                        return;
                    }
                    let _ = ready.send(());
                    let _ = rx.recv();
                    // SAFETY: ES_CONTINUOUS alone resets our thread's request.
                    unsafe {
                        SetThreadExecutionState(CONTINUOUS);
                    }
                })
                .ok()?;
            started.recv().ok()?;
            Some(Self {
                stop,
                worker: Some(worker),
            })
        }
    }
    impl Drop for Blocker {
        fn drop(&mut self) {
            let _ = self.stop.send(());
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

#[cfg(any(test, not(any(target_os = "macos", windows))))]
mod platform {
    pub(super) struct Blocker;
    impl Blocker {
        pub(super) fn acquire() -> Option<Self> {
            cfg!(test).then_some(Self)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn keep_awake_tracks_overlapping_workers_hot_config_and_shutdown() {
        let root = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(root.path());
        assert!(!cfg.keep_awake);
        let engine = NzbEngine::new(cfg).unwrap();
        let held = || engine.wake.0.lock().blocker.is_some();
        let download = engine.wake.enter();
        assert!(!held());
        engine.update_config(|cfg| cfg.keep_awake = true);
        assert!(held());
        let postproc = engine.wake.enter();
        drop(download);
        assert!(held());
        engine
            .try_update_config_with(|cfg| {
                cfg.keep_awake = false;
                Ok::<_, NzbError>(())
            })
            .unwrap();
        assert!(!held());
        engine.update_config(|cfg| cfg.keep_awake = true);
        assert!(held());
        drop(postproc);
        assert!(!held());
        let _download = engine.wake.enter();
        assert!(held());
        engine.request_shutdown();
        let _late = engine.wake.enter();
        assert!(!held());
    }

    #[tokio::test]
    async fn keep_awake_releases_when_future_is_cancelled() {
        let wake = Arc::new(super::Controller::new(true));
        let worker = wake.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _activity = worker.enter();
            tx.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        rx.await.unwrap();
        assert!(wake.0.lock().blocker.is_some());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(wake.0.lock().blocker.is_none());
    }
}
