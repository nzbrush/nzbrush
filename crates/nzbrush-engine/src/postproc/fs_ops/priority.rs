//! Scope the scheduling policy to the job, never to a shared Tokio thread.
//! Only post-processing file operations opt in. Download workers, supplemental
//! NNTP requests and concurrent jobs retain their own scheduling policy.
use nzbrush_core::config::Config;
use nzbrush_core::logging::work_progress::{Counter, Meter};
use nzbrush_core::state::JobStatus;
use std::future::Future;
use tokio::task::JoinHandle;

tokio::task_local! {
    static PROGRESS: Meter;
}

pub(crate) async fn with_progress<F: Future>(meter: Meter, work: F) -> F::Output {
    PROGRESS.scope(meter, work).await
}

pub(in crate::postproc) fn stage(status: JobStatus) {
    let _ = PROGRESS.try_with(|p| p.set_stage(status.as_str()));
}

pub(crate) fn measure(operation: &'static str, bytes: u64) -> Counter {
    PROGRESS
        .try_with(|p| p.start(operation, Some(bytes)))
        .unwrap_or_default()
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Priority {
    nice: u8,
    io: Option<i32>,
}

#[cfg(any(target_os = "linux", test))]
impl Priority {
    fn from_config(cfg: &Config) -> Self {
        // Linux IOPRIO_PRIO_VALUE(class, data). Never request realtime.
        let io = match cfg.ionice.as_bytes() {
            b"idle" => Some(3 << 13),
            [level @ b'0'..=b'7'] => Some((2 << 13) | i32::from(*level - b'0')),
            _ => None,
        };
        Self {
            nice: cfg.nice.min(19),
            io,
        }
    }

    #[cfg(target_os = "linux")]
    fn apply(self) {
        if self.nice != 0 {
            // SAFETY: errno is thread-local. A successful nice() can return -1.
            unsafe {
                *libc::__errno_location() = 0;
                if libc::nice(self.nice.into()) == -1 && *libc::__errno_location() != 0 {
                    tracing::warn!(error = %std::io::Error::last_os_error(), "Cannot lower post-processing CPU priority");
                }
            }
        }
        if let Some(io) = self.io {
            // SAFETY: IOPRIO_WHO_PROCESS (1), who=0 targets only this Linux thread.
            if unsafe { libc::syscall(libc::SYS_ioprio_set, 1, 0, io) } < 0 {
                tracing::warn!(error = %std::io::Error::last_os_error(), "Cannot set post-processing I/O priority");
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
tokio::task_local! {
    static POLICY: Priority;
}

pub(in crate::postproc) async fn scope<F: Future>(cfg: &Config, work: F) -> F::Output {
    #[cfg(any(target_os = "linux", test))]
    {
        POLICY.scope(Priority::from_config(cfg), work).await
    }
    #[cfg(not(any(target_os = "linux", test)))]
    {
        let _ = cfg;
        work.await
    }
}

pub(in crate::postproc) fn spawn_blocking<F, R>(work: F) -> JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let progress = PROGRESS.try_with(Clone::clone).ok();
    let work = move || match progress {
        Some(p) => p.with_worker(work),
        None => work(),
    };
    #[cfg(any(target_os = "linux", test))]
    {
        let policy = POLICY.try_with(|p| *p).unwrap_or_default();
        if policy != Priority::default() {
            return tokio::task::spawn_blocking(move || isolated(policy, work));
        }
    }
    tokio::task::spawn_blocking(work)
}

// Restoring a lower nice value requires privilege, so the modified thread must
// exit. Keep the blocking task alive until then, preserving shutdown and panic
// semantics for callers waiting on publication or parallel extraction.
#[cfg(any(target_os = "linux", test))]
fn isolated<F, R>(policy: Priority, work: F) -> R
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    let mut pending = Some(work);
    let result = std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("nzbrush-postproc".into())
            .spawn_scoped(scope, || {
                #[cfg(target_os = "linux")]
                policy.apply();
                #[cfg(not(target_os = "linux"))]
                let _ = policy;
                pending.take().unwrap()()
            });
        match worker {
            Ok(worker) => Some(
                worker
                    .join()
                    .unwrap_or_else(|payload| std::panic::resume_unwind(payload)),
            ),
            Err(error) => {
                tracing::warn!(%error, "Cannot start dedicated post-processing worker; inheriting priority");
                None
            }
        }
    });
    result.unwrap_or_else(|| pending.unwrap()())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::config::valid_ionice;
    #[test]
    fn scheduler_values_and_defaults() {
        let mut cfg = Config::with_base_dir(std::path::Path::new("unused"));
        assert_eq!(Priority::from_config(&cfg), Priority::default());
        for (value, expected) in [("idle", 3 << 13), ("0", 2 << 13), ("7", (2 << 13) + 7)] {
            assert!(valid_ionice(value));
            cfg.ionice = value.into();
            assert_eq!(Priority::from_config(&cfg).io, Some(expected));
        }
        for invalid in ["8", "-1", "rt", "007", "-c 1"] {
            assert!(!valid_ionice(invalid));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn nice_changes_only_private_worker() {
        // SAFETY: PRIO_PROCESS and zero read the calling Linux thread.
        let read = || unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let before = read();
        let mut cfg = Config::with_base_dir(std::path::Path::new("unused"));
        cfg.nice = 19;
        let observed = scope(&cfg, async { spawn_blocking(read).await.unwrap() }).await;
        assert_eq!(observed, (before + 19).min(19));
        assert_eq!(read(), before);
        assert_eq!(spawn_blocking(read).await.unwrap(), before);
    }

    #[tokio::test]
    async fn priority_does_not_leak_to_downloads_or_other_jobs() {
        let mut cfg = Config::with_base_dir(std::path::Path::new("unused"));
        cfg.nice = 10;
        let worker_name = || std::thread::current().name().unwrap_or_default().to_owned();
        let (mine, other) = tokio::join!(
            scope(&cfg, async {
                tokio::task::yield_now().await;
                spawn_blocking(worker_name).await.unwrap()
            }),
            async { spawn_blocking(worker_name).await.unwrap() }
        );
        assert_eq!(mine, "nzbrush-postproc");
        assert_ne!(other, mine);
        assert_ne!(spawn_blocking(worker_name).await.unwrap(), mine);
    }

    #[tokio::test]
    async fn claim_progress_survives_the_blocking_boundary_and_ends_with_the_worker() {
        use nzbrush_core::logging::work_progress::{advance, track};
        let meter = Meter::default();
        let (sent, ready) = tokio::sync::oneshot::channel();
        let (release, hold) = std::sync::mpsc::channel();
        with_progress(meter.clone(), async {
            stage(JobStatus::Moving);
            let handle = spawn_blocking(move || {
                let _work = track("move", Some(123));
                advance(41);
                let _ = sent.send(());
                hold.recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap();
            });
            ready.await.unwrap();
            let snapshot = meter.snapshot();
            assert_eq!(
                (snapshot.stage, snapshot.percentage),
                ("Moving", Some(33.3))
            );
            release.send(()).unwrap();
            handle.await.unwrap();
            assert_eq!(meter.snapshot().operation, None);
        })
        .await;
    }
}
