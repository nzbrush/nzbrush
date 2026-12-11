use nzbrush_core::storage::{StorageFault, StorageFaultProbe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// Deterministic fault injection hooks for crash, disk-full, and publish-boundary testing.
#[derive(Debug, Default)]
pub struct FaultInjector {
    pub fail_before_write: AtomicBool,
    pub fail_after_write_before_persist: AtomicBool,
    pub disk_full_temp: AtomicBool,
    pub disk_full_complete: AtomicBool,
    pub fail_at_publish_start: AtomicBool,
    pub fail_after_publish_before_commit: AtomicBool,
    pub force_cross_device_copy: AtomicBool,
    pub simulate_different_target_fs: AtomicBool,
    pub script_invocations: AtomicUsize,
}

impl FaultInjector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current_storage_fault(&self) -> Option<StorageFault> {
        if self.disk_full_temp.load(Ordering::SeqCst) {
            Some(StorageFault::DiskFullTemp)
        } else if self.fail_before_write.load(Ordering::SeqCst) {
            Some(StorageFault::FailBeforeWrite)
        } else if self.fail_after_write_before_persist.load(Ordering::SeqCst) {
            Some(StorageFault::FailAfterWriteBeforeSync)
        } else {
            None
        }
    }

    pub fn storage_fault_probe(self: &Arc<Self>) -> StorageFaultProbe {
        let faults = Arc::clone(self);
        Arc::new(move || faults.current_storage_fault())
    }

    pub fn reset_all(&self) {
        self.fail_before_write.store(false, Ordering::SeqCst);
        self.fail_after_write_before_persist
            .store(false, Ordering::SeqCst);
        self.disk_full_temp.store(false, Ordering::SeqCst);
        self.disk_full_complete.store(false, Ordering::SeqCst);
        self.fail_at_publish_start.store(false, Ordering::SeqCst);
        self.fail_after_publish_before_commit
            .store(false, Ordering::SeqCst);
        self.force_cross_device_copy.store(false, Ordering::SeqCst);
        self.simulate_different_target_fs
            .store(false, Ordering::SeqCst);
    }
}
