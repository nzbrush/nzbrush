//! Filesystem capacity queries with `df -Pk` semantics, implemented via syscalls.

use std::path::Path;

/// Filesystem capacity in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    /// Space available to unprivileged users (`f_bavail`).
    pub available: u64,
    /// Total filesystem size.
    pub total: u64,
}

/// Query the filesystem containing `path`, walking up to the nearest existing ancestor
/// when `path` itself does not exist. Returns `None` if no ancestor can be queried.
pub fn disk_space(path: &Path) -> Option<DiskSpace> {
    let mut probe = path;
    loop {
        if probe.exists() {
            return disk_space_exact(probe);
        }
        probe = probe.parent()?;
    }
}

/// Query the filesystem containing exactly `path` (no ancestor fallback).
#[cfg(unix)]
pub fn disk_space_exact(path: &Path) -> Option<DiskSpace> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;

    // macOS: libc's `statvfs` exposes 32-bit block counts that overflow on large volumes,
    // so use `statfs`, which has 64-bit counts (this is also what `df` uses).
    #[cfg(target_os = "macos")]
    {
        // SAFETY: zeroed `statfs` is a valid plain-data value.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is NUL-terminated and `st` is writable `statfs` storage.
        if unsafe { libc::statfs(c_path.as_ptr(), &mut st) } != 0 {
            return None;
        }
        let bs = u64::from(st.f_bsize);
        Some(DiskSpace {
            available: st.f_bavail.saturating_mul(bs),
            total: st.f_blocks.saturating_mul(bs),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        // SAFETY: zeroed `statvfs` is a valid plain-data value.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is NUL-terminated and `st` is writable `statvfs` storage.
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        let bs = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        #[allow(clippy::unnecessary_cast)]
        Some(DiskSpace {
            available: (st.f_bavail as u64).saturating_mul(bs),
            total: (st.f_blocks as u64).saturating_mul(bs),
        })
    }
}

#[cfg(windows)]
pub fn disk_space_exact(path: &Path) -> Option<DiskSpace> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            path: *const u16,
            available: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);
    let mut space = DiskSpace {
        available: 0,
        total: 0,
    };
    // SAFETY: the path is NUL-terminated and both output pointers remain writable.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut space.available,
            &mut space.total,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(space)
}

#[cfg(not(any(unix, windows)))]
pub fn disk_space_exact(_path: &Path) -> Option<DiskSpace> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Command;

    fn df_kib(path: &Path) -> (u64, u64) {
        let out = Command::new("df").arg("-Pk").arg(path).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = text.lines().nth(1).unwrap();
        let cols: Vec<&str> = line.split_whitespace().collect();
        let pct = cols.iter().position(|c| c.ends_with('%')).unwrap();
        (
            cols[pct - 1].parse().unwrap(),
            cols[pct - 3].parse().unwrap(),
        )
    }

    #[test]
    fn matches_df_for_temp_dir() {
        let dir = tempfile::tempdir().unwrap();
        let got = disk_space(dir.path()).unwrap();
        let (df_avail_kib, df_total_kib) = df_kib(dir.path());
        assert_eq!(got.total / 1024, df_total_kib);
        let tolerance = 256 * 1024 * 1024;
        assert!(got.available.abs_diff(df_avail_kib * 1024) <= tolerance);
        assert!(got.available <= got.total);
    }

    #[test]
    fn missing_path_falls_back_to_existing_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("a").join("b").join("c");
        let got = disk_space(&missing).unwrap();
        let base = disk_space(dir.path()).unwrap();
        assert_eq!(got.total, base.total);
        assert!(disk_space_exact(&missing).is_none());
    }
}
