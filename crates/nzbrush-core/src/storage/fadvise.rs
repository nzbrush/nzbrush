use std::fs::File;

/// Hint to the OS page cache that `file` will be accessed sequentially from start to end
/// (`POSIX_FADV_SEQUENTIAL` on Linux; safe no-op returning `Ok(())` on other platforms).
pub fn advise_sequential(file: &File) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        posix_fadvise_linux(file, 0, 0, libc::POSIX_FADV_SEQUENTIAL)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        Ok(())
    }
}

/// Hint to the OS page cache that `[offset, offset + len)` of `file` will be read soon
/// (`POSIX_FADV_WILLNEED` on Linux; safe no-op returning `Ok(())` on other platforms).
///
/// A zero-length range (`len == 0`) is treated as an explicit no-op so callers never
/// accidentally trigger `posix_fadvise`'s `len == 0` ("until EOF") semantics.
pub fn advise_willneed(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        posix_fadvise_linux_range(file, offset, len, libc::POSIX_FADV_WILLNEED)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, len);
        Ok(())
    }
}

/// Hint to the OS page cache that `[offset, offset + len)` of `file` is no longer needed
/// (`POSIX_FADV_DONTNEED` on Linux; safe no-op returning `Ok(())` on other platforms).
///
/// # Caller Contract (Important)
/// Callers **MUST** only invoke `advise_dontneed_safe` on a byte range after confirming that the
/// range has already been durably written/flushed and will **not** be read again soon by Direct
/// Unpack or PAR2 verification/repair (otherwise evicting warm pages forces an extra disk read).
///
/// A zero-length range (`len == 0`) is treated as an explicit no-op rather than evicting to EOF.
pub fn advise_dontneed_safe(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        posix_fadvise_linux_range(file, offset, len, libc::POSIX_FADV_DONTNEED)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, len);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn posix_fadvise_linux_range(
    file: &File,
    offset: u64,
    len: u64,
    advice: libc::c_int,
) -> std::io::Result<()> {
    let Ok(off) = libc::off_t::try_from(offset) else {
        return Ok(());
    };
    let max_len = (libc::off_t::MAX as u64).saturating_sub(offset);
    let clamped = len.min(max_len);
    if clamped == 0 {
        return Ok(());
    }
    let Ok(len_off) = libc::off_t::try_from(clamped) else {
        return Ok(());
    };
    posix_fadvise_linux(file, off, len_off, advice)
}

#[cfg(target_os = "linux")]
fn posix_fadvise_linux(
    file: &File,
    offset: libc::off_t,
    len: libc::off_t,
    advice: libc::c_int,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    // SAFETY: `file` owns a live open descriptor for the duration of the call, and
    // `posix_fadvise` is a pure kernel page-cache advisory syscall returning 0 or a positive errno.
    let rc = unsafe { libc::posix_fadvise(file.as_raw_fd(), offset, len, advice) };
    if rc == 0 || rc == libc::ESPIPE || rc == libc::ENOSYS || rc == libc::EOPNOTSUPP {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(rc))
    }
}
