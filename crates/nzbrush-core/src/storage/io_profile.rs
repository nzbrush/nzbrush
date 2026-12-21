use crate::config::StorageIoProfile;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

const MIB: usize = 1024 * 1024;

/// Concrete storage class resolved from [`StorageIoProfile`] and OS/latency telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolvedStorageProfile {
    Ssd,
    Hdd,
}

impl ResolvedStorageProfile {
    #[inline]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Ssd => 0,
            Self::Hdd => 1,
        }
    }

    #[inline]
    const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Hdd,
            _ => Self::Ssd,
        }
    }
}

/// Concrete I/O scheduling parameters tuned for [`ResolvedStorageProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageProfileParams {
    pub profile: ResolvedStorageProfile,
    pub direct_write_flush_bytes: usize,
    pub direct_write_spill_bytes: usize,
    pub max_active_files: usize,
    pub max_draining_files: usize,
    pub parallel_unpack_limit: usize,
}

impl StorageProfileParams {
    pub const fn ssd() -> Self {
        Self {
            profile: ResolvedStorageProfile::Ssd,
            direct_write_flush_bytes: 4 * MIB,
            direct_write_spill_bytes: 24 * MIB,
            max_active_files: 32,
            max_draining_files: 0,
            parallel_unpack_limit: 4,
        }
    }

    pub const fn hdd() -> Self {
        Self {
            profile: ResolvedStorageProfile::Hdd,
            direct_write_flush_bytes: 12 * MIB,
            direct_write_spill_bytes: 48 * MIB,
            max_active_files: 6,
            max_draining_files: 10,
            parallel_unpack_limit: 2,
        }
    }

    pub const fn for_profile(profile: ResolvedStorageProfile) -> Self {
        match profile {
            ResolvedStorageProfile::Ssd => Self::ssd(),
            ResolvedStorageProfile::Hdd => Self::hdd(),
        }
    }

    /// Compute per-file spill threshold bounded by `global_byte_budget` across `active_files`.
    ///
    /// Guarantees `active_files.max(1) * effective_spill <= global_byte_budget.max(direct_write_flush_bytes)`
    /// while keeping the threshold at or above `direct_write_flush_bytes` whenever `global_byte_budget`
    /// permits across `active_files`.
    pub fn effective_spill_bytes(&self, active_files: usize, global_byte_budget: usize) -> usize {
        let files = active_files.max(1);
        let effective_budget = global_byte_budget.max(self.direct_write_flush_bytes);
        let per_file_cap = (effective_budget / files).max(1);
        let nominal_spill = self
            .direct_write_spill_bytes
            .max(self.direct_write_flush_bytes);
        nominal_spill.min(per_file_cap)
    }
}

/// Resolve [`StorageProfileParams`] for `path` respecting explicit `configured` overrides and
/// performing Linux block-device rotational detection (including partitions, `md`/`dm` RAID slaves,
/// and multi-device Btrfs mounts) when `configured == StorageIoProfile::Auto`.
pub fn detect_storage_io_profile(
    path: &Path,
    configured: StorageIoProfile,
) -> StorageProfileParams {
    match configured {
        StorageIoProfile::Ssd => StorageProfileParams::ssd(),
        StorageIoProfile::Hdd => StorageProfileParams::hdd(),
        StorageIoProfile::Auto => {
            let resolved = detect_auto_storage_profile(path);
            StorageProfileParams::for_profile(resolved)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn detect_auto_storage_profile(_path: &Path) -> ResolvedStorageProfile {
    ResolvedStorageProfile::Ssd
}

#[cfg(target_os = "linux")]
fn detect_auto_storage_profile(path: &Path) -> ResolvedStorageProfile {
    use std::os::unix::fs::MetadataExt;

    let Some(existing) = nearest_existing_ancestor(path) else {
        return ResolvedStorageProfile::Ssd;
    };
    let canonical_existing = std::fs::canonicalize(&existing).unwrap_or(existing);
    let Ok(meta) = std::fs::metadata(&canonical_existing) else {
        return ResolvedStorageProfile::Ssd;
    };

    let dev = meta.dev();
    let major = linux_dev_major(dev);
    let minor = linux_dev_minor(dev);
    let sys_root = Path::new("/sys");
    let mountinfo_path = Path::new("/proc/self/mountinfo");

    if major != 0 {
        if let Some(rot) = resolve_sysfs_dev_rotational(sys_root, major, minor) {
            return if rot {
                ResolvedStorageProfile::Hdd
            } else {
                ResolvedStorageProfile::Ssd
            };
        }
    }

    // Anonymous block major (`major == 0`) or Btrfs superblock (`BTRFS_SUPER_MAGIC`):
    // resolve backing device(s) from `/proc/self/mountinfo` and `/sys/fs/btrfs/*/devices/*`.
    if major == 0 || is_btrfs_magic_linux(&canonical_existing) {
        if let Some(rot) = resolve_btrfs_or_mount_rotational(
            sys_root,
            mountinfo_path,
            &canonical_existing,
            major,
            minor,
            |dev_path| {
                std::fs::metadata(dev_path)
                    .ok()
                    .map(|m| {
                        let rdev = m.rdev();
                        (linux_dev_major(rdev), linux_dev_minor(rdev))
                    })
                    .filter(|&(maj, _)| maj != 0)
            },
        ) {
            return if rot {
                ResolvedStorageProfile::Hdd
            } else {
                ResolvedStorageProfile::Ssd
            };
        }
    }

    ResolvedStorageProfile::Ssd
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = if path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        path.to_path_buf()
    };
    loop {
        if cur.exists() {
            return Some(cur);
        }
        if !cur.pop() {
            return Path::new(".").exists().then(|| PathBuf::from("."));
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[inline]
pub(super) const fn linux_dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

#[cfg(any(target_os = "linux", test))]
#[inline]
pub(super) const fn linux_dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

#[cfg(target_os = "linux")]
fn is_btrfs_magic_linux(existing_path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
    let Ok(c_path) = CString::new(existing_path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a NUL-terminated filesystem path and `st` is valid writable storage.
    if unsafe { libc::statfs(c_path.as_ptr(), &mut st) } != 0 {
        return false;
    }
    ((st.f_type as u64) & 0xffff_ffff) == BTRFS_SUPER_MAGIC
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn sysfs_device_path(sys_root: &Path, major: u32, minor: u32) -> PathBuf {
    // Only the simulated sysfs tree on Windows needs a legal substitute for ':'.
    let separator = if cfg!(all(test, windows)) { '_' } else { ':' };
    sys_root.join(format!("dev/block/{major}{separator}{minor}"))
}

/// Inspect `<sys_root>/dev/block/<major>:<minor>` (recursively traversing `slaves/*` for
/// `md`/`dm`/LVM RAID and walking from partition nodes up to their parent whole-disk node) to
/// determine whether any underlying block spindle is rotational (`queue/rotational == 1`).
#[cfg(any(target_os = "linux", test))]
pub(super) fn resolve_sysfs_dev_rotational(
    sys_root: &Path,
    major: u32,
    minor: u32,
) -> Option<bool> {
    let dev_block = sysfs_device_path(sys_root, major, minor);
    if !dev_block.exists() {
        return None;
    }
    let mut visited = Vec::new();
    resolve_block_dir_rotational(sys_root, &dev_block, 0, &mut visited)
}

#[cfg(any(target_os = "linux", test))]
fn resolve_block_kname_rotational(
    sys_root: &Path,
    kname: &str,
    depth: usize,
    visited: &mut Vec<PathBuf>,
) -> Option<bool> {
    if kname.is_empty() {
        return None;
    }
    for rel in [format!("class/block/{kname}"), format!("block/{kname}")] {
        let candidate = sys_root.join(rel);
        if candidate.exists() {
            if let Some(rot) = resolve_block_dir_rotational(sys_root, &candidate, depth, visited) {
                return Some(rot);
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn resolve_block_dir_rotational(
    sys_root: &Path,
    block_dir: &Path,
    depth: usize,
    visited: &mut Vec<PathBuf>,
) -> Option<bool> {
    const MAX_DEPTH: usize = 8;
    if depth > MAX_DEPTH || !block_dir.exists() {
        return None;
    }
    let resolved = std::fs::canonicalize(block_dir).unwrap_or_else(|_| block_dir.to_path_buf());
    if visited.contains(&resolved) {
        return None;
    }
    visited.push(resolved.clone());

    // 1. Check `slaves/*` first: virtual `md`/`dm` devices often expose `queue/rotational = 0`
    //    even when backed by rotational HDD members or partition slaves (`sda5` -> `../queue/rotational`).
    let slaves_dir = resolved.join("slaves");
    if let Ok(entries) = std::fs::read_dir(&slaves_dir) {
        let mut saw_any_slave = false;
        let mut saw_known_non_rotational = false;
        for entry in entries.flatten() {
            saw_any_slave = true;
            let slave_path = entry.path();
            let slave_rot = resolve_block_dir_rotational(sys_root, &slave_path, depth + 1, visited)
                .or_else(|| {
                    entry.file_name().to_str().and_then(|name| {
                        resolve_block_kname_rotational(sys_root, name, depth + 1, visited)
                    })
                });
            match slave_rot {
                Some(true) => return Some(true),
                Some(false) => saw_known_non_rotational = true,
                None => {}
            }
        }
        if saw_any_slave && saw_known_non_rotational {
            return Some(false);
        }
    }

    // 2. Direct `queue/rotational` on a whole-disk or standalone block node.
    if let Some(rot) = read_rotational_flag(&resolved.join("queue/rotational")) {
        return Some(rot);
    }

    // 3. Partition node (`.../block/sda/sda1`): walk up to parent disk (`.../block/sda`).
    if let Some(parent) = resolved.parent() {
        let is_partition = resolved.join("partition").exists()
            || parent.join("queue/rotational").exists()
            || parent.join("slaves").is_dir();
        if is_partition {
            if let Some(rot) = resolve_block_dir_rotational(sys_root, parent, depth + 1, visited) {
                return Some(rot);
            }
        }
        // Handle mock or non-symlinked partition names (e.g. `slaves/sda1` where `<sys_root>/block/sda` exists).
        if let Some(kname) = resolved.file_name().and_then(|s| s.to_str()) {
            if let Some(parent_disk) = strip_linux_partition_suffix(kname) {
                if let Some(rot) =
                    resolve_block_kname_rotational(sys_root, parent_disk, depth + 1, visited)
                {
                    return Some(rot);
                }
            }
        }
    }

    None
}

#[cfg(any(target_os = "linux", test))]
fn strip_linux_partition_suffix(kname: &str) -> Option<&str> {
    let trimmed = kname.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.len() == kname.len() || trimmed.is_empty() {
        return None;
    }
    // `nvme0n1p1` / `mmcblk0p2` / `loop0p1` use `<disk_ending_in_digit>p<partnum>`.
    if let Some(without_p) = trimmed.strip_suffix('p') {
        if without_p.as_bytes().last().is_some_and(u8::is_ascii_digit) {
            return Some(without_p);
        }
    }
    // `sda1` / `vda2` / `xvda1` use `<alpha_disk><partnum>`.
    if trimmed
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_alphabetic)
    {
        return Some(trimmed);
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn read_rotational_flag(path: &Path) -> Option<bool> {
    let raw = std::fs::read_to_string(path).ok()?;
    match raw.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Resolve rotational status for Btrfs or anonymous-major mounts via `/proc/self/mountinfo`
/// and `<sys_root>/fs/btrfs/*/devices/*`.
#[cfg(any(target_os = "linux", test))]
pub(super) fn resolve_btrfs_or_mount_rotational<F>(
    sys_root: &Path,
    mountinfo_path: &Path,
    target_path: &Path,
    major: u32,
    minor: u32,
    mut stat_block_rdev: F,
) -> Option<bool>
where
    F: FnMut(&Path) -> Option<(u32, u32)>,
{
    let mut visited = Vec::new();
    let mut source_kname: Option<String> = None;
    let mut matched_rotational: Option<bool> = None;

    if let Ok(mountinfo) = std::fs::read_to_string(mountinfo_path) {
        if let Some(mount_source) =
            find_mount_source_in_mountinfo(&mountinfo, target_path, major, minor)
        {
            let src_path = Path::new(&mount_source);
            let canonical_src =
                std::fs::canonicalize(src_path).unwrap_or_else(|_| src_path.to_path_buf());
            if let Some((r_maj, r_min)) =
                stat_block_rdev(&canonical_src).or_else(|| stat_block_rdev(src_path))
            {
                if let Some(rot) = resolve_sysfs_dev_rotational(sys_root, r_maj, r_min) {
                    if rot {
                        return Some(true);
                    }
                    matched_rotational = Some(false);
                }
            }
            if let Some(kname) = canonical_src
                .file_name()
                .and_then(|s| s.to_str())
                .or_else(|| src_path.file_name().and_then(|s| s.to_str()))
            {
                if let Some(rot) = resolve_block_kname_rotational(sys_root, kname, 0, &mut visited)
                {
                    if rot {
                        return Some(true);
                    }
                    matched_rotational = Some(false);
                }
                source_kname = Some(kname.to_string());
            }
        }
    }

    // Inspect `<sys_root>/fs/btrfs/<uuid>/devices/*` so multi-device Btrfs pools (where mountinfo
    // lists only one member device) check every member device in the matching Btrfs filesystem.
    let btrfs_root = sys_root.join("fs/btrfs");
    if let Ok(fs_entries) = std::fs::read_dir(&btrfs_root) {
        let mut fs_dirs: Vec<PathBuf> = fs_entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.join("devices").is_dir())
            .collect();
        fs_dirs.sort();

        let candidate_fs_dirs: Vec<PathBuf> = if let Some(ref kname) = source_kname {
            let matching: Vec<PathBuf> = fs_dirs
                .iter()
                .filter(|d| d.join("devices").join(kname).exists())
                .cloned()
                .collect();
            if !matching.is_empty() {
                matching
            } else if fs_dirs.len() == 1 {
                fs_dirs
            } else {
                Vec::new()
            }
        } else if fs_dirs.len() == 1 {
            fs_dirs
        } else {
            Vec::new()
        };

        for fs_dir in candidate_fs_dirs {
            if let Ok(devs) = std::fs::read_dir(fs_dir.join("devices")) {
                let mut saw_non_rot = false;
                for dev_entry in devs.flatten() {
                    let dev_path = dev_entry.path();
                    let rot = resolve_block_dir_rotational(sys_root, &dev_path, 0, &mut visited)
                        .or_else(|| {
                            dev_entry.file_name().to_str().and_then(|name| {
                                resolve_block_kname_rotational(sys_root, name, 0, &mut visited)
                            })
                        });
                    match rot {
                        Some(true) => return Some(true),
                        Some(false) => saw_non_rot = true,
                        None => {}
                    }
                }
                if saw_non_rot {
                    matched_rotational = Some(false);
                }
            }
        }
    }

    matched_rotational
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn find_mount_source_in_mountinfo(
    mountinfo: &str,
    target_path: &Path,
    major: u32,
    minor: u32,
) -> Option<String> {
    let want_dev = format!("{major}:{minor}");
    let mut best_exact_dev: Option<(usize, String)> = None;
    let mut best_prefix: Option<(usize, String)> = None;

    for line in mountinfo.lines() {
        let Some((lhs, rhs)) = line.split_once(" - ") else {
            continue;
        };
        let mut lhs_fields = lhs.split_whitespace();
        let _mount_id = lhs_fields.next()?;
        let _parent_id = lhs_fields.next()?;
        let dev_id = lhs_fields.next()?;
        let _root = lhs_fields.next()?;
        let raw_mount_point = lhs_fields.next()?;
        let mount_point = unescape_mountinfo_path(raw_mount_point);

        let mut rhs_fields = rhs.split_whitespace();
        let fstype = rhs_fields.next().unwrap_or_default();
        let mount_source = unescape_mountinfo_path(rhs_fields.next().unwrap_or_default());
        if !mount_source.starts_with('/') {
            continue;
        }

        let mp_path = Path::new(&mount_point);
        let matches_prefix = target_path.starts_with(mp_path);
        let mp_len = mount_point.len();

        if dev_id == want_dev && (matches_prefix || best_exact_dev.is_none()) {
            let score = if matches_prefix { mp_len + 1 } else { 0 };
            if best_exact_dev
                .as_ref()
                .is_none_or(|(best, _)| score >= *best)
            {
                best_exact_dev = Some((score, mount_source.clone()));
            }
        }
        // Btrfs subvolumes can report a distinct anonymous minor (`0:43`) from their mounted
        // parent volume (`0:42` at `/volume2`); fall back to longest mountpoint prefix.
        if matches_prefix
            && (fstype == "btrfs" || major == 0)
            && best_prefix.as_ref().is_none_or(|(best, _)| mp_len >= *best)
        {
            best_prefix = Some((mp_len, mount_source));
        }
    }

    best_exact_dev.or(best_prefix).map(|(_, src)| src)
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mountinfo_path(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

const LATENCY_WINDOW_CAP: usize = 32;
const MIN_PROMOTION_SAMPLES: usize = 16;
const HDD_PROMOTION_P95_US: u64 = 25_000; // 25ms stall/seek threshold
const SSD_RECOVERY_P95_US: u64 = 5_000; // 5ms stall/seek recovery threshold
/// Conservative sequential transfer allowance (`4,000 us / MiB` = `250 MiB/s`) subtracted from
/// raw whole-batch write duration so large multi-MiB coalesced SSD batches never trigger false
/// `Hdd` promotion or become permanently trapped above the 5ms recovery threshold.
const SEQ_TRANSFER_ALLOWANCE_US_PER_MIB: u64 = 4_000;

#[inline]
fn normalize_batch_latency_us(duration: Duration, bytes: usize) -> u64 {
    let raw_us = duration.as_micros().min(u64::MAX as u128) as u64;
    let transfer_allowance_us = ((bytes as u128) * (SEQ_TRANSFER_ALLOWANCE_US_PER_MIB as u128)
        / (MIB as u128))
        .min(u64::MAX as u128) as u64;
    raw_us.saturating_sub(transfer_allowance_us)
}

struct LatencyRing {
    samples_us: [u64; LATENCY_WINDOW_CAP],
    len: usize,
    cursor: usize,
}

impl Default for LatencyRing {
    fn default() -> Self {
        Self {
            samples_us: [0; LATENCY_WINDOW_CAP],
            len: 0,
            cursor: 0,
        }
    }
}

impl LatencyRing {
    fn push(&mut self, sample_us: u64) {
        self.samples_us[self.cursor] = sample_us;
        self.cursor = (self.cursor + 1) % LATENCY_WINDOW_CAP;
        if self.len < LATENCY_WINDOW_CAP {
            self.len += 1;
        }
    }

    fn p95_us(&self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        let mut sorted = [0u64; LATENCY_WINDOW_CAP];
        sorted[..self.len].copy_from_slice(&self.samples_us[..self.len]);
        sorted[..self.len].sort_unstable();
        let idx = ((self.len - 1) * 95) / 100;
        Some(sorted[idx])
    }
}

/// Sliding-window flush-latency monitor that dynamically promotes `Auto` (`Ssd`) mounts to
/// [`ResolvedStorageProfile::Hdd`] when sustained p95 write latency reaches `>= 25ms` (e.g. network
/// mounts or virtualized HDD arrays reporting `rotational == 0`), recovering back to `Ssd` only
/// once sustained p95 drops `< 5ms`.
pub struct AdaptiveWriteLatencyMonitor {
    configured: StorageIoProfile,
    initial_profile: ResolvedStorageProfile,
    current_profile: AtomicU8,
    ring: Mutex<LatencyRing>,
}

impl AdaptiveWriteLatencyMonitor {
    pub fn new(configured: StorageIoProfile, initial_profile: ResolvedStorageProfile) -> Self {
        let effective_initial = match configured {
            StorageIoProfile::Ssd => ResolvedStorageProfile::Ssd,
            StorageIoProfile::Hdd => ResolvedStorageProfile::Hdd,
            StorageIoProfile::Auto => initial_profile,
        };
        Self {
            configured,
            initial_profile: effective_initial,
            current_profile: AtomicU8::new(effective_initial.to_u8()),
            ring: Mutex::new(LatencyRing::default()),
        }
    }

    pub fn for_path(path: &Path, configured: StorageIoProfile) -> Self {
        let initial = detect_storage_io_profile(path, configured).profile;
        Self::new(configured, initial)
    }

    #[inline]
    pub fn current_profile(&self) -> ResolvedStorageProfile {
        ResolvedStorageProfile::from_u8(self.current_profile.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn current_params(&self) -> StorageProfileParams {
        StorageProfileParams::for_profile(self.current_profile())
    }

    pub fn sample_count(&self) -> usize {
        self.ring.lock().len
    }

    pub fn p95_latency(&self) -> Option<Duration> {
        self.ring.lock().p95_us().map(Duration::from_micros)
    }

    /// Record a completed disk flush duration and return the updated [`StorageProfileParams`].
    #[inline]
    pub fn observe(&self, duration: Duration) -> StorageProfileParams {
        self.observe_batch(duration, 0)
    }

    /// Record a completed disk flush duration and return the updated [`StorageProfileParams`].
    #[inline]
    pub fn record_flush_latency(&self, duration: Duration) -> StorageProfileParams {
        self.observe_batch(duration, 0)
    }

    /// Record a completed write batch duration and byte volume, normalizing out conservative
    /// sequential transfer time (`250 MiB/s` = `4,000 us/MiB`) before evaluating seek/stall p95
    /// promotion (`>= 25ms` -> `Hdd`) and recovery (`< 5ms` -> `Ssd`) thresholds.
    pub fn observe_batch(&self, duration: Duration, bytes: usize) -> StorageProfileParams {
        let sample_us = normalize_batch_latency_us(duration, bytes);
        let mut ring = self.ring.lock();
        ring.push(sample_us);

        if self.configured == StorageIoProfile::Auto
            && self.initial_profile == ResolvedStorageProfile::Ssd
            && ring.len >= MIN_PROMOTION_SAMPLES
        {
            if let Some(p95) = ring.p95_us() {
                let cur = self.current_profile();
                if cur == ResolvedStorageProfile::Ssd && p95 >= HDD_PROMOTION_P95_US {
                    self.current_profile
                        .store(ResolvedStorageProfile::Hdd.to_u8(), Ordering::Relaxed);
                } else if cur == ResolvedStorageProfile::Hdd
                    && ring.len >= LATENCY_WINDOW_CAP
                    && p95 < SSD_RECOVERY_P95_US
                {
                    self.current_profile
                        .store(ResolvedStorageProfile::Ssd.to_u8(), Ordering::Relaxed);
                }
            }
        }

        drop(ring);
        self.current_params()
    }
}
