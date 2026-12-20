use nzbrush_core::config::Config;
use serde_json::{json, Value};
use std::path::Path;

pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");
pub(super) const MAX_PAUSE_SECS: u64 = 365 * 24 * 3600;

pub(super) fn process_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        format!("{secs}s")
    }
}

pub(super) fn parse_pause_duration_secs(raw: Option<&String>) -> Result<Option<u64>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let s = val.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Ok(None);
    }
    let parsed: Option<u64> = if let Some(num) = s.strip_suffix('s') {
        num.trim().parse::<u64>().ok()
    } else if let Some(num) = s.strip_suffix('m') {
        num.trim()
            .parse::<u64>()
            .ok()
            .and_then(|m| m.checked_mul(60))
    } else if let Some(num) = s.strip_suffix('h') {
        num.trim()
            .parse::<u64>()
            .ok()
            .and_then(|h| h.checked_mul(3600))
    } else {
        // Plain number follows minutes convention
        s.parse::<u64>().ok().and_then(|m| m.checked_mul(60))
    };
    match parsed {
        Some(secs) if secs > 0 && secs <= MAX_PAUSE_SECS => Ok(Some(secs)),
        _ => Err(format!(
            "Invalid pause duration '{val}' (use positive minutes or suffix s/m/h, e.g. 15, 30s, 2h)"
        )),
    }
}

pub(super) fn format_pause_int(remaining_secs: u64) -> String {
    if remaining_secs == 0 {
        return "0".to_string();
    }
    let h = remaining_secs / 3600;
    let m = (remaining_secs % 3600) / 60;
    let s = remaining_secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

pub(super) fn run_batch_delete<E: std::fmt::Display>(
    target_ids: Vec<String>,
    del_files: bool,
    record_kind: &str,
    mut delete_one: impl FnMut(&str, bool) -> Result<nzbrush_engine::engine::DeleteItemReport, E>,
) -> Value {
    let mut results = Vec::with_capacity(target_ids.len());
    let mut failed_ids = Vec::new();
    let mut errors = Vec::new();
    for id in target_ids {
        match delete_one(&id, del_files) {
            Ok(rep) => {
                let item_ok = rep.record_removed && (!del_files || rep.files_deleted);
                if !item_ok {
                    failed_ids.push(id.clone());
                    if let Some(ref fe) = rep.file_error {
                        let label = if rep.name.is_empty() {
                            id.as_str()
                        } else {
                            rep.name.as_str()
                        };
                        errors.push(format!("{label}: {fe}"));
                    } else {
                        errors.push(format!("{id}: failed to remove {record_kind} record"));
                    }
                }
                results.push(rep);
            }
            Err(e) => {
                failed_ids.push(id.clone());
                errors.push(format!("{id}: {e}"));
                results.push(nzbrush_engine::engine::DeleteItemReport {
                    nzo_id: id,
                    name: String::new(),
                    record_removed: false,
                    files_requested: del_files,
                    files_deleted: false,
                    target_path: None,
                    file_error: Some(e.to_string()),
                });
            }
        }
    }
    let all_ok = failed_ids.is_empty();
    let mut body = json!({
        "status": all_ok,
        "del_files": del_files,
        "results": results,
        "failed_ids": failed_ids,
    });
    if !errors.is_empty() {
        body["error"] = json!(errors.join("; "));
    }
    body
}

pub(super) fn build_shared_runtime_fields(
    cfg: &Config,
    diag: &nzbrush_engine::engine::EngineDiagnostics,
    warnings_count: usize,
) -> (u64, serde_json::Map<String, Value>) {
    let (free1_gb, total1_gb) = query_disk_space_gb(&cfg.download_dir);
    let (free2_gb, total2_gb) = if cfg.complete_dir == cfg.download_dir {
        (free1_gb, total1_gb)
    } else {
        query_disk_space_gb(&cfg.complete_dir)
    };
    let effective_limit_bps = effective_speedlimit_bps(cfg, diag.bandwidth_limit_bps);
    let speedlimit_display = compute_speedlimit_display(cfg, effective_limit_bps);
    let have_quota = cfg.download_quota_limit() > 0;
    let left_quota_bytes = if have_quota {
        cfg.download_quota_limit()
            .saturating_sub(diag.quota_bytes_used)
    } else {
        0
    };
    let map = json_map! {
        "system_health": system_health(cfg, (free1_gb,total1_gb), (free2_gb,total2_gb)),
        "version": API_VERSION,
        "paused": diag.global_paused,
        "pause_int": format_pause_int(diag.pause_remaining_secs),
        "pause_until": diag.pause_until_ts,
        "paused_all": diag.global_paused && diag.pp_paused,
        "pp_paused": diag.pp_paused,
        "diskspace1": format!("{free1_gb:.2}"),
        "diskspace1_norm": format_disk_norm(free1_gb),
        "diskspace2": format!("{free2_gb:.2}"),
        "diskspace2_norm": format_disk_norm(free2_gb),
        "diskspacetotal1": format!("{total1_gb:.2}"),
        "diskspacetotal2": format!("{total2_gb:.2}"),
        "download_dir": cfg.download_dir.to_string_lossy(),
        "complete_dir": cfg.complete_dir.to_string_lossy(),
        "speedlimit": speedlimit_display,
        "speedlimit_abs": effective_limit_bps.to_string(),
        "have_warnings": warnings_count.to_string(),
        "finishaction": Value::Null,
        "quota": format_short_bytes(cfg.download_quota_limit()),
        "have_quota": have_quota,
        "left_quota": format_short_bytes(left_quota_bytes),
        "cache_art": estimate_cache_art(diag.current_cache_bytes),
        "cache_size": format_short_bytes(diag.current_cache_bytes as u64),
        "kbpersec": format!("{:.2}", diag.current_bytes_per_sec / 1024.0),
    };
    (left_quota_bytes, map)
}

pub(super) fn parse_log_level_param(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(n) = trimmed.parse::<u8>() {
        return Some(n.min(3));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "error" | "err" | "warn" | "warning" => Some(0),
        "info" => Some(1),
        "debug" => Some(2),
        "trace" => Some(3),
        _ => None,
    }
}

const BYTE_UNIT_MULTIPLIERS: [(&str, u64); 9] = [
    ("GIB", 1024 * 1024 * 1024),
    ("GB", 1024 * 1024 * 1024),
    ("G", 1024 * 1024 * 1024),
    ("MIB", 1024 * 1024),
    ("MB", 1024 * 1024),
    ("M", 1024 * 1024),
    ("KIB", 1024),
    ("KB", 1024),
    ("K", 1024),
];

/// Parse a non-negative integer or unit-suffixed byte count (`K`/`KB`/`KiB`/`M`/`MB`/`MiB`/`G`/`GB`/`GiB`,
/// plus optional trailing `B`). Rejects empty, negative, or `%` inputs.
pub(super) fn parse_byte_size_with_units(raw: &str, allow_b_suffix: bool) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.ends_with('%') {
        return None;
    }
    if let Ok(bytes) = s.parse::<u64>() {
        return Some(bytes);
    }
    let up = s.to_ascii_uppercase();
    for (suffix, mult) in BYTE_UNIT_MULTIPLIERS {
        if let Some(num) = up.strip_suffix(suffix) {
            let v: f64 = num.trim().parse().ok()?;
            if !v.is_finite() || v < 0.0 {
                return None;
            }
            let scaled = (v * mult as f64).round();
            return Some(if scaled >= u64::MAX as f64 {
                u64::MAX
            } else {
                scaled as u64
            });
        }
    }
    if allow_b_suffix {
        if let Some(num) = up.strip_suffix('B') {
            return num.trim().parse::<u64>().ok();
        }
    }
    None
}

/// Parse speedlimit value into `(effective_bps, optional_percent)`:
/// - `"0"` or `"0%"` -> `(0, Some(0))` (unlimited)
/// - `<N>%` or bare `1..=100` (when `allow_bare_percent`) -> percentage of `bandwidth_max_bps`
/// - `<N>K/M/G` or bare `> 100` -> absolute bytes/sec
pub(super) fn parse_speed_limit_spec(
    raw: &str,
    bandwidth_max_bps: u64,
    allow_bare_percent: bool,
) -> Option<(u64, Option<u8>)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(num) = s.strip_suffix('%') {
        let pct_f: f64 = num.trim().parse().ok()?;
        let pct = pct_f.round().clamp(0.0, 100.0) as u8;
        if pct == 0 {
            return Some((0, Some(0)));
        }
        let eff = if bandwidth_max_bps > 0 {
            ((bandwidth_max_bps as u128 * pct as u128) / 100) as u64
        } else {
            0
        };
        return Some((eff, Some(pct)));
    }
    if let Ok(n) = s.parse::<u64>() {
        if n == 0 {
            return Some((0, Some(0)));
        }
        if allow_bare_percent && n <= 100 {
            let pct = n as u8;
            let eff = if bandwidth_max_bps > 0 {
                ((bandwidth_max_bps as u128 * pct as u128) / 100) as u64
            } else {
                0
            };
            return Some((eff, Some(pct)));
        }
        return Some((n, None));
    }
    parse_byte_size_with_units(s, false).map(|b| (b, None))
}

pub(super) fn format_speed(bps: f64) -> String {
    if bps >= 1_048_576.0 {
        format!("{:.2} M", bps / 1_048_576.0)
    } else if bps >= 1024.0 {
        format!("{:.1} K", bps / 1024.0)
    } else {
        format!("{:.0} B", bps)
    }
}

pub(super) fn format_mb(bytes: u64) -> String {
    let mb = bytes as f64 / 1_048_576.0;
    format!("{mb:.2} MB")
}

pub(super) fn format_short_bytes(bytes: u64) -> String {
    if bytes == 0 {
        "0 B".to_string()
    } else if bytes >= 1_073_741_824 {
        format!("{:.1} G", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} M", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.0} K", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub(super) fn format_bandwidth_max(bps: u64) -> String {
    if bps == 0 {
        String::new()
    } else if bps.is_multiple_of(1024 * 1024 * 1024) {
        format!("{}G", bps / (1024 * 1024 * 1024))
    } else if bps.is_multiple_of(1024 * 1024) {
        format!("{}M", bps / (1024 * 1024))
    } else if bps.is_multiple_of(1024) {
        format!("{}K", bps / 1024)
    } else {
        bps.to_string()
    }
}

fn format_disk_norm(gb: f64) -> String {
    if gb >= 1024.0 {
        format!("{:.1} T", gb / 1024.0)
    } else {
        format!("{gb:.1} G")
    }
}

fn estimate_cache_art(cache_bytes: usize) -> String {
    if cache_bytes == 0 {
        "0".to_string()
    } else {
        cache_bytes.div_ceil(768_000).to_string()
    }
}

fn effective_speedlimit_bps(cfg: &Config, diag_bandwidth_limit_bps: u64) -> u64 {
    if diag_bandwidth_limit_bps > 0 {
        diag_bandwidth_limit_bps
    } else if cfg.speedlimit_percent.is_none() && cfg.bandwidth_max_bps > 0 {
        cfg.bandwidth_max_bps
    } else {
        0
    }
}

fn compute_speedlimit_display(cfg: &Config, effective_limit_bps: u64) -> String {
    if let Some(p) = cfg.speedlimit_percent {
        p.to_string()
    } else if effective_limit_bps == 0 {
        "0".to_string()
    } else if cfg.bandwidth_max_bps > 0 {
        let pct =
            ((effective_limit_bps as u128 * 100) / cfg.bandwidth_max_bps as u128).clamp(1, 100);
        pct.to_string()
    } else {
        effective_limit_bps.to_string()
    }
}

/// Query filesystem free and total space in bytes for `path` (falling back to nearest existing ancestor).
pub(crate) fn query_disk_space_bytes(path: &Path) -> (u64, u64) {
    nzbrush_core::disk_space::disk_space(path)
        .map_or((0, 0), |space| (space.available, space.total))
}

/// Query filesystem free and total space in GiB for `path` (falling back to nearest existing ancestor).
fn query_disk_space_gb(path: &Path) -> (f64, f64) {
    let (avail_bytes, total_bytes) = query_disk_space_bytes(path);
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    (avail_bytes as f64 / GIB, total_bytes as f64 / GIB)
}

// Use existing unrounded samples; no synchronous filesystem probes in polling.
fn system_health(cfg: &Config, download: (f64, f64), complete: (f64, f64)) -> Vec<&'static str> {
    let mut findings = Vec::new();
    if !cfg
        .servers
        .iter()
        .any(|s| s.enabled && s.connections > 0 && !s.host.trim().is_empty())
    {
        findings.push("no_enabled_server");
    }
    for ((free, total), floor, unknown, low) in [
        (
            download,
            cfg.min_free_space_bytes,
            "download_unknown",
            "download_low",
        ),
        (
            complete,
            cfg.complete_free,
            "complete_unknown",
            "complete_low",
        ),
    ] {
        if total <= 0. {
            findings.push(unknown);
        } else if free <= 0. || free * 1073741824. < floor as f64 {
            findings.push(low);
        }
    }
    findings
}

#[test]
fn health_checks_distinguish_unavailable_and_low_storage() {
    let cfg = Config {
        servers: Vec::new(),
        min_free_space_bytes: 1 << 30,
        ..Config::default()
    };
    assert_eq!(
        system_health(&cfg, (0.999, 4.), (0., 0.)),
        ["no_enabled_server", "download_low", "complete_unknown"]
    );
    assert_eq!(
        system_health(&cfg, (1., 4.), (0., 8.)),
        ["no_enabled_server", "complete_low"]
    );
}
