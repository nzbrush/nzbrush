use jiff::Timestamp;
use nzbrush_core::config::{Config, PostProcessLevel, Priority};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::sorting::assert_within_allowed_roots;
use nzbrush_core::state::{JobRecord, ScriptLogRecord};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Result of running a Pre-Queue script.
#[derive(Debug, Clone)]
pub struct PreQueueDecision {
    /// 0 = reject, 1 = accept, 2 = accept-as-failed
    pub accept_code: i32,
    pub override_name: Option<String>,
    pub override_pp: Option<PostProcessLevel>,
    pub override_category: Option<String>,
    pub override_script: Option<String>,
    pub override_priority: Option<Priority>,
    pub override_group: Option<String>,
    pub exit_code: i32,
    pub output: String,
}

/// Result of running a Post-Processing, Notification, or End-of-Queue script.
#[derive(Debug, Clone)]
pub struct ScriptRunResult {
    pub exit_code: i32,
    pub output: String,
    pub timed_out: bool,
    pub started_at: i64,
    pub finished_at: i64,
    pub log_record: ScriptLogRecord,
}

/// Resolve a script path strictly within `script_dir` (prevents traversal outside script_dir).
pub fn resolve_script_path(cfg: &Config, script_name: &str) -> Result<PathBuf> {
    let trimmed = script_name.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("default") {
        return Err(NzbError::Config("No script specified".into()));
    }
    let dir = cfg
        .script_dir
        .as_ref()
        .ok_or_else(|| NzbError::Config("script_dir is not configured".into()))?;
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return Err(NzbError::SecurityBoundary(format!(
            "Invalid script name '{trimmed}': must reside directly inside script_dir"
        )));
    }
    let path = dir.join(trimmed);
    assert_within_allowed_roots(&path, std::slice::from_ref(dir))?;
    if !path.exists() {
        return Err(NzbError::Config(format!(
            "Script '{}' not found in {}",
            trimmed,
            dir.display()
        )));
    }
    Ok(path)
}

/// Redact known secrets from script output before persisting to scriptlog.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for s in secrets {
        if !s.is_empty() && s.len() >= 2 {
            out = out.replace(s, "***REDACTED***");
        }
    }
    out
}

/// Expand `(suffix, value)` pairs across `"NZBRUSH_"` and any additional user-configured
/// `cfg.script_env_prefixes` so existing third-party scripts work without modification.
fn build_prefixed_env(cfg: &Config, pairs: &[(&str, String)]) -> HashMap<String, String> {
    let mut prefixes: Vec<String> = vec!["NZBRUSH_".to_string()];
    for raw in &cfg.script_env_prefixes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = if trimmed.ends_with('_') {
            trimmed.to_string()
        } else {
            format!("{trimmed}_")
        };
        if !prefixes.iter().any(|p| p == &norm) {
            prefixes.push(norm);
        }
    }
    let mut env_vars = HashMap::with_capacity(pairs.len() * prefixes.len());
    for prefix in &prefixes {
        for (suffix, val) in pairs {
            env_vars.insert(format!("{prefix}{suffix}"), val.clone());
        }
    }
    env_vars
}

/// Execute a Pre-Queue script using `NZBRUSH_*` (and any configured `script_env_prefixes`) env vars.
#[allow(clippy::too_many_arguments)]
pub async fn run_pre_queue_script(
    cfg: &Config,
    script_name: &str,
    nzb_name: &str,
    pp: PostProcessLevel,
    category: &str,
    script: &str,
    priority: Priority,
    size_bytes: u64,
    groups: &[String],
    url: &str,
    secrets_to_redact: &[&str],
) -> Result<PreQueueDecision> {
    let path = resolve_script_path(cfg, script_name)?;
    let env_vars = build_prefixed_env(
        cfg,
        &[
            ("NZB_NAME", nzb_name.to_string()),
            ("PP", pp.as_i32().to_string()),
            ("CAT", category.to_string()),
            ("SCRIPT", script.to_string()),
            ("PRIORITY", priority.as_i32().to_string()),
            ("SIZE", size_bytes.to_string()),
            ("GROUPS", groups.join(",")),
            ("URL", url.to_string()),
            ("VERSION", env!("CARGO_PKG_VERSION").to_string()),
        ],
    );

    let (exit_code, raw_stdout, raw_stderr, timed_out) =
        exec_script(&path, cfg.script_dir.as_deref(), &env_vars, cfg.script_timeout_secs).await?;

    let combined = format_output(&raw_stdout, &raw_stderr, timed_out);
    let redacted = redact_secrets(&combined, secrets_to_redact);

    // Non-zero exit or timeout: default to accept (1) safe fallback unless explicit 0/2
    if exit_code != 0 || timed_out {
        return Ok(PreQueueDecision {
            accept_code: 1,
            override_name: None,
            override_pp: None,
            override_category: None,
            override_script: None,
            override_priority: None,
            override_group: None,
            exit_code,
            output: redacted,
        });
    }

    let lines: Vec<&str> = raw_stdout.lines().collect();
    if lines.is_empty() {
        // Empty stdout -> accept with no overrides
        return Ok(PreQueueDecision {
            accept_code: 1,
            override_name: None,
            override_pp: None,
            override_category: None,
            override_script: None,
            override_priority: None,
            override_group: None,
            exit_code,
            output: redacted,
        });
    }

    let accept_code = lines[0].trim().parse::<i32>().unwrap_or(1);
    let line_nonempty = |idx: usize| -> Option<String> {
        lines
            .get(idx)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
    };

    Ok(PreQueueDecision {
        accept_code,
        override_name: line_nonempty(1),
        override_pp: line_nonempty(2)
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(PostProcessLevel::from_i32),
        override_category: line_nonempty(3),
        override_script: line_nonempty(4),
        override_priority: line_nonempty(5)
            .and_then(|s| s.parse::<i32>().ok())
            .and_then(Priority::from_i32),
        override_group: line_nonempty(6),
        exit_code,
        output: redacted,
    })
}

/// Execute a Post-Processing script using `NZBRUSH_*` (and any configured `script_env_prefixes`)
/// environment variables. Receives NO positional arguments.
#[allow(clippy::too_many_arguments)]
pub async fn run_post_proc_script(
    cfg: &Config,
    script_name: &str,
    job: &JobRecord,
    complete_dir: &Path,
    pp_status: i32,
    job_status_ok: bool,
    final_files: &[PathBuf],
    primary_group: &str,
    secrets_to_redact: &[&str],
) -> Result<ScriptRunResult> {
    let path = resolve_script_path(cfg, script_name)?;
    let started_at = Timestamp::now().as_second();

    let mut rel_files: Vec<String> = final_files
        .iter()
        .map(|p| {
            p.strip_prefix(complete_dir)
                .unwrap_or(p.as_path())
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    rel_files.sort();
    let files_json = serde_json::to_string(&rel_files).unwrap_or_else(|_| "[]".to_string());

    let repair_flag = if job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32() {
        "1"
    } else {
        "0"
    };
    let unpack_flag = if job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32() {
        "1"
    } else {
        "0"
    };
    let status_label = if job_status_ok { "Running" } else { "Failed" };

    let orig_nzb = job
        .source
        .original_filename
        .clone()
        .unwrap_or_else(|| format!("{}.nzb", job.name));
    let env_vars = build_prefixed_env(
        cfg,
        &[
            ("NZO_ID", job.nzo_id.clone()),
            ("FINAL_NAME", job.name.clone()),
            ("ORIG_NAME", job.name.clone()),
            ("COMPLETE_DIR", complete_dir.to_string_lossy().into_owned()),
            ("CAT", job.category.clone()),
            ("GROUP", primary_group.to_string()),
            ("PP", job.pp_level.as_i32().to_string()),
            ("REPAIR", repair_flag.to_string()),
            ("UNPACK", unpack_flag.to_string()),
            ("PP_STATUS", pp_status.to_string()),
            ("STATUS", status_label.to_string()),
            ("FAIL_MSG", job.fail_message.clone()),
            ("FILES", files_json),
            ("BYTES", job.bytes_total.to_string()),
            ("BYTES_DOWNLOADED", job.bytes_downloaded.to_string()),
            ("SCRIPT", script_name.to_string()),
            ("PRIORITY", job.priority.as_i32().to_string()),
            ("ORIG_NZB_NAME", orig_nzb.clone()),
            ("FILENAME", orig_nzb),
            ("VERSION", env!("CARGO_PKG_VERSION").to_string()),
        ],
    );

    let (exit_code, stdout, stderr, timed_out) =
        exec_script(&path, Some(complete_dir), &env_vars, cfg.script_timeout_secs).await?;
    let finished_at = Timestamp::now().as_second();
    let combined = format_output(&stdout, &stderr, timed_out);
    let redacted = redact_secrets(&combined, secrets_to_redact);

    let log_record = ScriptLogRecord {
        id: 0,
        nzo_id: job.nzo_id.clone(),
        script_name: script_name.to_string(),
        stage: "postproc".to_string(),
        exit_code,
        output: redacted.clone(),
        started_at,
        finished_at,
    };

    Ok(ScriptRunResult {
        exit_code,
        output: redacted,
        timed_out,
        started_at,
        finished_at,
        log_record,
    })
}

/// Execute a Notification script using `NZBRUSH_*` environment variables.
#[allow(clippy::too_many_arguments)]
pub async fn run_notification_script(
    cfg: &Config,
    script_name: &str,
    event_type: &str,
    title: &str,
    message: &str,
    category: &str,
    nzo_id: Option<&str>,
    secrets_to_redact: &[&str],
) -> Result<ScriptRunResult> {
    let path = resolve_script_path(cfg, script_name)?;
    let started_at = Timestamp::now().as_second();

    let env_vars = build_prefixed_env(
        cfg,
        &[
            ("NOTIFICATION_TYPE", event_type.to_string()),
            ("NOTIFICATION_TITLE", title.to_string()),
            ("NOTIFICATION_MSG", message.to_string()),
            ("CAT", category.to_string()),
            ("NZO_ID", nzo_id.unwrap_or("").to_string()),
            ("VERSION", env!("CARGO_PKG_VERSION").to_string()),
        ],
    );

    let (exit_code, stdout, stderr, timed_out) =
        exec_script(&path, cfg.script_dir.as_deref(), &env_vars, cfg.script_timeout_secs).await?;
    let finished_at = Timestamp::now().as_second();
    let combined = format_output(&stdout, &stderr, timed_out);
    let redacted = redact_secrets(&combined, secrets_to_redact);

    let log_record = ScriptLogRecord {
        id: 0,
        nzo_id: nzo_id.unwrap_or("notification").to_string(),
        script_name: script_name.to_string(),
        stage: "notification".to_string(),
        exit_code,
        output: redacted.clone(),
        started_at,
        finished_at,
    };

    Ok(ScriptRunResult {
        exit_code,
        output: redacted,
        timed_out,
        started_at,
        finished_at,
        log_record,
    })
}

/// Execute End-of-Queue script using `NZBRUSH_*` environment variables.
pub async fn run_end_of_queue_script(
    cfg: &Config,
    script_name: &str,
    completed_count: usize,
) -> Result<ScriptRunResult> {
    let path = resolve_script_path(cfg, script_name)?;
    let started_at = Timestamp::now().as_second();

    let env_vars = build_prefixed_env(
        cfg,
        &[
            ("QUEUE_STATUS", "finished".to_string()),
            ("QUEUE_COMPLETED", completed_count.to_string()),
            ("VERSION", env!("CARGO_PKG_VERSION").to_string()),
        ],
    );

    let (exit_code, stdout, stderr, timed_out) =
        exec_script(&path, cfg.script_dir.as_deref(), &env_vars, cfg.script_timeout_secs).await?;
    let finished_at = Timestamp::now().as_second();
    let combined = format_output(&stdout, &stderr, timed_out);

    let log_record = ScriptLogRecord {
        id: 0,
        nzo_id: "end_of_queue".to_string(),
        script_name: script_name.to_string(),
        stage: "end_of_queue".to_string(),
        exit_code,
        output: combined.clone(),
        started_at,
        finished_at,
    };

    Ok(ScriptRunResult {
        exit_code,
        output: combined,
        timed_out,
        started_at,
        finished_at,
        log_record,
    })
}

async fn exec_script(
    path: &Path,
    cwd: Option<&Path>,
    env_vars: &HashMap<String, String>,
    timeout_secs: u64,
) -> Result<(i32, String, String, bool)> {
    let mut cmd = Command::new(path);
    if let Some(dir) = cwd {
        if dir.exists() {
            cmd.current_dir(dir);
        }
    }
    cmd.envs(env_vars);
    cmd.kill_on_drop(true);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let child = cmd.spawn().map_err(|e| {
        NzbError::Io(std::io::Error::new(
            e.kind(),
            format!("Failed launching script '{}': {e}", path.display()),
        ))
    })?;

    let timeout = Duration::from_secs(timeout_secs.max(1));
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => {
            let code = out.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            Ok((code, stdout, stderr, false))
        }
        Ok(Err(e)) => Err(NzbError::Io(e)),
        Err(_) => Ok((-1, String::new(), format!("Script timed out after {timeout_secs}s"), true)),
    }
}

fn format_output(stdout: &str, stderr: &str, timed_out: bool) -> String {
    let mut s = String::new();
    if !stdout.is_empty() {
        s.push_str(stdout);
    }
    if !stderr.is_empty() {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str("[stderr]\n");
        s.push_str(stderr);
    }
    if timed_out {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str("[timeout]");
    }
    s
}
