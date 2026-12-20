pub mod extensions;
use jiff::Timestamp;
use nzbrush_core::config::{Config, PostProcessLevel, Priority};
use nzbrush_core::dedup::smart_dedup_key;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::sorting::assert_within_allowed_roots;
use nzbrush_core::state::{JobRecord, ScriptLogRecord};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Extra runtime context supplied to post-processing scripts.
#[derive(Debug, Clone, Default)]
pub struct PostProcScriptContext {
    pub rpc_id: i32,
    pub previous_status: Option<&'static str>,
    pub rpc_parameters: Vec<(String, String)>,
    pub download_time: u64,
    pub download_duration_ms: u64,
    pub bytes_tried: u64,
    pub encrypted: bool,
    pub correct_password: Option<String>,
    pub unwanted_ext: bool,
}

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

impl PreQueueDecision {
    fn accept_default(exit_code: i32, output: String) -> Self {
        Self {
            accept_code: 1,
            override_name: None,
            override_pp: None,
            override_category: None,
            override_script: None,
            override_priority: None,
            override_group: None,
            exit_code,
            output,
        }
    }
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
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("default")
    {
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
    if path.is_dir() {
        return extensions::entry(&path)
            .ok_or_else(|| NzbError::Config("Invalid extension manifest or entry point".into()));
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

fn format_api_url(cfg: &Config) -> String {
    let raw_host = cfg.host.trim();
    let host =
        if raw_host.is_empty() || raw_host == "0.0.0.0" || raw_host == "::" || raw_host == "[::]" {
            "127.0.0.1".to_string()
        } else if raw_host.contains(':') && !(raw_host.starts_with('[') && raw_host.ends_with(']'))
        {
            format!("[{raw_host}]")
        } else {
            raw_host.to_string()
        };
    format!("http://{host}:{}/api", cfg.port)
}

fn format_script_age(post_date: Option<i64>, now_secs: i64) -> String {
    let Some(pd) = post_date else {
        return "0m".to_string();
    };
    let age_secs = now_secs.saturating_sub(pd).max(0);
    if age_secs >= 86_400 {
        format!("{}d", age_secs / 86_400)
    } else if age_secs >= 3_600 {
        format!("{}h", age_secs / 3_600)
    } else {
        format!("{}m", age_secs / 60)
    }
}

fn configured_tool_command(path: Option<&PathBuf>) -> String {
    path.map(|p| p.display().to_string()).unwrap_or_default()
}

fn program_dir_string() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

fn resolve_orig_nzb_backup(cfg: &Config, job: &JobRecord) -> String {
    if let Some(ref bdir) = cfg.nzb_backup_dir {
        let gz = bdir.join(format!("{}.nzb.gz", job.nzo_id));
        if gz.exists() {
            return gz.to_string_lossy().into_owned();
        }
        let plain = bdir.join(format!("{}.nzb", job.nzo_id));
        if plain.exists() {
            return plain.to_string_lossy().into_owned();
        }
    }
    let work_nzb = job.work_dir.join("__nzbrush_job.nzb");
    if work_nzb.exists() {
        return work_nzb.to_string_lossy().into_owned();
    }
    String::new()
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

/// Duplicate metadata available to scan extensions before the job is admitted.
#[derive(Default)]
pub struct ScanDuplicate<'a> {
    pub key: Option<&'a str>,
    pub score: i32,
    pub mode: nzbrush_core::config::DupeMode,
}

/// Execute a Pre-Queue script using `NZBRUSH_*` (and any configured `script_env_prefixes`) env vars.
#[allow(clippy::too_many_arguments)]
pub async fn run_pre_queue_script(
    cfg: &Config,
    script_name: &str,
    raw: &[u8],
    duplicate: ScanDuplicate<'_>,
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
    let mut env_vars = build_prefixed_env(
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

    let temp = tempfile::Builder::new().suffix(".nzb").tempfile()?;
    tokio::fs::write(temp.path(), raw).await?;
    env_vars.extend(extensions::environment(cfg, script_name));
    for (name, value) in [
        (
            "DIRECTORY",
            temp.path()
                .parent()
                .unwrap_or(Path::new(""))
                .display()
                .to_string(),
        ),
        ("FILENAME", temp.path().display().to_string()),
        ("NZBNAME", format!("{nzb_name}.nzb")),
        ("CATEGORY", category.into()),
        ("URL", url.into()),
        (
            "PRIORITY",
            match priority {
                Priority::Low => "-50",
                Priority::High => "50",
                Priority::Force => "900",
                _ => "0",
            }
            .into(),
        ),
        ("TOP", "0".into()),
        ("PAUSED", u8::from(priority == Priority::Paused).to_string()),
        ("DUPEKEY", duplicate.key.unwrap_or_default().to_owned()),
        ("DUPESCORE", duplicate.score.to_string()),
        ("DUPEMODE", duplicate.mode.as_str().into()),
    ] {
        env_vars.insert(format!("NZBNP_{name}"), value);
    }
    let (exit_code, raw_stdout, raw_stderr, timed_out) = exec_script(
        &path,
        cfg.script_dir.as_deref(),
        &env_vars,
        cfg.script_timeout_secs,
    )
    .await?;

    let combined = format_output(&raw_stdout, &raw_stderr, timed_out);
    let redacted = extensions::redact(&combined, &env_vars, secrets_to_redact);
    if !timed_out
        && matches!(exit_code, 0 | 93 | 95)
        && raw_stdout.lines().any(|l| l.starts_with("[NZB] "))
    {
        let mut decision = PreQueueDecision::accept_default(0, redacted);
        for line in raw_stdout.lines() {
            if let Some((key, value)) = line.strip_prefix("[NZB] ").and_then(|s| s.split_once('='))
            {
                match key {
                    "NZBNAME" => {
                        decision.override_name = Some(value.trim_end_matches(".nzb").into())
                    }
                    "CATEGORY" => decision.override_category = Some(value.into()),
                    "PRIORITY" => {
                        decision.override_priority = value.parse::<i32>().ok().map(|p| match p {
                            900.. => Priority::Force,
                            1.. => Priority::High,
                            0 => Priority::Normal,
                            _ => Priority::Low,
                        })
                    }
                    "PAUSED" if value == "1" => decision.override_priority = Some(Priority::Paused),
                    _ => {}
                }
            }
        }
        return Ok(decision);
    }

    // Non-zero exit or timeout: default to accept (1) safe fallback unless explicit 0/2
    if exit_code != 0 || timed_out {
        return Ok(PreQueueDecision::accept_default(exit_code, redacted));
    }

    let lines: Vec<&str> = raw_stdout.lines().collect();
    if lines.is_empty() {
        // Empty stdout -> accept with no overrides
        return Ok(PreQueueDecision::accept_default(exit_code, redacted));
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

#[allow(clippy::too_many_arguments)]
async fn run_logged_script(
    cfg: &Config,
    path: &Path,
    script_name: &str,
    cwd: Option<&Path>,
    stage: &str,
    nzo_id: &str,
    started_at: i64,
    env_pairs: &[(&str, String)],
    rpc_parameters: &[(String, String)],
    secrets_to_redact: &[&str],
) -> Result<ScriptRunResult> {
    let mut env_vars = build_prefixed_env(cfg, env_pairs);
    env_vars.extend(extensions::environment(cfg, script_name));
    if stage == "postproc" {
        extensions::post(cfg, &mut env_vars);
    } else if stage == "notification" {
        extensions::queue(&mut env_vars);
    }
    for (name, value) in rpc_parameters {
        if !name.contains(['=', '\0']) {
            env_vars.insert(format!("NZBPR_{name}"), value.clone());
        }
        let suffix: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        env_vars.insert(format!("NZBPR_{suffix}"), value.clone());
    }
    let (exit_code, stdout, stderr, timed_out) =
        exec_script(path, cwd, &env_vars, cfg.script_timeout_secs).await?;
    let finished_at = Timestamp::now().as_second();
    let combined = format_output(&stdout, &stderr, timed_out);
    let output = extensions::redact(&combined, &env_vars, secrets_to_redact);
    let exit_code = extensions::status(cfg, script_name, exit_code);
    let log_record = ScriptLogRecord {
        id: 0,
        nzo_id: nzo_id.to_string(),
        script_name: script_name.to_string(),
        stage: stage.to_string(),
        exit_code,
        output: output.clone(),
        started_at,
        finished_at,
    };
    Ok(ScriptRunResult {
        exit_code,
        output,
        timed_out,
        started_at,
        finished_at,
        log_record,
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
    ctx: &PostProcScriptContext,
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
    let age_str = format_script_age(job.post_date, started_at);
    let effective_ms = if ctx.download_duration_ms > 0 {
        ctx.download_duration_ms
    } else {
        ctx.download_time.saturating_mul(1000)
    };
    let avg_bps = if effective_ms > 0 {
        ((job.bytes_downloaded as u128).saturating_mul(1000) / (effective_ms as u128)) as u64
    } else {
        0
    };
    let bytes_tried = ctx.bytes_tried.max(job.bytes_downloaded);
    let duplicate_flag = if job.duplicate_of.is_some() { "1" } else { "" };
    let duplicate_key = smart_dedup_key(&job.name).unwrap_or_default();
    let encrypted_flag = if ctx.encrypted { "1" } else { "0" };
    let unwanted_ext_flag = if ctx.unwanted_ext { "1" } else { "0" };
    let rar_command = configured_tool_command(cfg.unrar_bin.as_ref());
    let sevenz_command = configured_tool_command(cfg.sevenz_bin.as_ref());
    let source_url = if job.source.kind == "url"
        || job.source.origin.starts_with("http://")
        || job.source.origin.starts_with("https://")
    {
        job.source.origin.clone()
    } else {
        String::new()
    };

    let env_pairs = [
        ("NZO_ID", job.nzo_id.clone()),
        ("NZBID", ctx.rpc_id.to_string()),
        ("SCRIPTSTATUS", ctx.previous_status.unwrap_or("NONE").into()),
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
        ("BYTES_TRIED", bytes_tried.to_string()),
        ("AVG_BPS", avg_bps.to_string()),
        ("DOWNLOAD_TIME", ctx.download_time.to_string()),
        ("AGE", age_str),
        ("API_KEY", cfg.api_key.clone()),
        ("API_URL", format_api_url(cfg)),
        ("PROGRAM_DIR", program_dir_string()),
        ("RAR_COMMAND", rar_command),
        ("7ZIP_COMMAND", sevenz_command),
        ("PASSWORD", job.password.clone().unwrap_or_default()),
        (
            "CORRECT_PASSWORD",
            ctx.correct_password.clone().unwrap_or_default(),
        ),
        ("ENCRYPTED", encrypted_flag.to_string()),
        ("DUPLICATE", duplicate_flag.to_string()),
        ("DUPLICATE_KEY", duplicate_key),
        (
            "FAILURE_URL",
            job.failure_url
                .as_deref()
                .filter(|u| !nzbrush_core::is_secret_ref(u))
                .map(nzbrush_core::config::redact_url_secrets)
                .unwrap_or_default(),
        ),
        ("ORIG_NZB_GZ", resolve_orig_nzb_backup(cfg, job)),
        ("OVERSIZED", "0".to_string()),
        ("UNWANTED_EXT", unwanted_ext_flag.to_string()),
        ("URL", source_url),
        ("SCRIPT", script_name.to_string()),
        ("PRIORITY", job.priority.as_i32().to_string()),
        ("ORIG_NZB_NAME", orig_nzb.clone()),
        ("FILENAME", orig_nzb),
        ("VERSION", env!("CARGO_PKG_VERSION").to_string()),
    ];
    run_logged_script(
        cfg,
        &path,
        script_name,
        Some(complete_dir),
        "postproc",
        &job.nzo_id,
        started_at,
        &env_pairs,
        &ctx.rpc_parameters,
        secrets_to_redact,
    )
    .await
}

/// Execute a Notification script using `NZBRUSH_*` environment variables.
#[allow(clippy::too_many_arguments)]
pub async fn run_notification_script(
    cfg: &Config,
    store: Option<&nzbrush_core::state::StateStore>,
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
    let mut env_pairs = vec![
        ("NOTIFICATION_TYPE", event_type.to_string()),
        ("NOTIFICATION_TITLE", title.to_string()),
        ("NOTIFICATION_MSG", message.to_string()),
        ("NOTIFICATION_MESSAGE", message.to_string()),
        ("MSG", message.to_string()),
        ("MESSAGE", message.to_string()),
        ("NOTIFICATION_PARAMETERS", cfg.nscript_parameters.clone()),
        ("PARAMETERS", cfg.nscript_parameters.clone()),
        ("API_KEY", cfg.api_key.clone()),
        ("API_URL", format_api_url(cfg)),
        ("PROGRAM_DIR", program_dir_string()),
        (
            "RAR_COMMAND",
            configured_tool_command(cfg.unrar_bin.as_ref()),
        ),
        (
            "7ZIP_COMMAND",
            configured_tool_command(cfg.sevenz_bin.as_ref()),
        ),
        ("CAT", category.to_string()),
        ("NZO_ID", nzo_id.unwrap_or("").to_string()),
        ("VERSION", env!("CARGO_PKG_VERSION").to_string()),
    ];
    let mut parameters = Vec::new();
    if let (Some(store), Some(id)) = (store, nzo_id) {
        if let Some(job) = store.get_job(id)? {
            parameters = store.rpc_pp_params(id)?;
            env_pairs.extend([
                ("NZBID", store.rpc_append_id(id, None)?.to_string()),
                ("NZBNAME", job.name),
                (
                    "DIRECTORY",
                    job.final_dir.unwrap_or(job.work_dir).display().to_string(),
                ),
                ("FILENAME", job.source.original_filename.unwrap_or_default()),
                (
                    "URL",
                    if job.source.kind == "url" {
                        job.source.origin
                    } else {
                        String::new()
                    },
                ),
                (
                    "PRIORITY",
                    match job.priority {
                        Priority::Low => "-50",
                        Priority::High => "50",
                        Priority::Force => "900",
                        _ => "0",
                    }
                    .into(),
                ),
            ]);
        }
    }
    run_logged_script(
        cfg,
        &path,
        script_name,
        cfg.script_dir.as_deref(),
        "notification",
        nzo_id.unwrap_or("notification"),
        started_at,
        &env_pairs,
        &parameters,
        secrets_to_redact,
    )
    .await
}

/// Execute End-of-Queue script using `NZBRUSH_*` environment variables.
pub async fn run_end_of_queue_script(
    cfg: &Config,
    script_name: &str,
    completed_count: usize,
) -> Result<ScriptRunResult> {
    let path = resolve_script_path(cfg, script_name)?;
    let started_at = Timestamp::now().as_second();
    let env_pairs = [
        ("QUEUE_STATUS", "finished".to_string()),
        ("QUEUE_COMPLETED", completed_count.to_string()),
        ("VERSION", env!("CARGO_PKG_VERSION").to_string()),
    ];
    run_logged_script(
        cfg,
        &path,
        script_name,
        cfg.script_dir.as_deref(),
        "end_of_queue",
        "end_of_queue",
        started_at,
        &env_pairs,
        &[],
        &[],
    )
    .await
}

/// Only administrator-installed programs are schedulable. No shell or
/// caller-supplied command line. Resolve again when the timer fires.
pub fn scheduled_program(cfg: &Config, name: &str) -> Result<PathBuf> {
    let path = resolve_script_path(cfg, name)?;
    if !path.symlink_metadata()?.is_file() {
        return Err(NzbError::Config(
            "Expected a regular program in script_dir".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.metadata()?.permissions().mode() & 0o111 == 0 {
            return Err(NzbError::Config("Program is not executable".into()));
        }
    }
    Ok(path.canonicalize()?)
}

pub async fn run_scheduled_program(cfg: &Config, program: &str, id: &str) -> Result<i32> {
    let path = scheduled_program(cfg, program)?;
    let mut cmd = Command::new(&path);
    if let Some(dir) = path.parent() {
        cmd.current_dir(dir);
    }
    cmd.envs(extensions::environment(cfg, program))
        .env("NZBSP_TASKID", id)
        .env("NZBRUSH_SCHEDULE_ID", id)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let status = tokio::time::timeout(
        Duration::from_secs(cfg.script_timeout_secs.max(1)),
        cmd.status(),
    )
    .await
    .map_err(|_| NzbError::Config("Scheduled program timed out".into()))??;
    Ok(extensions::status(
        cfg,
        program,
        status.code().unwrap_or(-1),
    ))
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn scheduled_program_runs_only_installed_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        script_dir: Some(dir.path().into()),
        ..Default::default()
    };
    let path = dir.path().join("daily job");
    std::fs::write(
        &path,
        b"#!/bin/sh\ntest \"$NZBRUSH_SCHEDULE_ID\" = 42 || exit 3\nexit 7\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&path, dir.path().join("alias")).unwrap();
    for bad in ["alias", "../daily job", "/bin/sh", "daily job; exit 0"] {
        assert!(scheduled_program(&cfg, bad).is_err());
    }
    assert_eq!(
        run_scheduled_program(&cfg, "daily job", "42")
            .await
            .unwrap(),
        7
    );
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
        Err(_) => Ok((
            -1,
            String::new(),
            format!("Script timed out after {timeout_secs}s"),
            true,
        )),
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use nzbrush_core::state::{JobSource, JobStatus};

    #[cfg(unix)]
    #[tokio::test]
    async fn post_proc_and_notification_scripts_export_complete_env_vars() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let script_dir = tmp.path().join("scripts");
        let work_dir = tmp.path().join("work");
        let complete_dir = tmp.path().join("complete");
        let backup_dir = tmp.path().join("backup");
        std::fs::create_dir_all(&script_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&complete_dir).unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();

        let pp_dump = tmp.path().join("pp_env.txt");
        let pp_script = script_dir.join("dump_pp.sh");
        std::fs::write(
            &pp_script,
            format!("#!/bin/sh\nenv | sort > \"{}\"\n", pp_dump.display()),
        )
        .unwrap();
        std::fs::set_permissions(&pp_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let notif_dump = tmp.path().join("notif_env.txt");
        let notif_script = script_dir.join("dump_notif.sh");
        std::fs::write(
            &notif_script,
            format!("#!/bin/sh\nenv | sort > \"{}\"\n", notif_dump.display()),
        )
        .unwrap();
        std::fs::set_permissions(&notif_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.host = "0.0.0.0".into();
        cfg.port = 8123;
        cfg.api_key = "test-api-key-123".into();
        cfg.script_dir = Some(script_dir);
        cfg.nzb_backup_dir = Some(backup_dir.clone());
        cfg.script_env_prefixes = vec!["NZBRUSH_".into(), "CUSTOM_".into()];

        let nzo_id = "NZBrush_nzo_envtest".to_string();
        std::fs::write(backup_dir.join(format!("{nzo_id}.nzb")), "<nzb/>").unwrap();

        let job = JobRecord {
            nzo_id: nzo_id.clone(),
            name: "Example.Show.S01E02.1080p".into(),
            source: JobSource {
                kind: "url".into(),
                origin: "https://indexer.local/dl/42.nzb".into(),
                original_filename: Some("Example.Show.S01E02.1080p.nzb".into()),
            },
            category: "tv".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "dump_pp.sh".into(),
            password: Some("jobpw".into()),
            status: JobStatus::Completed,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: "abc".into(),
            failure_url: Some("https://indexer.local/fail/42".into()),
            work_dir,
            final_dir: Some(complete_dir.clone()),
            queue_order: 1,
            created_at: Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: 2048,
            bytes_downloaded: 1000,
            post_date: Some(Timestamp::now().as_second() - 3600),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: Some("prior_nzo".into()),
            published: true,
            stage_log: Vec::new(),
        };

        let ctx = PostProcScriptContext {
            rpc_id: 42,
            previous_status: None,
            rpc_parameters: vec![("Sort:Category".into(), "tv".into())],
            download_time: 10,
            download_duration_ms: 0,
            bytes_tried: 1200,
            encrypted: true,
            correct_password: Some("realpw".into()),
            unwanted_ext: false,
        };

        let res = run_post_proc_script(
            &cfg,
            "dump_pp.sh",
            &job,
            &complete_dir,
            0,
            true,
            &[],
            "alt.binaries.test",
            &ctx,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0);

        let pp_env = std::fs::read_to_string(&pp_dump).unwrap();
        assert!(pp_env.contains("NZBPR_SORT_CATEGORY=tv"));
        assert!(pp_env.contains("NZBPP_NZBID=42"));
        assert!(pp_env.contains("NZBPP_STATUS=SUCCESS/UNPACK"));
        assert!(pp_env.contains("NZBPP_CATEGORY=tv"));
        assert!(pp_env.contains("NZBOP_CONTROLPORT=8123"));
        for prefix in ["NZBRUSH_", "CUSTOM_"] {
            for key in [
                "7ZIP_COMMAND=",
                "AGE=",
                "API_KEY=test-api-key-123",
                "API_URL=http://127.0.0.1:8123/api",
                "AVG_BPS=100",
                "BYTES_DOWNLOADED=1000",
                "BYTES_TRIED=1200",
                "CORRECT_PASSWORD=realpw",
                "DOWNLOAD_TIME=10",
                "DUPLICATE=1",
                "DUPLICATE_KEY=tv:example show:s01e02",
                "ENCRYPTED=1",
                "FAILURE_URL=https://indexer.local/fail/42",
                "ORIG_NZB_GZ=",
                "OVERSIZED=0",
                "PASSWORD=jobpw",
                "PROGRAM_DIR=",
                "RAR_COMMAND=",
                "UNWANTED_EXT=0",
                "URL=https://indexer.local/dl/42.nzb",
            ] {
                let needle = format!("{prefix}{key}");
                assert!(
                    pp_env.contains(&needle),
                    "Missing {needle} in post-proc env"
                );
            }
        }

        let nres = run_notification_script(
            &cfg,
            None,
            "dump_notif.sh",
            "queue_done",
            "Done",
            "All jobs done",
            "*",
            None,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(nres.exit_code, 0);
        let notif_env = std::fs::read_to_string(&notif_dump).unwrap();
        for prefix in ["NZBRUSH_", "CUSTOM_"] {
            for key in [
                "NOTIFICATION_MSG=All jobs done",
                "NOTIFICATION_MESSAGE=All jobs done",
                "MSG=All jobs done",
                "MESSAGE=All jobs done",
                "PARAMETERS=",
                "API_KEY=test-api-key-123",
                "API_URL=http://127.0.0.1:8123/api",
                "PROGRAM_DIR=",
                "RAR_COMMAND=",
                "7ZIP_COMMAND=",
            ] {
                let needle = format!("{prefix}{key}");
                assert!(notif_env.contains(&needle), "Missing {needle} in notif env");
            }
        }
    }

    #[test]
    fn script_age_and_ipv6_api_url_formatting() {
        let now = 2_000_000_000i64;
        assert_eq!(
            format_script_age(Some(now - 1114 * 86_400 - 120), now),
            "1114d"
        );
        assert_eq!(format_script_age(Some(now - 5 * 3_600 - 45), now), "5h");
        assert_eq!(format_script_age(Some(now - 12 * 60 - 10), now), "12m");
        assert_eq!(format_script_age(None, now), "0m");

        let mut cfg = Config::with_base_dir("/tmp/nzbrush_ipv6_test");
        cfg.port = 8080;
        cfg.host = "::1".into();
        assert_eq!(format_api_url(&cfg), "http://[::1]:8080/api");
        cfg.host = "[::1]".into();
        assert_eq!(format_api_url(&cfg), "http://[::1]:8080/api");
        cfg.host = "::".into();
        assert_eq!(format_api_url(&cfg), "http://127.0.0.1:8080/api");
        cfg.host = "2001:db8::42".into();
        assert_eq!(format_api_url(&cfg), "http://[2001:db8::42]:8080/api");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn post_proc_millisecond_avg_bps_empty_duplicate_tool_cmds_and_notif_params() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let script_dir = tmp.path().join("scripts");
        let work_dir = tmp.path().join("work");
        let complete_dir = tmp.path().join("complete");
        std::fs::create_dir_all(&script_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&complete_dir).unwrap();

        let pp_dump = tmp.path().join("pp_ms.txt");
        let pp_script = script_dir.join("dump_pp_ms.sh");
        std::fs::write(
            &pp_script,
            format!("#!/bin/sh\nenv | sort > \"{}\"\n", pp_dump.display()),
        )
        .unwrap();
        std::fs::set_permissions(&pp_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let notif_dump = tmp.path().join("notif_params.txt");
        let notif_script = script_dir.join("dump_notif_params.sh");
        std::fs::write(
            &notif_script,
            format!("#!/bin/sh\nenv | sort > \"{}\"\n", notif_dump.display()),
        )
        .unwrap();
        std::fs::set_permissions(&notif_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.host = "::1".into();
        cfg.port = 8080;
        cfg.script_dir = Some(script_dir);
        cfg.unrar_bin = Some(PathBuf::from("/usr/local/bin/unrar"));
        cfg.sevenz_bin = Some(PathBuf::from("/usr/local/bin/7zz"));
        cfg.nscript_parameters = "--channel ops --priority high".into();
        cfg.script_env_prefixes = vec!["NZBRUSH_".into(), "ALT_".into()];

        let job = JobRecord {
            nzo_id: "NZBrush_nzo_ms".into(),
            name: "FastJob".into(),
            source: JobSource {
                kind: "upload".into(),
                origin: "upload".into(),
                original_filename: Some("FastJob.nzb".into()),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "dump_pp_ms.sh".into(),
            password: None,
            status: JobStatus::Completed,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: "h".into(),
            failure_url: None,
            work_dir,
            final_dir: Some(complete_dir.clone()),
            queue_order: 1,
            created_at: Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: 500_000,
            bytes_downloaded: 500_000,
            post_date: Some(Timestamp::now().as_second() - 12 * 60 - 5),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: true,
            stage_log: Vec::new(),
        };

        let ctx = PostProcScriptContext {
            rpc_id: 42,
            previous_status: None,
            rpc_parameters: vec![],
            download_time: 0,
            download_duration_ms: 250,
            bytes_tried: 500_000,
            encrypted: false,
            correct_password: None,
            unwanted_ext: false,
        };

        let res = run_post_proc_script(
            &cfg,
            "dump_pp_ms.sh",
            &job,
            &complete_dir,
            0,
            true,
            &[],
            "alt.binaries.test",
            &ctx,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0);

        let pp_env = std::fs::read_to_string(&pp_dump).unwrap();
        for prefix in ["NZBRUSH_", "ALT_"] {
            assert!(
                pp_env.contains(&format!("{prefix}AGE=12m\n")),
                "env:\n{pp_env}"
            );
            assert!(
                pp_env.contains(&format!("{prefix}AVG_BPS=2000000\n")),
                "env:\n{pp_env}"
            );
            assert!(
                pp_env.contains(&format!("{prefix}DUPLICATE=\n")),
                "env:\n{pp_env}"
            );
            assert!(
                pp_env.contains(&format!("{prefix}RAR_COMMAND=/usr/local/bin/unrar\n")),
                "env:\n{pp_env}"
            );
            assert!(
                pp_env.contains(&format!("{prefix}7ZIP_COMMAND=/usr/local/bin/7zz\n")),
                "env:\n{pp_env}"
            );
            assert!(
                pp_env.contains(&format!("{prefix}API_URL=http://[::1]:8080/api\n")),
                "env:\n{pp_env}"
            );
        }

        let nres = run_notification_script(
            &cfg,
            None,
            "dump_notif_params.sh",
            "startup",
            "NZBrush: Startup/Shutdown",
            "Shutting down",
            "*",
            None,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(nres.exit_code, 0);
        let notif_env = std::fs::read_to_string(&notif_dump).unwrap();
        for prefix in ["NZBRUSH_", "ALT_"] {
            assert!(
                notif_env.contains(&format!(
                    "{prefix}NOTIFICATION_PARAMETERS=--channel ops --priority high\n"
                )),
                "env:\n{notif_env}"
            );
            assert!(
                notif_env.contains(&format!(
                    "{prefix}PARAMETERS=--channel ops --priority high\n"
                )),
                "env:\n{notif_env}"
            );
            assert!(
                notif_env.contains(&format!("{prefix}RAR_COMMAND=/usr/local/bin/unrar\n")),
                "env:\n{notif_env}"
            );
            assert!(
                notif_env.contains(&format!("{prefix}7ZIP_COMMAND=/usr/local/bin/7zz\n")),
                "env:\n{notif_env}"
            );
        }
    }
}
