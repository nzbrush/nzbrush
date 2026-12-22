use crate::auth::ClientAccess;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use nzbrush_core::config::{Config, InetExposure};
use nzbrush_core::error::NzbError;
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::sync::Arc;

fn sanitize_disposition_filename(filename: &str) -> String {
    let clean: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    if clean.is_empty() {
        "backup.bin".to_string()
    } else {
        clean
    }
}

fn map_auto_backup_error(err: NzbError, for_restore: bool) -> (StatusCode, Value) {
    tracing::warn!(
        component = "api",
        for_restore,
        error = %err,
        "Auto-backup API request failed"
    );
    let (status, code, message) = match &err {
        NzbError::Config(msg)
            if for_restore && msg.starts_with("Pause or wait for active downloads") =>
        {
            (
                StatusCode::CONFLICT,
                "restore_conflict",
                "Pause or wait for active downloads and post-processing to finish before restoring a backup",
            )
        }
        NzbError::Config(msg) if msg.contains("At least one automatic backup target") => (
            StatusCode::BAD_REQUEST,
            "no_backup_targets",
            "At least one automatic backup target (config TOML or state DB) must be enabled",
        ),
        NzbError::Config(msg) if for_restore && msg.contains("download-only") => (
            StatusCode::BAD_REQUEST,
            "unsupported_restore_target",
            "Redacted config TOML snapshots are download-only and cannot be restored directly",
        ),
        NzbError::SecurityBoundary(msg) if msg.contains("directory") => (
            StatusCode::BAD_REQUEST,
            "backup_security_error",
            "Automatic backup directory failed security validation",
        ),
        NzbError::Config(_) | NzbError::SecurityBoundary(_) => (
            StatusCode::BAD_REQUEST,
            "invalid_backup_name",
            "Invalid or unsupported automatic backup filename",
        ),
        NzbError::Database(_) | NzbError::Integrity(_) => (
            StatusCode::BAD_REQUEST,
            "invalid_backup_snapshot",
            "Backup file is not a valid NZBrush state database snapshot",
        ),
        NzbError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => (
            StatusCode::NOT_FOUND,
            "backup_not_found",
            "Requested automatic backup file was not found",
        ),
        NzbError::Storage(msg) if for_restore && msg.contains("maximum restore size") => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup_too_large",
            "Uploaded backup exceeds maximum restore size",
        ),
        NzbError::Storage(msg) if msg.contains("maximum download size") => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "backup_too_large",
            "Automatic backup exceeds maximum download size",
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup_io_error",
            "Automatic backup operation failed due to a storage error",
        ),
    };
    (
        status,
        json!({ "status": false, "code": code, "error": message }),
    )
}

fn should_hide_backup_dir(cfg: &Config, client: &ClientAccess) -> bool {
    !client.is_local
        && matches!(
            cfg.inet_exposure,
            InetExposure::ApiOnly
                | InetExposure::FullApi
                | InetExposure::FullWebNoConfig
                | InetExposure::FullWeb
        )
}

fn sanitize_backup_dir_field<T: serde::Serialize>(
    payload: T,
    cfg: &Config,
    client: &ClientAccess,
) -> Value {
    let mut val = serde_json::to_value(payload).unwrap_or_else(|_| json!({}));
    if should_hide_backup_dir(cfg, client) {
        if let Some(obj) = val.as_object_mut() {
            obj.remove("backup_dir");
        }
    }
    val
}

/// Return current automatic backup configuration, schedule metadata, and retained backup files.
pub(super) async fn auto_backup_status(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
) -> (StatusCode, Value) {
    match tokio::task::spawn_blocking(move || engine.auto_backup_status()).await {
        Ok(status) => (
            StatusCode::OK,
            json!({
                "status": true,
                "auto_backup": sanitize_backup_dir_field(status, cfg, client),
            }),
        ),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Auto-backup status task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Auto-backup status check failed"
                }),
            )
        }
    }
}

/// Trigger an automatic backup immediately and return the sanitized run report and updated status.
pub(super) async fn run_auto_backup(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
) -> (StatusCode, Value) {
    match tokio::task::spawn_blocking(move || {
        let report = engine.run_auto_backup_now()?;
        let status = engine.auto_backup_status();
        Ok::<_, NzbError>((report, status))
    })
    .await
    {
        Ok(Ok((report, status))) => (
            StatusCode::OK,
            json!({
                "status": true,
                "report": sanitize_backup_dir_field(report, cfg, client),
                "auto_backup": sanitize_backup_dir_field(status, cfg, client),
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, false),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Auto-backup run task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Auto-backup execution failed"
                }),
            )
        }
    }
}

/// Download a retained automatic backup file (`.db` or `.toml`) as a binary attachment.
pub(super) async fn download_auto_backup(
    engine: Arc<NzbEngine>,
    filename: String,
    output_fmt: &str,
) -> Response {
    match tokio::task::spawn_blocking(move || engine.read_auto_backup_file(&filename)).await {
        Ok(Ok((safe_filename, content_type, bytes))) => {
            let disposition = format!(
                "attachment; filename=\"{}\"",
                sanitize_disposition_filename(&safe_filename)
            );
            let mut resp = bytes.into_response();
            let headers = resp.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            if let Ok(val) = HeaderValue::from_str(&disposition) {
                headers.insert(header::CONTENT_DISPOSITION, val);
            }
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            headers.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            resp
        }
        Ok(Err(err)) => {
            let (status, payload) = map_auto_backup_error(err, false);
            super::format_api_response(status, output_fmt, payload)
        }
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Auto-backup download task failed"
            );
            super::format_api_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                output_fmt,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Auto-backup download failed"
                }),
            )
        }
    }
}

fn check_backup_external_access(
    cfg: &Config,
    client: &ClientAccess,
) -> Result<(), (StatusCode, Value)> {
    if !client.is_local
        && matches!(
            cfg.inet_exposure,
            InetExposure::ApiOnly | InetExposure::FullApi | InetExposure::FullWebNoConfig
        )
    {
        return Err((
            StatusCode::FORBIDDEN,
            json!({
                "status": false,
                "code": "forbidden",
                "error": "External configuration modification denied"
            }),
        ));
    }
    Ok(())
}

fn check_backup_write_access(
    cfg: &Config,
    client: &ClientAccess,
) -> Result<(), (StatusCode, Value)> {
    check_backup_external_access(cfg, client)?;
    if cfg.config_lock {
        return Err((
            StatusCode::FORBIDDEN,
            json!({
                "status": false,
                "code": "config_locked",
                "error": "Configuration is locked"
            }),
        ));
    }
    Ok(())
}

/// Read-only preview of restoring a retained automatic `.db` snapshot.
pub(super) async fn preview_auto_backup(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    filename: String,
) -> (StatusCode, Value) {
    if let Err(resp) = check_backup_external_access(cfg, client) {
        return resp;
    }

    match tokio::task::spawn_blocking(move || engine.preview_auto_backup_db(&filename)).await {
        Ok(Ok(preview)) => (
            StatusCode::OK,
            json!({
                "status": true,
                "preview": preview,
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, true),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Auto-backup restore preview task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Auto-backup restore preview failed"
                }),
            )
        }
    }
}

/// Read-only preview of restoring an already-staged uploaded `.db`/`.sqlite`/`.sqlite3` snapshot.
pub(super) async fn preview_uploaded_backup_file(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    uploaded: Option<(String, super::upload::AsyncStagedUploadFile)>,
) -> (StatusCode, Value) {
    if let Err(resp) = check_backup_write_access(cfg, client) {
        return resp;
    }
    let Some((filename, staged)) = uploaded else {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "code": "missing_backup_file",
                "error": "No SQLite backup file was uploaded"
            }),
        );
    };

    match tokio::task::spawn_blocking(move || {
        engine.preview_uploaded_backup_file(&filename, staged.path())
    })
    .await
    {
        Ok(Ok(preview)) => (
            StatusCode::OK,
            json!({
                "status": true,
                "preview": preview,
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, true),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Uploaded backup restore preview task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Uploaded backup restore preview failed"
                }),
            )
        }
    }
}

/// Read-only preview of restoring uploaded `.db`/`.sqlite`/`.sqlite3` snapshot bytes, as an
/// in-process host passes them.
pub(super) async fn preview_uploaded_backup(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    if let Err(resp) = check_backup_write_access(cfg, client) {
        return resp;
    }
    let Some((filename, bytes)) = uploaded else {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "code": "missing_backup_file",
                "error": "No SQLite backup file was uploaded"
            }),
        );
    };

    match tokio::task::spawn_blocking(move || engine.preview_uploaded_backup_db(&filename, &bytes))
        .await
    {
        Ok(Ok(preview)) => (
            StatusCode::OK,
            json!({
                "status": true,
                "preview": preview,
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, true),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Uploaded backup restore preview task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Uploaded backup restore preview failed"
                }),
            )
        }
    }
}

/// Restore the live SQLite state database from a retained automatic `.db` snapshot.
pub(super) async fn restore_auto_backup(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    filename: String,
) -> (StatusCode, Value) {
    if let Err(resp) = check_backup_write_access(cfg, client) {
        return resp;
    }

    match tokio::task::spawn_blocking(move || {
        let restored = engine.restore_auto_backup_db(&filename)?;
        let status = engine.auto_backup_status();
        Ok::<_, NzbError>((restored, status))
    })
    .await
    {
        Ok(Ok((restored, status))) => (
            StatusCode::OK,
            json!({
                "status": true,
                "restored": restored,
                "auto_backup": sanitize_backup_dir_field(status, cfg, client),
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, true),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Auto-backup restore task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Auto-backup restore failed"
                }),
            )
        }
    }
}

/// Restore the live SQLite state database from an already-staged uploaded `.db`/`.sqlite`/`.sqlite3`
/// file without allocating the payload in RAM or copying it again.
pub(super) async fn restore_uploaded_backup_file(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    uploaded: Option<(String, super::upload::AsyncStagedUploadFile)>,
) -> (StatusCode, Value) {
    if let Err(resp) = check_backup_write_access(cfg, client) {
        return resp;
    }
    let Some((filename, staged)) = uploaded else {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "code": "missing_backup_file",
                "error": "No SQLite backup file was uploaded"
            }),
        );
    };

    match tokio::task::spawn_blocking(move || {
        let restored = engine.restore_uploaded_backup_file(&filename, staged.path())?;
        let status = engine.auto_backup_status();
        Ok::<_, NzbError>((restored, status))
    })
    .await
    {
        Ok(Ok((restored, status))) => (
            StatusCode::OK,
            json!({
                "status": true,
                "restored": restored,
                "auto_backup": sanitize_backup_dir_field(status, cfg, client),
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, true),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Uploaded backup restore task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Uploaded backup restore failed"
                }),
            )
        }
    }
}

/// Restore the live SQLite state database from an uploaded `.db`/`.sqlite`/`.sqlite3` snapshot.
pub(super) async fn restore_uploaded_backup(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    uploaded: Option<(String, Vec<u8>)>,
) -> (StatusCode, Value) {
    if let Err(resp) = check_backup_write_access(cfg, client) {
        return resp;
    }
    let Some((filename, bytes)) = uploaded else {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "code": "missing_backup_file",
                "error": "No SQLite backup file was uploaded"
            }),
        );
    };

    match tokio::task::spawn_blocking(move || {
        let restored = engine.restore_uploaded_backup_db(&filename, &bytes)?;
        let status = engine.auto_backup_status();
        Ok::<_, NzbError>((restored, status))
    })
    .await
    {
        Ok(Ok((restored, status))) => (
            StatusCode::OK,
            json!({
                "status": true,
                "restored": restored,
                "auto_backup": sanitize_backup_dir_field(status, cfg, client),
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, true),
        Err(err) => {
            tracing::error!(
                component = "api",
                error = %err,
                "Uploaded backup restore task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "backup_io_error",
                    "error": "Uploaded backup restore failed"
                }),
            )
        }
    }
}

/// Run manual SQLite storage maintenance (`checkpoint` or `vacuum`).
pub(super) async fn sqlite_maintenance(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    action: String,
) -> (StatusCode, Value) {
    if let Err(resp) = check_backup_write_access(cfg, client) {
        return resp;
    }

    let action_norm = action.trim().to_ascii_lowercase();
    let vacuum = match action_norm.as_str() {
        "checkpoint" => false,
        "vacuum" => true,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                json!({
                    "status": false,
                    "code": "invalid_maintenance_action",
                    "error": "Unsupported SQLite maintenance action; expected 'checkpoint' or 'vacuum'"
                }),
            );
        }
    };

    match tokio::task::spawn_blocking(move || engine.run_sqlite_maintenance(vacuum)).await {
        Ok(Ok(report)) => {
            let before = super::status::sqlite_storage_to_json(&report.before);
            let after = super::status::sqlite_storage_to_json(&report.after);
            let report_json = json!({
                "action": report.action,
                "before": before,
                "after": after.clone(),
                "duration_ms": report.duration_ms,
                "wal_busy_frames": report.wal_busy_frames,
                "wal_log_frames": report.wal_log_frames,
                "wal_checkpointed_frames": report.wal_checkpointed_frames,
                "checkpoint_busy": report.checkpoint_busy,
            });
            (
                StatusCode::OK,
                json!({
                    "status": true,
                    "report": report_json,
                    "sqlite_storage": after,
                }),
            )
        }
        Ok(Err(err)) => {
            tracing::warn!(
                component = "api",
                action = %action_norm,
                error = %err,
                "SQLite maintenance request failed"
            );
            match &err {
                NzbError::Config(msg) if msg.starts_with("Pause or wait for active downloads") => (
                    StatusCode::CONFLICT,
                    json!({
                        "status": false,
                        "code": "maintenance_conflict",
                        "error": "Pause or wait for active downloads and post-processing to finish before compacting the database"
                    }),
                ),
                _ => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({
                        "status": false,
                        "code": "sqlite_maintenance_error",
                        "error": "SQLite storage maintenance failed due to a storage error"
                    }),
                ),
            }
        }
        Err(err) => {
            tracing::error!(
                component = "api",
                action = %action_norm,
                error = %err,
                "SQLite maintenance task failed"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({
                    "status": false,
                    "code": "sqlite_maintenance_error",
                    "error": "SQLite storage maintenance failed"
                }),
            )
        }
    }
}
