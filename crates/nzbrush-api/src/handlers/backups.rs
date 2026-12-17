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
    let status = match &err {
        NzbError::Config(msg)
            if for_restore && msg.starts_with("Pause or wait for active downloads") =>
        {
            StatusCode::CONFLICT
        }
        NzbError::Config(_) | NzbError::SecurityBoundary(_) => StatusCode::BAD_REQUEST,
        NzbError::Database(_) | NzbError::Integrity(_) if for_restore => StatusCode::BAD_REQUEST,
        NzbError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            StatusCode::NOT_FOUND
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, json!({ "status": false, "error": err.to_string() }))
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
        Err(err) => super::format_api_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            output_fmt,
            json!({ "status": false, "error": format!("Auto-backup download task failed: {err}") }),
        ),
    }
}

/// Restore the live SQLite state database from a retained automatic `.db` snapshot.
pub(super) async fn restore_auto_backup(
    engine: Arc<NzbEngine>,
    cfg: &Config,
    client: &ClientAccess,
    filename: String,
) -> (StatusCode, Value) {
    if !client.is_local
        && matches!(
            cfg.inet_exposure,
            InetExposure::ApiOnly | InetExposure::FullApi | InetExposure::FullWebNoConfig
        )
    {
        return (
            StatusCode::FORBIDDEN,
            json!({ "status": false, "error": "External configuration modification denied" }),
        );
    }
    if cfg.config_lock {
        return (
            StatusCode::FORBIDDEN,
            json!({ "status": false, "error": "Configuration is locked" }),
        );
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
                "auto_backup": status,
            }),
        ),
        Ok(Err(err)) => map_auto_backup_error(err, true),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "status": false, "error": format!("Auto-backup restore task failed: {err}") }),
        ),
    }
}
