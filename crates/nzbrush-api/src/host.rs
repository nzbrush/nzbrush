//! In-process API calls for an embedding host, such as a native client that runs the
//! engine inside its own process.
//!
//! The host is trusted like a loopback caller holding the full API key: there is no key,
//! session or CSRF check, but the per-action rules still apply (`config_lock` refuses
//! configuration writes). Requests take the same `mode` and parameters as `/api` and answer
//! with the JSON payload the HTTP API would send.

use crate::auth::{auth_failure_status, authorize_api_action, resolve_client_access, KeyScope};
use crate::handlers::{route_api_mode, ApiCaller};
use crate::{ApiState, MAX_UPLOAD_FILE_BYTES};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;

/// A file passed with an in-process call (an NZB for `addfile`, a state backup for
/// `preview_backup_restore` or `restore_uploaded_backup`, a TOML file for `restore_config`,
/// a `sabnzbd.ini` for `migrate_*`), in place of a multipart file field.
#[derive(Debug, Clone)]
pub struct HostUpload {
    pub filename: String,
    pub bytes: Vec<u8>,
}

/// Answer to an in-process call: the HTTP status `/api` would use and its JSON payload.
#[derive(Debug, Clone, PartialEq)]
pub struct HostResponse {
    pub status: u16,
    pub body: Value,
}

impl HostResponse {
    fn new(status: StatusCode, body: Value) -> Self {
        Self {
            status: status.as_u16(),
            body,
        }
    }

    fn error(status: StatusCode, msg: &str) -> Self {
        Self::new(status, json!({ "status": false, "error": msg }))
    }
}

/// Run one API request for the embedding host.
///
/// `params` are the `/api` query parameters (`mode`, `name`, `value`, ...); `apikey` and
/// `output` are ignored. Web login and logout are not available in-process.
pub async fn call_api(
    state: &ApiState,
    params: HashMap<String, String>,
    upload: Option<HostUpload>,
) -> HostResponse {
    let mode = params
        .get("mode")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(mode.as_str(), "login" | "logout") {
        return HostResponse::error(
            StatusCode::BAD_REQUEST,
            "Web login and logout are not available in-process",
        );
    }
    if upload
        .as_ref()
        .is_some_and(|u| u.bytes.len() > MAX_UPLOAD_FILE_BYTES)
    {
        return HostResponse::error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "The uploaded file is too large",
        );
    }

    let cfg = state.engine.config_snapshot();
    let headers = HeaderMap::new();
    let client = resolve_client_access(&cfg, None, &headers);
    let scope = KeyScope::ApiKey;
    let name = params.get("name").map(String::as_str);
    if let Err(msg) = authorize_api_action(&cfg, &mode, name, scope, &client) {
        return HostResponse::error(auth_failure_status(scope), msg);
    }

    let caller = ApiCaller {
        scope,
        auth_via: "host",
        session_user: None,
        session_csrf: None,
        client,
        headers,
    };
    let uploaded = upload.map(|u| (u.filename, u.bytes));
    let (status, body) = route_api_mode(state.clone(), cfg, mode, params, uploaded, caller).await;
    HostResponse::new(status, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::tests::sample_nzb;
    use nzbrush_core::config::Config;
    use nzbrush_engine::engine::NzbEngine;
    use tempfile::TempDir;

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn host_state(config_lock: bool) -> (TempDir, ApiState) {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "host-test-key".into();
        cfg.web_username = "user".into();
        cfg.web_password = "secret".into();
        cfg.config_lock = config_lock;
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
        (tmp, ApiState::new(engine))
    }

    /// The host needs no key or session, adds an uploaded NZB and reads it back from the
    /// queue in the `/api` JSON shape.
    #[tokio::test]
    async fn host_calls_skip_credentials_and_answer_api_json() {
        let (_tmp, state) = host_state(false);

        let auth = call_api(&state, params(&[("mode", "auth")]), None).await;
        assert_eq!(auth.status, 200);
        assert_eq!(auth.body["scope"], "api");
        assert_eq!(auth.body["authenticated_via"], "host");

        let upload = HostUpload {
            filename: "host-job.nzb".into(),
            bytes: sample_nzb().into_bytes(),
        };
        let added = call_api(&state, params(&[("mode", "addfile")]), Some(upload)).await;
        assert_eq!(added.status, 200, "{:?}", added.body);
        assert_eq!(added.body["status"], true);
        let nzo_id = added.body["nzo_ids"][0].as_str().unwrap().to_string();

        let queue = call_api(&state, params(&[("mode", "queue")]), None).await;
        assert_eq!(queue.status, 200);
        let slots = queue.body["queue"]["slots"].as_array().unwrap();
        assert!(slots.iter().any(|s| s["nzo_id"] == nzo_id.as_str()));

        let unknown = call_api(&state, params(&[("mode", "no_such_mode")]), None).await;
        assert_eq!(unknown.status, 400);
        assert_eq!(unknown.body["status"], false);
    }

    fn admin_entries(state: &ApiState) -> Vec<String> {
        let dir = state.engine.config_snapshot().admin_dir;
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A host passes backup and configuration files as bytes: the state backup previews and
    /// the configuration restores from them, and no staged copy is left behind.
    #[tokio::test]
    async fn host_uploads_preview_backups_and_restore_config() {
        let (_tmp, state) = host_state(false);
        let before = admin_entries(&state);

        let backup = call_api(
            &state,
            params(&[("mode", "backup"), ("value", "host-state.db")]),
            None,
        )
        .await;
        assert_eq!(backup.status, 200, "{:?}", backup.body);
        let backup_path = backup.body["path"].as_str().unwrap().to_string();
        let db_bytes = std::fs::read(&backup_path).unwrap();
        std::fs::remove_file(&backup_path).unwrap();

        let upload = HostUpload {
            filename: "host-state.db".into(),
            bytes: db_bytes,
        };
        let preview = call_api(
            &state,
            params(&[("mode", "preview_backup_restore")]),
            Some(upload),
        )
        .await;
        assert_eq!(preview.status, 200, "{:?}", preview.body);
        assert_eq!(preview.body["status"], true);
        assert_eq!(preview.body["preview"]["filename"], "host-state.db");

        let garbage = HostUpload {
            filename: "broken.db".into(),
            bytes: b"not a database".to_vec(),
        };
        let refused = call_api(
            &state,
            params(&[("mode", "preview_backup_restore")]),
            Some(garbage),
        )
        .await;
        assert_ne!(refused.status, 200, "{:?}", refused.body);
        assert_eq!(refused.body["status"], false);

        let saved = call_api(
            &state,
            params(&[("mode", "backup_config"), ("value", "host-config.toml")]),
            None,
        )
        .await;
        assert_eq!(saved.status, 200, "{:?}", saved.body);
        let config_path = saved.body["path"].as_str().unwrap().to_string();
        let config_bytes = std::fs::read(&config_path).unwrap();
        std::fs::remove_file(&config_path).unwrap();

        let upload = HostUpload {
            filename: "host-config.toml".into(),
            bytes: config_bytes,
        };
        let restored = call_api(&state, params(&[("mode", "restore_config")]), Some(upload)).await;
        assert_eq!(restored.status, 200, "{:?}", restored.body);
        assert_eq!(restored.body["status"], true);
        assert_eq!(restored.body["path"], "host-config.toml");
        assert_eq!(restored.body["preserved_credentials"], true);
        assert_eq!(state.engine.config_snapshot().api_key, "host-test-key");

        let empty = HostUpload {
            filename: "empty.toml".into(),
            bytes: Vec::new(),
        };
        let refused = call_api(&state, params(&[("mode", "restore_config")]), Some(empty)).await;
        assert_eq!(refused.status, 400, "{:?}", refused.body);

        let leftovers: Vec<String> = admin_entries(&state)
            .into_iter()
            .filter(|name| !before.contains(name) && name.starts_with(".nzbrush-upload"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged uploads left behind: {leftovers:?}"
        );
    }

    /// `config_lock` still refuses configuration writes; web login is HTTP-only.
    #[tokio::test]
    async fn host_calls_keep_config_lock_and_refuse_login() {
        let (_tmp, state) = host_state(true);

        let set = params(&[
            ("mode", "set_config"),
            ("section", "misc"),
            ("keyword", "language"),
            ("value", "en"),
        ]);
        let locked = call_api(&state, set, None).await;
        assert_eq!(locked.status, 403);
        assert_eq!(locked.body["error"], "Configuration is locked");

        let pause = call_api(&state, params(&[("mode", "pause")]), None).await;
        assert_eq!(pause.status, 200);
        assert!(state.engine.is_global_paused());

        let login = call_api(
            &state,
            params(&[
                ("mode", "login"),
                ("username", "user"),
                ("password", "secret"),
            ]),
            None,
        )
        .await;
        assert_eq!(login.status, 400);
        assert_eq!(login.body["status"], false);
    }
}
