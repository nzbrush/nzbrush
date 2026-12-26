use super::super::parse_speed_limit_spec;
use super::read::{category_to_config_json, server_to_config_json};
use crate::web_api::{self, parse_bool_opt, parse_bool_param};
use axum::http::StatusCode;
use nzbrush_core::config::{
    CategoryConfig, PipelineMode, PostProcessLevel, Priority, ServerConfig, TlsVerifyLevel,
    SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::collections::HashMap;

fn parse_pipeline_mode(raw: &str) -> Result<Option<PipelineMode>, ()> {
    Ok(match raw.trim().to_ascii_lowercase().as_str() {
        "" | "inherit" => None,
        "auto" => Some(PipelineMode::Auto),
        "fixed" => Some(PipelineMode::Fixed),
        "sequential" => Some(PipelineMode::Sequential),
        "pipelined" => Some(PipelineMode::Pipelined),
        _ => match parse_bool_opt(Some(raw)) {
            Some(true) => Some(PipelineMode::Auto),
            Some(false) => Some(PipelineMode::Fixed),
            None => return Err(()),
        },
    })
}

fn invalid_tuning(params: &HashMap<String, String>) -> Option<(StatusCode, Value)> {
    if params.contains_key("use_proxy") && parse_bool_opt(params.get("use_proxy")).is_none() {
        return Some(super::bad_request("Invalid use_proxy"));
    }
    if params
        .get("server_group")
        .is_some_and(|v| !v.trim().is_empty() && v.trim().parse::<u16>().is_err())
    {
        return Some(super::bad_request("Invalid server_group"));
    }
    for key in [
        "pipeline_mode",
        "adaptive_pipeline",
        "adaptive_connections",
        "max_pipeline_depth",
    ] {
        let Some(raw) = params.get(key) else { continue };
        if raw.trim().is_empty() {
            continue;
        }
        let ok = if matches!(key, "pipeline_mode" | "adaptive_pipeline") {
            parse_pipeline_mode(raw).is_ok()
        } else if key == "max_pipeline_depth" {
            raw.trim().parse::<usize>().is_ok_and(|n| n <= 64)
        } else {
            raw.trim().eq_ignore_ascii_case("inherit") || parse_bool_opt(Some(raw)).is_some()
        };
        if !ok {
            return Some(super::bad_request(format!("Invalid {key}")));
        }
    }
    None
}

fn upsert_server_from_params(
    engine: &NzbEngine,
    server_name: &str,
    params: &HashMap<String, String>,
    native_mode: bool,
) -> Result<Value, &'static str> {
    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap.servers.iter().find(|s| s.name == server_name);
    let existed = existing.is_some();
    let mut srv = existing.cloned().unwrap_or_else(|| {
        let mut def = ServerConfig {
            name: server_name.to_string(),
            display_name: server_name.to_string(),
            ..Default::default()
        };
        if native_mode {
            def.timeout_secs = 30;
        }
        def
    });

    if let Some(dn) = params
        .get("displayname")
        .or_else(|| params.get("display_name"))
    {
        srv.display_name = dn.trim().to_string();
    }
    if let Some(h) = params.get("host").filter(|s| !s.trim().is_empty()) {
        srv.host = h.trim().to_string();
    }
    if let Some(p) = params
        .get("port")
        .and_then(|s| s.trim().parse::<u16>().ok())
    {
        srv.port = p;
    }
    if parse_bool_param(params.get("clear_username"), false) {
        srv.username.clear();
    } else if let Some(u) = params.get("username") {
        if !u.is_empty() || !existed {
            srv.username = u.clone();
        }
    }
    if parse_bool_param(params.get("clear_password"), false) {
        srv.password.clear();
    } else if let Some(pw) = params.get("password") {
        if pw != SECRET_MASK && (!pw.is_empty() || !existed) {
            srv.password = pw.clone();
        }
    }
    if let Some(ip_v) = params.get("ip_version") {
        srv.ip_version = web_api::parse_ip_version(ip_v);
    }
    if let Some(c) = params
        .get("connections")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.connections = c.max(1);
    }
    if let Some(t) = params
        .get("timeout")
        .or_else(|| params.get("timeout_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        srv.timeout_secs = t.max(1);
    }
    if let Some(ssl) = parse_bool_opt(params.get("ssl")) {
        srv.ssl = ssl;
    }
    if let Some(v) = params
        .get("ssl_verify")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.ssl_verify = match v {
            0 => TlsVerifyLevel::Disabled,
            1 => TlsVerifyLevel::Minimal,
            3 => TlsVerifyLevel::Strict,
            _ => TlsVerifyLevel::Medium,
        };
    }
    if let Some(sc) = params.get("ssl_ciphers") {
        srv.ssl_ciphers = sc.trim().to_string();
    }
    let enable_val = if native_mode {
        params.get("enabled").or_else(|| params.get("enable"))
    } else {
        params.get("enable").or_else(|| params.get("enabled"))
    };
    if let Some(en) = parse_bool_opt(enable_val) {
        srv.enabled = en;
    }
    if let Some(req) = parse_bool_opt(params.get("required")) {
        srv.required = req;
    }
    if let Some(opt) = parse_bool_opt(params.get("optional")) {
        srv.optional = opt;
    }
    if let Some(sg) = parse_bool_opt(params.get("send_group")) {
        srv.send_group = sg;
    }
    if let Some(use_proxy) = parse_bool_opt(params.get("use_proxy")) {
        srv.use_proxy = use_proxy;
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.priority = prio;
    }
    let ret_val = if native_mode {
        params
            .get("retention_days")
            .or_else(|| params.get("retention"))
    } else {
        params
            .get("retention")
            .or_else(|| params.get("retention_days"))
    };
    if let Some(ret) = ret_val.and_then(|s| s.trim().parse::<u32>().ok()) {
        srv.retention_days = ret;
    }
    if let Some(raw) = params.get("server_group") {
        srv.server_group = raw.trim().parse().unwrap_or_default();
    }
    if let Some(pipe_raw) = params
        .get("pipelining_requests")
        .or_else(|| params.get("pipelining"))
        .or_else(|| params.get("articles_per_request"))
    {
        let trimmed = pipe_raw.trim();
        if native_mode && trimmed.is_empty() {
            srv.articles_per_request = None;
        } else if let Ok(pipe) = trimmed.parse::<usize>() {
            srv.articles_per_request = Some(pipe.max(1));
        }
    }
    if let Some(raw) = params
        .get("pipeline_mode")
        .or_else(|| params.get("adaptive_pipeline"))
    {
        srv.pipeline_mode = parse_pipeline_mode(raw).ok().flatten();
        srv.adaptive_pipeline_override = srv
            .pipeline_mode
            .map(|m| matches!(m, PipelineMode::Auto | PipelineMode::Pipelined));
        srv.adaptive_pipeline = srv.adaptive_pipeline_override.unwrap_or(true);
    }
    if let Some(raw) = params.get("adaptive_connections") {
        srv.adaptive_connections = parse_bool_opt(Some(raw));
    }
    if let Some(raw) = params.get("max_pipeline_depth") {
        srv.max_pipeline_depth = raw.trim().parse().unwrap_or(0);
    }
    if let Some(exp) = params.get("expire_date") {
        let trimmed = exp.trim();
        srv.expire_date = (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    if let Some(notes) = params.get("notes") {
        srv.notes = notes.clone();
    }
    let quota_val = if native_mode {
        params.get("quota_bytes").or_else(|| params.get("quota"))
    } else {
        params.get("quota").or_else(|| params.get("quota_bytes"))
    };
    if let Some(q) = quota_val {
        let trimmed = q.trim();
        if trimmed.is_empty() {
            srv.quota_bytes = 0;
        } else if let Some((bytes, _)) = parse_speed_limit_spec(trimmed, 0, false) {
            srv.quota_bytes = bytes;
        }
    }

    web_api::apply_server_proxy(&mut srv, &cfg_snap, params)?;
    // Recheck on the same serialized configuration writer as named proxy deletion.
    use nzbrush_core::error::NzbError;
    let response = engine
        .try_update_config_with(|cfg| {
            if cfg.config_lock {
                return Err(NzbError::Config("Configuration is locked".into()));
            }
            cfg.proxy
                .nntp_override(&srv)
                .map_err(|msg| NzbError::Config(msg.into()))?;
            if let Some(current) = cfg.servers.iter_mut().find(|s| s.name == srv.name) {
                *current = srv.clone();
            } else {
                cfg.servers.push(srv.clone());
            }
            Ok::<_, NzbError>(server_to_config_json(&srv, cfg))
        })
        .map_err(|_| {
            "Could not save server. Check the selected proxy and configuration permissions."
        })?;
    engine.sync_configured_server(&srv.name);
    Ok(response)
}

fn upsert_category_from_params(
    engine: &NzbEngine,
    cat_name: &str,
    params: &HashMap<String, String>,
    native_mode: bool,
) -> Value {
    let cfg_snap = engine.config_snapshot();
    let mut cat = cfg_snap
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(cat_name))
        .cloned()
        .unwrap_or_else(|| CategoryConfig {
            name: cat_name.to_string(),
            order: 10,
            ..Default::default()
        });

    if let Some(order) = params
        .get("order")
        .and_then(|s| s.trim().parse::<i32>().ok())
    {
        cat.order = order;
    }
    if let Some(pp_raw) = params.get("pp") {
        let t = pp_raw.trim().to_ascii_lowercase();
        if native_mode && (t.is_empty() || t == "default" || t == "inherit" || t == "-1") {
            cat.pp = None;
        } else if let Some(pp) = t.parse::<i32>().ok().and_then(PostProcessLevel::from_i32) {
            cat.pp = Some(pp);
        }
    }
    if let Some(sc_raw) = params.get("script") {
        let t = sc_raw.trim();
        if native_mode {
            // Preserve explicit "None" override separately from inherit (None in Option)
            cat.script = if t.is_empty()
                || t.eq_ignore_ascii_case("default")
                || t.eq_ignore_ascii_case("inherit")
            {
                None
            } else {
                Some(t.to_string())
            };
        } else {
            cat.script = if t.is_empty() || t.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(t.to_string())
            };
        }
    }
    if let Some(dir) = params.get("dir") {
        cat.dir = dir.clone();
    }
    if let Some(prio_raw) = params.get("priority") {
        let t = prio_raw.trim().to_ascii_lowercase();
        if native_mode && (t.is_empty() || t == "default" || t == "inherit" || t == "-100") {
            cat.priority = None;
        } else if let Some(p) = t.parse::<i32>().ok().and_then(Priority::from_i32) {
            cat.priority = Some(p);
        }
    }
    if let Some(aliases) = params.get("aliases") {
        cat.aliases = aliases
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    let groups_val = params
        .get("groups")
        .or_else(|| (!native_mode).then(|| params.get("newzbin")).flatten());
    if let Some(g) = groups_val {
        cat.groups = g
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    engine.upsert_category(cat.clone());
    category_to_config_json(&cat)
}

pub(super) fn handle_set_config_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(server_name) = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'keyword'" }),
        );
    };
    if let Some(err) = invalid_tuning(params) {
        return err;
    }
    let srv_json = match upsert_server_from_params(engine, server_name, params, false) {
        Ok(server) => server,
        Err(msg) => return super::bad_request(msg),
    };
    (
        StatusCode::OK,
        json!({ "status": true, "config": { "servers": [srv_json] } }),
    )
}

pub(super) fn handle_set_config_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(cat_name) = params
        .get("keyword")
        .or_else(|| params.get("name"))
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'keyword'" }),
        );
    };
    let cat_json = upsert_category_from_params(engine, cat_name, params, false);
    (
        StatusCode::OK,
        json!({ "status": true, "config": { "categories": [cat_json] } }),
    )
}

pub(in super::super) fn handle_set_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(name) = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'name'" }),
        );
    };
    if let Some(err) = invalid_tuning(params) {
        return err;
    }
    let srv_json = match upsert_server_from_params(engine, name, params, true) {
        Ok(server) => server,
        Err(msg) => return super::bad_request(msg),
    };
    (
        StatusCode::OK,
        json!({ "status": true, "server": srv_json }),
    )
}

pub(in super::super) fn handle_del_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    (
        StatusCode::OK,
        json!({ "status": engine.remove_server(name) }),
    )
}

pub(in super::super) fn handle_set_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(name) = params
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'name'" }),
        );
    };
    let cat_json = upsert_category_from_params(engine, name, params, true);
    (
        StatusCode::OK,
        json!({ "status": true, "category": cat_json }),
    )
}

pub(in super::super) fn handle_del_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let name = params
        .get("name")
        .or_else(|| params.get("value"))
        .map(|s| s.as_str())
        .unwrap_or("");
    (
        StatusCode::OK,
        json!({ "status": engine.remove_category(name) }),
    )
}
