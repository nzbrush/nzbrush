use super::super::{parse_bool_param, parse_speed_limit_spec};
use super::read::{category_to_config_json, server_to_config_json};
use crate::web_api;
use axum::http::StatusCode;
use nzbrush_core::config::{
    CategoryConfig, PostProcessLevel, Priority, ServerConfig, TlsVerifyLevel, SECRET_MASK,
};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use std::collections::HashMap;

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

    let cfg_snap = engine.config_snapshot();
    let existing = cfg_snap.servers.iter().find(|s| s.name == server_name);
    let existed = existing.is_some();
    let mut srv = existing.cloned().unwrap_or_else(|| ServerConfig {
        name: server_name.to_string(),
        display_name: server_name.to_string(),
        ..Default::default()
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
    if params.contains_key("ssl") {
        srv.ssl = parse_bool_param(params.get("ssl"), srv.ssl);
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
    if let Some(en) = params.get("enable").or_else(|| params.get("enabled")) {
        srv.enabled = parse_bool_param(Some(en), srv.enabled);
    }
    if params.contains_key("required") {
        srv.required = parse_bool_param(params.get("required"), srv.required);
    }
    if params.contains_key("optional") {
        srv.optional = parse_bool_param(params.get("optional"), srv.optional);
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.priority = prio;
    }
    if let Some(ret) = params
        .get("retention")
        .or_else(|| params.get("retention_days"))
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        srv.retention_days = ret;
    }
    if let Some(pipe) = params
        .get("pipelining_requests")
        .or_else(|| params.get("pipelining"))
        .or_else(|| params.get("articles_per_request"))
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.articles_per_request = Some(pipe.max(1));
    }
    if params.contains_key("send_group") {
        srv.send_group = parse_bool_param(params.get("send_group"), srv.send_group);
    }
    if let Some(exp) = params.get("expire_date") {
        let trimmed = exp.trim();
        srv.expire_date = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(notes) = params.get("notes") {
        srv.notes = notes.clone();
    }
    if let Some(q) = params.get("quota").or_else(|| params.get("quota_bytes")) {
        let trimmed = q.trim();
        if trimmed.is_empty() {
            srv.quota_bytes = 0;
        } else if let Some((bytes, _)) = parse_speed_limit_spec(trimmed, 0, false) {
            srv.quota_bytes = bytes;
        }
    }

    engine.upsert_server(srv.clone());
    let updated_cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "config": {
                "servers": [server_to_config_json(&srv, &updated_cfg)],
            }
        }),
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
    if let Some(pp) = params
        .get("pp")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .and_then(PostProcessLevel::from_i32)
    {
        cat.pp = Some(pp);
    }
    if let Some(script) = params.get("script") {
        let trimmed = script.trim();
        cat.script = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(dir) = params.get("dir") {
        cat.dir = dir.clone();
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .and_then(Priority::from_i32)
    {
        cat.priority = Some(prio);
    }
    if let Some(g) = params.get("groups").or_else(|| params.get("newzbin")) {
        cat.groups = g
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    engine.upsert_category(cat.clone());
    (
        StatusCode::OK,
        json!({
            "status": true,
            "config": {
                "categories": [category_to_config_json(&cat)],
            }
        }),
    )
}

pub(in super::super) fn handle_set_server(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(raw_name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing server 'name'" }),
        );
    };
    let name = raw_name.trim();
    let cfg_snap = engine.config_snapshot();
    let existing_srv = cfg_snap.servers.iter().find(|s| s.name == name);
    let existed = existing_srv.is_some();
    let mut srv = existing_srv.cloned().unwrap_or_else(|| ServerConfig {
        name: name.to_string(),
        display_name: name.to_string(),
        timeout_secs: 30,
        ..Default::default()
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
    if let Some(c) = params
        .get("connections")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        srv.connections = c.max(1);
    }
    if let Some(prio) = params
        .get("priority")
        .and_then(|s| s.trim().parse::<u8>().ok())
    {
        srv.priority = prio;
    }
    if params.contains_key("ssl") {
        srv.ssl = parse_bool_param(params.get("ssl"), srv.ssl);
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
    if let Some(ip_v) = params.get("ip_version") {
        srv.ip_version = web_api::parse_ip_version(ip_v);
    }
    if let Some(en) = params.get("enabled").or_else(|| params.get("enable")) {
        srv.enabled = parse_bool_param(Some(en), srv.enabled);
    }
    if params.contains_key("required") {
        srv.required = parse_bool_param(params.get("required"), srv.required);
    }
    if params.contains_key("optional") {
        srv.optional = parse_bool_param(params.get("optional"), srv.optional);
    }
    if params.contains_key("send_group") {
        srv.send_group = parse_bool_param(params.get("send_group"), srv.send_group);
    }
    if let Some(exp) = params.get("expire_date") {
        let trimmed = exp.trim();
        srv.expire_date = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(ret) = params
        .get("retention_days")
        .or_else(|| params.get("retention"))
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        srv.retention_days = ret;
    }
    if let Some(t) = params
        .get("timeout")
        .or_else(|| params.get("timeout_secs"))
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        srv.timeout_secs = t.max(1);
    }
    if let Some(pipe_raw) = params
        .get("pipelining_requests")
        .or_else(|| params.get("pipelining"))
        .or_else(|| params.get("articles_per_request"))
    {
        let trimmed = pipe_raw.trim();
        if trimmed.is_empty() {
            srv.articles_per_request = None;
        } else if let Ok(v) = trimmed.parse::<usize>() {
            srv.articles_per_request = Some(v.max(1));
        }
    }
    if let Some(q) = params.get("quota_bytes").or_else(|| params.get("quota")) {
        let trimmed = q.trim();
        if trimmed.is_empty() || trimmed == "0" {
            srv.quota_bytes = 0;
        } else if let Ok(raw) = trimmed.parse::<u64>() {
            srv.quota_bytes = raw;
        } else if let Some((b, _)) = parse_speed_limit_spec(trimmed, 0, false) {
            srv.quota_bytes = b;
        }
    }
    if let Some(notes) = params.get("notes") {
        srv.notes = notes.clone();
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

    engine.upsert_server(srv.clone());
    let updated_cfg = engine.config_snapshot();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "server": server_to_config_json(&srv, &updated_cfg),
        }),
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
    let ok = engine.remove_server(name);
    (StatusCode::OK, json!({ "status": ok }))
}

pub(in super::super) fn handle_set_category(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let Some(raw_name) = params.get("name").filter(|s| !s.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Missing category 'name'" }),
        );
    };
    let name = raw_name.trim();
    let cfg_snap = engine.config_snapshot();
    let mut cat = cfg_snap
        .categories
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name))
        .cloned()
        .unwrap_or_else(|| CategoryConfig {
            name: name.to_string(),
            order: 10,
            ..Default::default()
        });
    if let Some(ord) = params
        .get("order")
        .and_then(|s| s.trim().parse::<i32>().ok())
    {
        cat.order = ord;
    }
    if let Some(pp_raw) = params.get("pp") {
        let t = pp_raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "default" || t == "inherit" || t == "-1" {
            cat.pp = None;
        } else if let Some(pp) = t.parse::<i32>().ok().and_then(PostProcessLevel::from_i32) {
            cat.pp = Some(pp);
        }
    }
    if let Some(sc_raw) = params.get("script") {
        let t = sc_raw.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("default") || t.eq_ignore_ascii_case("inherit") {
            cat.script = None;
        } else {
            // Preserve explicit "None" override separately from inherit (None in Option)
            cat.script = Some(t.to_string());
        }
    }
    if let Some(dir) = params.get("dir") {
        cat.dir = dir.clone();
    }
    if let Some(prio_raw) = params.get("priority") {
        let t = prio_raw.trim().to_ascii_lowercase();
        if t.is_empty() || t == "default" || t == "inherit" || t == "-100" {
            cat.priority = None;
        } else if let Some(p) = t.parse::<i32>().ok().and_then(Priority::from_i32) {
            cat.priority = Some(p);
        }
    }
    if let Some(g) = params.get("groups") {
        cat.groups = g
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    engine.upsert_category(cat.clone());
    (
        StatusCode::OK,
        json!({ "status": true, "category": category_to_config_json(&cat) }),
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
    let ok = engine.remove_category(name);
    (StatusCode::OK, json!({ "status": ok }))
}
