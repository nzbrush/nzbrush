use super::*;
use nzbrush_core::{config::Challenge, error::NzbError};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(crate) async fn handle(
    state: ApiState,
    mode: &str,
    p: HashMap<String, String>,
) -> (StatusCode, Value) {
    let engine = &state.engine;
    let rt = &state.aux.https;
    let bad = |msg: &str| (StatusCode::BAD_REQUEST, json!({"status":false,"error":msg}));
    let cfg = engine.config_snapshot();
    let mut c = cfg.https;
    if mode == "https_status" {
        let token_set = !c.token_id.is_empty();
        c.token_id.clear();
        let active = rt.active.lock();
        return (
            StatusCode::OK,
            json!({"status":true,"settings":c,"dns_profiles":dns::profiles(),"token_set":token_set,
            "active_mode":rt.listener.mode,"pending":engine.pending_restart_fields().contains(&"https"),
            "certificate":active.as_ref().map(|a|json!({"issuer":a.issuer,"expires":a.expires,"renew_at":a.renew_at})),
            "last_error":*rt.error.lock(),"retry_at":*rt.retry_at.lock()}),
        );
    }
    if mode == "reload_https" {
        if rt.listener.mode != HttpsMode::Manual {
            return bad("Manual HTTPS not active");
        }
        match read_manual(&rt.listener).await {
            Ok(cert) => {
                *rt.active.lock() = Some(cert);
                *rt.error.lock() = None;
                *rt.retry_at.lock() = None;
            }
            Err(_) => return bad("Invalid certificate, key, domain or validity period"),
        }
        return (StatusCode::OK, json!({"status":true}));
    }
    let Some(mut next) = p
        .get("settings")
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(|v| v.get("mode").is_some())
        .and_then(|v| serde_json::from_value::<HttpsConfig>(v).ok())
    else {
        return bad("Invalid HTTPS settings");
    };
    next.domain = next.domain.trim().to_ascii_lowercase();
    next.chain_path = next.chain_path.trim().to_owned();
    next.zone_id = next
        .zone_id
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let token = p.get("token").map(|s| s.trim()).unwrap_or_default();
    let clear = p.get("clear_token").is_some_and(|v| v == "1");
    if !token.is_empty()
        && (next.challenge != Challenge::Dns
            || next.mode != HttpsMode::Automatic
            || !dns::valid_credentials(&next, token))
    {
        return bad("Invalid DNS credentials");
    }
    if clear && !token.is_empty() {
        return bad("Choose either replace or clear");
    }
    next.token_id = if !token.is_empty() {
        uuid::Uuid::new_v4().simple().to_string()
    } else if clear || c.dns_provider != next.dns_provider || c.zone_id != next.zone_id {
        String::new()
    } else {
        c.token_id.clone()
    };
    if let Err(msg) = next.validate(engine.effective_port()) {
        return bad(msg);
    }
    if next.mode == HttpsMode::Manual && read_manual(&next).await.is_err() {
        return bad("Invalid certificate, key, domain or validity period");
    }
    if next.mode != HttpsMode::Off
        && (rt.listener.mode == HttpsMode::Off || next.port != rt.listener.port)
        && {
            let host = engine.effective_host();
            if cfg.ipv6_hosting && host.eq_ignore_ascii_case("localhost") {
                crate::bind_loopbacks(next.port).await.is_err()
            } else {
                TcpListener::bind((host.as_str(), next.port)).await.is_err()
            }
        }
    {
        return bad("HTTPS port unavailable");
    }
    if mode == "preflight_https" {
        if next.mode == HttpsMode::Off {
            return bad("HTTPS disabled");
        }
        if next.mode == HttpsMode::Manual {
            return (StatusCode::OK, json!({"status":true,"checked":"manual"}));
        }
        if next.challenge != Challenge::Dns {
            let lookup = tokio::net::lookup_host((next.domain.as_str(), 80));
            if !timeout(Duration::from_secs(8), lookup)
                .await
                .is_ok_and(|result| result.is_ok_and(|mut addrs| addrs.next().is_some()))
            {
                return bad("HTTP-01 DNS lookup failed");
            }
            return (StatusCode::OK, json!({"status":true,"checked":"http"}));
        }
        let credential = if token.is_empty() {
            let current = next.clone();
            let saved = tokio::task::spawn_blocking(move || -> Result<String> {
                let raw = store(&state)?
                    .get_secret(&format!("sec:token-{}", current.token_id))?
                    .context("Missing credentials")?;
                if current.dns_provider == "cloudflare" {
                    return Ok(raw);
                }
                let (provider, zone, value): (String, String, String) = serde_json::from_str(&raw)?;
                ensure!(
                    provider == current.dns_provider && zone == current.zone_id,
                    "Credential binding mismatch"
                );
                Ok(value)
            })
            .await;
            let Ok(Ok(value)) = saved else {
                return bad("Invalid DNS credentials");
            };
            value
        } else {
            token.to_owned()
        };
        return match timeout(Duration::from_secs(25), dns::probe(&next, &credential)).await {
            Ok(Ok((owner, checked))) => (
                StatusCode::OK,
                json!({"status":true,"owner":owner,"checked":if checked{"dns"}else{"format"}}),
            ),
            _ => bad("Check DNS delegation, zone and read permissions"),
        };
    }
    let token = token.to_owned();
    let engine = engine.clone();
    let replaced = next.token_id != c.token_id && !c.token_id.is_empty();
    let saved = tokio::task::spawn_blocking(move || -> Result<()> {
        let storage = if replaced
            || !token.is_empty()
            || next.challenge == Challenge::Dns && next.mode == HttpsMode::Automatic
        {
            Some(store(&state)?)
        } else {
            None
        };
        let key = format!("sec:token-{}", next.token_id);
        if let Some(s) = &storage {
            if !token.is_empty() {
                let stored = if next.dns_provider == "cloudflare" {
                    token.clone()
                } else {
                    json!([next.dns_provider, next.zone_id, token]).to_string()
                };
                s.put_secret_at(&key, &stored)?
            } else if next.challenge == Challenge::Dns && next.mode == HttpsMode::Automatic {
                ensure!(s.get_secret(&key)?.is_some(), "Missing token")
            }
        }
        let result = engine.try_update_config_with(|cfg| {
            if cfg.https != c
                || cfg.config_lock
                || (next.mode != HttpsMode::Off && next.port == cfg.port)
            {
                return Err(NzbError::Config("HTTPS settings changed".into()));
            }
            cfg.https = next;
            Ok(())
        });
        if result.is_err() && !token.is_empty() {
            if let Some(s) = &storage {
                let _ = s.remove_secret(&key);
            }
        }
        result?;
        if replaced && state.aux.https.listener.token_id != c.token_id {
            if let Some(s) = storage {
                let _ = s.remove_secret(&format!("sec:token-{}", c.token_id));
            }
        }
        Ok(())
    })
    .await;
    if !matches!(saved, Ok(Ok(()))) {
        return bad("Could not persist HTTPS settings. Check credentials and reload.");
    }
    (StatusCode::OK, json!({"status":true}))
}
