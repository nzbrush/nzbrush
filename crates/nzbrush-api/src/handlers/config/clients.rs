use super::*;
use nzbrush_core::config::{ClientPermissions, ClientRole, Config};

pub(super) fn list(cfg: &Config) -> Vec<Value> {
    cfg.scoped_api_keys
        .iter()
        .filter(|(hash, _)| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|(hash, role)| json!({"id":&hash[..16],"permissions":role.permissions()}))
        .collect()
}

pub(in crate::handlers) fn change(
    engine: &NzbEngine,
    mode: &str,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let create = mode == "create_client";
    let revoke = mode == "revoke_client";
    let permissions = if revoke {
        None
    } else {
        let Some(p) = params
            .get("permissions")
            .and_then(|s| serde_json::from_str::<ClientPermissions>(s).ok())
            .filter(|p| *p != ClientPermissions::default())
        else {
            return bad_request("Invalid client permissions");
        };
        Some(ClientRole::Custom(p))
    };
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let digest = hex::encode(ring::digest::digest(
        &ring::digest::SHA256,
        token.as_bytes(),
    ));
    let id = if create {
        &digest[..16]
    } else {
        let Some(id) = params
            .get("id")
            .filter(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            return bad_request("Invalid client ID");
        };
        id.as_str()
    };
    let result = engine.try_update_config_with(|cfg| {
        if cfg.config_lock {
            return Err(SaveError(
                StatusCode::FORBIDDEN,
                json!({"status":false,"error":"Configuration is locked"}),
            ));
        }
        let keys = &mut cfg.scoped_api_keys;
        let mut matches = keys.keys().filter(|k| k.starts_with(id));
        let first = matches.next().cloned();
        if matches.next().is_some() || first.is_some() == create {
            return Err(SaveError(
                StatusCode::CONFLICT,
                json!({"status":false,"error":"Client ID conflict"}),
            ));
        }
        let key = first.unwrap_or(digest.clone());
        if let Some(role) = permissions {
            keys.insert(key, role);
        } else {
            keys.remove(&key);
        }
        Ok(list(cfg))
    });
    match result {
        Ok(clients) => {
            let mut body = json!({"status":true,"clients":clients,"id":id});
            if create {
                body["client_key"] = json!(token);
            }
            (StatusCode::OK, body)
        }
        Err(SaveError(status, body)) => (status, body),
    }
}

#[tokio::test]
async fn scoped_client_lifecycle() {
    use crate::handlers::tests::TestApiHarness;
    let api = TestApiHarness::new(false).await;
    let epoch = api.engine.auth_epoch();
    let created = api
        .post_form_json(
            "mode=create_client",
            &[("permissions", r#"{"queue":true}"#)],
        )
        .await;
    assert_ne!(epoch, api.engine.auth_epoch());
    let token = created["client_key"].as_str().unwrap();
    let id = created["id"].as_str().unwrap();
    let path = api.engine.config_path().unwrap();
    let disk = std::fs::read_to_string(&path).unwrap();
    assert!(!disk.contains(token));
    assert_eq!(Config::load_toml(&path).unwrap().scoped_api_keys.len(), 1);
    let get = |q: &str| api.raw_get(q).header("X-Api-Key", token).send();
    assert_eq!(get("mode=queue").await.unwrap().status(), 200);
    assert_eq!(get("mode=history").await.unwrap().status(), 403);
    assert_eq!(get("mode=get_config").await.unwrap().status(), 403);
    let rpc = |cmd: &str| {
        api.client
            .post(format!("http://{}/jsonrpc", api.addr))
            .header("X-Api-Key", token)
            .json(&json!({"method":cmd,"params":[]}))
            .send()
    };
    assert_eq!(rpc("listgroups").await.unwrap().status(), 200);
    for method in [
        "config",
        "sysinfo",
        "systemhealth",
        "loadextensions",
        "logscript",
        "logupdate",
    ] {
        assert_eq!(rpc(method).await.unwrap().status(), 403);
    }
    let changed = api
        .post_form_json(
            "mode=update_client",
            &[
                ("id", id),
                ("permissions", r#"{"history":true,"priority":true}"#),
            ],
        )
        .await;
    assert!(!changed.to_string().contains(token));
    assert_eq!(get("mode=queue").await.unwrap().status(), 403);
    assert_eq!(get("mode=history").await.unwrap().status(), 200);
    assert_eq!(get("mode=queue&name=pause").await.unwrap().status(), 403);
    api.engine.update_config(|cfg| cfg.config_lock = true);
    assert_eq!(
        api.post_form_resp("mode=revoke_client", &[("id", id)])
            .await
            .status(),
        403
    );
    api.engine.update_config(|cfg| cfg.config_lock = false);
    api.post_form_json("mode=revoke_client", &[("id", id)])
        .await;
    assert_eq!(get("mode=history").await.unwrap().status(), 401);
    assert!(Config::load_toml(&path).unwrap().scoped_api_keys.is_empty());
}
