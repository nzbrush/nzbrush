use super::*;

fn schema_fields(schema: &Value) -> Vec<Value> {
    schema["sections"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["groups"].as_array().unwrap().clone())
        .flat_map(|g| g["fields"].as_array().unwrap().clone())
        .collect()
}

#[tokio::test]
async fn settings_schema_covers_every_setting_and_saves_what_it_shows() {
    use crate::handlers::config::{declared_keys, SCHEMA_EXCLUDED};
    use std::collections::HashSet;
    // Saving log_dir reapplies the global logging setup.
    let _logging = lock_global_logging_test().await;
    let api = TestApiHarness::new(false).await;
    let schema = api.get_json("mode=settings_schema").await;
    assert_eq!(schema["status"], true);
    let fields = schema_fields(&schema);
    let shown: Vec<&str> = fields.iter().map(|f| f["key"].as_str().unwrap()).collect();
    let unique: HashSet<&str> = shown.iter().copied().collect();
    assert_eq!(unique.len(), shown.len(), "a key appears twice: {shown:?}");

    let excluded: HashSet<&str> = SCHEMA_EXCLUDED.iter().map(|(key, _)| *key).collect();
    let declared: HashSet<&str> = declared_keys().into_iter().collect();
    let special: HashSet<&str> = crate::web_api::special_keys().collect();
    let misc = api.get_json("mode=get_config&section=misc").await;
    let known: HashSet<String> = misc["config"]["misc"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .chain(special.iter().map(|k| k.to_string()))
        .collect();
    for key in &known {
        let key = key.as_str();
        assert!(
            declared.contains(key) || special.contains(key) || excluded.contains(key),
            "{key} is neither in the settings schema nor excluded from it"
        );
    }
    for key in &excluded {
        assert!(
            known.contains(*key),
            "{key} is excluded but no longer exists"
        );
        assert!(!unique.contains(key), "{key} is both shown and excluded");
    }
    for key in special.difference(&excluded) {
        assert!(unique.contains(key), "Special setting {key} is not shown");
    }

    for f in &fields {
        let kind = f["kind"].as_str().unwrap();
        assert!(!f["label"].as_str().unwrap().is_empty(), "{f}");
        assert!(f["effect"].is_string(), "{f}");
        if kind == "bool" {
            assert!(f["value"].is_boolean(), "{f}");
        } else {
            assert!(f["value"].is_string(), "{f}");
        }
        if matches!(kind, "choice" | "script") {
            let value = &f["value"];
            assert!(
                f["options"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| &o["value"] == value),
                "the current value is not an option: {f}"
            );
        }
    }

    // Saving every value exactly as shown must succeed and change nothing.
    let before = api.engine.config_snapshot();
    let pairs: Vec<Value> = fields
        .iter()
        .map(|f| {
            let value = match &f["value"] {
                Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
                other => other.as_str().unwrap().to_string(),
            };
            json!([f["key"], value])
        })
        .collect();
    for chunk in pairs.chunks(100) {
        let batch = serde_json::to_string(chunk).unwrap();
        let reply = api
            .post_form_json(
                "mode=set_config&section=misc&keyword=batch",
                &[("value", batch.as_str())],
            )
            .await;
        assert_eq!(reply["status"], true, "{reply}");
    }
    let after = api.get_json("mode=settings_schema").await;
    assert_eq!(schema_fields(&after), fields);
    assert_eq!(
        serde_json::to_value(api.engine.config_snapshot()).unwrap(),
        serde_json::to_value(&before).unwrap()
    );
}

#[tokio::test]
async fn settings_schema_hides_local_only_settings_from_remote_callers() {
    use crate::handlers::config::handle_settings_schema;
    let api = TestApiHarness::new(false).await;
    let cfg = api.engine.config_snapshot();
    let keys = |local| {
        let (_, body) = handle_settings_schema(&api.engine, &cfg, local);
        schema_fields(&body)
            .iter()
            .map(|f| f["key"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let local = keys(true);
    let remote = keys(false);
    for key in ["backup_dir", "https_ca_pem"] {
        assert!(local.iter().any(|k| k == key), "{key}");
        assert!(!remote.iter().any(|k| k == key), "{key}");
    }
}

async fn save_list_item(api: &TestApiHarness, mode: &str, form: &[(&str, &str)]) -> Value {
    let resp = api.post_form_resp(&format!("mode={mode}"), form).await;
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], true, "{mode} {form:?}: {body}");
    body
}

/// A list field's value as an editor sends it.
fn list_text(value: &Value) -> String {
    match value {
        Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The request an editor sends to save `item` unchanged.
fn list_item_params(list: &Value, item: &Value) -> Vec<(String, String)> {
    let values = &item["values"];
    let fields = list["fields"].as_array().unwrap();
    let mut out = Vec::new();
    if let Some(key) = list["key"].as_str().filter(|k| !k.is_empty()) {
        if !fields.iter().any(|f| f["key"] == key) {
            out.push((key.to_string(), item["key"].as_str().unwrap().to_string()));
        }
    }
    for f in fields {
        let key = f["key"].as_str().unwrap();
        if let Some(when) = f.get("when") {
            let current = list_text(&values[when["key"].as_str().unwrap()]);
            if !when["values"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(current.as_str()))
            {
                continue;
            }
        }
        let param = f["param"].as_str().unwrap_or(key);
        out.push((param.to_string(), list_text(&values[key])));
    }
    if let Some(send) = item["send"].as_object() {
        for (k, v) in send {
            out.push((k.clone(), list_text(v)));
        }
    }
    out
}

#[tokio::test]
async fn settings_schema_lists_show_every_item_and_save_it_unchanged() {
    use std::collections::HashSet;
    let api = TestApiHarness::new(false).await;
    for (mode, form) in [
        (
            "set_server",
            vec![
                ("name", "srv-test"),
                ("displayname", "Backup news"),
                ("host", "news.example.com"),
                ("port", "563"),
                ("ssl", "1"),
                ("ssl_verify", "2"),
                ("username", "reader"),
                ("password", "server-pass-7731"),
                ("connections", "8"),
                ("priority", "1"),
                ("retention_days", "3000"),
                ("quota_bytes", "500G"),
                ("expire_date", "2027-12-31"),
                ("articles_per_request", "4"),
                ("adaptive_pipeline", "0"),
                ("adaptive_connections", "1"),
                ("max_pipeline_depth", "8"),
                ("proxy_name", "direct"),
                ("notes", "first line\nsecond line"),
                ("server_group", "2"),
                ("send_group", "1"),
                ("optional", "1"),
                ("timeout", "30"),
                ("ip_version", "v4_only"),
            ],
        ),
        (
            "set_category",
            vec![
                ("name", "tv"),
                ("dir", "tv"),
                ("order", "3"),
                ("priority", "1"),
                ("pp", "2"),
                ("script", "None"),
                ("aliases", "TV*, Series"),
                ("groups", "tv, alt.binaries.tv"),
            ],
        ),
        (
            "set_indexer",
            vec![
                ("name", "idx"),
                ("url", "https://indexer.example/api"),
                ("api_key", "indexer-key-5521"),
                ("categories", "5000,2000"),
                ("api_limit_count", "100"),
                ("api_limit_window_hours", "24"),
                ("use_proxy", "0"),
            ],
        ),
        (
            "set_proxy",
            vec![
                (
                    "socks5_url",
                    "socks5h://user:proxy-pass-9912@127.0.0.1:1080",
                ),
                ("no_proxy", "localhost,.internal"),
                ("nntp_over_http_connect", "disabled"),
            ],
        ),
        (
            "set_proxy",
            vec![
                ("proxy_name", "tunnel"),
                ("proxy_url", "socks5://u:named-pass-3381@10.0.0.1:1080"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "hook"),
                ("kind", "webhook"),
                ("url", "https://hooks.example/x?token=hook-token-4410"),
                ("events", "complete,failed"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "mail"),
                ("kind", "smtp"),
                ("host", "smtp.example.com"),
                ("port", "587"),
                ("tls_mode", "starttls"),
                ("username", "mailer"),
                ("password", "smtp-pass-6620"),
                ("from", "nzbrush@example.com"),
                ("to", "me@example.com, you@example.com"),
                ("events", "queue_done"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "apprise"),
                ("kind", "apprise"),
                ("urls", "tgram://bot-token-8812/chat\nmailto://example.com"),
                ("enabled", "0"),
            ],
        ),
        (
            "set_notification",
            vec![
                ("name", "desk"),
                ("kind", "desktop"),
                ("events", "complete"),
                ("categories", "tv"),
            ],
        ),
        (
            "set_schedule",
            vec![
                ("action", "speedlimit"),
                ("arg", "5M"),
                ("hour", "1"),
                ("minute", "30"),
                ("days", "1,2"),
            ],
        ),
        (
            "set_schedule",
            vec![
                ("action", "set_priority"),
                ("arg", "tv"),
                ("arg2", "1"),
                ("hour", "7"),
                ("minute", "0"),
            ],
        ),
        (
            "set_schedule",
            vec![
                ("action", "disable_server"),
                ("arg", "srv-test"),
                ("hour", "23"),
                ("minute", "5"),
                ("enabled", "0"),
            ],
        ),
        (
            "set_schedule",
            vec![("action", "pause"), ("hour", "2"), ("minute", "15")],
        ),
        (
            "set_sorting",
            vec![
                ("name", "tvsort"),
                ("sort_type", "tv"),
                ("template", "%sn/Season %s/%sn - S%0sE%0e.%ext"),
                ("categories", "tv"),
                ("min_size_bytes", "50M"),
                ("multipart_label", "CD%1"),
                ("enabled", "1"),
            ],
        ),
        (
            "set_rss",
            vec![
                ("name", "feed"),
                ("uris", "https://feed.example/rss?apikey=feed-key-2290&t=1"),
                ("category", "tv"),
                ("priority", "1"),
                ("pp", "3"),
                ("category_source", "nzb_first"),
                ("dupe_score", "5"),
                (
                    "filters_json",
                    r#"[{"action":"accept","pattern":"1080p","category":"tv","pp":2,"priority":1,"dupe_score":7,"dupe_mode":"all"},{"action":"reject","pattern":"cam","enabled":false}]"#,
                ),
            ],
        ),
    ] {
        save_list_item(&api, mode, &form).await;
    }

    let schema = api.get_json("mode=settings_schema").await;
    let lists = schema["lists"].as_array().unwrap().clone();
    let ids: Vec<&str> = lists.iter().map(|l| l["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "servers",
            "categories",
            "indexers",
            "proxy",
            "named_proxies",
            "notifications",
            "schedules",
            "sorting",
            "rss"
        ]
    );
    let shown = serde_json::to_string(&lists).unwrap();
    for secret in [
        "server-pass-7731",
        "indexer-key-5521",
        "proxy-pass-9912",
        "named-pass-3381",
        "hook-token-4410",
        "smtp-pass-6620",
        "bot-token-8812",
        "feed-key-2290",
    ] {
        assert!(!shown.contains(secret), "{secret} is shown");
    }
    let expected_items = [
        ("servers", 2),
        ("categories", 2),
        ("indexers", 1),
        ("proxy", 1),
        ("named_proxies", 1),
        ("notifications", 4),
        ("schedules", 4),
        ("sorting", 1),
        ("rss", 1),
    ];
    for (list, (id, count)) in lists.iter().zip(expected_items) {
        assert_eq!(list["items"].as_array().unwrap().len(), count, "{id}");
        let fields = list["fields"].as_array().unwrap();
        let keys: Vec<&str> = fields.iter().map(|f| f["key"].as_str().unwrap()).collect();
        let unique: HashSet<&str> = keys.iter().copied().collect();
        assert_eq!(unique.len(), keys.len(), "{id}: a field appears twice");
        assert!(!list["title"].as_str().unwrap().is_empty());
        assert!(list["save"].is_string());
        for item in list["items"].as_array().unwrap() {
            assert!(!item["title"].as_str().unwrap().is_empty(), "{id}: {item}");
            for f in fields {
                let key = f["key"].as_str().unwrap();
                let value = &item["values"][key];
                match f["kind"].as_str().unwrap() {
                    "bool" => assert!(value.is_boolean(), "{id}.{key}: {value}"),
                    "rules" => assert!(value.is_array(), "{id}.{key}: {value}"),
                    _ => assert!(value.is_string(), "{id}.{key}: {value}"),
                }
                let shown = f
                    .get("when")
                    .map(|w| {
                        let current = list_text(&item["values"][w["key"].as_str().unwrap()]);
                        w["values"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|v| v == &json!(current))
                    })
                    .unwrap_or(true);
                if shown && f["kind"] == "choice" && !f["options"].as_array().unwrap().is_empty() {
                    assert!(
                        f["options"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|o| o["value"] == *value),
                        "{id}.{key}: {value} is not an option"
                    );
                }
            }
        }
    }

    // Saving every item exactly as shown must succeed and change nothing.
    let before = serde_json::to_value(api.engine.config_snapshot()).unwrap();
    for list in &lists {
        let mode = list["save"].as_str().unwrap();
        for item in list["items"].as_array().unwrap() {
            let params = list_item_params(list, item);
            let form: Vec<(&str, &str)> = params
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            save_list_item(&api, mode, &form).await;
        }
    }
    // Every indexer save takes a new revision, which the next save must send.
    let unrevised = |mut v: Value| {
        for idx in v["indexers"].as_array_mut().unwrap() {
            idx.as_object_mut().unwrap().remove("revision");
        }
        v
    };
    let after = unrevised(serde_json::to_value(api.engine.config_snapshot()).unwrap());
    let before = unrevised(before);
    for key in before.as_object().unwrap().keys() {
        assert_eq!(after[key], before[key], "saving as shown changed {key}");
    }
    let unsent = |mut v: Value| {
        for list in v.as_array_mut().unwrap() {
            for item in list["items"].as_array_mut().unwrap() {
                item.as_object_mut().unwrap().remove("send");
            }
        }
        v
    };
    let again = api.get_json("mode=settings_schema").await;
    assert_eq!(
        unsent(again["lists"].clone()),
        unsent(schema["lists"].clone())
    );
}

#[tokio::test]
async fn settings_schema_job_options_apply_to_a_queued_job() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.categories.push(nzbrush_core::config::CategoryConfig {
                name: "movies".into(),
                ..Default::default()
            });
        });
    })
    .await;
    api.engine.pause_global(None).await;
    let job = api
        .upload_nzb("mode=addfile", "name", "options.nzb", sample_nzb())
        .await;
    let id = job["nzo_ids"][0].as_str().unwrap().to_string();
    let schema = api.get_json("mode=settings_schema").await;
    let values = |key: &str| -> Vec<(String, String)> {
        schema["job_options"][key]
            .as_array()
            .unwrap_or_else(|| panic!("job_options has no {key}"))
            .iter()
            .map(|o| {
                (
                    o["value"].as_str().unwrap().to_string(),
                    o["label"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    async fn slot_of(api: &TestApiHarness, id: &str) -> Value {
        let queue = api.get_json("mode=queue").await;
        queue["queue"]["slots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["nzo_id"] == id)
            .unwrap()
            .clone()
    }
    let categories = values("categories");
    assert_eq!(
        categories
            .iter()
            .map(|(v, _)| v.as_str())
            .collect::<Vec<_>>(),
        ["*", "movies"]
    );
    for (cat, _) in &categories {
        let r = api
            .get_json(&format!(
                "mode=queue&name=change_cat&value={id}&value2={cat}"
            ))
            .await;
        assert_eq!(r["status"], true, "category {cat}: {r}");
        assert_eq!(slot_of(&api, &id).await["cat"], cat.as_str());
    }
    let priorities = values("priorities");
    assert_eq!(priorities.len(), 5);
    for (value, label) in &priorities {
        let r = api
            .get_json(&format!(
                "mode=queue&name=priority&value={id}&value2={value}"
            ))
            .await;
        assert_eq!(r["status"], true, "priority {value}: {r}");
        assert_eq!(slot_of(&api, &id).await["priority"], label.as_str());
    }
    for (value, _) in values("pp") {
        let r = api
            .get_json(&format!(
                "mode=queue&name=change_opts&value={id}&value2={value}"
            ))
            .await;
        assert_eq!(r["status"], true, "pp {value}: {r}");
        assert_eq!(slot_of(&api, &id).await["pp"].to_string(), value);
    }
    let scripts = values("scripts");
    assert_eq!(scripts[0].0, "None");
    for (value, _) in scripts {
        let r = api
            .get_json(&format!(
                "mode=queue&name=change_script&value={id}&value2={value}"
            ))
            .await;
        assert_eq!(r["status"], true, "script {value}: {r}");
        assert_eq!(slot_of(&api, &id).await["script"], value.as_str());
    }
}

#[tokio::test]
async fn settings_schema_lists_add_an_item_from_its_new_values() {
    let api = TestApiHarness::new(false).await;
    let schema = api.get_json("mode=settings_schema").await;
    let samples = [
        ("host", "news.example.com"),
        ("url", "https://indexer.example/api"),
        ("template", "%t/%t.%ext"),
        ("uris", "https://feed.example/rss"),
        ("proxy_url", "socks5://127.0.0.1:1080"),
    ];
    for list in schema["lists"].as_array().unwrap() {
        let id = list["id"].as_str().unwrap();
        if list["single"] == true {
            assert!(list.get("new").is_none(), "{id}");
            continue;
        }
        let mut values = list["new"].clone();
        for f in list["fields"].as_array().unwrap() {
            let key = f["key"].as_str().unwrap();
            assert!(values.get(key).is_some(), "{id}: new has no {key}");
            if f["required"] == true {
                let sample = if key == "name" || key == "proxy_name" {
                    "added"
                } else {
                    samples.iter().find(|(k, _)| *k == key).unwrap().1
                };
                values[key] = json!(sample);
            }
        }
        let key = match list["new_key"].as_str().unwrap() {
            "client" => "srv-added",
            "typed" | "engine" => "",
            other => panic!("{id}: unknown new_key {other}"),
        };
        let item = json!({ "key": key, "values": values });
        let params: Vec<(String, String)> = list_item_params(list, &item)
            .into_iter()
            .filter(|(k, v)| !(k == list["key"].as_str().unwrap() && v.is_empty()))
            .collect();
        let form: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        save_list_item(&api, list["save"].as_str().unwrap(), &form).await;
        let count = list["items"].as_array().unwrap().len();
        let after = api.get_json("mode=settings_schema").await;
        let now = after["lists"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["id"] == id)
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(now, count + 1, "{id}: no item was added");
    }
}

#[tokio::test]
async fn settings_schema_lists_edit_every_saved_field() {
    // Each stored field is either edited, or named here with the reason it is not.
    let not_edited: &[(&str, &str, &str)] = &[
        ("servers", "name", "the item's key"),
        ("servers", "display_name", "edited as displayname"),
        ("servers", "timeout_secs", "edited as timeout"),
        ("servers", "use_proxy", "edited through proxy_name"),
        ("servers", "custom_ca_pem", "imported in the Web UI"),
        ("indexers", "id", "bookkeeping"),
        ("indexers", "revision", "bookkeeping, sent back unchanged"),
        ("indexers", "credential_version", "bookkeeping"),
        ("proxy", "named_proxies", "its own list"),
        ("proxy", "https_ca_pem", "a general setting"),
        ("notifications", "type", "edited as kind"),
        ("notifications", "custom_ca_pem", "imported in the Web UI"),
        ("notifications", "headers", "set in the Web UI"),
        ("schedules", "id", "the item's key"),
        ("schedules", "priority", "ordering, sent back unchanged"),
        ("schedules", "action", "edited as action and its argument"),
        ("rss", "uri", "edited in uris"),
    ];
    let api = TestApiHarness::new(false).await;
    let cfg = serde_json::to_value(api.engine.config_snapshot()).unwrap();
    let schema = api.get_json("mode=settings_schema").await;
    let samples: [(&str, Value); 7] = [
        ("servers", cfg["servers"][0].clone()),
        (
            "categories",
            serde_json::to_value(nzbrush_core::config::CategoryConfig::default()).unwrap(),
        ),
        (
            "indexers",
            serde_json::to_value(nzbrush_core::config::IndexerConfig::default()).unwrap(),
        ),
        ("proxy", cfg["proxy"].clone()),
        (
            "notifications",
            json!({"name": "", "enabled": true, "events": [], "categories": [],
                   "kind": {"type": "smtp", "host": "", "port": 25, "username": "",
                            "password": "", "from": "", "to": [], "template": null,
                            "tls_mode": "plain", "custom_ca_pem": null}}),
        ),
        (
            "sorting",
            json!({"name": "", "enabled": true, "sort_type": "tv", "template": "",
                   "categories": [], "min_size_bytes": 0, "multipart_label": ""}),
        ),
        (
            "rss",
            serde_json::to_value(
                serde_json::from_value::<nzbrush_core::config::RssFeedConfig>(
                    json!({"name": "", "uri": ""}),
                )
                .unwrap(),
            )
            .unwrap(),
        ),
    ];
    for (id, sample) in samples {
        let list = schema["lists"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["id"] == id)
            .unwrap();
        let fields: Vec<&str> = list["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["key"].as_str().unwrap())
            .collect();
        let mut stored: Vec<(String, &Value)> = Vec::new();
        for (key, value) in sample.as_object().unwrap() {
            match value.as_object() {
                Some(inner) if key == "kind" => {
                    stored.extend(inner.iter().map(|(k, v)| (k.clone(), v)));
                }
                _ => stored.push((key.clone(), value)),
            }
        }
        for (key, _) in stored {
            let skipped = not_edited.iter().any(|(l, k, _)| *l == id && *k == key);
            assert!(
                fields.contains(&key.as_str()) || skipped,
                "{id}.{key} is stored but has no field"
            );
        }
    }
}

/// Sends a list tool's or action's form, and returns the reply.
async fn send_list_form(api: &TestApiHarness, mode: &str, form: &[(String, String)]) -> Value {
    let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let resp = api.post_form_resp(&format!("mode={mode}"), &form).await;
    resp.json().await.unwrap()
}

fn schema_list<'a>(schema: &'a Value, id: &str) -> &'a Value {
    schema["lists"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == id)
        .unwrap_or_else(|| panic!("no list {id}"))
}

#[tokio::test]
async fn settings_schema_list_extras_reach_working_requests() {
    let api = TestApiHarness::new(false).await;
    for name in ["first", "second"] {
        save_list_item(
            &api,
            "set_sorting",
            &[
                ("name", name),
                ("sort_type", "tv"),
                ("template", "%sn/%sn S%0sE%0e.%ext"),
                ("enabled", "1"),
            ],
        )
        .await;
    }
    save_list_item(
        &api,
        "set_rss",
        &[
            ("name", "feed"),
            ("uris", "https://feed.example.invalid/rss"),
        ],
    )
    .await;
    let schema = api.get_json("mode=settings_schema").await;

    // Sorting: reordering sends every key, and the tool previews with its values.
    let sorting = schema_list(&schema, "sorting");
    let keys: Vec<&str> = sorting["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["first", "second"]);
    let reply = send_list_form(
        &api,
        sorting["reorder"].as_str().unwrap(),
        &[("order".into(), "second,first".into())],
    )
    .await;
    assert_eq!(reply["status"], true, "{reply}");
    let after = api.get_json("mode=settings_schema").await;
    let order: Vec<&str> = schema_list(&after, "sorting")["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["key"].as_str().unwrap())
        .collect();
    assert_eq!(order, ["second", "first"]);

    let tool_form = |tool: &Value| -> Vec<(String, String)> {
        tool["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let key = f["key"].as_str().unwrap();
                let value = list_text(&tool["values"][key]);
                (f["param"].as_str().unwrap_or(key).to_string(), value)
            })
            .collect()
    };
    let preview = &sorting["tools"][0];
    for f in preview["fields"].as_array().unwrap() {
        let key = f["key"].as_str().unwrap();
        assert!(preview["values"].get(key).is_some(), "no value for {key}");
    }
    let reply = send_list_form(&api, preview["mode"].as_str().unwrap(), &tool_form(preview)).await;
    assert_eq!(reply["status"], true, "{reply}");
    assert_eq!(reply["matched_rule"], "second", "{reply}");
    assert_eq!(
        reply["preview_path"], "Example Show/Example Show S02E05.mkv",
        "{reply}"
    );

    // Proxy: the routes tool works on its starting values, and needs no network.
    let proxy = schema_list(&schema, "proxy");
    let explain = proxy["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "proxy_explain")
        .unwrap();
    let reply = send_list_form(&api, explain["mode"].as_str().unwrap(), &tool_form(explain)).await;
    assert_eq!(reply["status"], true, "{reply}");
    assert_eq!(
        reply["proxy"]["routes"]["nntp"]["mode"], "direct",
        "{reply}"
    );
    assert!(proxy["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["mode"] == "proxy_test" && t["fields"][0]["required"] == true));

    // RSS: the row actions name the feed with the list's key parameter.
    let rss = schema_list(&schema, "rss");
    assert_eq!(rss["draft_preview"], "rss_preview");
    let actions = rss["actions"].as_array().unwrap();
    let modes: Vec<&str> = actions
        .iter()
        .map(|a| a["mode"].as_str().unwrap())
        .collect();
    assert_eq!(
        modes,
        [
            "rss_preview",
            "rss_read",
            "rss_force_download",
            "rss_clear_downloaded"
        ]
    );
    let clear = actions.iter().find(|a| a["id"] == "clear").unwrap();
    assert!(clear["confirm"].as_str().is_some_and(|c| !c.is_empty()));
    let key = rss["key"].as_str().unwrap().to_string();
    let reply = send_list_form(
        &api,
        clear["mode"].as_str().unwrap(),
        &[(key, "feed".into())],
    )
    .await;
    assert_eq!(reply["status"], true, "{reply}");
    assert_eq!(reply["cleared"], 0, "{reply}");

    // Notifications: the records request answers with a list.
    let notifications = schema_list(&schema, "notifications");
    let reply = api
        .get_json(&format!(
            "mode={}",
            notifications["records"].as_str().unwrap()
        ))
        .await;
    assert!(reply["records"].is_array(), "{reply}");

    // Lists without extras say nothing about them.
    let servers = schema_list(&schema, "servers");
    for key in ["reorder", "actions", "draft_preview", "tools", "records"] {
        assert!(servers.get(key).is_none(), "servers has {key}");
    }
}
