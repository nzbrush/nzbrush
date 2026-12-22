use super::*;
use crate::handlers::tests::TestApiHarness;

#[tokio::test]
async fn legacy_eval_sort_uses_dummy_filename_and_leaves_rules_intact() {
    let api = TestApiHarness::new(false).await;
    assert!(api.engine.config_snapshot().sorting.is_empty());
    for (job, pattern, expected) in [
        ("Show.S01E02", "%sn/S%0sE%0e.%ext", "Show/S01E02.ext"),
        ("Show.S01", "%sn/S%0sE%0e.%ext", "Show/S01E.ext"),
        ("Example.2020", "%title (%y)", "Example (2020)/"),
        (
            "Example.2020",
            "%title/%fn.%ext",
            "Example/Original Filename.ext",
        ),
    ] {
        let result = api
            .get_json_params(
                "mode=eval_sort",
                &[("sort_string", pattern), ("job_name", job)],
            )
            .await;
        assert_eq!(result, json!({"result":expected}));
    }
    assert_eq!(api.get_json("mode=eval_sort").await["status"], false);
    assert!(api.engine.config_snapshot().sorting.is_empty());
}

#[tokio::test]
async fn legacy_browse_confines_both_shapes_to_roots() {
    let api = TestApiHarness::new(false).await;
    let base = api.engine.config_snapshot().complete_dir;
    let child = base.join("folder");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::create_dir_all(base.join(".hidden")).unwrap();
    std::fs::write(base.join("demo.mkv"), b"").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/", base.join("escape")).unwrap();
    let normal = api
        .get_json_params(
            "mode=browse",
            &[("name", base.to_str().unwrap()), ("show_files", "1")],
        )
        .await;
    let paths = normal["paths"].as_array().unwrap();
    assert_eq!(
        paths[0]["current_path"],
        json!(base.canonicalize().unwrap())
    );
    assert!(paths
        .iter()
        .any(|e| e["name"] == "demo.mkv" && e["dir"] == false));
    assert!(paths
        .iter()
        .any(|e| e["name"] == "folder" && e["dir"] == true));
    assert!(!paths
        .iter()
        .any(|e| e["name"] == "escape" || e["name"] == ".hidden"));
    let compact = api
        .get_json_params(
            "mode=browse",
            &[("name", child.to_str().unwrap()), ("compact", "1")],
        )
        .await;
    let paths = compact["paths"].as_array().unwrap();
    assert!(paths.contains(&json!(child.canonicalize().unwrap())));
    assert!(paths.iter().all(Value::is_string));
    assert_eq!(api.get_status("mode=browse&name=/").await, 403);
    api.engine.update_config(|c| c.config_lock = true);
    assert_eq!(api.get_status("mode=browse").await, 403);
}

#[tokio::test]
async fn legacy_session_delete_uses_only_public_revocation_ids() {
    let api = TestApiHarness::new(false).await;
    api.engine.update_config(|cfg| {
        cfg.web_username = "admin".into();
        cfg.web_password = "test-password".into();
    });
    for sid in ["one", "two"] {
        let verifier = crate::sessions::verifier(&api.engine.config_snapshot(), sid);
        api.state.sessions.lock().insert(
            verifier.clone(),
            WebSession {
                lifetime_days: Some(7),
                id: verifier,
                revoke_id: format!("public-{sid}"),
                username: "admin".into(),
                created_at: 0,
                last_seen: 0,
                expires_at: i64::MAX,
                remote_ip: "127.0.0.1".into(),
                user_agent: "test".into(),
            },
        );
    }
    let cookie = api
        .raw_get("mode=sessions&name=delete_all")
        .header(header::COOKIE, "nzbrush_session=one")
        .send()
        .await
        .unwrap();
    assert_eq!(cookie.status(), 405);
    let csrf = api
        .raw_post("mode=sessions&name=delete_all")
        .header(header::COOKIE, "nzbrush_session=one")
        .send()
        .await
        .unwrap();
    assert_eq!(csrf.status(), 403);
    for value in ["one", "all", ""] {
        let result = api
            .post_form_json("mode=sessions", &[("name", "delete"), ("value", value)])
            .await;
        assert_eq!(result["status"], false);
        assert_eq!(api.state.sessions.lock().len(), 2);
    }
    let result = api
        .post_form_json(
            "mode=sessions",
            &[("name", "delete"), ("value", "public-one")],
        )
        .await;
    assert_eq!(result["status"], true);
    assert_eq!(api.state.sessions.lock().len(), 1);
    let result = api
        .post_form_json("mode=sessions", &[("name", "delete_all")])
        .await;
    assert_eq!(result["status"], true);
    assert!(api.state.sessions.lock().is_empty());
}
