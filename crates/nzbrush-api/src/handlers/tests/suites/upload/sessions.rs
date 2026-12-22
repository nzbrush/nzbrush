use super::{login_session, TestApiHarness};

#[tokio::test]
async fn session_restart_preserves_cookie_and_csrf_but_not_revoked_logins() {
    async fn reboot(api: TestApiHarness) -> TestApiHarness {
        let cfg = api.engine.config_snapshot();
        let tmp = api.into_temp_dir();
        let engine = nzbrush_engine::engine::NzbEngine::new(cfg).unwrap();
        TestApiHarness::from_state(tmp, crate::ApiState::new(engine)).await
    }
    async fn status(api: &TestApiHarness, cookie: &str) -> u16 {
        api.raw_get("mode=queue")
            .header(reqwest::header::COOKIE, cookie)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
    let api = TestApiHarness::new(false).await;
    api.engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw-session".into();
    });
    let (_, cookie, login) = login_session(&api, "admin", "pw-session", None).await;
    let (_, second, _) = login_session(&api, "admin", "pw-session", None).await;
    let api = reboot(api).await;
    assert_eq!(status(&api, &cookie).await, 200);
    let resp = api
        .raw_post("mode=logout")
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", login["csrf_token"].as_str().unwrap())
        .header(
            reqwest::header::ORIGIN,
            format!("http://{}", api.host_port()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let api = reboot(api).await;
    assert_eq!(status(&api, &cookie).await, 401);
    assert_eq!(status(&api, &second).await, 200);
    api.engine
        .update_config(|c| c.web_password = "changed-offline".into());
    let api = reboot(api).await;
    assert_eq!(status(&api, &second).await, 401);
}

#[tokio::test]
async fn session_lifetime_choices_and_sliding_cookie() {
    let api = TestApiHarness::new(false).await;
    api.engine.update_config(|c| {
        c.web_username = "admin".into();
        c.web_password = "pw".into();
    });
    let (default, _, _) = login_session(&api, "admin", "pw", None).await;
    assert!(default.contains("Max-Age=2592000"));
    let meta = api.get_json("mode=special_meta").await;
    let item = meta["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["key"] == "web_session_lifetime")
        .unwrap();
    assert_eq!(item["default"], "30");
    for choice in ["browser", "forever", "7", "15", "30"] {
        let saved = api
            .post_form_json(
                "mode=set_config",
                &[
                    ("section", "misc"),
                    ("keyword", "web_session_lifetime"),
                    ("value", choice),
                ],
            )
            .await;
        assert_eq!(saved["status"], true, "{saved}");
        let (header, cookie, login) = login_session(&api, "admin", "pw", None).await;
        let rows = api.engine.active_web_sessions().unwrap();
        let stored = rows
            .iter()
            .find(|s| s.revoke_id == login["session_id"].as_str().unwrap());
        let get = |mode| {
            api.raw_get(mode)
                .header(reqwest::header::COOKIE, &cookie)
                .send()
        };
        if choice == "browser" {
            assert!(stored.is_none());
            assert!(!header.contains("Max-Age") && !header.contains("Expires"));
            assert_eq!(get("mode=queue").await.unwrap().status(), 200);
            continue;
        }
        let mut row = stored.unwrap().clone();
        if choice == "forever" {
            assert_eq!(row.lifetime_days, Some(0));
            assert!(get("mode=auth")
                .await
                .unwrap()
                .headers()
                .contains_key(reqwest::header::SET_COOKIE));
            continue;
        }
        let ttl = choice.parse::<i64>().unwrap() * 86400;
        assert_eq!(row.expires_at - row.created_at, ttl);
        assert!(header.contains(&format!("Max-Age={ttl}")));
        assert!(!get("mode=queue")
            .await
            .unwrap()
            .headers()
            .contains_key(reqwest::header::SET_COOKIE));
        row.created_at -= ttl / 2 + 60;
        row.expires_at -= ttl / 2 + 60;
        api.engine.revoke_web_sessions(Some(&row.id)).unwrap();
        api.engine.create_web_session(&row).unwrap();
        api.state
            .sessions
            .lock()
            .insert(row.id.clone(), row.clone());
        let (a, b) = tokio::join!(get("mode=queue"), get("mode=auth"));
        let replies = [a.unwrap(), b.unwrap()];
        let renewed: Vec<_> = replies
            .iter()
            .filter_map(|r| r.headers().get(reqwest::header::SET_COOKIE))
            .collect();
        assert_eq!(renewed.len(), 1);
        assert_eq!(renewed[0].to_str().unwrap(), header);
        let updated = api
            .engine
            .active_web_sessions()
            .unwrap()
            .into_iter()
            .find(|s| s.id == row.id)
            .unwrap();
        assert_eq!(updated.expires_at, updated.last_seen + ttl);
        assert!(updated.expires_at > row.expires_at);
    }
    let bad = api
        .post_form_resp(
            "mode=set_config",
            &[
                ("section", "misc"),
                ("keyword", "web_session_lifetime"),
                ("value", "365"),
            ],
        )
        .await;
    assert_eq!(bad.status(), 400);
}
