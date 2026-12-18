use super::*;
use nzbrush_core::config::{CategoryConfig, Priority};
use reqwest::StatusCode;

#[tokio::test]
async fn queue_aliases_share_job_edits_and_write_guards() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.web_username = "admin".into();
            cfg.web_password = "secret-pw".into();
            cfg.categories.push(CategoryConfig {
                name: "movies".into(),
                priority: Some(Priority::Low),
                ..Default::default()
            });
        });
    })
    .await;
    api.engine.pause_global(None).await;
    let job = api
        .upload_nzb("mode=addfile", "name", "controls.nzb", sample_nzb())
        .await;
    let id = job["nzo_ids"][0].as_str().unwrap();
    let (cookie, csrf) = login_web_session(&api, "admin", "secret-pw").await;
    for (mode, value) in [
        ("change_cat", "movies"),
        ("change_opts", "2"),
        ("change_script", "notify.py"),
    ] {
        let query = format!("mode={mode}&value={id}&value2={value}");
        let rejected = api
            .raw_get(&query)
            .query(&[("apikey", "test-nzb-key")])
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
        let get = api
            .raw_get(&query)
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(get.status(), StatusCode::METHOD_NOT_ALLOWED);
        let post = api
            .raw_post(&query)
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(post.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            api.get_json(&format!("{query}&name=delete")).await["status"],
            true
        );
    }
    let row = api.engine.get_job(id).unwrap().unwrap();
    assert_eq!(row.category, "movies");
    assert_eq!(row.pp_level.as_i32(), 2);
    assert_eq!(row.script, "notify.py");
    let updated = api
        .raw_post("mode=change_opts")
        .header("cookie", &cookie)
        .header("X-CSRF-Token", csrf)
        .form(&[("value", id), ("value2", "1")])
        .send()
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(
        api.engine.get_job(id).unwrap().unwrap().pp_level.as_i32(),
        1
    );
}
