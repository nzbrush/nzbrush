//! HTTP contract exercised by media managers. This is a local substitute client,
//! not a claim that a particular Sonarr or Radarr build imported a file.
mod common;

use common::EngineTestHarness;
use nzbrush_core::config::{CategoryConfig, PostProcessLevel};
use nzbrush_testkit::fixtures::{build_nzb_simple, published_file_path};
use reqwest::multipart::{Form, Part};
use serde_json::Value;

#[tokio::test]
async fn media_client_tracks_separate_categories_from_upload_to_import_and_removal() {
    let cases = [
        ("tv", "Example.Show.S01E02.1080p", vec![23; 12800]),
        ("movies", "Example.Movie.2026.1080p", vec![45; 16800]),
    ];
    let mut articles = std::collections::HashMap::new();
    let mut uploads = Vec::new();
    for &(cat, release, ref payload) in &cases {
        let filename = format!("{release}.mkv");
        let (xml, bodies) = build_nzb_simple(release, &[(&filename, payload)], 4096);
        articles.extend(bodies);
        uploads.push((cat, release, filename, xml, payload));
    }
    let h = EngineTestHarness::builder()
        .articles(articles)
        .pp(PostProcessLevel::Download)
        .configure(|cfg| {
            cfg.api_key = "media-test".into();
            cfg.config_lock = true;
            for name in ["tv", "movies"] {
                cfg.categories.push(CategoryConfig {
                    name: name.into(),
                    dir: format!("incoming-{name}"),
                    ..Default::default()
                });
            }
        })
        .build()
        .await;
    let api = h.spawn_api("media-test").await;
    let config = api.get_json("mode=get_config&output=json").await;
    let categories = config["config"]["categories"].as_array().unwrap();
    let mut tracked = vec![];
    for (cat, release, filename, xml, payload) in uploads {
        assert!(categories
            .iter()
            .any(|c| c["name"] == cat && c["dir"] == format!("incoming-{cat}")));
        let form = Form::new().part(
            "name",
            Part::bytes(xml.into_bytes()).file_name(format!("{release}.nzb")),
        );
        let response: Value = api
            .client
            .post(api.api_url(&format!(
                "mode=addfile&output=json&cat={cat}&nzbname={release}&priority=0&pp=-1"
            )))
            .multipart(form)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(response["status"], true, "{response}");
        tracked.push((
            cat,
            filename,
            payload,
            response["nzo_ids"][0].as_str().unwrap().to_owned(),
        ));
    }
    for (cat, _, _, id) in &tracked {
        let q = api
            .get_json(&format!("mode=queue&cat={cat}&output=json"))
            .await;
        let slots = q["queue"]["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0]["nzo_id"], *id);
        assert_eq!(slots[0]["cat"], *cat);
        for key in ["mb", "mbleft"] {
            assert!(slots[0][key].as_str().unwrap().parse::<f64>().is_ok());
        }
    }
    h.run_until_idle().await;
    for (cat, filename, payload, id) in tracked {
        let history = api
            .get_json(&format!("mode=history&cat={cat}&output=json"))
            .await;
        let slots = history["history"]["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 1);
        let row = &slots[0];
        assert_eq!(row["nzo_id"], id);
        assert_eq!(row["status"], "Completed", "{row}");
        assert_eq!(row["category"], cat);
        let path = published_file_path(row["storage"].as_str().unwrap(), &filename);
        assert!(
            path.starts_with(h.complete_dir().join(format!("incoming-{cat}"))),
            "{path:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), *payload);
        let removed = api
            .get_json(&format!("mode=history&name=delete&value={id}&del_files=0"))
            .await;
        assert_eq!(removed["status"], true, "{removed}");
        assert!(path.is_file());
        let after = api.get_json(&format!("mode=history&nzo_ids={id}")).await;
        assert_eq!(after["history"]["noofslots"], 0);
    }
}
