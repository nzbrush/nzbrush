use super::*;
use crate::handlers::tests::TestApiHarness;
use axum::{extract::Query, routing::get, Router};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[tokio::test]
async fn nzbsearch_caps_query_cache_and_single_use_addurl() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.search_enabled = true;
            cfg.proxy.no_proxy = vec!["*".into()];
        });
    })
    .await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let endpoint = format!("{base}/api");
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    const SECRET: &str = "INDEXER_SECRET_LOCAL_927";
    let serve = move |Query(query): Query<HashMap<String, String>>| {
        let count = count.clone();
        let base = base.clone();
        async move {
            match query["t"].as_str() {
                "caps" => r#"<caps><categories><category id="5000" name="TV">
                    <subcat id="5040" name="HD"/></category></categories></caps>"#
                    .to_string(),
                "search" => {
                    assert_eq!(query["q"], "Demo");
                    assert_eq!(query["cat"], "5040");
                    count.fetch_add(1, Ordering::SeqCst);
                    format!(
                        r#"<rss xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/"><channel><newznab:response total="78" offset="0"/><item><comments>https://catalog.invalid/entry/test1#comments</comments><newznab:attr name="password" value="1"/><title>Demo</title><guid>test1</guid>
                        <enclosure url="{base}/api?t=get&amp;id=test1&amp;apikey={SECRET}"
                            length="2097152" type="application/x-nzb"/>
                        <category>TV</category></item></channel></rss>"#
                    )
                }
                "get" => {
                    assert_eq!(query["apikey"], SECRET);
                    assert_eq!(query["id"], "test1");
                    crate::handlers::tests::sample_nzb()
                }
                _ => String::new(),
            }
        }
    };
    let app = Router::new().route("/api", get(serve));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let set = api
        .post_form_json(
            "mode=set_indexer",
            &[
                ("name", "mock"),
                ("url", &endpoint),
                ("api_key", SECRET),
                ("enabled", "1"),
            ],
        )
        .await;
    assert_eq!(set["status"], true);
    let caps = api.get_json("mode=nzbsearch&name=caps").await;
    assert_eq!(
        caps["nzbsearch"]["categories"][0]["subcats"][0]["id"], 5040,
        "{caps}"
    );
    assert_eq!(caps["nzbsearch"]["indexers"][0]["name"], "mock");
    let query = "mode=nzbsearch&search=Demo&cat=5040";
    let first = api.get_json(query).await;
    let cached = api.get_json(query).await;
    for response in [&first, &cached, &caps] {
        assert!(!response.to_string().contains(SECRET));
        assert!(!response.to_string().contains(&endpoint));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(first["nzbsearch"]["total"], 1, "{first}");
    for response in [&first, &cached] {
        let result = &response["nzbsearch"];
        assert_eq!(result["total_available"], 78);
        assert_eq!(
            result["results"][0]["details_url"],
            "https://catalog.invalid/entry/test1"
        );
        assert_eq!(result["results"][0]["password"], true);
    }
    let row = &first["nzbsearch"]["results"][0];
    assert_eq!(row["title"], "Demo");
    assert_eq!(row["size_str"], "2.0 MB");
    assert_eq!(row["age"], "");
    let name = row["url"].as_str().unwrap();
    assert!(name.starts_with(NZBSEARCH_TOKEN_PREFIX));
    assert_ne!(cached["nzbsearch"]["results"][0]["url"], name);
    let restricted = api
        .raw_post("mode=addurl&apikey=test-nzb-key")
        .form(&[("name", name)])
        .send()
        .await
        .unwrap();
    assert_eq!(restricted.status(), 403);
    let added = api.post_form_json("mode=addurl", &[("name", name)]).await;
    assert_eq!(added["status"], true, "{added}");
    let replay = api.post_form_resp("mode=addurl", &[("name", name)]).await;
    assert_eq!(replay.status(), 400);
    let id = added["nzo_ids"][0].as_str().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        loop {
            let job = api.engine.get_job(id).unwrap().expect("fetch failed");
            if job.status != nzbrush_core::state::JobStatus::Fetching {
                assert!(job.bytes_total > 0);
                break;
            }
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    })
    .await
    .unwrap();
    server.abort();
}
