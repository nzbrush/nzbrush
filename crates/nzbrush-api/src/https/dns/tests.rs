use super::*;
use axum::{extract::Query, http::HeaderMap, Json};
use serde_json::{json, Value};
use std::collections::HashMap;

const SOURCE: &str = "_acme-challenge.host.example.org";
const MIDDLE: &str = "alias.example.net";
const TARGET: &str = "_proof.delegated.example.com";

#[derive(Default)]
struct FakeProvider {
    events: Mutex<Vec<String>>,
}
impl DnsProvider for FakeProvider {
    async fn create_txt(&self, name: &str, value: &str) -> Result<String> {
        self.events.lock().push(format!("add {name} {value}"));
        Ok(format!("record-{value}"))
    }
    async fn delete_txt(&self, handle: &str) -> Result<()> {
        self.events.lock().push(format!("remove {handle}"));
        Ok(())
    }
}

fn alias(name: &str, target: &str) -> Value {
    json!({"name":name,"type":5,"data":target})
}
fn txt(name: &str, value: &str) -> Value {
    json!({"name":name,"type":16,"data":format!(r#""{value}""#)})
}
fn reply(records: Vec<Value>) -> Value {
    json!({"Status":0,"TC":false,"Answer":records})
}

async fn mock_dns(
    f: impl Fn(&str, &str) -> Value + Send + Sync + 'static,
) -> (String, tokio::task::JoinHandle<()>) {
    nzbrush_engine::http_client::ensure_rustls_crypto_provider();
    let f = Arc::new(f);
    let router = Router::new().route(
        "/query",
        get(
            move |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| {
                let f = f.clone();
                async move {
                    assert!(!headers.contains_key("authorization"));
                    assert_eq!(headers["accept"], "application/dns-json");
                    Json(f(&q["name"], &q["type"]))
                }
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/query", listener.local_addr().unwrap());
    (
        url,
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() }),
    )
}

fn cfg() -> HttpsConfig {
    HttpsConfig {
        domain: "host.example.org".into(),
        zone_id: "a".repeat(32),
        ..Default::default()
    }
}

#[tokio::test]
async fn follows_public_aliases_and_renews_at_new_owner() {
    let dir = tempfile::tempdir().unwrap();
    let storage = SecretStore::open(dir.path()).unwrap();
    let c = cfg();
    let fake = FakeProvider::default();
    let (url, server) = mock_dns(|name, ty| match (name, ty) {
        (SOURCE, "CNAME") => reply(vec![alias(&format!("{SOURCE}."), "Alias.Example.Net.")]),
        (MIDDLE, "CNAME") => reply(vec![alias(MIDDLE, TARGET)]),
        (TARGET, "CNAME") => json!({"Status":3,"TC":false}),
        (SOURCE, "TXT") => reply(vec![
            txt(TARGET, "other-order"),
            alias(MIDDLE, TARGET),
            alias(SOURCE, MIDDLE),
            txt(TARGET, "proof1"),
        ]),
        _ => panic!("unexpected DNS query"),
    })
    .await;
    let dns = Resolver::new().unwrap().with_endpoint(&url);
    present_with(&storage, &c, &fake, &dns, "proof1", Duration::ZERO)
        .await
        .unwrap();
    server.abort();

    // Simulate a restart with a pending deletion and a changed delegation.
    let storage = SecretStore::open(dir.path()).unwrap();
    let (url, server) = mock_dns(|name, ty| match (name, ty) {
        (SOURCE, "CNAME") => reply(vec![]),
        (SOURCE, "TXT") => reply(vec![txt(SOURCE, "proof2")]),
        _ => panic!("unexpected DNS query"),
    })
    .await;
    let dns = Resolver::new().unwrap().with_endpoint(&url);
    present_with(&storage, &c, &fake, &dns, "proof2", Duration::ZERO)
        .await
        .unwrap();
    remove(&storage, &c, &fake).await.unwrap();
    remove(&storage, &c, &fake).await.unwrap();
    assert_eq!(
        *fake.events.lock(),
        vec![
            format!("add {TARGET} proof1"),
            "remove record-proof1".into(),
            format!("add {SOURCE} proof2"),
            "remove record-proof2".into()
        ]
    );
    server.abort();
}

#[tokio::test]
async fn loops_truncation_errors_and_invalid_answers_never_write() {
    let dir = tempfile::tempdir().unwrap();
    let storage = SecretStore::open(dir.path()).unwrap();
    let fake = FakeProvider::default();
    for case in 0..7 {
        let (url, server) = mock_dns(move |name, _| match case {
            0 => reply(vec![alias(
                name,
                if name == SOURCE { MIDDLE } else { SOURCE },
            )]),
            1 => json!({"Status":2,"TC":false}),
            2 => json!({"Status":0,"TC":true}),
            3 => reply(vec![alias(name, "https://invalid.example/api")]),
            4 => reply(vec![alias(name, MIDDLE), alias(name, TARGET)]),
            5 => reply(vec![alias(name, &format!("a.{name}"))]),
            _ => reply(vec![alias("unrelated.example", TARGET)]),
        })
        .await;
        let dns = Resolver::new().unwrap().with_endpoint(&url);
        assert!(
            present_with(&storage, &cfg(), &fake, &dns, "proof", Duration::ZERO)
                .await
                .is_err()
        );
        assert!(fake.events.lock().is_empty());
        server.abort();
    }
}

#[tokio::test]
async fn propagation_requires_current_proof_on_verified_chain() {
    let (url, server) = mock_dns(|_, _| {
        reply(vec![
            alias(SOURCE, TARGET),
            txt("unrelated.example", "proof"),
            txt(TARGET, "old"),
        ])
    })
    .await;
    let dns = Resolver::new().unwrap().with_endpoint(&url);
    assert!(!dns.propagated(SOURCE, TARGET, "proof").await.unwrap());
    assert!(!dns.propagated(SOURCE, MIDDLE, "old").await.unwrap());
    assert!(dns.propagated(SOURCE, TARGET, "old").await.unwrap());
    server.abort();
}

// Exercise the actual Cloudflare request path with independent loopback
// servers for DNS resolution and authenticated record writes.
pub(in crate::https) async fn exercise_cloudflare(
    storage: &SecretStore,
    c: &HttpsConfig,
    api: &str,
) -> Result<()> {
    let (url, server) = mock_dns(|name, ty| match (name, ty) {
        ("_acme-challenge.test.invalid", "CNAME") => reply(vec![alias(name, TARGET)]),
        (TARGET, "CNAME") => reply(vec![]),
        ("_acme-challenge.test.invalid", "TXT") => {
            reply(vec![alias(name, TARGET), txt(TARGET, "proof")])
        }
        _ => panic!("unexpected DNS query"),
    })
    .await;
    let dns = Resolver::new()?.with_endpoint(&url);
    let provider = Cloudflare::new(storage, c).with_endpoint(api);
    present_with(storage, c, &provider, &dns, "proof", Duration::ZERO).await?;
    server.abort();
    remove(storage, c, &provider).await
}
