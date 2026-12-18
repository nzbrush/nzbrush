use super::*;
use axum::body::Bytes;
use axum::http::HeaderMap;
use std::collections::VecDeque;

pub(super) struct Call {
    pub method: Method,
    pub uri: String,
    pub headers: HeaderMap,
    pub body: String,
}
pub(super) async fn roundtrip(provider: &str, replies: &[&str]) -> Vec<Call> {
    nzbrush_engine::http_client::ensure_rustls_crypto_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let queue = Arc::new(Mutex::new(
        replies
            .iter()
            .map(|s| s.to_string())
            .collect::<VecDeque<_>>(),
    ));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let log = calls.clone();
    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            log.lock().push(Call {
                method,
                uri: uri.to_string(),
                headers,
                body: String::from_utf8(body.to_vec()).unwrap(),
            });
            let data = queue.lock().pop_front().expect("unexpected request");
            async move {
                if data == "404" {
                    (StatusCode::NOT_FOUND, data)
                } else {
                    (StatusCode::OK, data)
                }
            }
        },
    );
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let fields = PROFILES.iter().find(|v| v.0 == provider).unwrap().2;
    let keys = fields
        .iter()
        .map(|&k| {
            (
                k.trim_end_matches('?').to_string(),
                match k {
                    "Region (eu/ca/us)" => "eu",
                    "ClientIp" => "192.0.2.1",
                    "ServiceAccountJSON" => r#"{"project_id":"myproject"}"#,
                    _ => "sample",
                }
                .to_string(),
            )
        })
        .collect();
    let zone = if provider == "duckdns" {
        "host.duckdns.org"
    } else {
        "example.org"
    };
    let a = Api {
        zone,
        keys,
        http: client().unwrap(),
        endpoint: Some(endpoint),
    };
    let mut p = Proof {
        name: format!("_acme-challenge.{zone}"),
        value: "proof".into(),
        id: String::new(),
    };
    for add in [true, false] {
        if provider == "google" {
            google::change(&a, &p, add, "mock").await.unwrap();
        } else {
            update(provider, &a, &mut p, add).await.unwrap();
        }
        p = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    }
    task.abort();
    assert_eq!(calls.lock().len(), replies.len());
    let captured = std::mem::take(&mut *calls.lock());
    captured
}

#[test]
fn credential_and_zone_boundaries() {
    for &(id, _, _) in PROFILES {
        let mut cfg = HttpsConfig {
            mode: HttpsMode::Automatic,
            accept_terms: true,
            challenge: nzbrush_core::config::Challenge::Dns,
            dns_provider: id.into(),
            domain: "example.org".into(),
            zone_id: match id {
                "cloudflare" => "a".repeat(32),
                "duckdns" => "my.duckdns.org".into(),
                _ => "example.org".into(),
            },
            token_id: "a".repeat(32),
            ..Default::default()
        };
        cfg.validate(80).unwrap();
        assert!(!valid_credentials(&cfg, ""));
        cfg.zone_id = "../invalid".into();
        assert!(cfg.validate(80).is_err());
    }
}
#[tokio::test]
async fn wrong_provider_or_zone_rejected_before_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let store = SecretStore::open(dir.path()).unwrap();
    store
        .put_secret_at(
            "sec:token-test",
            r#"["digitalocean","example.org","{\"Token\":\"dummy\"}"]"#,
        )
        .unwrap();
    for (id, zone) in [("hetzner", "example.org"), ("digitalocean", "other.org")] {
        let cfg = HttpsConfig {
            dns_provider: id.into(),
            zone_id: zone.into(),
            token_id: "test".into(),
            ..Default::default()
        };
        let err = Selected(&store, &cfg)
            .create_txt("_acme-challenge.example.org", "proof")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("binding"));
    }
}
