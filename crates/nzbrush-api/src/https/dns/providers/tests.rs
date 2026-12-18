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
    exercise(provider, replies, false).await
}
async fn exercise(provider: &str, replies: &[&str], preflight_only: bool) -> Vec<Call> {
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
    if preflight_only {
        assert!(preflight::inspect(&a, provider, &p.name, "mock")
            .await
            .unwrap());
    } else {
        for add in [true, false] {
            if provider == "google" {
                google::change(&a, &p, add, "mock").await.unwrap();
            } else {
                update(provider, &a, &mut p, add).await.unwrap();
            }
            p = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        }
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

#[tokio::test]
async fn read_only_preflight_never_changes_a_record() {
    for (provider, reply) in [
        ("alidns", r#"{"DomainName":"example.org"}"#),
        (
            "dnspod",
            r#"{"Response":{"DomainInfo":{"Domain":"example.org"}}}"#,
        ),
        ("porkbun", r#"{"status":"SUCCESS"}"#),
        ("route53", "<Name>example.org.</Name>"),
        (
            "namecheap",
            r#"<ApiResponse Status="OK"><DomainDNSGetHostsResult Domain="example.org" IsUsingOurDNS="true"><Host Type="A" Name="@" Address="192.0.2.1" TTL="1800"/></DomainDNSGetHostsResult></ApiResponse>"#,
        ),
        ("ovh", "[]"),
        ("hetzner", "{}"),
        ("digitalocean", "{}"),
        ("godaddy", "[]"),
    ] {
        let calls = exercise(provider, &[reply], true).await;
        let call = &calls[0];
        match provider {
            "alidns" => assert!(call.body.contains("Action=DescribeDomainInfo")),
            "dnspod" => assert_eq!(call.headers["X-TC-Action"], "DescribeDomain"),
            "porkbun" => assert!(call.uri.contains("/dns/retrieveByNameType/")),
            "namecheap" => assert!(call.body.contains("dns.getHosts")),
            _ => assert_eq!(call.method, Method::GET),
        }
    }
    for (provider, replies) in [
        (
            "cloudflare",
            [
                r#"{"success":true,"result":{"name":"example.org"}}"#,
                r#"{"success":true,"result":[]}"#,
            ],
        ),
        ("azure", [r#"{"access_token":"mock"}"#, "{}"]),
    ] {
        let calls = exercise(provider, &replies, true).await;
        assert_eq!(calls[1].method, Method::GET);
        if provider == "azure" {
            assert!(calls[0].uri.ends_with("/token"));
        } else {
            assert_eq!(calls[0].method, Method::GET);
        }
    }
}
