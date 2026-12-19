use super::*;
use axum::http::Method;
use nzbrush_core::config::Config;
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};
use tempfile::TempDir;
fn config(tmp: &TempDir) -> Config {
    nzbrush_engine::http_client::ensure_rustls_crypto_provider();
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.https.domain = "localhost".into();
    cfg
}
fn api(tmp: &TempDir, cfg: Config) -> ApiState {
    let path = tmp.path().join("test.toml");
    cfg.save_toml(&path).unwrap();
    ApiState::new(NzbEngine::with_config_path(cfg, path).unwrap())
}
fn cert(c: &HttpsConfig) -> reqwest::Client {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![c.domain.clone()]).unwrap();
    std::fs::write(&c.cert_path, cert.pem()).unwrap();
    std::fs::write(&c.key_path, key_pair.serialize_pem()).unwrap();
    reqwest::Client::builder()
        .no_proxy()
        .resolve("localhost", SocketAddr::from(([127, 0, 0, 1], c.port)))
        .add_root_certificate(reqwest::Certificate::from_pem(cert.pem().as_bytes()).unwrap())
        .build()
        .unwrap()
}
#[tokio::test]
async fn manual_tls_redirect_health_reload_and_failed_rotation() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = config(&tmp);
    let c = &mut cfg.https;
    c.mode = HttpsMode::Manual;
    c.port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    c.cert_path = tmp.path().join("chain.pem").display().to_string();
    c.key_path = tmp.path().join("key.pem").display().to_string();
    let first = cert(c);
    let base = format!("https://localhost:{}", c.port);
    let state = api(&tmp, cfg.clone());
    let (addr, handle) = crate::spawn_http_server_with_state(state.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    assert_eq!(
        http.get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let r = http
        .get(format!("http://{addr}/api?mode=version"))
        .header("Host", "wrong.invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 307);
    assert_eq!(r.headers()["location"], format!("{base}/api?mode=version"));
    let url = format!("{base}/api?mode=reload_https");
    assert_eq!(
        first
            .get(&url)
            .header("X-Api-Key", "test-api-key")
            .send()
            .await
            .unwrap()
            .status(),
        405
    );
    assert!(!first.post(&url).send().await.unwrap().status().is_success());
    let reload = || first.post(&url).header("X-Api-Key", "test-api-key").send();
    std::fs::write(&cfg.https.key_path, "damaged").unwrap();
    assert_eq!(reload().await.unwrap().status(), 400);
    let second = cert(&cfg.https);
    assert_eq!(reload().await.unwrap().status(), 200);
    assert_eq!(
        second
            .get(format!("{base}/api?mode=https_status"))
            .header("X-Api-Key", "test-api-key")
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["active_mode"],
        "manual"
    );
    state.engine.request_shutdown();
    handle.await.unwrap();
}

#[tokio::test]
async fn acme_http_proof_order_and_saved_account() {
    use hyper_util::client::legacy::Client;
    let tmp = TempDir::new().unwrap();
    let mut cfg = config(&tmp);
    cfg.https.domain = "test.invalid".into();
    cfg.host_whitelist = vec!["test.invalid".into()];
    cfg.https.mode = HttpsMode::Automatic;
    cfg.https.accept_terms = true;
    let state = api(&tmp, cfg);
    let storage = store(&state).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let router = plain_router(state.clone());
    let challenge_srv = tokio::spawn(async move { axum::serve(public, router).await.unwrap() });
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server=Router::new().fallback(move|uri:Uri,method:Method|{let done=done.clone();async move{
        let url=|name:&str|format!("http://{addr}/{name}");
        let mut status=200;
        let mut location=url("order");
        let order=|status:&str|json!({"status":status,"authorizations":[url("authz")],"finalize":url("finalize"),"certificate":url("cert")});
        let body=match uri.path(){
            "/dir"=>json!({"newNonce":url("nonce"),"newAccount":url("account"),"newOrder":url("new")}),
            "/nonce"=>{assert_eq!(method,Method::HEAD);json!({})},
            "/account"=>{status=201;location=url("account/1");json!({"status":"valid"})},
            "/new"=>{status=201;order("pending")},
            "/authz"=>json!({"status":"pending","identifier":{"type":"dns","value":"test.invalid"},"challenges":[{"type":"http-01","status":"pending","token":"testtoken","url":url("ready")}]}),
            "/ready"=>{
                let proof=reqwest::Client::builder().no_proxy().build().unwrap().get(format!("http://{public_addr}/.well-known/acme-challenge/testtoken")).send().await.unwrap().text().await.unwrap();
                assert!(proof.starts_with("testtoken."));
                json!({"type":"http-01","status":"valid","token":"testtoken","url":url("ready")})
            },
            "/order"=>order(if done.load(std::sync::atomic::Ordering::SeqCst){"valid"}else{"ready"}),
            "/finalize"=>{done.store(true,std::sync::atomic::Ordering::SeqCst);order("valid")},
            "/cert"=>return "simulated certificate".into_response(),
            other=>panic!("Unexpected ACME request {other}"),
        };
        (StatusCode::from_u16(status).unwrap(),[("replay-nonce","nonce".to_owned()),("location",location)],axum::Json(body)).into_response()
    }});
    let server = tokio::spawn(async move { axum::serve(l, server).await.unwrap() });
    let builder = instant_acme::Account::builder_with_http(Box::new(
        Client::builder(TokioExecutor::new()).build_http(),
    ));
    let bundle = acme::provision(&state, &storage, &format!("http://{addr}/dir"), builder)
        .await
        .unwrap();
    assert_eq!(bundle.chain, "simulated certificate");
    assert!(bundle.parse("test.invalid").is_err());
    assert!(storage.get_secret("sec:account-false-").unwrap().is_some());
    server.abort();
    challenge_srv.abort();
}

#[tokio::test]
async fn dns_token_is_private_and_only_created_record_is_deleted() {
    let tmp = TempDir::new().unwrap();
    let state = api(&tmp, config(&tmp));
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let input = json!({"port":port,"mode":"automatic","domain":"test.invalid","challenge":"dns-01","zone_id":"a".repeat(32),"accept_terms":true});
    let params = [
        ("settings".into(), input.to_string()),
        ("token".into(), "mock-token".into()),
    ]
    .into_iter()
    .collect();
    let (status, body) = handle(state.clone(), "set_https", params).await;
    assert_eq!(status, 200, "{body}");
    let cfg = state.engine.config_snapshot().https;
    assert!(state.engine.pending_restart_fields().contains(&"https"));
    let (_, data) = handle(state.clone(), "https_status", Default::default()).await;
    assert_eq!(data["token_set"], true);
    assert!(!data.to_string().contains(&cfg.token_id));
    assert!(!std::fs::read_to_string(tmp.path().join("test.toml"))
        .unwrap()
        .contains("mock-token"));
    let storage = store(&state).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let router=Router::new().fallback(|uri:Uri,method:Method,h:axum::http::HeaderMap,body:String|async move{
        assert_eq!(h["authorization"],"Bearer mock-token");
        let id="b".repeat(32);
        let api=format!("/zones/{}/dns_records","a".repeat(32));
        if method==Method::POST{
            assert_eq!(uri.path(),api);
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap(),json!({"name":"_proof.delegated.example.com","content":"proof","ttl":60,"type":"TXT"}));
        }else{
            assert_eq!(method,Method::DELETE);
            assert_eq!(uri.path(),format!("{api}/{id}"));
        }
        axum::Json(json!({"success":true,"result":{"id":id}}))
    });
    let server = tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    dns::tests::exercise_cloudflare(&storage, &cfg, &base)
        .await
        .unwrap();
    server.abort();
}

#[tokio::test]
async fn automatic_restart_uses_cached_certificate_and_retires_only_stale_tokens() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = config(&tmp);
    let c = &mut cfg.https;
    c.domain = "cache.invalid".into();
    c.mode = HttpsMode::Automatic;
    c.accept_terms = true;
    c.port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    c.token_id = "c".repeat(32);
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![c.domain.clone()]).unwrap();
    let bundle = Bundle {
        chain: cert.pem(),
        key: key_pair.serialize_pem(),
    };
    let parsed = bundle.parse(&c.domain).unwrap();
    assert!(parsed.renew_at > now() && parsed.renew_at < parsed.expires);
    assert!(bundle.parse("another.invalid").is_err());
    let storage = SecretStore::open(&cfg.admin_dir.join("https")).unwrap();
    storage
        .put_secret_at(
            &acme::cache_key(c),
            &serde_json::to_string(&bundle).unwrap(),
        )
        .unwrap();
    let live = format!("sec:token-{}", c.token_id);
    storage.put_secret_at(&live, "active").unwrap();
    storage.put_secret_at("sec:token-old", "retired").unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve(&c.domain, SocketAddr::from(([127, 0, 0, 1], c.port)))
        .add_root_certificate(reqwest::Certificate::from_pem(bundle.chain.as_bytes()).unwrap())
        .build()
        .unwrap();
    let url = format!("https://{}:{}/healthz", c.domain, c.port);
    let state = api(&tmp, cfg);
    let (_, handle) = crate::spawn_http_server_with_state(state.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    assert_eq!(client.get(url).send().await.unwrap().status(), 200);
    let s = store(&state).unwrap();
    assert!(s.get_secret("sec:token-old").unwrap().is_none());
    assert_eq!(s.get_secret(&live).unwrap().as_deref(), Some("active"));
    state.engine.request_shutdown();
    handle.await.unwrap();
}

#[test]
fn invalid_listener_and_acme_settings_fail_closed() {
    let mut c = HttpsConfig {
        mode: HttpsMode::Automatic,
        domain: "example.invalid".into(),
        ..Default::default()
    };
    assert!(c.validate(80).is_err());
    c.accept_terms = true;
    assert!(c.validate(80).is_ok());
    assert!(c.validate(443).is_err());
    for name in [
        "https://test.invalid",
        "example.invalid/path",
        "a@b.invalid",
        "127.0.0.1",
        "localhost",
    ] {
        c.domain = name.into();
        assert!(c.validate(80).is_err());
    }
    c.domain = "valid.example".into();
    c.challenge = nzbrush_core::config::Challenge::Dns;
    assert!(c.validate(80).is_err());
}

#[tokio::test]
async fn dns_credentials_are_write_only_and_bound_to_zone_and_provider() {
    let tmp = TempDir::new().unwrap();
    let state = api(&tmp, config(&tmp));
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let save = |provider: &str, zone: &str, token: &str| {
        let settings = json!({"port":port,"mode":"automatic","domain":"test.invalid","challenge":"dns-01","zone_id":zone,"dns_provider":provider,"accept_terms":true});
        handle(
            state.clone(),
            "set_https",
            [
                ("settings".into(), settings.to_string()),
                ("token".into(), token.into()),
            ]
            .into_iter()
            .collect(),
        )
    };
    let token = r#"{"Token":"mock-dns-secret"}"#;
    assert_eq!(save("hetzner", "Example.ORG.", token).await.0, 200);
    let cfg = state.engine.config_snapshot().https;
    assert_eq!(cfg.zone_id, "example.org");
    assert_eq!(save("hetzner", "example.org", "").await.0, 200);
    assert_eq!(save("digitalocean", "example.org", "").await.0, 400);
    assert_eq!(save("hetzner", "other.org", "").await.0, 400);
    assert_eq!(save("route53", "other.org", token).await.0, 400);
    let (_, data) = handle(state.clone(), "https_status", Default::default()).await;
    assert_eq!(data["dns_profiles"].as_array().unwrap().len(), 13);
    assert_eq!(data["token_set"], true);
    assert_eq!(data["settings"]["dns_provider"], "hetzner");
    assert!(!data.to_string().contains("mock-dns-secret"));
    assert!(!data.to_string().contains(&cfg.token_id));
    assert!(!std::fs::read_to_string(tmp.path().join("test.toml"))
        .unwrap()
        .contains("mock-dns-secret"));
}

#[tokio::test]
async fn preflight_checks_port_without_saving() {
    let tmp = TempDir::new().unwrap();
    let state = api(&tmp, config(&tmp));
    let before = std::fs::read(tmp.path().join("test.toml")).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let input = json!({"port":port,"mode":"automatic","domain":"localhost.localdomain","challenge":"http-01","accept_terms":true});
    let params = std::collections::HashMap::from([("settings".into(), input.to_string())]);
    let (status, body) = handle(state.clone(), "preflight_https", params).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "HTTPS port unavailable");
    assert_eq!(before, std::fs::read(tmp.path().join("test.toml")).unwrap());
}

#[tokio::test]
async fn manual_tls_serves_separate_intermediate_chain() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let tmp = TempDir::new().unwrap();
    let mut cfg = config(&tmp);
    let make_ca = |name: &str| {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p
    };
    let root_key = KeyPair::generate().unwrap();
    let root = make_ca("local root").self_signed(&root_key).unwrap();
    let intermediate_key = KeyPair::generate().unwrap();
    let intermediate = make_ca("issuing CA")
        .signed_by(&intermediate_key, &root, &root_key)
        .unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &intermediate, &intermediate_key)
        .unwrap();
    let c = &mut cfg.https;
    c.mode = HttpsMode::Manual;
    c.port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    c.cert_path = tmp.path().join("cert.pem").display().to_string();
    c.chain_path = tmp.path().join("chain.pem").display().to_string();
    c.key_path = tmp.path().join("key.pem").display().to_string();
    std::fs::write(&c.cert_path, leaf.pem().trim_end()).unwrap();
    std::fs::write(&c.key_path, key.serialize_pem()).unwrap();
    for invalid in [String::new(), root.pem(), leaf.pem()] {
        std::fs::write(&c.chain_path, invalid).unwrap();
        assert!(read_manual(c).await.is_err());
    }
    std::fs::write(&c.chain_path, intermediate.pem()).unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], c.port));
    let state = api(&tmp, cfg);
    let (_, handle) = crate::spawn_http_server_with_state(state.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let status = reqwest::Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .add_root_certificate(reqwest::Certificate::from_pem(root.pem().as_bytes()).unwrap())
        .build()
        .unwrap()
        .get(format!("https://localhost:{}/healthz", addr.port()))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 200);
    state.engine.request_shutdown();
    handle.await.unwrap();
}

#[tokio::test]
async fn dual_localhost_stays_on_loopback_for_http_and_https() {
    let Ok(probe) = crate::bind_loopbacks(0).await else {
        return;
    };
    let tls_port = probe[0].local_addr().unwrap().port();
    drop(probe);
    for manual in [false, true] {
        let tmp = TempDir::new().unwrap();
        let mut cfg = config(&tmp);
        cfg.ipv6_hosting = true;
        cfg.host = "localhost".into();
        if manual {
            cfg.https.mode = HttpsMode::Manual;
            cfg.https.port = tls_port;
            cfg.https.cert_path = tmp.path().join("cert.pem").display().to_string();
            cfg.https.key_path = tmp.path().join("key.pem").display().to_string();
            let _client = cert(&cfg.https);
        }
        let state = api(&tmp, cfg.clone());
        let (addr, handle) = crate::spawn_http_server_with_state(state.clone(), "localhost:0")
            .await
            .unwrap();
        assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
        for host in ["127.0.0.1", "[::1]"] {
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            assert_eq!(
                client
                    .get(format!("http://{host}:{}/healthz", addr.port()))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            if manual {
                let cert =
                    reqwest::Certificate::from_pem(&std::fs::read(&cfg.https.cert_path).unwrap())
                        .unwrap();
                let tls_client = reqwest::Client::builder()
                    .no_proxy()
                    .resolve("localhost", format!("{host}:{tls_port}").parse().unwrap())
                    .add_root_certificate(cert)
                    .build()
                    .unwrap();
                assert_eq!(
                    tls_client
                        .get(format!("https://localhost:{tls_port}/healthz"))
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    200
                );
            }
        }
        state.engine.update_config(|cfg| cfg.ipv6_hosting = false);
        assert!(state
            .engine
            .pending_restart_fields()
            .contains(&"ipv6_hosting"));
        state.engine.request_shutdown();
        handle.await.unwrap();
        let rebound = crate::bind_loopbacks(addr.port()).await.unwrap();
        drop(rebound);
    }
    let tmp = TempDir::new().unwrap();
    let mut cfg = config(&tmp);
    cfg.ipv6_hosting = true;
    let state = api(&tmp, cfg);
    let (addr, handle) = crate::spawn_http_server_with_state(state.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let v6 = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, addr.port()))
        .await
        .unwrap();
    drop(v6);
    state.engine.request_shutdown();
    handle.await.unwrap();
}
