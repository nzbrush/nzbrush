use axum::http::StatusCode;
use nzbrush_api::spawn_http_server;
#[cfg(unix)]
use nzbrush_core::config::{
    CategoryConfig, NotificationChannel, NotificationChannelKind, NotifyEvent, Priority,
};
use nzbrush_core::config::{
    Config, DupAction, IndexerConfig, InetExposure, PostProcessLevel, ProxyConfig, RssFeedConfig,
    RssFilterAction, RssFilterRule, ScheduleAction, ScheduleItem, ServerConfig, TlsVerifyLevel,
};
use nzbrush_core::migrate::import_legacy_ini;
use nzbrush_core::schedule::local_timezone;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{build_three_part_fixture, sha256_hex, THREE_PART_SHA256};
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use nzbrush_testkit::mock_nntp::{generate_test_tls_certs, MockNntpServer, MockNntpState};
use nzbrush_testkit::mock_proxy::{MockHttpProxy, MockProxyState, MockSocks5Proxy};
#[cfg(unix)]
use nzbrush_testkit::mock_smtp::{MockSmtpServer, MockSmtpState};
use reqwest::multipart;
use serde_json::Value;
#[cfg(unix)]
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::tempdir;

#[cfg(unix)]
fn write_exec_script(dir: &std::path::Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    let mut perms = std::fs::metadata(&p).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&p, perms).unwrap();
}

#[tokio::test]
async fn outbound_socks5_http_connect_tls_and_inbound_reverse_proxy() {
    let fixture = build_three_part_fixture();
    let dir = tempdir().unwrap();

    // Start NNTP-TLS server with test CA for hostname `nntp.proxyonly.invalid` (fails local OS DNS!)
    let certs = generate_test_tls_certs(&["nntp.proxyonly.invalid"]);
    let nntp_st = Arc::new(MockNntpState::default());
    nntp_st.insert_articles(fixture.articles.clone());
    let nntp_tls_srv = MockNntpServer::start_tls(nntp_st.clone(), &certs).await;

    // Start HTTP server for NZB fetch behind proxy-only hostname `http.proxyonly.invalid`
    let http_st = Arc::new(MockHttpState::default());
    http_st.set_sticky(
        "/test.nzb",
        MockHttpReply::ok("application/x-nzb", fixture.nzb_xml.as_bytes().to_vec()),
    );
    let http_srv = MockHttpServer::start(http_st.clone()).await;

    // Start SOCKS5 proxy requiring auth and carrying remote DNS overrides
    let socks_st = Arc::new(MockProxyState::default());
    *socks_st.auth.lock() = Some(("puser".into(), "ppass".into()));
    socks_st
        .dns_overrides
        .lock()
        .insert("nntp.proxyonly.invalid".into(), nntp_tls_srv.addr);
    socks_st
        .dns_overrides
        .lock()
        .insert("http.proxyonly.invalid".into(), http_srv.addr);
    let socks_proxy = MockSocks5Proxy::start(socks_st.clone()).await;

    // 1. SOCKS5 with valid auth + remote DNS + TLS cert verification OVER tunnel!
    {
        let mut cfg = Config::with_base_dir(dir.path().join("socks_ok"));
        cfg.default_pp = PostProcessLevel::Download;
        cfg.proxy = ProxyConfig {
            socks5_url: Some(format!("socks5://puser:ppass@{}", socks_proxy.addr)),
            ..Default::default()
        };
        cfg.servers.push(ServerConfig {
            name: "tls_proxied".into(),
            host: "nntp.proxyonly.invalid".into(),
            port: nntp_tls_srv.addr.port(),
            connections: 1,
            ssl: true,
            ssl_verify: TlsVerifyLevel::Strict,
            custom_ca_pem: Some(certs.ca_pem.clone()),
            timeout_secs: 5,
            ..ServerConfig::default()
        });

        let engine = NzbEngine::new(cfg).unwrap();
        let url = format!(
            "http://http.proxyonly.invalid:{}/test.nzb",
            http_srv.addr.port()
        );
        engine
            .add_nzb_url(&url, AddJobOptions::default())
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let out = std::fs::read(
            dir.path()
                .join("socks_ok/complete/three-part-v1/payload.bin"),
        )
        .unwrap();
        assert_eq!(sha256_hex(&out), THREE_PART_SHA256);

        let evs = socks_st.events.lock().clone();
        assert!(
            evs.iter().any(|e| e.target_host == "nntp.proxyonly.invalid"
                && e.resolved_via_override
                && e.auth_ok),
            "NNTP-TLS must traverse SOCKS5 with remote DNS"
        );
        assert!(
            evs.iter().any(|e| e.target_host == "http.proxyonly.invalid"
                && e.resolved_via_override
                && e.auth_ok),
            "HTTP NZB fetch must traverse SOCKS5 with remote DNS"
        );
    }

    // 2. SOCKS5 wrong password -> MUST pause for credential recovery and NEVER fall back to direct connection!
    {
        let direct_nntp_st = Arc::new(MockNntpState::default());
        direct_nntp_st.insert_articles(fixture.articles.clone());
        let direct_srv = MockNntpServer::start_plain(direct_nntp_st.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path().join("socks_badauth"));
        cfg.default_pp = PostProcessLevel::Download;
        cfg.proxy = ProxyConfig {
            socks5_url: Some(format!("socks5://puser:WRONG@{}", socks_proxy.addr)),
            ..Default::default()
        };
        cfg.servers.push(ServerConfig {
            name: "direct_target".into(),
            host: "127.0.0.1".into(),
            port: direct_srv.addr.port(),
            connections: 1,
            timeout_secs: 5,
            ..ServerConfig::default()
        });
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes(
                "t.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        assert_eq!(
            direct_nntp_st
                .sessions_opened
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "MUST NOT bypass failing SOCKS5 proxy with direct connection"
        );
        assert!(
            engine.is_global_paused(),
            "SOCKS5 auth rejection must pause queue for credential recovery"
        );
        assert!(engine.get_history_item(&add.nzo_ids[0]).unwrap().is_none());
        let job = engine.get_job(&add.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job.status, nzbrush_core::state::JobStatus::Queued);
        assert!(job.fail_message.contains("SOCKS5"), "{}", job.fail_message);
        assert!(!job.fail_message.contains("WRONG"));

        // Updating proxy credentials and resuming completes over the SOCKS5 tunnel.
        let fixed_socks = format!("socks5://puser:ppass@{}", socks_proxy.addr);
        engine.update_config(|c| c.proxy.socks5_url = Some(fixed_socks));
        engine.resume_global().await;
        engine.run_until_idle().await.unwrap();
        let h = engine.get_history_item(&add.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(h.status, "Completed");
        direct_srv.shutdown();
    }

    // 3. HTTP CONNECT proxy for NNTP + HTTP forward proxy for URL fetch
    {
        let plain_st = Arc::new(MockNntpState::default());
        plain_st.insert_articles(fixture.articles.clone());
        let plain_srv = MockNntpServer::start_plain(plain_st.clone()).await;

        let hp_st = Arc::new(MockProxyState::default());
        let http_proxy = MockHttpProxy::start(hp_st.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path().join("http_connect"));
        cfg.default_pp = PostProcessLevel::Download;
        cfg.proxy = ProxyConfig {
            http_proxy: Some(format!("http://{}", http_proxy.addr)),
            nntp_over_http_connect: true,
            ..Default::default()
        };
        cfg.servers.push(ServerConfig {
            name: "connect_nntp".into(),
            host: "127.0.0.1".into(),
            port: plain_srv.addr.port(),
            connections: 1,
            timeout_secs: 5,
            ..ServerConfig::default()
        });
        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_url(&http_srv.url("/test.nzb"), AddJobOptions::default())
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let out = std::fs::read(
            dir.path()
                .join("http_connect/complete/three-part-v1/payload.bin"),
        )
        .unwrap();
        assert_eq!(sha256_hex(&out), THREE_PART_SHA256);
        let evs = hp_st.events.lock().clone();
        assert!(evs.iter().any(|e| e.protocol == "http_connect"));
        assert!(evs.iter().any(|e| e.protocol == "http_forward"));
        plain_srv.shutdown();
        http_proxy.shutdown();
    }

    // 4. Inbound Reverse Proxy: non-root `url_base="/nzbrush"` & `xff_trusted_hosts`
    {
        let mut cfg = Config::with_base_dir(dir.path().join("rproxy"));
        cfg.url_base = "/nzbrush".into();
        cfg.api_key = "secret-api-key".into();
        cfg.inet_exposure = InetExposure::LocalOnly;
        cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];

        let engine = NzbEngine::new(cfg).unwrap();
        let (addr, srv_h) = spawn_http_server(engine.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // UI & API work under `/nzbrush` prefix
        let ui_resp = client
            .get(format!("http://{addr}/nzbrush"))
            .send()
            .await
            .unwrap();
        assert_eq!(ui_resp.status(), 200);
        assert!(ui_resp.text().await.unwrap().contains("/nzbrush/api"));

        // Trusted proxy forwarding an external client IP (`8.8.8.8`) -> denied by LocalOnly!
        let ext_resp = client
            .get(format!(
                "http://{addr}/nzbrush/api?mode=queue&apikey=secret-api-key"
            ))
            .header("X-Forwarded-For", "8.8.8.8")
            .send()
            .await
            .unwrap();
        assert_eq!(ext_resp.status(), 403);

        // Trusted proxy forwarding a local client IP -> allowed!
        let loc_resp = client
            .get(format!(
                "http://{addr}/nzbrush/api?mode=queue&apikey=secret-api-key"
            ))
            .header("X-Forwarded-For", "192.168.1.50")
            .send()
            .await
            .unwrap();
        assert_eq!(loc_resp.status(), 200);

        // Now remove 127.0.0.1 from `xff_trusted_hosts`: spoofed XFF header is ignored!
        engine.update_config(|c| c.xff_trusted_hosts.clear());
        let spoof_resp = client
            .get(format!("http://{addr}/nzbrush/api?mode=auth"))
            .header("X-Forwarded-For", "8.8.8.8")
            .send()
            .await
            .unwrap();
        let auth_json: Value = spoof_resp.json().await.unwrap();
        assert_eq!(auth_json["via_trusted_proxy"], false);
        assert_eq!(auth_json["client_local"], true);

        srv_h.abort();
    }

    socks_proxy.shutdown();
    http_srv.shutdown();
    nntp_tls_srv.shutdown();
}

#[tokio::test]
#[cfg(unix)]
async fn scripts_env_vars_end_of_queue_and_notifications() {
    let fixture = build_three_part_fixture();
    let dir = tempdir().unwrap();
    let script_dir = dir.path().join("scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    let probe_log = dir.path().join("probe.log");

    // Pre-queue script: rejects names containing "REJECT", overrides name & cat for "OVERRIDE"
    write_exec_script(
        &script_dir,
        "pre.sh",
        &format!(
            r#"#!/bin/sh
echo "PRE argc=$# name=$NZBRUSH_NZB_NAME cat=$NZBRUSH_CAT" >> "{}"
case "$NZBRUSH_NZB_NAME" in
  *REJECT*) echo "0"; exit 0 ;;
  *OVERRIDE*)
    echo "1"
    echo "PreRenamedJob"
    echo "0"
    echo "special"
    echo "post.sh"
    echo "1"
    exit 0 ;;
  *) echo "1"; exit 0 ;;
esac
"#,
            probe_log.display()
        ),
    );

    // Post-processing script: verifies NZBRUSH_* vars, argc=0, echoes secret (must be redacted in scriptlog!)
    write_exec_script(
        &script_dir,
        "post.sh",
        &format!(
            r#"#!/bin/sh
echo "POST argc=$# id=$NZBRUSH_NZO_ID name=$NZBRUSH_FINAL_NAME cat=$NZBRUSH_CAT status=$NZBRUSH_STATUS dir=$NZBRUSH_COMPLETE_DIR" >> "{}"
echo "script ran with apikey-secret-999"
exit 0
"#,
            probe_log.display()
        ),
    );

    // Failing post-processing script
    write_exec_script(
        &script_dir,
        "post_fail.sh",
        "#!/bin/sh\necho 'failing on purpose'\nexit 7\n",
    );

    // End-of-queue script
    write_exec_script(
        &script_dir,
        "eoq.sh",
        &format!(
            "#!/bin/sh\necho \"EOQ status=$NZBRUSH_QUEUE_STATUS completed=$NZBRUSH_QUEUE_COMPLETED\" >> \"{}\"\n",
            probe_log.display()
        ),
    );

    // Notification script
    write_exec_script(
        &script_dir,
        "notify.sh",
        &format!(
            "#!/bin/sh\necho \"NOTIFY type=$NZBRUSH_NOTIFICATION_TYPE cat=$NZBRUSH_CAT title=$NZBRUSH_NOTIFICATION_TITLE\" >> \"{}\"\n",
            probe_log.display()
        ),
    );

    let nntp_st = Arc::new(MockNntpState::default());
    nntp_st.insert_articles(fixture.articles.clone());
    let nntp_srv = MockNntpServer::start_plain(nntp_st).await;

    let smtp_st = Arc::new(MockSmtpState::default());
    let smtp_srv = MockSmtpServer::start(smtp_st.clone()).await;

    let http_st = Arc::new(MockHttpState::default());
    *http_st.fail_webhook.lock() = true; // Webhook fails with 500 -> SMTP & Script MUST still succeed!
    let http_srv = MockHttpServer::start(http_st.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "apikey-secret-999".into();
    cfg.script_dir = Some(script_dir.clone());
    cfg.pre_script = Some("pre.sh".into());
    cfg.end_queue_script = Some("eoq.sh".into());
    cfg.script_can_fail = true;
    cfg.default_pp = PostProcessLevel::Download;
    cfg.categories.push(CategoryConfig {
        name: "special".into(),
        order: 1,
        pp: Some(PostProcessLevel::Download),
        script: Some("post.sh".into()),
        dir: "special_out".into(),
        priority: Some(Priority::Normal),
        groups: vec![],
    });
    cfg.servers.push(ServerConfig {
        name: "s1".into(),
        host: "127.0.0.1".into(),
        port: nntp_srv.addr.port(),
        connections: 1,
        timeout_secs: 5,
        ..ServerConfig::default()
    });
    cfg.notifications = vec![
        NotificationChannel {
            name: "bad_webhook".into(),
            enabled: true,
            kind: NotificationChannelKind::Webhook {
                url: http_srv.url("/webhook"),
                headers: HashMap::new(),
            },
            events: vec![NotifyEvent::Complete],
            categories: vec![],
        },
        NotificationChannel {
            name: "good_smtp".into(),
            enabled: true,
            kind: NotificationChannelKind::Smtp {
                host: "127.0.0.1".into(),
                port: smtp_srv.addr.port(),
                username: String::new(),
                password: String::new(),
                from: "nzbrush@local".into(),
                to: vec!["user@local".into()],
                template: Some("Event={event} Cat={category} Title={title}".into()),
                tls_mode: nzbrush_core::config::SmtpTlsMode::Plain,
                custom_ca_pem: None,
            },
            events: vec![NotifyEvent::Complete],
            categories: vec!["special".into()],
        },
        NotificationChannel {
            name: "good_script".into(),
            enabled: true,
            kind: NotificationChannelKind::Script {
                script_name: "notify.sh".into(),
            },
            events: vec![NotifyEvent::Complete, NotifyEvent::QueueDone],
            categories: vec![],
        },
    ];

    let engine = NzbEngine::new(cfg).unwrap();

    // 1. Pre-queue rejection produces NO job
    let rej = engine
        .add_nzb_bytes(
            "REJECT_me.nzb",
            fixture.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("REJECT_this".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!rej.accepted);
    assert!(rej.nzo_ids.is_empty());

    // 2. Pre-queue override -> renames job, sets cat=special, script=post.sh
    let add_ok = engine
        .add_nzb_bytes(
            "ov.nzb",
            fixture.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("OVERRIDE_me".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_ok = add_ok.nzo_ids[0].clone();
    let j_ok = engine.get_job(&nzo_ok).unwrap().unwrap();
    assert_eq!(j_ok.name, "PreRenamedJob");
    assert_eq!(j_ok.category, "special");
    assert_eq!(j_ok.script, "post.sh");

    // 3. Second job with failing script (script_can_fail = true -> Failed!)
    let add_fail = engine
        .add_nzb_bytes(
            "fail_sc.nzb",
            fixture.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("FailScriptJob".into()),
                script: Some("post_fail.sh".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_fail = add_fail.nzo_ids[0].clone();

    engine.run_until_idle().await.unwrap();

    // Assert results
    assert_eq!(
        engine.get_history_item(&nzo_ok).unwrap().unwrap().status,
        "Completed"
    );
    assert_eq!(
        engine.get_history_item(&nzo_fail).unwrap().unwrap().status,
        "Failed"
    );

    // Verify scriptlog redacted the API key secret!
    let logs = engine.get_script_logs(&nzo_ok).unwrap();
    assert_eq!(logs.len(), 1);
    assert!(logs[0].output.contains("***REDACTED***"));
    assert!(!logs[0].output.contains("apikey-secret-999"));

    // Verify probe log: argc=0 (NZBRUSH_* env vars, NO positional args), EOQ ran ONCE when queue emptied!
    let probe = std::fs::read_to_string(&probe_log).unwrap();
    assert!(
        probe.contains("POST argc=0"),
        "Post script must use NZBRUSH_* env vars: {probe}"
    );
    assert_eq!(
        probe.matches("EOQ status=finished").count(),
        1,
        "End-of-queue script must run exactly once when queue empties: {probe}"
    );
    assert!(probe.contains("NOTIFY type=complete cat=special"));

    // Verify notification fault isolation: webhook failed, SMTP & script STILL delivered!
    let emails = smtp_st.emails.lock().clone();
    assert_eq!(emails.len(), 1);
    assert!(emails[0].data.contains("Cat=special"));
    let deliv = engine.notification_records();
    assert!(deliv
        .iter()
        .any(|d| d.channel == "bad_webhook" && !d.success));
    assert!(deliv.iter().any(|d| d.channel == "good_smtp" && d.success));

    nntp_srv.shutdown();
    smtp_srv.shutdown();
    http_srv.shutdown();
}

#[tokio::test]
async fn rss_multi_feed_rules_dedup_cart_and_builtin_indexers() {
    let fixture = build_three_part_fixture();
    let dir = tempdir().unwrap();

    let http_st = Arc::new(MockHttpState::default());
    let http_srv = MockHttpServer::start(http_st.clone()).await;

    let nzb_url_1 = http_srv.url("/dl/item1.nzb");
    let nzb_url_2 = http_srv.url("/dl/item2.nzb");
    http_st.set_sticky(
        "/dl/item1.nzb",
        MockHttpReply::ok("application/x-nzb", fixture.nzb_xml.as_bytes().to_vec()),
    );
    http_st.set_sticky(
        "/dl/item2.nzb",
        MockHttpReply::ok("application/x-nzb", fixture.nzb_xml.as_bytes().to_vec()),
    );

    let feed1_v1 = format!(
        r#"<?xml version="1.0"?><rss version="2.0"><channel>
        <item><title>Alpha.Show.S01E01.1080p</title><guid>g-old-1</guid><link>{nzb_url_1}</link><enclosure url="{nzb_url_1}" length="500000000" type="application/x-nzb"/></item>
        </channel></rss>"#
    );
    let feed1_v2 = format!(
        r#"<?xml version="1.0"?><rss version="2.0"><channel>
        <item><title>Alpha.Show.S01E01.1080p</title><guid>g-old-1</guid><link>{nzb_url_1}</link><enclosure url="{nzb_url_1}" length="500000000" type="application/x-nzb"/></item>
        <item><title>Alpha.Show.S02E05.1080p.CAM</title><guid>g-rej-2</guid><link>{nzb_url_2}</link><enclosure url="{nzb_url_2}" length="500000000" type="application/x-nzb"/></item>
        <item><title>Alpha.Show.S02E05.1080p.WEB</title><guid>g-ok-3</guid><link>{nzb_url_2}</link><enclosure url="{nzb_url_2}" length="500000000" type="application/x-nzb"/></item>
        </channel></rss>"#
    );
    let cart_xml = format!(
        r#"<?xml version="1.0"?><rss version="2.0"><channel>
        <item><title>Cart.Release.2026</title><guid>cart-1</guid><link>{nzb_url_1}</link></item>
        </channel></rss>"#
    );

    // Feed 1 starts with v1; Feed 2 errors with 500 on first poll then recovers with cart_xml!
    http_st.set_sticky(
        "/rss/f1",
        MockHttpReply::ok("application/xml", feed1_v1.into_bytes()),
    );
    http_st.push_once(
        "/rss/f2",
        MockHttpReply {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            headers: vec![],
            body: b"upstream down".to_vec(),
        },
    );
    http_st.set_sticky(
        "/rss/f2",
        MockHttpReply::ok("application/xml", cart_xml.into_bytes()),
    );

    // Newznab indexers: idx1 returns hit, idx2 returns 500 (partial failure tolerance!)
    let idx_xml = format!(
        r#"<?xml version="1.0"?><rss version="2.0"><channel>
        <item><title>Indexed.Movie.2026</title><guid>idx-1</guid><link>{nzb_url_1}</link><category>Movies</category></item>
        </channel></rss>"#
    );
    http_st.set_sticky(
        "/idx/ok",
        MockHttpReply::ok("application/xml", idx_xml.into_bytes()),
    );
    http_st.set_sticky(
        "/idx/err",
        MockHttpReply {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            headers: vec![],
            body: b"err".to_vec(),
        },
    );

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.no_dupes = DupAction::Off;
    cfg.rss_feeds = vec![
        RssFeedConfig {
            name: "f1".into(),
            uri: http_srv.url("/rss/f1"),
            uris: Vec::new(),
            enabled: true,
            category: Some("tv".into()),
            pp: None,
            script: None,
            priority: None,
            filters: vec![
                RssFilterRule {
                    action: RssFilterAction::Reject,
                    pattern: "*CAM*".into(),
                    category: None,
                    pp: None,
                    script: None,
                    priority: None,
                    enabled: true,
                },
                RssFilterRule {
                    action: RssFilterAction::Requires,
                    pattern: "re:1080p".into(),
                    category: None,
                    pp: None,
                    script: None,
                    priority: None,
                    enabled: true,
                },
                RssFilterRule {
                    action: RssFilterAction::FromSeasonEpisode,
                    pattern: "Alpha Show S02E01".into(),
                    category: None,
                    pp: None,
                    script: None,
                    priority: None,
                    enabled: true,
                },
                RssFilterRule {
                    action: RssFilterAction::Accept,
                    pattern: "*Alpha*".into(),
                    category: Some("tv".into()),
                    pp: None,
                    script: None,
                    priority: None,
                    enabled: true,
                },
            ],
            is_cart: false,
            allow_duplicates: false,
        },
        RssFeedConfig {
            name: "f2_cart".into(),
            uri: http_srv.url("/rss/f2"),
            uris: Vec::new(),
            enabled: true,
            category: Some("movies".into()),
            pp: None,
            script: None,
            priority: None,
            filters: vec![],
            is_cart: true,
            allow_duplicates: false,
        },
    ];
    cfg.indexers = vec![
        IndexerConfig {
            name: "idx_good".into(),
            url: http_srv.url("/idx/ok"),
            api_key: "k1".into(),
            enabled: true,
            categories: vec![],
        },
        IndexerConfig {
            name: "idx_bad".into(),
            url: http_srv.url("/idx/err"),
            api_key: "k2".into(),
            enabled: true,
            categories: vec![],
        },
    ];

    let engine = NzbEngine::new(cfg).unwrap();

    // Poll 1: f2 fails with 500, f1 STILL succeeds and seeds g-old-1 as "seen" (0 auto-downloads!)
    let p1 = engine.poll_rss(false).await.unwrap();
    assert_eq!(p1.feeds_polled, 2);
    assert_eq!(p1.feeds_failed.len(), 1);
    assert!(
        p1.items_enqueued.is_empty(),
        "Initial feed poll must not auto-download old items"
    );

    // Poll 2: f1 updated to v2 (CAM rejected, WEB accepted!), f2 recovers as cart (enqueues & clears!)
    http_st.set_sticky(
        "/rss/f1",
        MockHttpReply::ok("application/xml", feed1_v2.into_bytes()),
    );
    let p2 = engine.poll_rss(false).await.unwrap();
    assert!(p2.feeds_failed.is_empty());
    assert_eq!(p2.items_enqueued.len(), 2);
    assert!(p2.items_enqueued.iter().any(|(_, t, _)| t.contains("WEB")));
    assert!(p2
        .items_enqueued
        .iter()
        .any(|(_, t, _)| t.contains("Cart.Release")));
    assert!(
        engine.list_rss_items("f2_cart").unwrap().is_empty(),
        "Cart feed clears stored items after fetch"
    );

    // Poll 3 with same f1: already-seen GUIDs skipped when allow_duplicates=false
    let p3 = engine.poll_rss(false).await.unwrap();
    assert_eq!(
        p3.items_enqueued
            .iter()
            .filter(|(f, _, _)| f == "f1")
            .count(),
        0
    );

    // allow_duplicates=true on f1 allows re-downloading matching items!
    engine.update_config(|c| c.rss_feeds[0].allow_duplicates = true);
    let p4 = engine.poll_rss(false).await.unwrap();
    assert_eq!(
        p4.items_enqueued
            .iter()
            .filter(|(f, _, _)| f == "f1")
            .count(),
        1
    );

    // Built-in Indexer search: partial failure tolerated, direct enqueue from hit
    let search = engine.search_indexers("Movie", None, 0, 10).await;
    assert_eq!(search.items.len(), 1);
    assert_eq!(search.errors.len(), 1);
    assert_eq!(search.items[0].title, "Indexed.Movie.2026");

    let add_from_idx = engine
        .add_nzb_url(
            &search.items[0].download_url,
            AddJobOptions {
                name: Some(search.items[0].title.clone()),
                source_kind: "indexer".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(add_from_idx.accepted);

    http_srv.shutdown();
}

#[tokio::test]
async fn api_contract_auth_backup_schedule_migration_and_client_flow() {
    let fixture = build_three_part_fixture();
    let dir = tempdir().unwrap();

    let nntp_st = Arc::new(MockNntpState::default());
    nntp_st.insert_articles(fixture.articles.clone());
    let nntp_srv = MockNntpServer::start_plain(nntp_st).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.api_key = "full-api-key".into();
    cfg.nzb_key = "only-nzb-key".into();
    cfg.default_pp = PostProcessLevel::Download;
    cfg.servers.push(ServerConfig {
        name: "primary".into(),
        host: "127.0.0.1".into(),
        port: nntp_srv.addr.port(),
        connections: 2,
        timeout_secs: 5,
        ..ServerConfig::default()
    });
    cfg.schedules.push(ScheduleItem {
        id: "midnight_limit".into(),
        enabled: true,
        days: vec![],
        hour: 0,
        minute: 0,
        priority: 10,
        action: ScheduleAction::SpeedLimit { bps: 512_000 },
    });

    let engine = NzbEngine::new(cfg).unwrap();
    let (addr, srv_h) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Version (JSON & XML)
    let v_json: Value = client
        .get(format!("{base}?mode=version"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v_json["version"], nzbrush_api::handlers::API_VERSION);

    let v_xml = client
        .get(format!("{base}?mode=version&output=xml"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(v_xml.contains(&format!(
        "<version>{}</version>",
        nzbrush_api::handlers::API_VERSION
    )));

    // 2. Three key scopes: none -> 401, wrong -> 401, nzbkey -> addfile ok / queue 403, apikey -> ok
    assert_eq!(
        client
            .get(format!("{base}?mode=queue"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{base}?mode=queue&apikey=wrong"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{base}?mode=queue&apikey=only-nzb-key"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Upload via `nzbkey` using BOTH multipart field names (`name` and `nzbfile`)
    let form1 = multipart::Form::new().part(
        "name",
        multipart::Part::bytes(fixture.nzb_xml.as_bytes().to_vec()).file_name("via_name.nzb"),
    );
    let r1: Value = client
        .post(format!(
            "{base}?mode=addfile&apikey=only-nzb-key&nzbname=ClientJob1"
        ))
        .multipart(form1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["status"], true);
    let id1 = r1["nzo_ids"][0].as_str().unwrap().to_string();

    let form2 = multipart::Form::new().part(
        "nzbfile",
        multipart::Part::bytes(fixture.nzb_xml.as_bytes().to_vec()).file_name("via_nzbfile.nzb"),
    );
    let r2: Value = client
        .post(format!(
            "{base}?mode=addfile&apikey=full-api-key&nzbname=ClientJob2"
        ))
        .multipart(form2)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["status"], true);
    let id2 = r2["nzo_ids"][0].as_str().unwrap().to_string();

    // 3. Queue inspection, pagination, switch order, get_files
    let q_page: Value = client
        .get(format!(
            "{base}?mode=queue&apikey=full-api-key&start=0&limit=1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_page["queue"]["slots"].as_array().unwrap().len(), 1);
    assert_eq!(q_page["queue"]["noofslots"], 2);
    assert_eq!(q_page["queue"]["noofslots_total"], 2);

    // Switch job2 to position 0
    client
        .get(format!(
            "{base}?mode=switch&apikey=full-api-key&value={id2}&value2=0"
        ))
        .send()
        .await
        .unwrap();
    let q_after: Value = client
        .get(format!("{base}?mode=queue&apikey=full-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_after["queue"]["slots"][0]["nzo_id"], id2);

    let files_resp: Value = client
        .get(format!(
            "{base}?mode=get_files&apikey=full-api-key&value={id1}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(files_resp["files"][0]["filename"], "payload.bin");

    // 4. Execute downloads & check history schema (deprecated fields MUST be absent!)
    engine.run_until_idle().await.unwrap();

    let hist: Value = client
        .get(format!("{base}?mode=history&apikey=full-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let slots = hist["history"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 2);
    let first = slots[0].as_object().unwrap();
    for removed in ["completeness", "meta", "series", "id", "script_log"] {
        assert!(
            !first.contains_key(removed),
            "History schema MUST omit deprecated field '{removed}'"
        );
    }
    assert_eq!(first["status"], "Completed");

    // 5. Check `server_stats` has `articles_failed`
    let stats: Value = client
        .get(format!("{base}?mode=server_stats&apikey=full-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pstats = &stats["servers"]["primary"];
    let tried_total: u64 = pstats["articles_tried"]
        .as_object()
        .expect("articles_tried should be per-day object")
        .values()
        .filter_map(|v| v.as_u64())
        .sum();
    let failed_total: u64 = pstats["articles_failed"]
        .as_object()
        .expect("articles_failed should be per-day object")
        .values()
        .filter_map(|v| v.as_u64())
        .sum();
    assert!(tried_total >= 6);
    assert_eq!(failed_total, 0);

    // 6. Archive & scriptlog & config_lock
    client
        .get(format!(
            "{base}?mode=history&name=archive&value={id1}&apikey=full-api-key"
        ))
        .send()
        .await
        .unwrap();
    let arch_hist: Value = client
        .get(format!("{base}?mode=history&archive=1&apikey=full-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(arch_hist["history"]["noofslots"], 1);

    let sl: Value = client
        .get(format!(
            "{base}?mode=scriptlog&name={id1}&apikey=full-api-key"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(sl.get("scriptlog").is_some());

    engine.update_config(|c| c.config_lock = true);
    let locked = client
        .get(format!(
            "{base}?mode=set_config&keyword=speedlimit&value=100&apikey=full-api-key"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status(), 403);
    engine.update_config(|c| c.config_lock = false);

    // 7. Backup & restore + Schedule boundary execution + Legacy INI migration
    let backup_path = dir.path().join("state_backup.db");
    let b_resp: Value = client
        .get(format!(
            "{base}?mode=backup&value={}&apikey=full-api-key",
            backup_path.display()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(b_resp["status"], true);
    assert!(backup_path.exists());

    // Delete history, then restore from backup -> history returns without re-publishing!
    engine.purge_history().unwrap();
    let r_resp: Value = client
        .get(format!(
            "{base}?mode=restore&value={}&apikey=full-api-key",
            backup_path.display()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_resp["status"], true);
    assert_eq!(
        engine.list_history(false, false, None, None).unwrap().len(),
        1
    );

    // Schedule boundary test at local 00:00
    let midnight = local_timezone()
        .to_ambiguous_timestamp(jiff::civil::date(2026, 12, 3).at(0, 0, 0, 0))
        .compatible()
        .unwrap();
    assert_eq!(engine.run_schedules_at(midnight).await.unwrap(), 1);
    assert_eq!(engine.diagnostics().bandwidth_limit_bps, 512_000);

    // Legacy INI migration test with redacted secrets report
    let sample_ini = r#"
[misc]
port = 9090
api_key = supersecretapikey
nzb_key = supersecretnzbkey
url_base = /nzb
allow_incomplete_nzb = 1
[servers]
[[news.example]]
host = news.example.invalid
port = 563
ssl = 1
connections = 12
priority = 0
username = bob
password = topsecretpw
[categories]
[[movies]]
order = 1
pp = 3
dir = movies_dir
newzbin = alt.binaries.movies*
"#;
    let (migrated, mig_report) = import_legacy_ini(sample_ini, dir.path().join("mig")).unwrap();
    assert_eq!(migrated.port, 9090);
    assert_eq!(migrated.url_base, "/nzb");
    assert_eq!(migrated.servers.len(), 1);
    assert_eq!(migrated.servers[0].connections, 12);
    assert!(mig_report.redacted_secrets_count >= 3);
    let rep_json = serde_json::to_string(&mig_report).unwrap();
    assert!(!rep_json.contains("supersecretapikey"));
    assert!(!rep_json.contains("topsecretpw"));

    srv_h.abort();
    nntp_srv.shutdown();
}
