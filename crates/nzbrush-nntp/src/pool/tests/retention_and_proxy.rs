use super::*;

#[tokio::test]
async fn test_body_unsolicited_multiline_220_never_checks_in_dirty_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_srv = Arc::clone(&conn_count);

    let srv = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let seq = conn_count_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                if w.write_all(b"200 Mock Ready\r\n").await.is_err() {
                    return;
                }
                let mut br = BufReader::new(r);
                let mut line = String::new();
                while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let cmd = line.trim().to_string();
                    line.clear();
                    if cmd.starts_with("QUIT") {
                        let _ = w.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                    if cmd == "BODY <bad220@test>" && seq == 0 {
                        // Unsolicited 220 multiline reply leaves unread body bytes on wire!
                        let _ = w
                            .write_all(
                                b"220 0 <bad220@test>\r\nHeader: 1\r\n\r\nundrained-body\r\n.\r\n",
                            )
                            .await;
                        let _ = w.flush().await;
                    } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                        let resp = format!("222 0 {mid}\r\nclean-payload\r\n.\r\n");
                        let _ = w.write_all(resp.as_bytes()).await;
                        let _ = w.flush().await;
                    }
                }
            });
        }
    });

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("p1", port, 0, 1, 3)],
        ProxyConfig::default(),
        3,
        1,
        0,
        &[],
    ));

    // Pipelined batch with max_art_tries = 1: <bad220@test> gets Protocol error, socket is closed
    // (NOT checked into idle_conns), and innocent trailing <good2@test> reconnects cleanly!
    let batch = pool
        .fetch_batch(
            &[
                "<good0@test>".to_string(),
                "<bad220@test>".to_string(),
                "<good2@test>".to_string(),
            ],
            None,
            None,
        )
        .await;
    assert_eq!(batch.results[0].as_ref().unwrap().1, b"clean-payload\r\n");
    assert!(matches!(batch.results[1], Err(NntpError::Protocol(_))));
    assert_eq!(batch.results[2].as_ref().unwrap().1, b"clean-payload\r\n");
    assert_eq!(
        conn_count.load(Ordering::SeqCst),
        2,
        "desynchronized 220 connection must be closed and replaced by a fresh TCP connection"
    );

    srv.abort();
}

#[tokio::test]
async fn test_ensure_group_handles_411_vs_errors_without_pipelining_on_dirty_socket() {
    // 1. 411 ("no such newsgroup") keeps socket synchronized without falsely updating active_group.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let group_cmds = Arc::new(Mutex::new(Vec::<String>::new()));
        let group_cmds_srv = Arc::clone(&group_cmds);
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);

        let srv = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let glog = Arc::clone(&group_cmds_srv);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Ready\r\n").await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim().to_string();
                        line.clear();
                        if let Some(g) = cmd.strip_prefix("GROUP ") {
                            glog.lock().push(g.to_string());
                            if g == "alt.missing" {
                                let _ = w.write_all(b"411 No such newsgroup\r\n").await;
                            } else {
                                let _ =
                                    w.write_all(format!("211 1 1 1 {g}\r\n").as_bytes()).await;
                            }
                        } else if let Some(mid) = cmd.strip_prefix("STAT ") {
                            let _ = w.write_all(format!("223 0 {mid}\r\n").as_bytes()).await;
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let _ = w
                                .write_all(format!("222 0 {mid}\r\nok\r\n.\r\n").as_bytes())
                                .await;
                        }
                        let _ = w.flush().await;
                    }
                });
            }
        });

        let mut cfg = make_server_cfg("grp_srv", port, 0, 1, 1);
        cfg.send_group = true;
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));

        assert!(pool
            .stat_article("<s1@test>", Some("alt.missing"), None)
            .await
            .unwrap());

        let (wtx, wrx) = mpsc::channel(8);
        let (rtx, mut rrx) = mpsc::channel(8);
        for (id, grp) in [(0, "alt.valid"), (1, "alt.missing"), (2, "alt.missing")] {
            wtx.send(DynamicWorkItem {
                item: FetchWorkItem {
                    id,
                    message_id: format!("<g{id}@test>"),
                    expected_bytes: 0,
                },
                group: Some(grp.to_string()),
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
        }
        drop(wtx);
        let sum = pool
            .fetch_stream_dynamic(wrx, FetchStreamOptions::default(), rtx, StreamControl::new())
            .await;
        assert!(sum.cancelled_items.is_empty());
        let mut ok_count = 0;
        while let Some(r) = rrx.recv().await {
            assert!(r.outcome.is_ok());
            ok_count += 1;
        }
        assert_eq!(ok_count, 3);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "411 must reuse the synchronized socket"
        );
        // Because item 1's `GROUP alt.missing` returned 411, `active_group` stayed `"alt.valid"`
        // rather than falsely recording `"alt.missing"`, so item 2 re-attempted `GROUP alt.missing`.
        assert_eq!(
            group_cmds.lock().as_slice(),
            &["alt.missing", "alt.valid", "alt.missing", "alt.missing"]
        );
        srv.abort();
    }

    // 2. Non-411 errors on GROUP (480 AuthFailed, 502 ConnectionLimit, 500 Protocol) MUST abort
    //    before sending STAT or BODY and close the connection!
    for (group_reply, expect_kind) in [
        ("480 Authentication required", "auth"),
        ("502 Too many connections", "limit"),
        ("500 Command unrecognized", "proto"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let saw_stat_or_body = Arc::new(AtomicBool::new(false));
        let saw_flag = Arc::clone(&saw_stat_or_body);
        let reply = group_reply.to_string();

        let srv = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let flag = Arc::clone(&saw_flag);
                let reply = reply.clone();
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Ready\r\n").await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim().to_string();
                        line.clear();
                        if cmd.starts_with("GROUP ") {
                            let _ = w.write_all(format!("{reply}\r\n").as_bytes()).await;
                            let _ = w.flush().await;
                        } else if cmd.starts_with("STAT ") || cmd.starts_with("BODY ") {
                            flag.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                });
            }
        });

        let mut cfg = make_server_cfg("grp_fail", port, 0, 1, 2);
        cfg.send_group = true;
        let pool = ProviderPool::new(vec![cfg], ProxyConfig::default(), 2, 1, 0, &[]);
        pool.set_connection_limit_backoff_base(Duration::from_millis(20));

        let stat_err = pool
            .stat_article("<never-sent@test>", Some("alt.test"), None)
            .await
            .unwrap_err();
        match expect_kind {
            "auth" => assert!(matches!(stat_err, NntpError::AuthFailed(_))),
            "limit" => assert!(matches!(stat_err, NntpError::ConnectionLimit(_))),
            _ => assert!(matches!(stat_err, NntpError::Protocol(_))),
        }
        assert!(
            !saw_stat_or_body.load(Ordering::SeqCst),
            "must NOT send STAT after GROUP failed with {group_reply}"
        );
        assert_eq!(pool.active_connection_count(), 0);

        pool.reset_provider_failures_on_manual_resume();
        let batch = pool
            .fetch_batch(&["<b1@test>".to_string()], Some("alt.test"), None)
            .await;
        assert!(batch.results[0].is_err());
        assert!(
            !saw_stat_or_body.load(Ordering::SeqCst),
            "must NOT pipeline BODY after GROUP failed with {group_reply}"
        );
        assert_eq!(pool.active_connection_count(), 0);
        srv.abort();
    }
}

#[tokio::test]
async fn test_stat_article_retention_promoted_tier_preserves_auth_lock_and_limit_backoff() {
    let now = Timestamp::now().as_second();
    let old_date = Some(now - 500 * 86_400);
    let fresh_date = Some(now - 5 * 86_400);

    // P1 (prio=0, retention=100d, misses 430), B2 (prio=1, retention=3000d), B3 (prio=2, retention=4000d, misses 430)
    let (port_p1, srv_p1) = spawn_mock_nntp(MockServerState::new(HashMap::new())).await;
    let (port_b3, srv_b3) = spawn_mock_nntp(MockServerState::new(HashMap::new())).await;

    // Subcase A: B2 fails auth -> old_date STAT returns AuthFailed on live failure AND while locked,
    // whereas fresh_date STAT (served by P1) returns Ok(false).
    {
        let mut st_b2 = Arc::try_unwrap(MockServerState::new(HashMap::new()))
            .ok()
            .unwrap();
        st_b2.auth_fail_502 = true;
        let (port_b2, srv_b2) = spawn_mock_nntp(Arc::new(st_b2)).await;

        let mut cfg_p1 = make_server_cfg("p1_short", port_p1, 0, 1, 1);
        cfg_p1.retention_days = 100;
        let mut cfg_b2 = make_server_cfg("b2_mid", port_b2, 1, 1, 1);
        cfg_b2.retention_days = 3000;
        cfg_b2.username = "user".into();
        cfg_b2.password = "bad".into();
        let mut cfg_b3 = make_server_cfg("b3_long", port_b3, 2, 1, 1);
        cfg_b3.retention_days = 4000;

        let pool = ProviderPool::new(
            vec![cfg_p1, cfg_b2, cfg_b3],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        );

        // 1st old STAT: B2 fails auth live, B3 returns 430 -> must surface B2 AuthFailed!
        let err1 = pool
            .stat_article("<old-1@test>", None, old_date)
            .await
            .expect_err("retention-promoted B2 auth failure must not be masked by B3 430");
        assert!(matches!(err1, NntpError::AuthFailed(_)));

        // 2nd old STAT: B2 is now skipped from priority_groups due to auth cooldown, B3 returns 430 ->
        // must STILL surface B2 AuthFailed!
        let err2 = pool
            .stat_article("<old-2@test>", None, old_date)
            .await
            .expect_err("locked retention-promoted B2 must still invalidate B3 430 miss");
        assert!(matches!(err2, NntpError::AuthFailed(_)));

        // Fresh STAT: P1 (prio=0) IS in retention and returns 430 -> Ok(false)!
        assert!(!pool
            .stat_article("<fresh@test>", None, fresh_date)
            .await
            .expect("healthy P1 430 on fresh post must not be blocked by B2 backup auth cooldown"));

        srv_b2.abort();
    }

    // Subcase B: B2 is in active 502 limit backoff while B3 misses 430 -> old_date STAT returns ConnectionLimit!
    {
        let mut st_b2 = Arc::try_unwrap(MockServerState::new(HashMap::new()))
            .ok()
            .unwrap();
        st_b2.auth_502_custom = Some((
            "Too many connections".to_string(),
            Arc::new(AtomicUsize::new(usize::MAX)),
        ));
        let (port_b2, srv_b2) = spawn_mock_nntp(Arc::new(st_b2)).await;

        let mut cfg_p1 = make_server_cfg("p1_short", port_p1, 0, 1, 1);
        cfg_p1.retention_days = 100;
        let mut cfg_b2 = make_server_cfg("b2_mid", port_b2, 1, 1, 1);
        cfg_b2.retention_days = 3000;
        cfg_b2.username = "user".into();
        cfg_b2.password = "pw".into();
        let mut cfg_b3 = make_server_cfg("b3_long", port_b3, 2, 1, 1);
        cfg_b3.retention_days = 4000;

        let pool = ProviderPool::new(
            vec![cfg_p1, cfg_b2, cfg_b3],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        );
        pool.set_connection_limit_backoff_base(Duration::from_secs(5));

        let err1 = pool
            .stat_article("<old-lim-1@test>", None, old_date)
            .await
            .unwrap_err();
        assert!(matches!(err1, NntpError::ConnectionLimit(_)));

        // 2nd call while B2 is actively backed off and omitted from `priority_groups(old_date)`:
        let err2 = pool
            .stat_article("<old-lim-2@test>", None, old_date)
            .await
            .expect_err("backed-off top eligible B2 must not return Ok(false) on B3 430");
        assert!(matches!(err2, NntpError::ConnectionLimit(_)));

        srv_b2.abort();
    }

    srv_p1.abort();
    srv_b3.abort();
}

#[tokio::test]
async fn test_fetch_stream_by_file_bogus_old_date_fallback_and_retention_promoted_auth_and_optional_502(
) {
    let now = Timestamp::now().as_second();
    let fresh_date = Some(now - 5 * 86_400);
    let old_date = Some(now - 500 * 86_400);
    let bogus_2000_date = Some(946_684_800); // 2000-01-01T00:00:00Z (~9700+ days old)

    // 1. Bogus old `<file date="946684800">` fallback: all servers have retention_days = 3000,
    //    so 0 servers match 946684800 -> pool skips retention exclusion and fetches BODY!
    {
        let mut bodies = HashMap::new();
        bodies.insert("<fresh@test>".to_string(), b"fresh-body\r\n".to_vec());
        bodies.insert("<bogus@test>".to_string(), b"bogus-dated-body\r\n".to_vec());
        let (port, srv) = spawn_mock_nntp(MockServerState::new(bodies)).await;

        let mut cfg = make_server_cfg("main3000", port, 0, 1, 2);
        cfg.retention_days = 3000;
        let pool = Arc::new(ProviderPool::new(
            vec![cfg],
            ProxyConfig::default(),
            2,
            1,
            0,
            &[],
        ));

        let (wtx, wrx) = mpsc::channel(8);
        let (rtx, mut rrx) = mpsc::channel(8);
        wtx.send((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: 0,
                    message_id: "<fresh@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            },
            fresh_date,
        ))
        .await
        .unwrap();
        wtx.send((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: 1,
                    message_id: "<bogus@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            },
            bogus_2000_date,
        ))
        .await
        .unwrap();
        drop(wtx);

        let sum = pool
            .fetch_stream_by_file(
                wrx,
                FetchStreamOptions {
                    post_date: fresh_date,
                    ..Default::default()
                },
                rtx,
                StreamControl::new(),
            )
            .await;
        assert!(sum.cancelled_items.is_empty());
        let mut got = HashMap::new();
        while let Some(r) = rrx.recv().await {
            got.insert(r.id, r.outcome.expect("bogus old date must fetch BODY"));
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[&1], b"bogus-dated-body\r\n");
        srv.abort();
    }

    // 2. Mid-stream auth failure on g_idx = 1 (B2) after healthy 430 on P1 for fresh item,
    //    followed by retention-excluded old item where B2 is the sole eligible server:
    //    old item MUST stop with `summary.auth_failure` (B2) instead of fake 430!
    {
        let (port_p1, srv_p1) = spawn_mock_nntp(MockServerState::new(HashMap::new())).await;
        let mut st_b2 = Arc::try_unwrap(MockServerState::new(HashMap::new()))
            .ok()
            .unwrap();
        st_b2.auth_fail_502 = true;
        let (port_b2, srv_b2) = spawn_mock_nntp(Arc::new(st_b2)).await;

        let mut cfg_p1 = make_server_cfg("p1_short", port_p1, 0, 1, 1);
        cfg_p1.retention_days = 30;
        let mut cfg_b2 = make_server_cfg("b2_long", port_b2, 1, 1, 1);
        cfg_b2.retention_days = 3000;
        cfg_b2.username = "u".into();
        cfg_b2.password = "bad".into();

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_p1, cfg_b2],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));

        let (wtx, wrx) = mpsc::channel(8);
        let (rtx, mut rrx) = mpsc::channel(8);
        let stream_task = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move {
                pool.fetch_stream_by_file(
                    wrx,
                    FetchStreamOptions {
                        post_date: fresh_date,
                        ..Default::default()
                    },
                    rtx,
                    StreamControl::new(),
                )
                .await
            }
        });

        // Item 0 (fresh): P1 answers 430, fails over to B2 (g_idx = 1) which fails auth ->
        // emits 430 for item 0 while recording `group_auth_hit` on group 1.
        wtx.send((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: 0,
                    message_id: "<fresh-miss@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            },
            fresh_date,
        ))
        .await
        .unwrap();
        let res0 = tokio::time::timeout(Duration::from_secs(3), rrx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res0.id, 0);
        assert!(matches!(res0.outcome, Err(NntpError::ArticleNotFound)));

        // Item 1 (old): P1 is retention-excluded, so B2 (g_idx = 1) is the sole eligible server!
        wtx.send((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: 1,
                    message_id: "<old-needs-b2@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            },
            old_date,
        ))
        .await
        .unwrap();
        drop(wtx);

        assert!(
            rrx.recv().await.is_none(),
            "old item must NOT emit fake ArticleNotFound when sole eligible B2 failed auth"
        );
        let sum = stream_task.await.unwrap();
        let af = sum
            .auth_failure
            .expect("must report auth_failure on retention-promoted B2");
        assert_eq!(af.server_name, "b2_long");
        assert_eq!(sum.cancelled_items.len(), 1);
        assert_eq!(sum.cancelled_items[0].id, 1);

        srv_p1.abort();
        srv_b2.abort();
    }

    // 3. Optional long-retention server (`optional = true`, g_idx = 1) that is the SOLE
    //    retention-eligible server for an old file defers (`ProviderDeferred`) on 502 instead
    //    of `SkipOptional` -> fake 430!
    {
        let mut p1_bodies = HashMap::new();
        p1_bodies.insert("<fresh-ok@test>".to_string(), b"fresh-ok\r\n".to_vec());
        let (port_p1, srv_p1) = spawn_mock_nntp(MockServerState::new(p1_bodies)).await;

        let mut st_opt = Arc::try_unwrap(MockServerState::new(HashMap::new()))
            .ok()
            .unwrap();
        st_opt.auth_502_custom = Some((
            "Too many connections".to_string(),
            Arc::new(AtomicUsize::new(usize::MAX)),
        ));
        let (port_opt, srv_opt) = spawn_mock_nntp(Arc::new(st_opt)).await;

        let mut cfg_p1 = make_server_cfg("p1_short", port_p1, 0, 1, 1);
        cfg_p1.retention_days = 30;
        let mut cfg_opt = make_server_cfg("opt_long", port_opt, 1, 1, 1);
        cfg_opt.optional = true;
        cfg_opt.retention_days = 3000;
        cfg_opt.username = "u".into();
        cfg_opt.password = "p".into();

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_p1, cfg_opt],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(50));

        let (wtx, wrx) = mpsc::channel(8);
        let (rtx, mut rrx) = mpsc::channel(8);
        wtx.send((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: 0,
                    message_id: "<fresh-ok@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            },
            fresh_date,
        ))
        .await
        .unwrap();
        wtx.send((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: 1,
                    message_id: "<old-on-opt@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            },
            old_date,
        ))
        .await
        .unwrap();
        drop(wtx);

        let sum = pool
            .fetch_stream_by_file(
                wrx,
                FetchStreamOptions {
                    post_date: fresh_date,
                    ..Default::default()
                },
                rtx,
                StreamControl::new(),
            )
            .await;

        let mut outcomes = HashMap::new();
        while let Some(r) = rrx.recv().await {
            outcomes.insert(r.id, (r.outcome, r.tried_providers));
        }
        assert!(outcomes[&0].0.is_ok());
        assert!(
            matches!(outcomes[&1].0, Err(NntpError::ProviderDeferred(_))),
            "sole retention-eligible optional provider must defer on 502, got {:?}",
            outcomes[&1].0
        );
        assert!(
            outcomes[&1].1.is_empty(),
            "502-deferred provider must not pollute tried_providers: {:?}",
            outcomes[&1].1
        );
        let tu = sum
            .temporary_unavailable
            .expect("summary must surface temporary_unavailable for sole optional 502");
        assert_eq!(tu.server_name, "opt_long");
        assert_eq!(tu.scope, ProviderWaitScope::JobOnly);
        assert!(tu.wave_id >= 1);

        srv_p1.abort();
        srv_opt.abort();
    }
}

#[tokio::test]
async fn test_apply_network_config_and_upsert_server_drain_idle_reset_auth_and_resize_slots() {
    let mut bodies = HashMap::new();
    bodies.insert("<warm@test>".to_string(), b"warm-body\r\n".to_vec());
    let st = MockServerState::new(bodies);
    let (port, srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = ProviderPool::new(
        vec![make_server_cfg("s1", port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        1,
        0,
        &[],
    );

    // 1. Warm an idle connection and check metrics (`active == 1, idle == 1`).
    assert!(pool.stat_article("<warm@test>", None, None).await.unwrap());
    let m1 = pool.server_runtime_metrics();
    assert_eq!(m1["s1"].0, 1);
    assert_eq!(m1["s1"].1, 1);

    // 2. Switch proxy to a mock HTTP CONNECT proxy returning 407 -> drains idle conn (`active == 0`)
    //    and locks auth on 407.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = proxy_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
                .await;
        }
    });

    pool.apply_network_config(
        ProxyConfig {
            http_proxy: Some(format!("http://{proxy_addr}")),
            nntp_over_http_connect: true,
            ..Default::default()
        },
        0,
    );
    assert_eq!(
        pool.active_connection_count(),
        0,
        "apply_network_config must drain stale idle connections and decrement active_conns"
    );

    let err_407 = pool
        .stat_article("<warm@test>", None, None)
        .await
        .unwrap_err();
    assert!(matches!(err_407, NntpError::AuthFailed(_)));
    let p_rt = pool.providers.lock()[0].clone();
    assert!(p_rt.is_auth_locked());
    proxy_srv.await.unwrap();

    // 3. `apply_network_config` back to direct proxy resets auth lock immediately without manual resume!
    pool.apply_network_config(ProxyConfig::default(), 0);
    assert!(
        !p_rt.is_auth_locked(),
        "proxy config change must clear proxy auth lock immediately"
    );
    assert!(pool.stat_article("<warm@test>", None, None).await.unwrap());
    assert_eq!(pool.server_runtime_metrics()["s1"].1, 1);

    // 4. `upsert_server` drains idle conns (`active == 0`) and dynamically scales `ConnSlots` up & down!
    pool.upsert_server(make_server_cfg("s1", port, 0, 3, 1));
    assert_eq!(pool.active_connection_count(), 0);
    assert_eq!(pool.server_runtime_metrics()["s1"].1, 0);

    let p1 = p_rt.acquire_permit().await.unwrap();
    let p2 = p_rt.acquire_permit().await.unwrap();
    let p3 = p_rt.acquire_permit().await.unwrap();
    assert!(!p_rt.has_idle_capacity());

    // Shrink `connections` from 3 -> 1 while all 3 permits are checked out!
    pool.upsert_server(make_server_cfg("s1", port, 0, 1, 1));
    drop(p1);
    drop(p2);
    // Still 1 permit (`p3`) held -> capacity is 1, so a new acquire must NOT succeed until `p3` drops!
    assert!(
        tokio::time::timeout(Duration::from_millis(30), p_rt.acquire_permit())
            .await
            .is_err(),
        "shrunk ConnSlots (cap=1) must not issue a 2nd concurrent permit while 1 is still held"
    );
    drop(p3);

    let p_after = tokio::time::timeout(Duration::from_secs(1), p_rt.acquire_permit())
        .await
        .expect("1 permit must become available once all 3 old permits drop")
        .unwrap();
    assert!(!p_rt.has_idle_capacity());
    drop(p_after);

    srv.abort();
}

#[tokio::test]
async fn test_post_connect_502_and_480_do_not_reset_backoff_and_failover_limit_escalates_wave() {
    // 1. Server accepts TCP + 200 greeting, then rejects BODY with `502 Too many connections`:
    //    must NOT bump `success_epoch` or reset `limit_pause_rounds`, escalating 15s -> 30s -> 60s!
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Post-connect limit mock\r\n").await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim().to_string();
                        line.clear();
                        if cmd.starts_with("BODY ") {
                            let _ = w.write_all(b"502 Too many connections\r\n").await;
                            let _ = w.flush().await;
                            break;
                        }
                    }
                });
            }
        });

        // Also include a backup returning 430 so this exercises `FailoverCarryingLimit` -> 430 wave escalation!
        let (port_backup, srv_backup) =
            spawn_mock_nntp(MockServerState::new(HashMap::new())).await;

        let pool = Arc::new(ProviderPool::new(
            vec![
                make_server_cfg("primary", port, 0, 1, 1),
                make_server_cfg("backup", port_backup, 1, 1, 1),
            ],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));
        // Production-scale base (>= 1s) so pause escalation steps 15s -> 30s -> 60s.
        pool.set_connection_limit_backoff_base(Duration::from_secs(1));

        let mut seen_waves = Vec::new();
        for _ in 0..3 {
            let (wtx, wrx) = mpsc::channel(4);
            let (rtx, _rrx) = mpsc::channel(4);
            wtx.send(DynamicWorkItem {
                item: FetchWorkItem {
                    id: 0,
                    message_id: "<post-conn-502@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            })
            .await
            .unwrap();
            drop(wtx);

            let sum = pool
                .fetch_stream_dynamic(
                    wrx,
                    FetchStreamOptions::default(),
                    rtx,
                    StreamControl::new(),
                )
                .await;
            let tu = sum
                .temporary_unavailable
                .expect("FailoverCarryingLimit + backup 430 must surface TemporaryProviderUnavailable");
            assert_eq!(tu.server_name, "primary");
            assert_eq!(
                pool.provider_success_epoch("primary"),
                0,
                "200 greeting followed by 502 on BODY must NEVER bump success_epoch"
            );
            seen_waves.push((tu.wave_id, tu.retry_after_secs));
            pool.clear_provider_backoffs_for_auto_retry();
        }
        assert_eq!(
            seen_waves,
            vec![(1, 15), (2, 30), (3, 60)],
            "post-connect 502 + FailoverCarryingLimit must escalate wave_id and retry_after_secs"
        );

        srv.abort();
        srv_backup.abort();
    }

    // 2. FailoverCarryingLimit must NOT push the 502-limited primary into `tried_providers` when
    //    backup delivers a corrupt yEnc payload (or valid body)!
    {
        let mut st_primary = Arc::try_unwrap(MockServerState::new(HashMap::new()))
            .ok()
            .unwrap();
        st_primary.auth_502_custom = Some((
            "Too many connections".to_string(),
            Arc::new(AtomicUsize::new(usize::MAX)),
        ));
        let (port_p, srv_p) = spawn_mock_nntp(Arc::new(st_primary)).await;

        let mut backup_bodies = HashMap::new();
        backup_bodies.insert(
            "<corrupt-on-b@test>".to_string(),
            b"not-valid-yenc\r\n".to_vec(),
        );
        let (port_b, srv_b) = spawn_mock_nntp(MockServerState::new(backup_bodies)).await;

        let mut cfg_p = make_server_cfg("primary", port_p, 0, 1, 1);
        cfg_p.username = "u".into();
        cfg_p.password = "p".into();
        let cfg_b = make_server_cfg("backup", port_b, 1, 1, 1);

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_p, cfg_b],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(20));

        let (wtx, wrx) = mpsc::channel(4);
        let (rtx, mut rrx) = mpsc::channel(4);
        wtx.send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: "<corrupt-on-b@test>".into(),
                expected_bytes: 32,
            },
            group: None,
            excluded_servers: Vec::new(),
        })
        .await
        .unwrap();
        drop(wtx);

        let sum = pool
            .fetch_stream_dynamic(
                wrx,
                FetchStreamOptions {
                    decode_yenc: true,
                    ..Default::default()
                },
                rtx,
                StreamControl::new(),
            )
            .await;
        // Because primary hit 502 and backup's payload was corrupt, the item remains recoverable
        // on primary (carried_limit takes precedence over corrupt_payload_err!).
        assert!(sum.temporary_unavailable.is_some());
        assert!(rrx.try_recv().is_err());

        // Also check decode_yenc = false (where stream_loop decodes yEnc on the returned Ok body):
        pool.clear_provider_backoffs_for_auto_retry();
        let (wtx2, wrx2) = mpsc::channel(4);
        let (rtx2, mut rrx2) = mpsc::channel(4);
        wtx2.send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: "<corrupt-on-b@test>".into(),
                expected_bytes: 32,
            },
            group: None,
            excluded_servers: Vec::new(),
        })
        .await
        .unwrap();
        drop(wtx2);
        let _ = pool
            .fetch_stream_dynamic(
                wrx2,
                FetchStreamOptions {
                    decode_yenc: false,
                    ..Default::default()
                },
                rtx2,
                StreamControl::new(),
            )
            .await;
        let res = rrx2.recv().await.unwrap();
        assert_eq!(res.provider_id, "backup");
        assert_eq!(
            res.tried_providers,
            vec!["backup".to_string()],
            "502-limited primary must NOT be included in tried_providers"
        );

        srv_p.abort();
        srv_b.abort();
    }

    // 3. Backup server accepting TCP + 200 greeting and returning 480 on BODY increments
    //    `auth_fail_rounds` across new-job probes (round 1 allowed to probe once, round 2 stays in cooldown).
    {
        let (port_p, srv_p) = spawn_mock_nntp(MockServerState::new(HashMap::new())).await;

        let mut st_b = Arc::try_unwrap(MockServerState::new(HashMap::new()))
            .ok()
            .unwrap();
        st_b.actions.insert(
            "<post-480@test>".to_string(),
            MockAction::StatusAlways {
                code: 480,
                msg: "Authentication required".to_string(),
            },
        );
        let st_b = Arc::new(st_b);
        let (port_b, srv_b) = spawn_mock_nntp(Arc::clone(&st_b)).await;

        let pool = ProviderPool::new(
            vec![
                make_server_cfg("primary", port_p, 0, 1, 1),
                make_server_cfg("backup480", port_b, 1, 1, 1),
            ],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        );
        pool.set_auth_retry_backoff_base(Duration::from_secs(60));

        // Probe 1: backup connects (200), BODY returns 480 -> auth_fail_rounds becomes 1.
        let _ = pool
            .fetch_batch(&["<post-480@test>".to_string()], None, None)
            .await;
        let b_rt = pool.providers.lock()[1].clone();
        assert_eq!(b_rt.auth_fail_rounds(), 1);
        assert!(b_rt.is_auth_locked());

        // New job allows 1 fresh probe because auth_fail_rounds == 1:
        pool.allow_backup_auth_probe_for_new_job();
        assert!(!b_rt.is_auth_locked());

        // Probe 2: backup connects (200 — must NOT reset auth_fail_rounds to 0!), BODY returns 480 ->
        // auth_fail_rounds escalates to 2!
        let _ = pool
            .fetch_batch(&["<post-480@test>".to_string()], None, None)
            .await;
        assert_eq!(
            b_rt.auth_fail_rounds(),
            2,
            "post-connect 200 + 480 on BODY must escalate auth_fail_rounds to 2"
        );
        assert!(b_rt.is_auth_locked());

        // Now `allow_backup_auth_probe_for_new_job` keeps backup locked in exponential cooldown!
        pool.allow_backup_auth_probe_for_new_job();
        assert!(
            b_rt.is_auth_locked(),
            "round 2 backup auth failure must stay locked in exponential cooldown"
        );

        srv_p.abort();
        srv_b.abort();
    }
}

#[tokio::test]
async fn test_conn_slots_shrink_debt_retires_permits_without_leaking_semaphore_arc() {
    use super::super::slots::ConnSlots;

    let slots = Arc::new(ConnSlots::new(4));
    assert_eq!(slots.semaphore_strong_count(), 1);

    // 1. Repeated shrink/grow cycles retiring checked-out permits under `shrink_debt` must never
    //    leak `Arc<Semaphore>` strong references inside `OwnedSemaphorePermit`.
    for _ in 0..32 {
        slots.set_max_conns(4);
        let p1 = slots.acquire_permit().await.unwrap();
        let p2 = slots.acquire_permit().await.unwrap();
        let p3 = slots.acquire_permit().await.unwrap();
        let p4 = slots.acquire_permit().await.unwrap();
        assert_eq!(slots.semaphore_strong_count(), 5);
        assert!(!slots.has_idle_capacity());

        // Shrink 4 -> 1 while all 4 permits are checked out (`shrink_debt = 3`).
        slots.set_max_conns(1);
        drop(p1);
        drop(p2);
        drop(p3);
        drop(p4);
        assert_eq!(slots.semaphore_strong_count(), 1);
        assert!(slots.has_idle_capacity());

        // Acquiring 1 permit retires all 3 debt permits and returns the sole active permit.
        let active = slots.acquire_permit().await.unwrap();
        assert!(!slots.has_idle_capacity());
        assert_eq!(
            slots.semaphore_strong_count(),
            2,
            "retiring shrink_debt permits must drop their Arc<Semaphore> handles"
        );
        drop(active);
        assert_eq!(slots.semaphore_strong_count(), 1);
    }

    // 2. Async waiter woken one permit at a time retires `shrink_debt` without leaking `Arc` refs.
    slots.set_max_conns(3);
    let h1 = slots.acquire_permit().await.unwrap();
    let h2 = slots.acquire_permit().await.unwrap();
    let h3 = slots.acquire_permit().await.unwrap();
    slots.set_max_conns(1); // shrink_debt = 2

    let waiter = tokio::spawn({
        let slots = Arc::clone(&slots);
        async move { slots.acquire_permit().await.unwrap() }
    });
    tokio::task::yield_now().await;

    // Dropping 2 of 3 held permits retires `shrink_debt` (2 -> 0), while `h3` still occupies cap=1.
    drop(h1);
    drop(h2);
    tokio::task::yield_now().await;
    assert!(
        !waiter.is_finished(),
        "waiter must remain blocked while 1 permit is still held under cap=1"
    );

    drop(h3);
    let acquired = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter must acquire permit once last held permit drops")
        .unwrap();
    assert_eq!(slots.semaphore_strong_count(), 2);
    drop(acquired);
    assert_eq!(slots.semaphore_strong_count(), 1);
    assert!(slots.has_idle_capacity());
}

#[tokio::test]
async fn test_stat_article_checked_enforces_required_provider_and_preserves_430_fill() {
    // 1. Required primary returning 502 quota exceeded + healthy backup:
    //    - 1st STAT returns RequiredFailure with 0 backup requests.
    //    - 2nd STAT immediately returns RequiredFailure with 0 backup requests (already exhausted).
    //    - dynamic_stream entry immediately returns required_failure with 0 backup requests.
    {
        let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_port = primary_listener.local_addr().unwrap().port();
        let primary_stat_calls = Arc::new(AtomicUsize::new(0));
        let primary_stat_srv = Arc::clone(&primary_stat_calls);

        let primary_srv = tokio::spawn(async move {
            while let Ok((socket, _)) = primary_listener.accept().await {
                let stats = Arc::clone(&primary_stat_srv);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Primary Ready\r\n").await;
                    let _ = w.flush().await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim().to_string();
                        line.clear();
                        if cmd.starts_with("STAT ") {
                            stats.fetch_add(1, Ordering::SeqCst);
                            let _ = w.write_all(b"502 Download quota limit exceeded\r\n").await;
                            let _ = w.flush().await;
                            break;
                        } else if cmd.starts_with("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        let mut backup_bodies = HashMap::new();
        backup_bodies.insert("<art1@test>".to_string(), b"backup-body\r\n".to_vec());
        let backup_state = MockServerState::new(backup_bodies);
        let (backup_port, backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let backup_cfg = make_server_cfg("healthy_backup", backup_port, 1, 1, 1);

        let pool = Arc::new(ProviderPool::new(
            vec![primary_cfg, backup_cfg],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));

        match pool.stat_article_checked("<art1@test>", None, None).await {
            StatCheckResult::RequiredFailure(rf) => {
                assert_eq!(rf.server_name, "req_primary");
                assert!(
                    rf.reason.to_ascii_lowercase().contains("quota"),
                    "expected quota reason, got {:?}",
                    rf.reason
                );
            }
            other => panic!("expected RequiredFailure on 1st STAT, got {other:?}"),
        }
        assert_eq!(primary_stat_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "backup server must receive 0 connections when required primary fails STAT"
        );

        // 2nd STAT call: required primary is already remote-quota-exhausted -> immediate RequiredFailure,
        // 0 additional requests to primary and 0 connections to backup!
        match pool.stat_article_checked("<art1@test>", None, None).await {
            StatCheckResult::RequiredFailure(rf) => {
                assert_eq!(rf.server_name, "req_primary");
            }
            other => panic!("expected RequiredFailure on 2nd STAT, got {other:?}"),
        }
        assert_eq!(primary_stat_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "backup server must still receive 0 connections on 2nd STAT"
        );

        // dynamic_stream entry must also immediately report required_failure with 0 backup connections!
        let (wtx, wrx) = mpsc::channel(4);
        let (rtx, _rrx) = mpsc::channel(4);
        wtx.send(DynamicWorkItem {
            item: FetchWorkItem {
                id: 0,
                message_id: "<art1@test>".into(),
                expected_bytes: 0,
            },
            group: None,
            excluded_servers: Vec::new(),
        })
        .await
        .unwrap();
        drop(wtx);
        let sum = pool
            .fetch_stream_dynamic(wrx, FetchStreamOptions::default(), rtx, StreamControl::new())
            .await;
        let rf = sum
            .required_failure
            .expect("dynamic_stream entry must report required_failure");
        assert_eq!(rf.server_name, "req_primary");
        assert_eq!(sum.cancelled_items.len(), 1);
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "dynamic_stream must never touch backup when required primary is already exhausted"
        );

        primary_srv.abort();
        backup_srv.abort();
    }

    // 2. Required primary returning 430 + backup returning 223 -> Found (430 fill behavior preserved).
    {
        let primary_state = MockServerState::new(HashMap::new());
        let (primary_port, primary_srv) = spawn_mock_nntp(Arc::clone(&primary_state)).await;

        let mut backup_bodies = HashMap::new();
        backup_bodies.insert("<fill@test>".to_string(), b"fill-body\r\n".to_vec());
        let backup_state = MockServerState::new(backup_bodies);
        let (backup_port, backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary_430", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let backup_cfg = make_server_cfg("fill_backup", backup_port, 1, 1, 1);

        let pool = ProviderPool::new(
            vec![primary_cfg, backup_cfg],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        );

        assert!(
            matches!(
                pool.stat_article_checked("<fill@test>", None, None).await,
                StatCheckResult::Found
            ),
            "required primary 430 must still allow fill backup to report Found"
        );
        assert_eq!(primary_state.connections_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 1);

        primary_srv.abort();
        backup_srv.abort();
    }
}

#[tokio::test]
async fn test_local_quota_reset_baseline_and_manual_resume_remote_quota_separation() {
    // Part A: Local quota_bytes tracks usage relative to quota_baseline_bytes;
    //         reset_quotas() advances baseline while preserving lifetime bytes_total,
    //         and reset_provider_failures_on_manual_resume() does NOT bypass local quota.
    let mut bodies = HashMap::new();
    bodies.insert("<q1@test>".to_string(), vec![b'A'; 600]);
    bodies.insert("<q2@test>".to_string(), vec![b'B'; 600]);
    let (port, srv) = spawn_mock_nntp(MockServerState::new(bodies)).await;

    let mut cfg = make_server_cfg("local_q", port, 0, 1, 1);
    cfg.quota_bytes = 500;
    let pool = ProviderPool::new(vec![cfg.clone()], ProxyConfig::default(), 1, 1, 0, &[]);

    // Download 600 bytes (> 500 quota).
    let b1 = pool.fetch_batch(&["<q1@test>".to_string()], None, None).await;
    assert!(b1.results[0].is_ok());

    let st_before = pool.all_stats();
    let total_after_first = st_before[0].bytes_total;
    assert!(total_after_first >= 600);
    assert_eq!(st_before[0].quota_baseline_bytes, 0);

    // Local quota is now exhausted; manual resume MUST NOT bypass configured local quota.
    assert!(!pool.providers.lock()[0].is_available(None));
    pool.reset_provider_failures_on_manual_resume();
    assert!(
        !pool.providers.lock()[0].is_available(None),
        "manual resume must preserve local quota exhaustion"
    );

    // reset_quotas() advances quota_baseline_bytes to bytes_total without wiping lifetime bytes_total.
    pool.reset_quotas();
    let st_after_reset = pool.all_stats();
    assert_eq!(st_after_reset[0].bytes_total, total_after_first);
    assert_eq!(st_after_reset[0].quota_baseline_bytes, total_after_first);
    assert!(pool.providers.lock()[0].is_available(None));

    // Reloading a fresh ProviderPool from persisted stats preserves quota_baseline_bytes.
    let reloaded = ProviderPool::new(
        vec![cfg],
        ProxyConfig::default(),
        1,
        1,
        0,
        &st_after_reset,
    );
    assert!(
        reloaded.providers.lock()[0].is_available(None),
        "persisted quota_baseline_bytes must keep provider available across restart"
    );

    // Next download succeeds and increases lifetime bytes_total past baseline.
    let b2 = reloaded
        .fetch_batch(&["<q2@test>".to_string()], None, None)
        .await;
    assert!(b2.results[0].is_ok());
    let st_after_second = reloaded.all_stats();
    assert!(st_after_second[0].bytes_total > total_after_first);
    assert_eq!(st_after_second[0].quota_baseline_bytes, total_after_first);
    assert!(!reloaded.providers.lock()[0].is_available(None));

    // Part B: Remote NNTP 502 quota exhaustion IS cleared by reset_provider_failures_on_manual_resume().
    let remote_fail = Arc::new(AtomicBool::new(true));
    let remote_fail_srv = Arc::clone(&remote_fail);
    let r_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r_port = r_listener.local_addr().unwrap().port();
    let r_srv = tokio::spawn(async move {
        while let Ok((socket, _)) = r_listener.accept().await {
            let fail = Arc::clone(&remote_fail_srv);
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let _ = w.write_all(b"200 Ready\r\n").await;
                let _ = w.flush().await;
                let mut br = BufReader::new(r);
                let mut line = String::new();
                while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let cmd = line.trim().to_string();
                    line.clear();
                    if let Some(mid) = cmd.strip_prefix("BODY ") {
                        if fail.load(Ordering::SeqCst) {
                            let _ = w.write_all(b"502 Download quota limit exceeded\r\n").await;
                            let _ = w.flush().await;
                            break;
                        } else {
                            let resp = format!("222 0 {mid}\r\nrecovered\r\n.\r\n");
                            let _ = w.write_all(resp.as_bytes()).await;
                            let _ = w.flush().await;
                        }
                    } else if cmd.starts_with("QUIT") {
                        let _ = w.write_all(b"205 Bye\r\n").await;
                        break;
                    }
                }
            });
        }
    });

    let r_pool = ProviderPool::new(
        vec![make_server_cfg("remote_q", r_port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        1,
        0,
        &[],
    );
    let r1 = r_pool
        .fetch_batch(&["<r1@test>".to_string()], None, None)
        .await;
    assert!(matches!(r1.results[0], Err(NntpError::QuotaExceeded(_))));
    assert!(!r_pool.providers.lock()[0].is_available(None));

    // Remote server recovers, and manual resume clears remote quota exhaustion.
    remote_fail.store(false, Ordering::SeqCst);
    r_pool.reset_provider_failures_on_manual_resume();
    assert!(r_pool.providers.lock()[0].is_available(None));

    let r2 = r_pool
        .fetch_batch(&["<r1@test>".to_string()], None, None)
        .await;
    assert_eq!(r2.results[0].as_ref().unwrap().1, b"recovered\r\n");

    srv.abort();
    r_srv.abort();
}

#[tokio::test]
async fn test_stat_article_checked_required_transient_errors_defer_without_touching_backup() {
    // 1. Required primary returning 482 ConnectionLimit + healthy backup:
    //    - 1st STAT returns RequiredDeferred(GlobalQueue) (NOT RequiredFailure / TemporaryError) with 0 backup requests.
    //    - 2nd STAT during active backoff also returns RequiredDeferred(GlobalQueue) with 0 backup requests.
    //    - fetch_batch and fetch_stream_by_file during active backoff return temporary_unavailable with 0 backup requests.
    {
        let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_port = primary_listener.local_addr().unwrap().port();
        let primary_stat_calls = Arc::new(AtomicUsize::new(0));
        let primary_stat_srv = Arc::clone(&primary_stat_calls);

        let primary_srv = tokio::spawn(async move {
            while let Ok((socket, _)) = primary_listener.accept().await {
                let stats = Arc::clone(&primary_stat_srv);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Primary Ready\r\n").await;
                    let _ = w.flush().await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim().to_string();
                        line.clear();
                        if cmd.starts_with("STAT ") {
                            stats.fetch_add(1, Ordering::SeqCst);
                            let _ = w.write_all(b"482 Too many connections\r\n").await;
                            let _ = w.flush().await;
                            break;
                        } else if cmd.starts_with("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        let mut backup_bodies = HashMap::new();
        backup_bodies.insert("<limit1@test>".to_string(), b"backup-body\r\n".to_vec());
        let backup_state = MockServerState::new(backup_bodies);
        let (backup_port, backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary_limit", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let backup_cfg = make_server_cfg("healthy_backup_limit", backup_port, 1, 1, 1);

        let pool = Arc::new(ProviderPool::new(
            vec![primary_cfg, backup_cfg],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_secs(5));

        match pool.stat_article_checked("<limit1@test>", None, None).await {
            StatCheckResult::RequiredDeferred(tu) => {
                assert_eq!(tu.server_name, "req_primary_limit");
                assert_eq!(tu.scope, ProviderWaitScope::GlobalQueue);
                assert!(!tu.manual_resume_required);
                assert!(!tu.from_active_backoff);
            }
            other => panic!("expected RequiredDeferred on 482 STAT, got {other:?}"),
        }
        assert_eq!(primary_stat_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "backup server must receive 0 requests when required primary returns 482"
        );

        // 2nd STAT while required primary is in active limit backoff must still defer without touching backup.
        match pool.stat_article_checked("<limit1@test>", None, None).await {
            StatCheckResult::RequiredDeferred(tu) => {
                assert_eq!(tu.server_name, "req_primary_limit");
                assert_eq!(tu.scope, ProviderWaitScope::GlobalQueue);
                assert!(tu.from_active_backoff);
            }
            other => panic!("expected RequiredDeferred during required backoff, got {other:?}"),
        }
        assert_eq!(primary_stat_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "backup server must still receive 0 requests while required primary is backed off"
        );

        // fetch_batch while required primary is in backoff must defer with 0 backup requests.
        let batch = pool
            .fetch_batch(&["<limit1@test>".to_string()], None, None)
            .await;
        assert!(batch.required_failure.is_none());
        let batch_tu = batch
            .temporary_unavailable
            .expect("fetch_batch must report temporary_unavailable during required backoff");
        assert_eq!(batch_tu.server_name, "req_primary_limit");
        assert_eq!(batch_tu.scope, ProviderWaitScope::GlobalQueue);
        assert!(matches!(
            batch.results[0],
            Err(NntpError::ConnectionLimit(_))
        ));
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "fetch_batch must send 0 requests to backup while required primary is in backoff"
        );

        // fetch_stream_by_file while required primary is in backoff must defer with 0 backup requests.
        let (wtx, wrx) = mpsc::channel(4);
        let (rtx, _rrx) = mpsc::channel(4);
        wtx.send((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: 0,
                    message_id: "<limit1@test>".into(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            },
            None,
        ))
        .await
        .unwrap();
        drop(wtx);
        let summary = pool
            .fetch_stream_by_file(wrx, FetchStreamOptions::default(), rtx, StreamControl::new())
            .await;
        assert!(summary.required_failure.is_none());
        let stream_tu = summary.temporary_unavailable.expect(
            "fetch_stream_by_file must report temporary_unavailable during required backoff",
        );
        assert_eq!(stream_tu.server_name, "req_primary_limit");
        assert_eq!(stream_tu.scope, ProviderWaitScope::GlobalQueue);
        assert_eq!(summary.cancelled_items.len(), 1);
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "fetch_stream_by_file must send 0 requests to backup while required primary is in backoff"
        );

        primary_srv.abort();
        backup_srv.abort();
    }

    // 2. Required primary dropping an idle connection (ConnectionClosed) during STAT + healthy backup:
    //    - Warm up a pooled idle connection, then drop TCP on the next STAT.
    //    - Returns TemporaryError(ConnectionClosed) (NOT RequiredFailure) with 0 backup requests.
    {
        let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_port = primary_listener.local_addr().unwrap().port();
        let primary_conns = Arc::new(AtomicUsize::new(0));
        let primary_conns_srv = Arc::clone(&primary_conns);
        let primary_stat_calls = Arc::new(AtomicUsize::new(0));
        let primary_stat_srv = Arc::clone(&primary_stat_calls);

        let primary_srv = tokio::spawn(async move {
            while let Ok((socket, _)) = primary_listener.accept().await {
                primary_conns_srv.fetch_add(1, Ordering::SeqCst);
                let stats = Arc::clone(&primary_stat_srv);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Primary Ready\r\n").await;
                    let _ = w.flush().await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim().to_string();
                        line.clear();
                        if let Some(mid) = cmd.strip_prefix("STAT ") {
                            let call = stats.fetch_add(1, Ordering::SeqCst);
                            if call == 0 {
                                let resp = format!("223 0 {}\r\n", mid.trim());
                                let _ = w.write_all(resp.as_bytes()).await;
                                let _ = w.flush().await;
                            } else {
                                // Simulate idle connection dropped by peer before replying.
                                break;
                            }
                        } else if cmd.starts_with("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });

        let mut backup_bodies = HashMap::new();
        backup_bodies.insert("<drop2@test>".to_string(), b"backup-body\r\n".to_vec());
        let backup_state = MockServerState::new(backup_bodies);
        let (backup_port, backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary_drop", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let backup_cfg = make_server_cfg("healthy_backup_drop", backup_port, 1, 1, 1);

        let pool = ProviderPool::new(
            vec![primary_cfg, backup_cfg],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        );

        assert!(matches!(
            pool.stat_article_checked("<warmup@test>", None, None).await,
            StatCheckResult::Found
        ));
        match pool.stat_article_checked("<drop2@test>", None, None).await {
            StatCheckResult::TemporaryError(NntpError::ConnectionClosed) => {}
            other => panic!(
                "expected TemporaryError(ConnectionClosed) on dropped idle STAT, got {other:?}"
            ),
        }
        assert_eq!(primary_conns.load(Ordering::SeqCst), 1);
        assert_eq!(primary_stat_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            backup_state.connections_accepted.load(Ordering::SeqCst),
            0,
            "backup server must receive 0 requests when required primary drops idle connection"
        );

        primary_srv.abort();
        backup_srv.abort();
    }
}

#[tokio::test]
async fn test_raising_or_removing_local_quota_at_runtime_restores_availability() {
    let mut bodies = HashMap::new();
    bodies.insert("<lq1@test>".to_string(), vec![b'A'; 1200]);
    bodies.insert("<lq2@test>".to_string(), vec![b'B'; 1200]);
    bodies.insert("<lq3@test>".to_string(), vec![b'C'; 1200]);
    let (port, srv) = spawn_mock_nntp(MockServerState::new(bodies)).await;

    let mut cfg = make_server_cfg("local_q_resize", port, 0, 1, 1);
    cfg.quota_bytes = 1_000;
    cfg.required = true;
    let pool = ProviderPool::new(vec![cfg.clone()], ProxyConfig::default(), 1, 1, 0, &[]);

    // 1. Download 1200 bytes -> exceeds 1000-byte local quota.
    let b1 = pool
        .fetch_batch(&["<lq1@test>".to_string()], None, None)
        .await;
    assert!(b1.results[0].is_ok());
    assert!(
        !pool.providers.lock()[0].is_available(None),
        "provider must be unavailable after exceeding 1000-byte local quota"
    );
    assert!(
        matches!(
            pool.stat_article_checked("<lq2@test>", None, None).await,
            StatCheckResult::RequiredFailure(_)
        ),
        "required provider over local quota must report RequiredFailure"
    );

    // 2. Raising quota_bytes to 100_000 via config update immediately restores availability
    //    WITHOUT calling reset_quotas().
    let mut raised = cfg.clone();
    raised.quota_bytes = 100_000;
    pool.upsert_server(raised.clone());
    assert!(
        pool.providers.lock()[0].is_available(None),
        "raising quota_bytes above used bytes must immediately clear local_quota_exhausted"
    );
    let b2 = pool
        .fetch_batch(&["<lq2@test>".to_string()], None, None)
        .await;
    assert!(
        b2.results[0].is_ok(),
        "download must succeed immediately after raising quota_bytes"
    );

    // 3. Lowering quota_bytes back below used bytes trips local quota again, and setting
    //    quota_bytes = 0 (unlimited) immediately clears it again without reset_quotas().
    let mut lowered = raised;
    lowered.quota_bytes = 1_000;
    pool.upsert_server(lowered.clone());
    assert!(
        !pool.providers.lock()[0].is_available(None),
        "lowering quota_bytes below used bytes must mark local quota exhausted"
    );

    let mut unlimited = lowered;
    unlimited.quota_bytes = 0;
    pool.upsert_server(unlimited);
    assert!(
        pool.providers.lock()[0].is_available(None),
        "setting quota_bytes = 0 (unlimited) must immediately clear local_quota_exhausted"
    );
    let b3 = pool
        .fetch_batch(&["<lq3@test>".to_string()], None, None)
        .await;
    assert!(
        b3.results[0].is_ok(),
        "download must succeed immediately after removing local quota"
    );

    srv.abort();
}
