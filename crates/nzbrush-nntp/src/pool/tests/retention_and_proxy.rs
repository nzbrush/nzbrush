use super::*;

#[tokio::test]
async fn test_body_unsolicited_multiline_220_never_checks_in_dirty_connection() {
    let clean = b"clean-payload\r\n".to_vec();
    let bodies = HashMap::from([
        ("<good0@test>".to_string(), clean.clone()),
        ("<bad220@test>".to_string(), clean.clone()),
        ("<good2@test>".to_string(), clean),
    ]);
    let st = MockServerState::raw(bodies)
        .with_action(
            "<bad220@test>",
            MockAction::RawBytesOnce {
                raw: b"220 0 <bad220@test>\r\nHeader: 1\r\n\r\nundrained-body\r\n.\r\n".to_vec(),
                remaining: Arc::new(AtomicUsize::new(1)),
            },
        )
        .into_arc();
    let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

    let pool = Arc::new(ProviderPool::new(
        vec![make_server_cfg("p1", port, 0, 1, 3)],
        ProxyConfig::default(),
        3,
        1,
        0,
        &[],
    ));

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
        st.connections_accepted.load(Ordering::SeqCst),
        2,
        "desynchronized 220 connection must be closed and replaced by a fresh TCP connection"
    );
}

#[tokio::test]
async fn test_ensure_group_handles_411_vs_errors_without_pipelining_on_dirty_socket() {
    // 1. 411 ("no such newsgroup") keeps socket synchronized without falsely updating active_group.
    {
        let bodies = HashMap::from([
            ("<s1@test>".to_string(), b"ok\r\n".to_vec()),
            ("<g0@test>".to_string(), b"ok\r\n".to_vec()),
            ("<g1@test>".to_string(), b"ok\r\n".to_vec()),
            ("<g2@test>".to_string(), b"ok\r\n".to_vec()),
        ]);
        let st = MockServerState::raw(bodies)
            .with_missing_group("alt.missing")
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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

        let items: Vec<DynamicWorkItem> =
            [(0, "alt.valid"), (1, "alt.missing"), (2, "alt.missing")]
                .into_iter()
                .map(|(id, grp)| DynamicWorkItem {
                    item: make_work_item(id, format!("<g{id}@test>"), 0),
                    group: Some(grp.to_string()),
                    excluded_servers: Vec::new(),
                })
                .collect();
        let (results, sum) =
            collect_dynamic_stream(&pool, items, FetchStreamOptions::default()).await;
        assert!(sum.cancelled_items.is_empty());
        assert_eq!(results.len(), 3);
        assert!(results.iter().all(|r| r.outcome.is_ok()));
        assert_eq!(
            st.connections_accepted.load(Ordering::SeqCst),
            1,
            "411 must reuse the synchronized socket"
        );
        assert_eq!(
            st.group_cmds.lock().as_slice(),
            &["alt.missing", "alt.valid", "alt.missing", "alt.missing"]
        );
    }

    // 2. Non-411 errors on GROUP MUST abort before sending STAT or BODY and close the connection!
    for (group_reply, expect_kind) in [
        ("480 Authentication required", "auth"),
        ("502 Too many connections", "limit"),
        ("500 Command unrecognized", "proto"),
    ] {
        let st = MockServerState::empty()
            .with_group_reject(group_reply)
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(Arc::clone(&st)).await;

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
        assert_eq!(
            st.stat_requests.load(Ordering::SeqCst) + st.total_body_requests(),
            0,
            "must NOT send STAT after GROUP failed with {group_reply}"
        );
        assert_eq!(pool.active_connection_count(), 0);

        pool.reset_provider_failures_on_manual_resume();
        let batch = pool
            .fetch_batch(&["<b1@test>".to_string()], Some("alt.test"), None)
            .await;
        assert!(batch.results[0].is_err());
        assert_eq!(
            st.stat_requests.load(Ordering::SeqCst) + st.total_body_requests(),
            0,
            "must NOT pipeline BODY after GROUP failed with {group_reply}"
        );
        assert_eq!(pool.active_connection_count(), 0);
    }
}

#[tokio::test]
async fn test_stat_article_retention_promoted_tier_preserves_auth_lock_and_limit_backoff() {
    let now = Timestamp::now().as_second();
    let old_date = Some(now - 500 * 86_400);
    let fresh_date = Some(now - 5 * 86_400);

    let (port_p1, _srv_p1) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;
    let (port_b3, _srv_b3) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;

    let make_tier_pool = |port_b2: u16, pw: &str| {
        let mut cfg_p1 = make_server_cfg("p1_short", port_p1, 0, 1, 1);
        cfg_p1.retention_days = 100;
        let mut cfg_b2 = make_auth_server_cfg("b2_mid", port_b2, 1, 1, 1, "user", pw);
        cfg_b2.retention_days = 3000;
        let mut cfg_b3 = make_server_cfg("b3_long", port_b3, 2, 1, 1);
        cfg_b3.retention_days = 4000;
        ProviderPool::new(
            vec![cfg_p1, cfg_b2, cfg_b3],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        )
    };

    // Subcase A: B2 fails auth -> old_date STAT returns AuthFailed live AND while locked.
    {
        let st_b2 = MockServerState::empty().with_auth_fail_502(true).into_arc();
        let (port_b2, _srv_b2) = spawn_mock_nntp(st_b2).await;
        let pool = make_tier_pool(port_b2, "bad");

        let err1 = pool
            .stat_article("<old-1@test>", None, old_date)
            .await
            .expect_err("retention-promoted B2 auth failure must not be masked by B3 430");
        assert!(matches!(err1, NntpError::AuthFailed(_)));

        let err2 = pool
            .stat_article("<old-2@test>", None, old_date)
            .await
            .expect_err("locked retention-promoted B2 must still invalidate B3 430 miss");
        assert!(matches!(err2, NntpError::AuthFailed(_)));

        assert!(!pool
            .stat_article("<fresh@test>", None, fresh_date)
            .await
            .expect("healthy P1 430 on fresh post must not be blocked by B2 backup auth cooldown"));
    }

    // Subcase B: B2 in active 502 limit backoff while B3 misses 430 -> ConnectionLimit!
    {
        let st_b2 = MockServerState::empty()
            .with_auth_502_custom("Too many connections", usize::MAX)
            .into_arc();
        let (port_b2, _srv_b2) = spawn_mock_nntp(st_b2).await;
        let pool = make_tier_pool(port_b2, "pw");
        pool.set_connection_limit_backoff_base(Duration::from_secs(5));

        let err1 = pool
            .stat_article("<old-lim-1@test>", None, old_date)
            .await
            .unwrap_err();
        assert!(matches!(err1, NntpError::ConnectionLimit(_)));

        let err2 = pool
            .stat_article("<old-lim-2@test>", None, old_date)
            .await
            .expect_err("backed-off top eligible B2 must not return Ok(false) on B3 430");
        assert!(matches!(err2, NntpError::ConnectionLimit(_)));
    }
}

#[tokio::test]
async fn test_fetch_stream_by_file_bogus_old_date_fallback_and_retention_promoted_auth_and_optional_502(
) {
    let now = Timestamp::now().as_second();
    let fresh_date = Some(now - 5 * 86_400);
    let old_date = Some(now - 500 * 86_400);
    let bogus_2000_date = Some(946_684_800);

    // 1. Bogus old `<file date="946684800">` fallback fetches BODY.
    {
        let bodies = HashMap::from([
            ("<fresh@test>".to_string(), b"fresh-body\r\n".to_vec()),
            ("<bogus@test>".to_string(), b"bogus-dated-body\r\n".to_vec()),
        ]);
        let (port, _srv) = spawn_mock_nntp(MockServerState::new(bodies)).await;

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

        let (results, sum) = collect_dynamic_by_file(
            &pool,
            vec![
                (make_dyn_item(0, "<fresh@test>"), fresh_date),
                (make_dyn_item(1, "<bogus@test>"), bogus_2000_date),
            ],
            FetchStreamOptions {
                post_date: fresh_date,
                ..Default::default()
            },
        )
        .await;
        assert!(sum.cancelled_items.is_empty());
        let got: HashMap<usize, Vec<u8>> = results
            .into_iter()
            .map(|r| (r.id, r.outcome.expect("bogus old date must fetch BODY")))
            .collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[&1], b"bogus-dated-body\r\n");
    }

    // 2. Mid-stream auth failure on g_idx = 1 (B2) after healthy 430 on P1, followed by old item.
    {
        let (port_p1, _srv_p1) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;
        let st_b2 = MockServerState::empty().with_auth_fail_502(true).into_arc();
        let (port_b2, _srv_b2) = spawn_mock_nntp(st_b2).await;

        let mut cfg_p1 = make_server_cfg("p1_short", port_p1, 0, 1, 1);
        cfg_p1.retention_days = 30;
        let mut cfg_b2 = make_auth_server_cfg("b2_long", port_b2, 1, 1, 1, "u", "bad");
        cfg_b2.retention_days = 3000;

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

        wtx.send((make_dyn_item(0, "<fresh-miss@test>"), fresh_date))
            .await
            .unwrap();
        let res0 = tokio::time::timeout(Duration::from_secs(3), rrx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res0.id, 0);
        assert!(matches!(res0.outcome, Err(NntpError::ArticleNotFound)));

        wtx.send((make_dyn_item(1, "<old-needs-b2@test>"), old_date))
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
    }

    // 3. Optional long-retention server that is SOLE retention-eligible server defers on 502.
    {
        let p1_bodies = HashMap::from([("<fresh-ok@test>".to_string(), b"fresh-ok\r\n".to_vec())]);
        let (port_p1, _srv_p1) = spawn_mock_nntp(MockServerState::new(p1_bodies)).await;

        let st_opt = MockServerState::empty()
            .with_auth_502_custom("Too many connections", usize::MAX)
            .into_arc();
        let (port_opt, _srv_opt) = spawn_mock_nntp(st_opt).await;

        let mut cfg_p1 = make_server_cfg("p1_short", port_p1, 0, 1, 1);
        cfg_p1.retention_days = 30;
        let mut cfg_opt = make_auth_server_cfg("opt_long", port_opt, 1, 1, 1, "u", "p");
        cfg_opt.optional = true;
        cfg_opt.retention_days = 3000;

        let pool = Arc::new(ProviderPool::new(
            vec![cfg_p1, cfg_opt],
            ProxyConfig::default(),
            1,
            2,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(50));

        let (results, sum) = collect_dynamic_by_file(
            &pool,
            vec![
                (make_dyn_item(0, "<fresh-ok@test>"), fresh_date),
                (make_dyn_item(1, "<old-on-opt@test>"), old_date),
            ],
            FetchStreamOptions {
                post_date: fresh_date,
                ..Default::default()
            },
        )
        .await;

        let outcomes: HashMap<usize, _> = results
            .into_iter()
            .map(|r| (r.id, (r.outcome, r.tried_providers)))
            .collect();
        assert!(outcomes[&0].0.is_ok());
        assert!(
            matches!(outcomes[&1].0, Err(NntpError::ProviderDeferred(_))),
            "sole retention-eligible optional provider must defer on 502, got {:?}",
            outcomes[&1].0
        );
        assert!(outcomes[&1].1.is_empty());
        let tu = sum
            .temporary_unavailable
            .expect("summary must surface temporary_unavailable for sole optional 502");
        assert_eq!(tu.server_name, "opt_long");
        assert_eq!(tu.scope, ProviderWaitScope::JobOnly);
        assert!(tu.wave_id >= 1);
    }
}

#[tokio::test]
async fn test_apply_network_config_and_upsert_server_drain_idle_reset_auth_and_resize_slots() {
    let bodies = HashMap::from([("<warm@test>".to_string(), b"warm-body\r\n".to_vec())]);
    let (port, _srv) = spawn_mock_nntp(MockServerState::new(bodies)).await;

    let pool = ProviderPool::new(
        vec![make_server_cfg("s1", port, 0, 1, 1)],
        ProxyConfig::default(),
        1,
        1,
        0,
        &[],
    );

    assert!(pool.stat_article("<warm@test>", None, None).await.unwrap());
    let m1 = pool.server_runtime_metrics();
    assert_eq!(m1["s1"].0, 1);
    assert_eq!(m1["s1"].1, 1);

    let mut settings = nzbrush_core::config::Config::default();
    pool.apply_network_config(settings.nntp_network(), 0);
    assert_eq!(pool.active_connection_count(), 1);
    settings.proxy.https_ca_pem = "HTTP-only trust anchors".into();
    pool.apply_network_config(settings.nntp_network(), 0);
    assert_eq!(pool.active_connection_count(), 1);
    settings.ipv6_servers = false;
    pool.apply_network_config(settings.nntp_network(), 0);
    assert_eq!(pool.active_connection_count(), 0);
    assert!(pool.stat_article("<warm@test>", None, None).await.unwrap());
    settings.outgoing_nntp_ip = "127.0.0.1".into();
    pool.apply_network_config(settings.nntp_network(), 0);
    assert_eq!(pool.active_connection_count(), 0);
    assert!(pool.stat_article("<warm@test>", None, None).await.unwrap());

    let (proxy_addr, _proxy_srv) = spawn_raw_tcp_mock(|mut sock, _| async move {
        let mut buf = [0u8; 512];
        let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
            .await;
    })
    .await;

    pool.apply_network_config(
        ProxyConfig {
            http_proxy: Some(format!("http://{proxy_addr}")),
            nntp_over_http_connect: nzbrush_core::config::NntpHttpConnectMode::Enabled,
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

    pool.apply_network_config(ProxyConfig::default(), 0);
    assert!(
        !p_rt.is_auth_locked(),
        "proxy config change must clear proxy auth lock immediately"
    );
    assert!(pool.stat_article("<warm@test>", None, None).await.unwrap());
    assert_eq!(pool.server_runtime_metrics()["s1"].1, 1);

    pool.upsert_server(make_server_cfg("s1", port, 0, 3, 1));
    assert_eq!(pool.active_connection_count(), 0);
    assert_eq!(pool.server_runtime_metrics()["s1"].1, 0);

    let p1 = p_rt.acquire_permit().await.unwrap();
    let p2 = p_rt.acquire_permit().await.unwrap();
    let p3 = p_rt.acquire_permit().await.unwrap();
    assert!(!p_rt.has_idle_capacity());

    pool.upsert_server(make_server_cfg("s1", port, 0, 1, 1));
    drop(p1);
    drop(p2);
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
}

#[tokio::test]
async fn test_post_connect_502_and_480_do_not_reset_backoff_and_failover_limit_escalates_wave() {
    // 1. Server accepts TCP + 200 greeting, then rejects BODY with `502 Too many connections`.
    {
        let st_primary = MockServerState::empty()
            .with_default_action(MockAction::StatusAlways {
                code: 502,
                msg: "Too many connections".into(),
            })
            .into_arc();
        let (port, _srv) = spawn_mock_nntp(st_primary).await;
        let (port_backup, _srv_backup) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;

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
        pool.set_connection_limit_backoff_base(Duration::from_secs(1));

        let mut seen_waves = Vec::new();
        for _ in 0..3 {
            let (_results, sum) = collect_dynamic_stream(
                &pool,
                vec![make_dyn_item(0, "<post-conn-502@test>")],
                FetchStreamOptions::default(),
            )
            .await;
            let tu = sum.temporary_unavailable.expect(
                "FailoverCarryingLimit + backup 430 must surface TemporaryProviderUnavailable",
            );
            assert_eq!(tu.server_name, "primary");
            assert_eq!(
                pool.provider_success_epoch("primary"),
                0,
                "200 greeting followed by 502 on BODY must NEVER bump success_epoch"
            );
            seen_waves.push((tu.wave_id, tu.retry_after_secs));
            pool.clear_provider_backoffs_for_auto_retry();
        }
        assert_eq!(seen_waves, vec![(1, 15), (2, 30), (3, 60)]);
    }

    // 2. FailoverCarryingLimit must NOT push the 502-limited primary into `tried_providers`.
    {
        let st_primary = MockServerState::empty()
            .with_auth_502_custom("Too many connections", usize::MAX)
            .into_arc();
        let (port_p, _srv_p) = spawn_mock_nntp(st_primary).await;

        let backup_bodies = HashMap::from([(
            "<corrupt-on-b@test>".to_string(),
            b"not-valid-yenc\r\n".to_vec(),
        )]);
        let (port_b, _srv_b) = spawn_mock_nntp(MockServerState::new(backup_bodies)).await;

        let pool = Arc::new(ProviderPool::new(
            vec![
                make_auth_server_cfg("primary", port_p, 0, 1, 1, "u", "p"),
                make_server_cfg("backup", port_b, 1, 1, 1),
            ],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));
        pool.set_connection_limit_backoff_base(Duration::from_millis(20));

        let (res1, sum) = collect_dynamic_stream(
            &pool,
            vec![make_dyn_item_with_hint(0, "<corrupt-on-b@test>", 32)],
            FetchStreamOptions {
                decode_yenc: true,
                ..Default::default()
            },
        )
        .await;
        assert!(sum.temporary_unavailable.is_some());
        assert!(res1.is_empty());

        pool.clear_provider_backoffs_for_auto_retry();
        let (res2, _) = collect_dynamic_stream(
            &pool,
            vec![make_dyn_item_with_hint(0, "<corrupt-on-b@test>", 32)],
            FetchStreamOptions {
                decode_yenc: false,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(res2.len(), 1);
        assert_eq!(res2[0].provider_id, "backup");
        assert_eq!(
            res2[0].tried_providers,
            vec!["backup".to_string()],
            "502-limited primary must NOT be included in tried_providers"
        );
    }

    // 3. Backup server accepting 200 greeting and returning 480 on BODY increments `auth_fail_rounds`.
    {
        let (port_p, _srv_p) = spawn_mock_nntp(MockServerState::empty().into_arc()).await;
        let st_b = MockServerState::empty()
            .with_action(
                "<post-480@test>",
                MockAction::StatusAlways {
                    code: 480,
                    msg: "Authentication required".into(),
                },
            )
            .into_arc();
        let (port_b, _srv_b) = spawn_mock_nntp(st_b).await;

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

        let _ = pool
            .fetch_batch(&["<post-480@test>".to_string()], None, None)
            .await;
        let b_rt = pool.providers.lock()[1].clone();
        assert_eq!(b_rt.auth_fail_rounds(), 1);
        assert!(b_rt.is_auth_locked());

        pool.allow_backup_auth_probe_for_new_job();
        assert!(!b_rt.is_auth_locked());

        let _ = pool
            .fetch_batch(&["<post-480@test>".to_string()], None, None)
            .await;
        assert_eq!(b_rt.auth_fail_rounds(), 2);
        assert!(b_rt.is_auth_locked());

        pool.allow_backup_auth_probe_for_new_job();
        assert!(b_rt.is_auth_locked());
    }
}

#[tokio::test]
async fn test_conn_slots_shrink_debt_retires_permits_without_leaking_semaphore_arc() {
    use super::super::slots::ConnSlots;

    let slots = Arc::new(ConnSlots::new(4));
    assert_eq!(slots.semaphore_strong_count(), 1);

    for _ in 0..32 {
        slots.set_max_conns(4);
        let p1 = slots.acquire_permit().await.unwrap();
        let p2 = slots.acquire_permit().await.unwrap();
        let p3 = slots.acquire_permit().await.unwrap();
        let p4 = slots.acquire_permit().await.unwrap();
        assert_eq!(slots.semaphore_strong_count(), 5);
        assert!(!slots.has_idle_capacity());

        slots.set_max_conns(1);
        drop(p1);
        drop(p2);
        drop(p3);
        drop(p4);
        assert_eq!(slots.semaphore_strong_count(), 1);
        assert!(slots.has_idle_capacity());

        let active = slots.acquire_permit().await.unwrap();
        assert!(!slots.has_idle_capacity());
        assert_eq!(slots.semaphore_strong_count(), 2);
        drop(active);
        assert_eq!(slots.semaphore_strong_count(), 1);
    }

    slots.set_max_conns(3);
    let h1 = slots.acquire_permit().await.unwrap();
    let h2 = slots.acquire_permit().await.unwrap();
    let h3 = slots.acquire_permit().await.unwrap();
    slots.set_max_conns(1);

    let waiter = tokio::spawn({
        let slots = Arc::clone(&slots);
        async move { slots.acquire_permit().await.unwrap() }
    });
    tokio::task::yield_now().await;

    drop(h1);
    drop(h2);
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());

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
    // 1. Required primary returning 502 quota exceeded + healthy backup.
    {
        let primary_state = MockServerState::empty()
            .with_stat_action(MockStatAction::Reply(
                "502 Download quota limit exceeded".into(),
            ))
            .into_arc();
        let (primary_port, _primary_srv) = spawn_mock_nntp(Arc::clone(&primary_state)).await;

        let backup_state = MockServerState::new(HashMap::from([(
            "<art1@test>".to_string(),
            b"backup-body\r\n".to_vec(),
        )]));
        let (backup_port, _backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let pool = Arc::new(ProviderPool::new(
            vec![
                primary_cfg,
                make_server_cfg("healthy_backup", backup_port, 1, 1, 1),
            ],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        ));

        match pool.stat_article_checked("<art1@test>", None, None).await {
            StatCheckResult::RequiredFailure(rf) => {
                assert_eq!(rf.server_name, "req_primary");
                assert!(rf.reason.to_ascii_lowercase().contains("quota"));
            }
            other => panic!("expected RequiredFailure on 1st STAT, got {other:?}"),
        }
        assert_eq!(primary_state.stat_requests.load(Ordering::SeqCst), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);

        match pool.stat_article_checked("<art1@test>", None, None).await {
            StatCheckResult::RequiredFailure(rf) => assert_eq!(rf.server_name, "req_primary"),
            other => panic!("expected RequiredFailure on 2nd STAT, got {other:?}"),
        }
        assert_eq!(primary_state.stat_requests.load(Ordering::SeqCst), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);

        let (_res, sum) = collect_dynamic_stream(
            &pool,
            vec![make_dyn_item(0, "<art1@test>")],
            FetchStreamOptions::default(),
        )
        .await;
        let rf = sum
            .required_failure
            .expect("dynamic_stream entry must report required_failure");
        assert_eq!(rf.server_name, "req_primary");
        assert_eq!(sum.cancelled_items.len(), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);
    }

    // 2. Required primary returning 430 + backup returning 223 -> Found.
    {
        let primary_state = MockServerState::empty().into_arc();
        let (primary_port, _primary_srv) = spawn_mock_nntp(Arc::clone(&primary_state)).await;

        let backup_state = MockServerState::new(HashMap::from([(
            "<fill@test>".to_string(),
            b"fill-body\r\n".to_vec(),
        )]));
        let (backup_port, _backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary_430", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let pool = ProviderPool::new(
            vec![
                primary_cfg,
                make_server_cfg("fill_backup", backup_port, 1, 1, 1),
            ],
            ProxyConfig::default(),
            1,
            1,
            0,
            &[],
        );

        assert!(matches!(
            pool.stat_article_checked("<fill@test>", None, None).await,
            StatCheckResult::Found
        ));
        assert_eq!(primary_state.connections_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn test_local_quota_reset_baseline_and_manual_resume_remote_quota_separation() {
    let bodies = HashMap::from([
        ("<q1@test>".to_string(), vec![b'A'; 600]),
        ("<q2@test>".to_string(), vec![b'B'; 600]),
    ]);
    let (port, _srv) = spawn_mock_nntp(MockServerState::new(bodies)).await;

    let mut cfg = make_server_cfg("local_q", port, 0, 1, 1);
    cfg.quota_bytes = 500;
    let pool = ProviderPool::new(vec![cfg.clone()], ProxyConfig::default(), 1, 1, 0, &[]);

    let b1 = pool
        .fetch_batch(&["<q1@test>".to_string()], None, None)
        .await;
    assert!(b1.results[0].is_ok());

    let st_before = pool.all_stats();
    let total_after_first = st_before[0].bytes_total;
    assert!(total_after_first >= 600);
    assert_eq!(st_before[0].quota_baseline_bytes, 0);

    assert!(!pool.providers.lock()[0].is_available(None));
    pool.reset_provider_failures_on_manual_resume();
    assert!(!pool.providers.lock()[0].is_available(None));

    pool.reset_quotas();
    let st_after_reset = pool.all_stats();
    assert_eq!(st_after_reset[0].bytes_total, total_after_first);
    assert_eq!(st_after_reset[0].quota_baseline_bytes, total_after_first);
    assert!(pool.providers.lock()[0].is_available(None));

    let reloaded = ProviderPool::new(vec![cfg], ProxyConfig::default(), 1, 1, 0, &st_after_reset);
    assert!(reloaded.providers.lock()[0].is_available(None));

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
    let r_st = MockServerState::raw(HashMap::from([(
        "<r1@test>".to_string(),
        b"recovered\r\n".to_vec(),
    )]))
    .with_action(
        "<r1@test>",
        MockAction::StatusWhileFlag {
            code: 502,
            msg: "Download quota limit exceeded".into(),
            flag: Arc::clone(&remote_fail),
        },
    )
    .into_arc();
    let (r_port, _r_srv) = spawn_mock_nntp(r_st).await;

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

    remote_fail.store(false, Ordering::SeqCst);
    r_pool.reset_provider_failures_on_manual_resume();
    assert!(r_pool.providers.lock()[0].is_available(None));

    let r2 = r_pool
        .fetch_batch(&["<r1@test>".to_string()], None, None)
        .await;
    assert_eq!(r2.results[0].as_ref().unwrap().1, b"recovered\r\n");
}

#[tokio::test]
async fn test_stat_article_checked_required_transient_errors_defer_without_touching_backup() {
    // 1. Required primary returning 482 ConnectionLimit + healthy backup.
    {
        let primary_state = MockServerState::empty()
            .with_stat_action(MockStatAction::Reply("482 Too many connections".into()))
            .into_arc();
        let (primary_port, _primary_srv) = spawn_mock_nntp(Arc::clone(&primary_state)).await;

        let backup_state = MockServerState::new(HashMap::from([(
            "<limit1@test>".to_string(),
            b"backup-body\r\n".to_vec(),
        )]));
        let (backup_port, _backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary_limit", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let pool = Arc::new(ProviderPool::new(
            vec![
                primary_cfg,
                make_server_cfg("healthy_backup_limit", backup_port, 1, 1, 1),
            ],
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
        assert_eq!(primary_state.stat_requests.load(Ordering::SeqCst), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);

        match pool.stat_article_checked("<limit1@test>", None, None).await {
            StatCheckResult::RequiredDeferred(tu) => {
                assert_eq!(tu.server_name, "req_primary_limit");
                assert_eq!(tu.scope, ProviderWaitScope::GlobalQueue);
                assert!(tu.from_active_backoff);
            }
            other => panic!("expected RequiredDeferred during required backoff, got {other:?}"),
        }
        assert_eq!(primary_state.stat_requests.load(Ordering::SeqCst), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);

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
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);

        let (_res, summary) = collect_dynamic_by_file(
            &pool,
            vec![(make_dyn_item(0, "<limit1@test>"), None)],
            FetchStreamOptions::default(),
        )
        .await;
        assert!(summary.required_failure.is_none());
        let stream_tu = summary.temporary_unavailable.expect(
            "fetch_stream_by_file must report temporary_unavailable during required backoff",
        );
        assert_eq!(stream_tu.server_name, "req_primary_limit");
        assert_eq!(stream_tu.scope, ProviderWaitScope::GlobalQueue);
        assert_eq!(summary.cancelled_items.len(), 1);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);
    }

    // 2. Required primary dropping an idle connection (ConnectionClosed) during STAT + healthy backup.
    {
        let primary_state = MockServerState::empty()
            .with_stat_action(MockStatAction::OkCountThenClose(1))
            .into_arc();
        let (primary_port, _primary_srv) = spawn_mock_nntp(Arc::clone(&primary_state)).await;

        let backup_state = MockServerState::new(HashMap::from([(
            "<drop2@test>".to_string(),
            b"backup-body\r\n".to_vec(),
        )]));
        let (backup_port, _backup_srv) = spawn_mock_nntp(Arc::clone(&backup_state)).await;

        let mut primary_cfg = make_server_cfg("req_primary_drop", primary_port, 0, 1, 1);
        primary_cfg.required = true;
        let pool = ProviderPool::new(
            vec![
                primary_cfg,
                make_server_cfg("healthy_backup_drop", backup_port, 1, 1, 1),
            ],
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
        assert_eq!(primary_state.connections_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(primary_state.stat_requests.load(Ordering::SeqCst), 2);
        assert_eq!(backup_state.connections_accepted.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn test_raising_or_removing_local_quota_at_runtime_restores_availability() {
    let bodies = HashMap::from([
        ("<lq1@test>".to_string(), vec![b'A'; 1200]),
        ("<lq2@test>".to_string(), vec![b'B'; 1200]),
        ("<lq3@test>".to_string(), vec![b'C'; 1200]),
    ]);
    let (port, _srv) = spawn_mock_nntp(MockServerState::new(bodies)).await;

    let mut cfg = make_server_cfg("local_q_resize", port, 0, 1, 1);
    cfg.quota_bytes = 1_000;
    cfg.required = true;
    let pool = ProviderPool::new(vec![cfg.clone()], ProxyConfig::default(), 1, 1, 0, &[]);

    let b1 = pool
        .fetch_batch(&["<lq1@test>".to_string()], None, None)
        .await;
    assert!(b1.results[0].is_ok());
    assert!(!pool.providers.lock()[0].is_available(None));
    assert!(matches!(
        pool.stat_article_checked("<lq2@test>", None, None).await,
        StatCheckResult::RequiredFailure(_)
    ));

    let mut raised = cfg;
    raised.quota_bytes = 100_000;
    pool.upsert_server(raised.clone());
    assert!(pool.providers.lock()[0].is_available(None));
    assert!(pool
        .fetch_batch(&["<lq2@test>".to_string()], None, None)
        .await
        .results[0]
        .is_ok());

    let mut lowered = raised;
    lowered.quota_bytes = 1_000;
    pool.upsert_server(lowered.clone());
    assert!(!pool.providers.lock()[0].is_available(None));

    let mut unlimited = lowered;
    unlimited.quota_bytes = 0;
    pool.upsert_server(unlimited);
    assert!(pool.providers.lock()[0].is_available(None));
    assert!(pool
        .fetch_batch(&["<lq3@test>".to_string()], None, None)
        .await
        .results[0]
        .is_ok());
}

fn expired_server(name: &str, expire_date: &str) -> ServerConfig {
    ServerConfig {
        name: name.to_string(),
        host: "127.0.0.1".to_string(),
        port: 119,
        enabled: true,
        expire_date: Some(expire_date.to_string()),
        ..Default::default()
    }
}

#[test]
fn daily_expiry_alerts_dedup_within_day_rollover_and_reset_on_upsert_remove() {
    let pool = ProviderPool::new(
        vec![expired_server("exp_srv", "2020-01-01")],
        ProxyConfig::default(),
        4,
        1,
        0,
        &[],
    );

    // First call on day 1 returns alert; pure check_expiry_alerts still reports it.
    let first = pool.take_due_daily_expiry_alerts_for_day("2026-12-09");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, "exp_srv");
    assert!(first[0].1.contains("expired"));
    assert_eq!(pool.check_expiry_alerts().len(), 1);

    // Second call on same UTC day is deduped to empty, while check_expiry_alerts stays pure.
    assert!(pool
        .take_due_daily_expiry_alerts_for_day("2026-12-09")
        .is_empty());
    assert_eq!(pool.check_expiry_alerts().len(), 1);

    // Next UTC day fires once again, then dedups.
    let next_day = pool.take_due_daily_expiry_alerts_for_day("2026-12-10");
    assert_eq!(next_day.len(), 1);
    assert!(pool
        .take_due_daily_expiry_alerts_for_day("2026-12-10")
        .is_empty());

    // upsert_server clears dedup state so reconfigured expiring server alerts immediately.
    pool.upsert_server(expired_server("exp_srv", "2020-02-02"));
    let after_upsert = pool.take_due_daily_expiry_alerts_for_day("2026-12-10");
    assert_eq!(after_upsert.len(), 1);
    assert!(after_upsert[0].1.contains("2020-02-02"));

    // remove_server clears dedup state as well.
    assert!(pool.remove_server("exp_srv"));
    assert!(pool
        .take_due_daily_expiry_alerts_for_day("2026-12-10")
        .is_empty());
    pool.upsert_server(expired_server("exp_srv", "2020-03-03"));
    let after_readd = pool.take_due_daily_expiry_alerts_for_day("2026-12-10");
    assert_eq!(after_readd.len(), 1);
    assert!(after_readd[0].1.contains("2020-03-03"));
}
