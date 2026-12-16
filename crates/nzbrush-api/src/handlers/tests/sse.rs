use super::*;
use nzbrush_core::config::InetExposure;
use std::sync::atomic::Ordering;

/// Incremental SSE frame reader over a streaming `reqwest::Response`.
struct SseEventReader {
    resp: reqwest::Response,
    buf: String,
}

impl SseEventReader {
    fn new(resp: reqwest::Response) -> Self {
        Self {
            resp,
            buf: String::new(),
        }
    }

    /// Read the next `(event_name, data)` SSE frame within `timeout`, or `None` on EOF.
    async fn next_event(&mut self, timeout: Duration) -> Option<(String, String)> {
        let fut = async {
            loop {
                if let Some(frame) = self.take_buffered_event() {
                    return Some(frame);
                }
                match self.resp.chunk().await.unwrap() {
                    Some(chunk) => {
                        self.buf.push_str(&String::from_utf8_lossy(&chunk));
                    }
                    None => {
                        return self.take_buffered_event();
                    }
                }
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .expect("timed out waiting for SSE event")
    }

    fn take_buffered_event(&mut self) -> Option<(String, String)> {
        loop {
            let normalized = self.buf.replace("\r\n", "\n");
            let sep_idx = normalized.find("\n\n")?;
            let block = normalized[..sep_idx].to_string();
            let rest = normalized[sep_idx + 2..].to_string();
            self.buf = rest;

            let mut event_name = "message".to_string();
            let mut data_lines = Vec::new();
            for line in block.lines() {
                if line.starts_with(':') {
                    continue;
                }
                if let Some((field, val)) = line.split_once(':') {
                    let v = val.strip_prefix(' ').unwrap_or(val);
                    match field {
                        "event" => event_name = v.to_string(),
                        "data" => data_lines.push(v.to_string()),
                        _ => {}
                    }
                }
            }
            if !data_lines.is_empty() {
                return Some((event_name, data_lines.join("\n")));
            }
        }
    }
}

fn sse_url(api: &TestApiHarness) -> String {
    format!("http://{}{}/ui/events", api.addr, api.url_base_norm)
}

#[tokio::test]
async fn sse_auth_rejects_unauthenticated_invalid_query_and_nzb_key() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;
    let url = sse_url(&api);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Unauthenticated -> 401
    let r_unauth = client.get(&url).send().await.unwrap();
    assert_eq!(r_unauth.status(), 401);
    assert_eq!(r_unauth.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        r_unauth.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );

    // 2. Raw API key in query string only -> 401 (never accepted via query param)
    let r_query = client
        .get(format!("{url}?apikey=test-api-key"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_query.status(), 401);

    // 3. Invalid X-Api-Key -> 401
    let r_invalid = client
        .get(&url)
        .header("X-Api-Key", "wrong-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_invalid.status(), 401);

    // 4. Add-only NZB key via X-Api-Key -> 403
    let r_nzb = client
        .get(&url)
        .header("X-Api-Key", "test-nzb-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nzb.status(), 403);

    // 5. Add-only NZB key via Authorization: Bearer -> 403
    let r_nzb_bearer = client
        .get(&url)
        .header("Authorization", "Bearer test-nzb-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_nzb_bearer.status(), 403);

    assert_eq!(api.state.sse_subscribers.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn sse_streams_initial_and_pause_events_for_apikey_bearer_and_session_cookie() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.web_username = "admin".into();
            cfg.web_password = "super-secret-password".into();
        });
    })
    .await;
    let url = sse_url(&api);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Admin X-Api-Key stream
    let resp = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "expected text/event-stream, got {ct}"
    );
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(resp.headers().get("x-accel-buffering").unwrap(), "no");
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );

    let mut reader = SseEventReader::new(resp);
    let (ev_name, data) = reader
        .next_event(Duration::from_secs(3))
        .await
        .expect("expected initial state SSE frame");
    assert_eq!(ev_name, "state");
    let snap: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(snap["paused"], false);

    // Trigger global pause -> must receive follow-up frame promptly via queue_notify
    api.engine.pause_global(Some("sse-test".into())).await;
    let (ev_name2, data2) = reader
        .next_event(Duration::from_secs(2))
        .await
        .expect("expected follow-up state SSE frame on pause");
    assert_eq!(ev_name2, "state");
    let snap2: Value = serde_json::from_str(&data2).unwrap();
    assert_eq!(snap2["paused"], true);
    drop(reader);

    // 2. Authorization: Bearer <api_key>
    let resp_bearer = client
        .get(&url)
        .header("Authorization", "Bearer test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bearer.status(), 200);
    let mut bearer_reader = SseEventReader::new(resp_bearer);
    let (ev_b, data_b) = bearer_reader
        .next_event(Duration::from_secs(3))
        .await
        .expect("expected initial state frame for Bearer auth");
    assert_eq!(ev_b, "state");
    let snap_b: Value = serde_json::from_str(&data_b).unwrap();
    assert_eq!(snap_b["paused"], true);
    drop(bearer_reader);

    // 3. Web login session cookie
    let login_resp = api
        .raw_post("mode=login")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("username=admin&password=super-secret-password")
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 200);
    let set_cookie = login_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("login must return Set-Cookie")
        .to_string();
    let cookie_pair = set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    assert!(cookie_pair.starts_with("nzbrush_session="));

    // Cross-site session request must be rejected with 403
    let r_xsite = client
        .get(&url)
        .header("Cookie", &cookie_pair)
        .header("Sec-Fetch-Site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(r_xsite.status(), 403);

    // Same-origin session request succeeds and receives state events
    let resp_sess = client
        .get(&url)
        .header("Cookie", &cookie_pair)
        .header("Sec-Fetch-Site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_sess.status(), 200);
    let mut sess_reader = SseEventReader::new(resp_sess);
    let (ev_s, data_s) = sess_reader
        .next_event(Duration::from_secs(3))
        .await
        .expect("expected initial state frame for session cookie");
    assert_eq!(ev_s, "state");
    let snap_s: Value = serde_json::from_str(&data_s).unwrap();
    assert_eq!(snap_s["paused"], true);
}

#[tokio::test]
async fn sse_enforces_inet_exposure_for_external_clients() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
            cfg.inet_exposure = InetExposure::LocalOnly;
        });
    })
    .await;
    let url = sse_url(&api);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // External IP with LocalOnly -> 403
    let r_local = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(r_local.status(), 403);

    // External IP with AddNzb -> 403
    api.engine
        .update_config(|cfg| cfg.inet_exposure = InetExposure::AddNzb);
    let r_add = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(r_add.status(), 403);

    // External IP with FullWeb -> 200 text/event-stream
    api.engine
        .update_config(|cfg| cfg.inet_exposure = InetExposure::FullWeb);
    let r_full = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(r_full.status(), 200);
}

#[tokio::test]
async fn sse_subscriber_cap_returns_429_and_decrements_on_disconnect() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.max_sse_subscribers = 2;
    })
    .await;
    let url = sse_url(&api);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let r1 = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    let mut reader1 = SseEventReader::new(r1);
    reader1.next_event(Duration::from_secs(3)).await.unwrap();

    let r2 = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let mut reader2 = SseEventReader::new(r2);
    reader2.next_event(Duration::from_secs(3)).await.unwrap();

    assert_eq!(api.state.sse_subscribers.load(Ordering::SeqCst), 2);

    // 3rd subscriber exceeds max_sse_subscribers (2) -> 429 Too Many Requests
    let r3 = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 429);
    assert_eq!(api.state.sse_subscribers.load(Ordering::SeqCst), 2);

    // Disconnect both clients and verify subscriber counter decrements to 0
    drop(reader1);
    drop(reader2);
    // Trigger a state change so the server observes closed sockets immediately if idle
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while api.state.sse_subscribers.load(Ordering::SeqCst) > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "sse_subscribers did not decrement to 0 after disconnect (still {})",
            api.state.sse_subscribers.load(Ordering::SeqCst)
        );
        api.engine.pause_pp();
        api.engine.resume_pp();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Slot is free again -> new subscriber connects cleanly
    let r4 = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 200);
}

#[tokio::test]
async fn sse_honors_url_base_and_terminates_cleanly_on_shutdown() {
    let api = TestApiHarness::with_url_base("/nzbrush", false).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Bare /ui/events without url_base must not match
    let r_bare = client
        .get(format!("http://{}/ui/events", api.addr))
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bare.status(), 404);

    // Prefixed /nzbrush/ui/events must succeed
    let r_prefixed = client
        .get(format!("http://{}/nzbrush/ui/events", api.addr))
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_prefixed.status(), 200);
    let mut reader = SseEventReader::new(r_prefixed);
    let (ev, _) = reader
        .next_event(Duration::from_secs(3))
        .await
        .expect("expected initial event on url_base SSE route");
    assert_eq!(ev, "state");
    assert_eq!(api.state.sse_subscribers.load(Ordering::SeqCst), 1);

    // Shutdown must terminate the stream cleanly and release the subscriber slot
    api.engine.request_shutdown();
    let eof = reader.next_event(Duration::from_secs(3)).await;
    assert!(
        eof.is_none(),
        "expected stream EOF on shutdown, got {eof:?}"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while api.state.sse_subscribers.load(Ordering::SeqCst) > 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn sse_revokes_active_stream_on_rotate_api_key() {
    let api = TestApiHarness::with_custom_state(|_| {}).await;
    let url = sse_url(&api);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut reader = SseEventReader::new(resp);
    let (ev, _) = reader
        .next_event(Duration::from_secs(3))
        .await
        .expect("expected initial state event");
    assert_eq!(ev, "state");
    assert_eq!(api.state.sse_subscribers.load(Ordering::SeqCst), 1);

    // Rotate admin API key via the live config API endpoint
    let rotated = api
        .post_form_json(
            "mode=set_config",
            &[("section", "misc"), ("keyword", "rotate_api_key")],
        )
        .await;
    assert_eq!(rotated["status"], true);
    let new_key = rotated["api_key"]
        .as_str()
        .expect("rotate_api_key must return new api_key");
    assert_ne!(new_key, "test-api-key");

    // Existing SSE stream authenticated with the old key must reach EOF promptly
    let eof = reader.next_event(Duration::from_secs(3)).await;
    assert!(
        eof.is_none(),
        "expected SSE stream EOF after rotate_api_key, got {eof:?}"
    );
    drop(reader);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while api.state.sse_subscribers.load(Ordering::SeqCst) > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "sse_subscribers did not return to 0 after rotate_api_key"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Old key is now rejected; new key can subscribe cleanly
    let r_old = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_old.status(), 401);

    let r_new = client
        .get(&url)
        .header("X-Api-Key", new_key)
        .send()
        .await
        .unwrap();
    assert_eq!(r_new.status(), 200);
}

#[tokio::test]
async fn sse_revokes_active_stream_on_inet_exposure_and_xff_trusted_hosts_changes() {
    let api = TestApiHarness::with_custom_state(|state| {
        state.engine.update_config(|cfg| {
            cfg.xff_trusted_hosts = vec!["127.0.0.1".into()];
            cfg.inet_exposure = InetExposure::FullWeb;
        });
    })
    .await;
    let url = sse_url(&api);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Tighten inet_exposure (FullWeb -> LocalOnly) revokes active SSE stream promptly
    let resp1 = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), 200);
    let mut reader1 = SseEventReader::new(resp1);
    let (ev1, _) = reader1
        .next_event(Duration::from_secs(3))
        .await
        .expect("expected initial state event before inet_exposure change");
    assert_eq!(ev1, "state");
    assert_eq!(api.state.sse_subscribers.load(Ordering::SeqCst), 1);

    let set_local = api
        .post_form_json(
            "mode=set_config",
            &[
                ("section", "misc"),
                ("keyword", "inet_exposure"),
                ("value", "0"),
            ],
        )
        .await;
    assert_eq!(set_local["status"], true);

    let eof1 = reader1.next_event(Duration::from_secs(3)).await;
    assert!(
        eof1.is_none(),
        "expected SSE stream EOF after tightening inet_exposure, got {eof1:?}"
    );
    drop(reader1);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while api.state.sse_subscribers.load(Ordering::SeqCst) > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "sse_subscribers did not return to 0 after inet_exposure change"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 2. Changing xff_trusted_hosts revokes active SSE stream promptly
    api.engine
        .update_config(|cfg| cfg.inet_exposure = InetExposure::FullWeb);
    let resp2 = client
        .get(&url)
        .header("X-Api-Key", "test-api-key")
        .header("X-Forwarded-For", "203.0.113.42")
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 200);
    let mut reader2 = SseEventReader::new(resp2);
    let (ev2, _) = reader2
        .next_event(Duration::from_secs(3))
        .await
        .expect("expected initial state event before xff_trusted_hosts change");
    assert_eq!(ev2, "state");
    assert_eq!(api.state.sse_subscribers.load(Ordering::SeqCst), 1);

    let set_xff = api
        .post_form_json(
            "mode=set_config",
            &[
                ("section", "misc"),
                ("keyword", "xff_trusted_hosts"),
                ("value", "10.0.0.1"),
            ],
        )
        .await;
    assert_eq!(set_xff["status"], true);

    let eof2 = reader2.next_event(Duration::from_secs(3)).await;
    assert!(
        eof2.is_none(),
        "expected SSE stream EOF after xff_trusted_hosts change, got {eof2:?}"
    );
    drop(reader2);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while api.state.sse_subscribers.load(Ordering::SeqCst) > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "sse_subscribers did not return to 0 after xff_trusted_hosts change"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
