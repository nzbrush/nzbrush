use super::nzb_fetch::{
    extract_category_headers, extract_content_disposition_filename, fetch_nzb_url_with_limit,
    is_dnzb_error_header,
};
use super::proxy::{is_env_no_proxy, is_http_or_https_url, parse_env_no_proxy, resolve_env_proxy};
use super::*;
use nzbrush_core::config::ProxyConfig;
use nzbrush_core::error::NzbError;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

static ENV_LOCK: Mutex<()> = Mutex::new(());

const PROXY_ENV_KEYS: [&str; 8] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

struct EnvRestoreGuard(Vec<(&'static str, Option<String>)>);

impl EnvRestoreGuard {
    fn clear_proxy_env() -> Self {
        let saved = PROXY_ENV_KEYS
            .iter()
            .map(|&k| (k, std::env::var(k).ok()))
            .collect();
        for &k in &PROXY_ENV_KEYS {
            std::env::remove_var(k);
        }
        Self(saved)
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        for (k, v) in self.0.drain(..) {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

struct TestResponder {
    port: u16,
    hits: Arc<AtomicUsize>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestResponder {
    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn reset_hits(&self) {
        self.hits.store(0, Ordering::SeqCst);
    }
}

impl Drop for TestResponder {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_socket_responder<F, Fut>(handler: F) -> TestResponder
where
    F: Fn(TcpStream, usize) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    spawn_socket_responder_on(listener, handler)
}

fn spawn_socket_responder_on<F, Fut>(listener: TcpListener, handler: F) -> TestResponder
where
    F: Fn(TcpStream, usize) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let hit_idx = hits_srv.fetch_add(1, Ordering::SeqCst);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                h(sock, hit_idx).await;
            });
        }
    });
    TestResponder { port, hits, handle }
}

async fn spawn_responder(
    handler: impl Fn(&str, usize) -> Vec<u8> + Send + Sync + 'static,
) -> TestResponder {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    spawn_responder_on(listener, handler)
}

fn spawn_responder_on(
    listener: TcpListener,
    handler: impl Fn(&str, usize) -> Vec<u8> + Send + Sync + 'static,
) -> TestResponder {
    let handler = Arc::new(handler);
    spawn_socket_responder_on(listener, move |mut sock, hit_idx| {
        let h = Arc::clone(&handler);
        async move {
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let resp = h(&String::from_utf8_lossy(&buf[..n]), hit_idx);
            let _ = sock.write_all(&resp).await;
            let _ = sock.flush().await;
        }
    })
}

fn localhost_no_proxy() -> ProxyConfig {
    ProxyConfig {
        no_proxy: vec!["127.0.0.1".into()],
        ..Default::default()
    }
}

#[test]
fn env_proxy_resolution_and_no_proxy_matching() {
    let _g = ENV_LOCK.lock().unwrap();
    let _restore = EnvRestoreGuard::clear_proxy_env();

    std::env::set_var("HTTP_PROXY", "http://127.0.0.1:8888");
    std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:9999");
    std::env::set_var("NO_PROXY", "localhost, .internal.local, 127.0.0.1:8080");

    assert_eq!(
        resolve_env_proxy("http://example.com/a.nzb").as_deref(),
        Some("http://127.0.0.1:8888")
    );
    assert_eq!(
        resolve_env_proxy("https://example.com/a.nzb").as_deref(),
        Some("http://127.0.0.1:9999")
    );

    let no_proxy = parse_env_no_proxy();
    assert!(is_env_no_proxy("localhost", Some(80), &no_proxy));
    assert!(is_env_no_proxy("api.internal.local", Some(443), &no_proxy));
    assert!(is_env_no_proxy("127.0.0.1", Some(8080), &no_proxy));
    assert!(!is_env_no_proxy("127.0.0.1", Some(9090), &no_proxy));
    assert!(!is_env_no_proxy("example.com", Some(80), &no_proxy));

    // Client builds cleanly with ambient env proxy when ProxyConfig is empty
    let empty_cfg = ProxyConfig::default();
    assert!(build_http_client(&empty_cfg, "http://example.com/test.nzb", 5).is_ok());
}

#[tokio::test]
async fn fetch_nzb_url_redacts_secrets_in_errors() {
    let proxy = ProxyConfig {
        no_proxy: vec!["127.0.0.1".into()],
        ..Default::default()
    };

    let err1 = fetch_nzb_url(
        "http://127.0.0.1:9/getnzb?id=1&apikey=TopSecretKey987",
        &proxy,
        1,
        1,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        !err1.contains("TopSecretKey987"),
        "apikey must not leak in fetch_nzb_url error: {err1}"
    );
    assert!(
        err1.contains("apikey=**********"),
        "apikey should be masked in error: {err1}"
    );

    let err2 = fetch_nzb_url(
        "http://alice:SuperSecretPass@127.0.0.1:9/getnzb?token=TokSecret456",
        &proxy,
        1,
        1,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        !err2.contains("SuperSecretPass"),
        "userinfo password must not leak in fetch_nzb_url error: {err2}"
    );
    assert!(
        !err2.contains("TokSecret456"),
        "token query param must not leak in fetch_nzb_url error: {err2}"
    );
}

#[tokio::test]
async fn fetch_nzb_url_retries_truncated_body_from_scratch() {
    let srv = spawn_responder(|req, hit| {
        assert!(req.starts_with("GET "), "expected GET request, got: {req}");
        let body = if hit == 0 { "<nz" } else { "<nzb/>" };
        format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\n{body}")
            .into_bytes()
    })
    .await;
    let url = format!("http://127.0.0.1:{}/release.nzb", srv.port);
    let fetched = fetch_nzb_url(&url, &localhost_no_proxy(), 2, 1)
        .await
        .unwrap();
    assert_eq!(fetched.attempts, 2);
    assert_eq!(fetched.bytes, b"<nzb/>");
    assert_eq!(srv.hit_count(), 2);
}

#[tokio::test]
async fn fetch_nzb_url_rejects_oversized_content_length_without_retry() {
    let srv = spawn_socket_responder(|mut sock, _| async move {
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        let declared = (MAX_FETCH_NZB_BYTES as u64) + 1024;
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nContent-Type: application/x-nzb\r\n\r\n"
        );
        let _ = sock.write_all(hdr.as_bytes()).await;
        let _ = sock.flush().await;
        // Hold open briefly without sending a giant body; client must reject on headers alone.
        nzbrush_test_support::Pacer::latency(Duration::from_secs(2)).await;

    })
    .await;

    let url = format!(
        "http://127.0.0.1:{}/huge.nzb?apikey=OversizeSecret1",
        srv.port
    );
    let t0 = nzbrush_test_support::Stopwatch::start();

    let err = fetch_nzb_url(&url, &localhost_no_proxy(), 3, 200)
        .await
        .unwrap_err();
    let elapsed = t0.elapsed();

    assert!(
        matches!(err, NzbError::Parse(_)),
        "oversized Content-Length must fail with NzbError::Parse, got: {err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("exceeds maximum allowed size"),
        "unexpected error: {msg}"
    );
    assert!(
        !msg.contains("OversizeSecret1"),
        "secret leaked in error: {msg}"
    );
    assert!(
        msg.contains("apikey=**********"),
        "secret should be redacted: {msg}"
    );
    assert_eq!(srv.hit_count(), 1, "oversized response must not be retried");
    assert!(
        elapsed < Duration::from_secs(1),
        "oversized Content-Length must abort immediately without waiting for body; elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn fetch_nzb_url_aborts_streaming_body_exceeding_limit() {
    let chunks_sent = Arc::new(AtomicUsize::new(0));
    let chunks_srv = Arc::clone(&chunks_sent);
    let srv = spawn_socket_responder(move |mut sock, _| {
        let chunks_srv = Arc::clone(&chunks_srv);
        async move {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if sock.write_all(hdr.as_bytes()).await.is_err() {
                return;
            }
            let payload = vec![b'A'; 512];
            let mut frame = format!("{:x}\r\n", payload.len()).into_bytes();
            frame.extend_from_slice(&payload);
            frame.extend_from_slice(b"\r\n");
            for _ in 0..10_000 {
                if sock.write_all(&frame).await.is_err() {
                    break;
                }
                chunks_srv.fetch_add(1, Ordering::SeqCst);
                nzbrush_test_support::Pacer::latency(Duration::from_millis(2)).await;
            }
        }
    })
    .await;

    let url = format!(
        "http://127.0.0.1:{}/stream.nzb?apikey=StreamSecret99",
        srv.port
    );
    let err = fetch_nzb_url_with_limit(&url, &localhost_no_proxy(), 3, 50, 1024)
        .await
        .unwrap_err();

    assert!(
        matches!(err, NzbError::Parse(_)),
        "oversized streamed body must fail with NzbError::Parse, got: {err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("exceeds maximum allowed size"),
        "unexpected error: {msg}"
    );
    assert!(
        !msg.contains("StreamSecret99"),
        "secret leaked in error: {msg}"
    );
    assert!(
        msg.contains("apikey=**********"),
        "secret should be redacted: {msg}"
    );
    assert_eq!(
        srv.hit_count(),
        1,
        "oversized streamed response must not be retried"
    );
    assert!(
        chunks_sent.load(Ordering::SeqCst) < 200,
        "client must abort streaming early rather than buffering unbounded bytes"
    );
}

#[test]
fn category_header_candidates_preserve_arrival_order_and_fallback() {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    // Regression: duplicate headers must keep only the first value per header name in
    // first-seen wire order so later `Category_ID` values cannot jump ahead of an earlier
    // `X-DNZB-Category` header (matching SABnzbd RC3).
    let mut dup_headers = HeaderMap::new();
    dup_headers.append(
        HeaderName::from_static("category_id"),
        HeaderValue::from_static("unrecognized"),
    );
    dup_headers.append(
        HeaderName::from_static("x-dnzb-category"),
        HeaderValue::from_static("tv"),
    );
    dup_headers.append(
        HeaderName::from_static("category_id"),
        HeaderValue::from_static("movies"),
    );
    assert_eq!(
        extract_category_headers(&dup_headers),
        vec!["unrecognized", "tv"]
    );

    // Blank first value for a header name is skipped without pulling in a later duplicate.
    let mut blank_first = HeaderMap::new();
    blank_first.append(
        HeaderName::from_static("category_id"),
        HeaderValue::from_static("   "),
    );
    blank_first.append(
        HeaderName::from_static("x-dnzb-category"),
        HeaderValue::from_static("  tv "),
    );
    blank_first.append(
        HeaderName::from_static("category_id"),
        HeaderValue::from_static("movies"),
    );
    assert_eq!(extract_category_headers(&blank_first), vec!["tv"]);

    // Case-insensitive deduplication across distinct header names keeps first-seen order.
    let mut dedup_headers = HeaderMap::new();
    dedup_headers.append(
        HeaderName::from_static("category_id"),
        HeaderValue::from_static("  movies "),
    );
    dedup_headers.append(
        HeaderName::from_static("x-dnzb-category"),
        HeaderValue::from_static("MOVIES"),
    );
    assert_eq!(extract_category_headers(&dedup_headers), vec!["movies"]);

    let fetched_with_order = FetchedNzb {
        bytes: Vec::new(),
        filename: None,
        dnzb_name: None,
        dnzb_category: Some("tv".into()),
        category_id: Some("movies".into()),
        category_headers: vec!["movies".into(), "tv".into()],
        dnzb_failure_url: None,
        dnzb_password: None,
        attempts: 1,
    };
    assert_eq!(
        fetched_with_order.category_header_candidates(),
        vec!["movies", "tv"]
    );

    let fetched_fallback = FetchedNzb {
        bytes: Vec::new(),
        filename: None,
        dnzb_name: None,
        dnzb_category: Some("tv".into()),
        category_id: Some("movies".into()),
        category_headers: Vec::new(),
        dnzb_failure_url: None,
        dnzb_password: None,
        attempts: 1,
    };
    assert_eq!(
        fetched_fallback.category_header_candidates(),
        vec!["tv", "movies"]
    );
}

#[test]
fn dnzb_error_header_detection_handles_success_and_error_cases() {
    // 1. X-DNZB-RCode == 200 (even with whitespace or X-DNZB-RText) is success, not an error.
    assert!(!is_dnzb_error_header(
        Some("200"),
        Some("OK, NZB content follows")
    ));
    assert!(!is_dnzb_error_header(Some("200"), None));
    assert!(!is_dnzb_error_header(Some(" 200 "), Some("OK")));

    // 2. X-DNZB-RCode present (non-empty) and != 200 is an error.
    assert!(is_dnzb_error_header(Some("400"), None));
    assert!(is_dnzb_error_header(Some("429"), Some("Rate limit")));
    assert!(is_dnzb_error_header(Some("500"), Some("Internal error")));

    // 3. Blank X-DNZB-RCode behaves identically to None (matching `header_str` normalization):
    //    an error only when X-DNZB-RText is non-empty.
    assert!(!is_dnzb_error_header(Some(""), None));
    assert!(!is_dnzb_error_header(Some("   "), None));
    assert!(!is_dnzb_error_header(Some(""), Some("   ")));
    assert!(is_dnzb_error_header(Some(""), Some("msg")));
    assert!(is_dnzb_error_header(Some("   "), Some("msg")));

    // 4. X-DNZB-RCode absent with non-empty X-DNZB-RText is an error; blank text is not.
    assert!(is_dnzb_error_header(None, Some("error")));
    assert!(!is_dnzb_error_header(None, Some("")));
    assert!(!is_dnzb_error_header(None, Some("   ")));

    // 5. Both absent is not an error.
    assert!(!is_dnzb_error_header(None, None));
}

/// Encode a payload (<= 65535 bytes) as a standard RFC 1952 gzip stream using an uncompressed
/// RFC 1951 DEFLATE stored block, avoiding an extra dev-dependency in `nzbrush-engine`.
fn gzip_stored_frame(payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).expect("test payload fits in one DEFLATE block");
    let mut out = Vec::with_capacity(10 + 5 + payload.len() + 8);
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

#[tokio::test]
async fn fetch_nzb_url_content_encoding_gzip_with_nzb_gz_filename_succeeds() {
    let nzb_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.test" date="1700000000" subject='"release.bin" yEnc (1/1)'>
<groups><group>alt.binaries.test</group></groups>
<segments><segment bytes="4096" number="1">seg1@example.test</segment></segments>
  </file>
</nzb>"#;
    let single_gz = gzip_stored_frame(nzb_xml);
    let double_gz = gzip_stored_frame(&single_gz);

    let srv = spawn_responder(move |req, _| {
        let path = req
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("/");
        let (headers, body): (String, &[u8]) = match path {
            "/single" => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: application/x-nzb\r\nContent-Disposition: attachment; filename=\"release.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    single_gz.len()
                ),
                &single_gz,
            ),
            "/double" => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"double.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    double_gz.len()
                ),
                &double_gz,
            ),
            "/raw-gz" => (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"archive.nzb.gz\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    single_gz.len()
                ),
                &single_gz,
            ),
            _ => (
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string(),
                b"",
            ),
        };
        let mut out = headers.into_bytes();
        out.extend_from_slice(body);
        out
    })
    .await;
    let port = srv.port;
    let proxy = localhost_no_proxy();

    // 1. Single-compressed HTTP response (`Content-Encoding: gzip`) with `.nzb.gz` filename:
    //    reqwest transparently decodes to plain XML and container extraction avoids double-gunzip.
    let single_url = format!("http://127.0.0.1:{port}/single");
    let fetched_single = fetch_nzb_url(&single_url, &proxy, 1, 10).await.unwrap();
    assert_eq!(fetched_single.filename.as_deref(), Some("release.nzb.gz"));
    assert!(
        fetched_single.bytes.starts_with(b"<?xml"),
        "reqwest should transparently decode HTTP Content-Encoding: gzip"
    );
    let single_entries = nzbrush_core::nzb::extract_nzbs_from_container(
        fetched_single.filename.as_deref().unwrap(),
        &fetched_single.bytes,
    )
    .unwrap();
    assert_eq!(single_entries.len(), 1);
    assert_eq!(single_entries[0].name, "release.nzb");
    let parsed_single = nzbrush_core::nzb::parse_nzb(&single_entries[0].bytes, false).unwrap();
    assert_eq!(parsed_single.document.files.len(), 1);
    assert_eq!(parsed_single.document.files[0].filename, "release.bin");

    // 2. Genuinely double-gzipped HTTP response (`Content-Encoding: gzip` wrapping `.nzb.gz`):
    //    reqwest strips outer HTTP gzip; container extraction sees 0x1F 0x8B and decompresses inner gzip.
    let double_url = format!("http://127.0.0.1:{port}/double");
    let fetched_double = fetch_nzb_url(&double_url, &proxy, 1, 10).await.unwrap();
    assert_eq!(fetched_double.filename.as_deref(), Some("double.nzb.gz"));
    assert!(fetched_double.bytes.starts_with(&[0x1F, 0x8B]));
    let double_entries = nzbrush_core::nzb::extract_nzbs_from_container(
        fetched_double.filename.as_deref().unwrap(),
        &fetched_double.bytes,
    )
    .unwrap();
    assert_eq!(double_entries.len(), 1);
    assert_eq!(double_entries[0].name, "double.nzb");
    let parsed_double = nzbrush_core::nzb::parse_nzb(&double_entries[0].bytes, false).unwrap();
    assert_eq!(parsed_double.document.files[0].filename, "release.bin");

    // 3. No `Content-Encoding` + genuine `.nzb.gz` archive body:
    let raw_gz_url = format!("http://127.0.0.1:{port}/raw-gz");
    let fetched_raw_gz = fetch_nzb_url(&raw_gz_url, &proxy, 1, 10).await.unwrap();
    assert_eq!(fetched_raw_gz.filename.as_deref(), Some("archive.nzb.gz"));
    assert!(fetched_raw_gz.bytes.starts_with(&[0x1F, 0x8B]));
    let raw_gz_entries = nzbrush_core::nzb::extract_nzbs_from_container(
        fetched_raw_gz.filename.as_deref().unwrap(),
        &fetched_raw_gz.bytes,
    )
    .unwrap();
    assert_eq!(raw_gz_entries.len(), 1);
    assert_eq!(raw_gz_entries[0].name, "archive.nzb");
    let parsed_raw_gz = nzbrush_core::nzb::parse_nzb(&raw_gz_entries[0].bytes, false).unwrap();
    assert_eq!(parsed_raw_gz.document.files[0].filename, "release.bin");
}

#[test]
fn content_disposition_quote_aware_and_rfc5987_and_case_insensitive_scheme() {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    // Embedded semicolon + escaped quote inside quoted filename
    let mut h1 = HeaderMap::new();
    h1.insert(
        HeaderName::from_static("content-disposition"),
        HeaderValue::from_static("attachment; FILENAME=\"Movie; Part 1 {{Pw;1}}.nzb\""),
    );
    assert_eq!(
        extract_content_disposition_filename(&h1).as_deref(),
        Some("Movie; Part 1 {{Pw;1}}.nzb")
    );

    // RFC 5987 `filename*` takes precedence over legacy `filename` fallback
    let mut h2 = HeaderMap::new();
    h2.insert(
        HeaderName::from_static("content-disposition"),
        HeaderValue::from_static(
            "attachment; filename=\"fallback.nzb\"; filename*=UTF-8''%E6%B5%8B%E8%AF%95%20Release%7B%7BSecret%7D%7D.nzb",
        ),
    );
    assert_eq!(
        extract_content_disposition_filename(&h2).as_deref(),
        Some("测试 Release{{Secret}}.nzb")
    );

    // Case-insensitive & trimmed HTTP/HTTPS scheme routing
    let proxy = ProxyConfig {
        https_proxy: Some("SOCKS5://127.0.0.1:1080".into()),
        ..Default::default()
    };
    let route = explain_http_proxy_route(&proxy, "  HTTPS://indexer.example/get.nzb  ");
    assert_eq!(route.mode, "https_proxy");
    assert_eq!(route.proxy_url.as_deref(), Some("socks5h://127.0.0.1:1080"));
    assert!(is_http_or_https_url("  HTTP://example.com/a.nzb "));
    assert!(is_http_or_https_url("HtTpS://example.com/a.nzb"));
    assert!(!is_http_or_https_url("ftp://example.com/a.nzb"));
}

#[tokio::test]
async fn fetch_nzb_url_local_no_proxy_302_redirect_uses_proxy_and_redirect_filename() {
    // 1. Simulated HTTP forward proxy serving `http://external-indexer.invalid/...`
    let proxy_srv = spawn_responder(|req, _| {
        assert!(
            req.starts_with("GET http://external-indexer.invalid/"),
            "expected forward-proxy request for external host, got: {req}"
        );
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<nzb/>".to_vec()
    })
    .await;

    // 2. Local Prowlarr-like redirector on `127.0.0.1` (bypassed via `no_proxy`)
    let local_srv = spawn_responder(|req, _| {
        assert!(
            req.starts_with("GET /1/dl?"),
            "local 127.0.0.1 target must bypass proxy and send origin-form GET, got: {req}"
        );
        b"HTTP/1.1 302 Found\r\nLocation: http://external-indexer.invalid/files/Redirected.Movie%7B%7BPw77%7D%7D.nzb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    })
    .await;

    let proxy = ProxyConfig {
        http_proxy: Some(format!("http://127.0.0.1:{}", proxy_srv.port)),
        no_proxy: vec!["127.0.0.1".into()],
        ..Default::default()
    };
    let url = format!(
        "  HTTP://127.0.0.1:{}/1/dl?apikey=LocalKey  ",
        local_srv.port
    );
    let fetched = fetch_nzb_url(&url, &proxy, 1, 10).await.unwrap();
    assert_eq!(local_srv.hit_count(), 1);
    assert_eq!(proxy_srv.hit_count(), 1);
    assert_eq!(
        fetched.filename.as_deref(),
        Some("Redirected.Movie{{Pw77}}.nzb")
    );
    assert_eq!(fetched.bytes, b"<nzb/>");
}

#[test]
fn no_proxy_host_port_ipv6_wildcard_and_redirect_end_to_end() {
    let _g = ENV_LOCK.lock().unwrap();
    let _restore = EnvRestoreGuard::clear_proxy_env();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let proxy_srv = spawn_responder(|req, _| {
            assert!(req.starts_with("GET http://external.example/"), "got: {req}");
            b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<nzb>via-proxy</nzb>".to_vec()
        })
        .await;
        let proxy_port = proxy_srv.port;

        let v4_srv = spawn_responder(|req, _| {
            if req.starts_with("GET /redirect ") {
                b"HTTP/1.1 302 Found\r\nLocation: http://external.example/redirected.nzb\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            } else {
                assert!(req.starts_with("GET /direct.nzb "), "expected origin GET, got: {req}");
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<nzb>direct-v4</nzb>".to_vec()
            }
        })
        .await;
        let v4_port = v4_srv.port;

        let v6_listener = TcpListener::bind("[::1]:0").await.ok();
        let v6_srv = v6_listener.map(|l| {
            spawn_responder_on(l, |req, _| {
                assert!(req.starts_with("GET /direct6.nzb "), "expected origin IPv6 GET, got: {req}");
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<nzb>direct-v6</nzb>".to_vec()
            })
        });
        let v6_port = v6_srv.as_ref().map_or(9696, |s| s.port);

        let other_port = (19000..=60000)
            .find(|&p| p != v4_port && p != v6_port && p != proxy_port)
            .unwrap();
        let proxy_addr = format!("http://127.0.0.1:{proxy_port}");
        std::env::set_var("HTTP_PROXY", &proxy_addr);
        std::env::set_var(
            "NO_PROXY",
            format!("127.0.0.1:{v4_port}, localhost:{v4_port}, [::1]:{v6_port}, *.lan"),
        );

        let empty_cfg = ProxyConfig::default();
        for url in [
            format!("http://127.0.0.1:{v4_port}/direct.nzb"),
            format!("http://localhost:{v4_port}/direct.nzb"),
            format!("http://[::1]:{v6_port}/direct6.nzb"),
            "http://prowlarr.lan:9696/api".into(),
            "http://sub.indexer.lan/get".into(),
        ] {
            let exp = explain_http_proxy_route(&empty_cfg, &url);
            assert!(exp.bypassed && exp.mode == "direct" && exp.proxy_url.is_none(), "{exp:?}");
            assert!(select_effective_http_proxy_for_url(&Url::parse(&url).unwrap(), &empty_cfg).is_none());
        }
        for url in [
            format!("http://127.0.0.1:{other_port}/other.nzb"),
            format!("http://localhost:{other_port}/other.nzb"),
            format!("http://[::1]:{other_port}/other6.nzb"),
            "http://mylan:9696/api".into(),
            "http://external.example/get.nzb".into(),
        ] {
            let exp = explain_http_proxy_route(&empty_cfg, &url);
            assert!(!exp.bypassed && exp.mode == "env_proxy", "{exp:?}");
            assert!(select_effective_http_proxy_for_url(&Url::parse(&url).unwrap(), &empty_cfg).is_some());
        }

        let v4_url = format!("http://127.0.0.1:{v4_port}/direct.nzb");
        let res_v4 = fetch_nzb_url(&v4_url, &empty_cfg, 1, 5).await.unwrap();
        assert_eq!(res_v4.bytes, b"<nzb>direct-v4</nzb>");
        assert_eq!((v4_srv.hit_count(), proxy_srv.hit_count()), (1, 0));

        if let Some(ref v6) = v6_srv {
            let v6_url = format!("http://[::1]:{v6_port}/direct6.nzb");
            let res_v6 = fetch_nzb_url(&v6_url, &empty_cfg, 1, 5).await.unwrap();
            assert_eq!(res_v6.bytes, b"<nzb>direct-v6</nzb>");
            assert_eq!((v6.hit_count(), proxy_srv.hit_count()), (1, 0));
        }

        // 302 redirect from NO_PROXY host:port -> external URL routes second hop via HTTP_PROXY
        let redir_url = format!("http://127.0.0.1:{v4_port}/redirect");
        let res_redir = fetch_nzb_url(&redir_url, &empty_cfg, 1, 5).await.unwrap();
        assert_eq!(res_redir.bytes, b"<nzb>via-proxy</nzb>");
        assert_eq!((v4_srv.hit_count(), proxy_srv.hit_count()), (2, 1));

        // Explicit ProxyConfig.no_proxy parity (host:port, [::1], [::1]:port, *.lan)
        std::env::remove_var("HTTP_PROXY");
        std::env::remove_var("NO_PROXY");
        v4_srv.reset_hits();
        if let Some(ref v6) = v6_srv {
            v6.reset_hits();
        }
        proxy_srv.reset_hits();

        let explicit_cfg = ProxyConfig {
            http_proxy: Some(proxy_addr),
            no_proxy: vec![
                format!("127.0.0.1:{v4_port}"),
                format!("localhost:{v4_port}"),
                format!("[::1]:{v6_port}"),
                "*.lan".into(),
            ],
            ..Default::default()
        };
        assert!(explain_http_proxy_route(&explicit_cfg, &format!("http://[::1]:{v6_port}/direct6.nzb")).bypassed);
        assert!(explain_http_proxy_route(&explicit_cfg, "http://nas.lan/nzb").bypassed);
        assert_eq!(explain_http_proxy_route(&explicit_cfg, "http://external.example/nzb").mode, "http_proxy");

        let res_cfg_v4 = fetch_nzb_url(&v4_url, &explicit_cfg, 1, 5).await.unwrap();
        assert_eq!(res_cfg_v4.bytes, b"<nzb>direct-v4</nzb>");
        assert_eq!((v4_srv.hit_count(), proxy_srv.hit_count()), (1, 0));

        if let Some(ref v6) = v6_srv {
            let v6_url = format!("http://[::1]:{v6_port}/direct6.nzb");
            let res_cfg_v6 = fetch_nzb_url(&v6_url, &explicit_cfg, 1, 5).await.unwrap();
            assert_eq!(res_cfg_v6.bytes, b"<nzb>direct-v6</nzb>");
            assert_eq!((v6.hit_count(), proxy_srv.hit_count()), (1, 0));
        }

        let bare_v6_cfg = ProxyConfig {
            http_proxy: Some(format!("http://127.0.0.1:{proxy_port}")),
            no_proxy: vec!["[::1]".into()],
            ..Default::default()
        };
        assert!(explain_http_proxy_route(&bare_v6_cfg, "http://[::1]:8080/a.nzb").bypassed);
    });
}
