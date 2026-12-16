use crate::http_client::{
    parse_retry_after_header, read_bounded_response_text, send_http_get_scheduled,
};
use crate::http_redirect::{
    url_has_credentials_or_signature, validate_credentialed_http_scheme, PreSendCheck,
    RedirectRequestConfig,
};
use crate::origin_rate_limit::{duration_ceil_secs, AuthScopeKey, OriginHttpScheduler};
use crate::rss::{
    detect_newznab_xml_error, parse_rss_xml, NewznabErrorKind, MAX_XML_RESPONSE_BYTES,
};
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, Config, IndexerConfig};
use nzbrush_core::error::NzbError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use url::Url;

/// Default wall-clock budget for multi-indexer searches before returning partial fast results.
pub const DEFAULT_SEARCH_BUDGET: Duration = Duration::from_secs(12);

/// Single normalized search hit from a built-in Newznab indexer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexerSearchItem {
    pub indexer: String,
    pub guid: String,
    pub title: String,
    pub download_url: String,
    pub category: String,
    pub size_bytes: u64,
    pub pub_date: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexerSearchResponse {
    pub items: Vec<IndexerSearchItem>,
    pub errors: Vec<(String, String)>,
}

/// Factory producing an optional [`PreSendCheck`] for each enabled saved indexer before
/// sending an outbound search request (and before any redirect hop).
pub type IndexerPreSendCheckFactory =
    Arc<dyn Fn(&IndexerConfig) -> Option<PreSendCheck> + Send + Sync>;

/// Query all enabled configured indexers concurrently with pagination and partial-failure tolerance.
pub async fn search_indexers(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
) -> IndexerSearchResponse {
    search_indexers_scheduled(cfg, query, category, offset, limit, None, None).await
}

/// Query all enabled configured indexers concurrently through the shared per-origin scheduler.
///
/// Uses `fail_fast_on_cooldown = true` so a cooled-down/rate-limited origin immediately returns
/// its remaining retry seconds without delaying other origins' completed search results, and
/// caps total wait at [`DEFAULT_SEARCH_BUDGET`] so slow indexers return partial fast results.
pub async fn search_indexers_scheduled(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
) -> IndexerSearchResponse {
    search_indexers_scheduled_with_budget(
        cfg,
        query,
        category,
        offset,
        limit,
        scheduler,
        cancel,
        DEFAULT_SEARCH_BUDGET,
    )
    .await
}

/// Query all enabled configured indexers concurrently through the shared per-origin scheduler
/// within `search_budget`. If the budget expires while some indexers are still in flight, those
/// slow tasks are aborted cleanly (releasing any held origin permits/waiters) and partial results
/// from completed faster indexers are returned immediately.
#[allow(clippy::too_many_arguments)]
pub async fn search_indexers_scheduled_with_budget(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
    search_budget: Duration,
) -> IndexerSearchResponse {
    search_indexers_scheduled_with_checks(
        cfg,
        query,
        category,
        offset,
        limit,
        scheduler,
        cancel,
        search_budget,
        None,
    )
    .await
}

/// Query all enabled configured indexers concurrently through the shared per-origin scheduler
/// within `search_budget`, attaching an optional per-indexer [`PreSendCheck`] re-validated
/// immediately after acquiring each origin permit and before every redirect hop.
#[allow(clippy::too_many_arguments)]
pub async fn search_indexers_scheduled_with_checks(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
    search_budget: Duration,
    pre_send_check_factory: Option<IndexerPreSendCheckFactory>,
) -> IndexerSearchResponse {
    let mut resp = IndexerSearchResponse::default();
    if !cfg.search_enabled {
        return resp;
    }

    let enabled: Vec<IndexerConfig> = cfg.indexers.iter().filter(|i| i.enabled).cloned().collect();
    if enabled.is_empty() {
        return resp;
    }

    let mut pending: BTreeMap<usize, String> = BTreeMap::new();
    let mut join_set = tokio::task::JoinSet::new();
    for (order_idx, idx) in enabled.into_iter().enumerate() {
        pending.insert(order_idx, idx.name.clone());
        let cfg_clone = cfg.clone();
        let q = query.to_string();
        let cat = category.map(|s| s.to_string());
        let sched_clone = scheduler.cloned();
        let cancel_clone = cancel.cloned();
        let pre_send_check = pre_send_check_factory.as_ref().and_then(|f| f(&idx));
        join_set.spawn(async move {
            let name = idx.name.clone();
            let auth_scope = AuthScopeKey::for_indexer(&idx.id, &idx.name, idx.credential_version);
            let result = query_single_indexer_scheduled(
                &cfg_clone,
                &idx,
                &q,
                cat.as_deref(),
                offset,
                limit,
                sched_clone.as_deref(),
                cancel_clone.as_ref(),
                Some(auth_scope),
                pre_send_check,
            )
            .await;
            (order_idx, name, result)
        });
    }

    let deadline = tokio::time::Instant::now() + search_budget;
    let mut outcomes = Vec::with_capacity(pending.len());
    while !join_set.is_empty() {
        match tokio::time::timeout_at(deadline, join_set.join_next()).await {
            Ok(Some(Ok(outcome))) => {
                pending.remove(&outcome.0);
                outcomes.push(outcome);
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_elapsed) => {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                let budget_secs = duration_ceil_secs(search_budget).max(1);
                let timeout_msg = format!(
                    "Search timed out after {budget_secs}s; partial results returned from faster indexers"
                );
                for (order_idx, name) in pending {
                    outcomes.push((order_idx, name, Err(timeout_msg.clone())));
                }
                break;
            }
        }
    }
    outcomes.sort_by_key(|(order_idx, _, _)| *order_idx);

    let mut seen_urls = std::collections::HashSet::new();
    for (_, name, result) in outcomes {
        match result {
            Ok(items) => {
                for item in items {
                    if seen_urls.insert(item.download_url.clone()) {
                        resp.items.push(item);
                    }
                }
            }
            Err(err) => {
                resp.errors.push((name, err));
            }
        }
    }

    resp
}

/// Test a single indexer configuration without modifying saved config.
pub async fn test_indexer(cfg: &Config, idx: &IndexerConfig) -> Result<(usize, u64), String> {
    test_indexer_scheduled(cfg, idx, None, None).await
}

/// Test a single indexer configuration through the shared per-origin HTTP scheduler.
///
/// Passes `auth_scope = None` so a failing draft test still shares per-origin rate limiting
/// and 429 cooldowns, but never blocks saved indexers on the same origin.
pub async fn test_indexer_scheduled(
    cfg: &Config,
    idx: &IndexerConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
) -> Result<(usize, u64), String> {
    test_indexer_scheduled_with_check(cfg, idx, scheduler, cancel, None).await
}

/// Test a single indexer configuration through the shared per-origin HTTP scheduler with an
/// optional [`PreSendCheck`] re-validated after permit acquisition and before redirect hops.
pub async fn test_indexer_scheduled_with_check(
    cfg: &Config,
    idx: &IndexerConfig,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    pre_send_check: Option<PreSendCheck>,
) -> Result<(usize, u64), String> {
    let started = std::time::Instant::now();
    let items = query_single_indexer_scheduled(
        cfg,
        idx,
        "test",
        None,
        0,
        5,
        scheduler,
        cancel,
        None,
        pre_send_check,
    )
    .await?;
    Ok((items.len(), started.elapsed().as_millis() as u64))
}

#[allow(clippy::too_many_arguments)]
async fn query_single_indexer_scheduled(
    cfg: &Config,
    idx: &IndexerConfig,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&OriginHttpScheduler>,
    cancel: Option<&Arc<Notify>>,
    auth_scope: Option<AuthScopeKey>,
    pre_send_check: Option<PreSendCheck>,
) -> Result<Vec<IndexerSearchItem>, String> {
    let mut url = Url::parse(&idx.url).map_err(|e| format!("Invalid indexer URL: {e}"))?;
    let has_credentials = !idx.api_key.is_empty() || url_has_credentials_or_signature(&url);
    validate_credentialed_http_scheme(&url, has_credentials)
        .map_err(|e| redact_urls_in_text(&e.to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("t", "search");
        pairs.append_pair("q", query);
        if !idx.api_key.is_empty() {
            pairs.append_pair("apikey", &idx.api_key);
        }
        if let Some(cat) = category {
            if !cat.is_empty() && cat != "*" {
                pairs.append_pair("cat", cat);
            }
        }
        pairs.append_pair("offset", &offset.to_string());
        pairs.append_pair("limit", &limit.to_string());
    }
    let url_str = url.to_string();
    let safe_url = redact_url_secrets(&url_str);
    let mut redirect_cfg = if has_credentials {
        RedirectRequestConfig::same_origin_strict(20)
    } else {
        RedirectRequestConfig::cross_origin_guarded(20, true)
    };
    if !idx.api_key.is_empty() {
        redirect_cfg.extra_secrets.push(idx.api_key.clone());
    }
    redirect_cfg.auth_scope = auth_scope.clone();
    redirect_cfg.pre_send_check = pre_send_check;
    let mut guarded =
        send_http_get_scheduled(&cfg.proxy, &url_str, &redirect_cfg, scheduler, cancel, true)
            .await
            .map_err(|e| match e {
                NzbError::Storage(msg) | NzbError::Config(msg) => redact_urls_in_text(&msg),
                other => redact_urls_in_text(&other.to_string()),
            })?;

    let status = guarded.response.status();
    let code = status.as_u16();
    let headers = guarded.response.headers().clone();

    if code == 429 {
        let retry_after = parse_retry_after_header(&headers, scheduler);
        let permit = guarded.permit.take();
        drop(guarded);
        let wait = match permit {
            Some(p) => p.finish_rate_limited(retry_after),
            None => retry_after.unwrap_or_else(|| std::time::Duration::from_secs(2)),
        };
        let secs = duration_ceil_secs(wait).max(1);
        return Err(format!("Rate limited; retry after {secs}s"));
    }
    if code == 401 || code == 403 {
        let permit = guarded.permit.take();
        drop(guarded);
        if let Some(p) = permit {
            p.finish_auth_failed(auth_scope.as_ref(), format!("HTTP {status}"));
        }
        return Err(format!("Authentication failed (HTTP {status})"));
    }
    if !status.is_success() {
        drop(guarded);
        return Err(format!("HTTP {status}"));
    }

    // Keep `guarded.permit` alive across the entire bounded streaming XML read and settlement.
    let body = read_bounded_response_text(
        &mut guarded.response,
        MAX_XML_RESPONSE_BYTES,
        &url_str,
        &safe_url,
    )
    .await
    .map_err(|e| redact_urls_in_text(&e.to_string()))?;
    let permit = guarded.permit.take();
    drop(guarded);

    if let Some(api_err) = detect_newznab_xml_error(&body) {
        let msg = api_err.safe_message();
        match api_err.kind {
            NewznabErrorKind::Auth => {
                if let Some(p) = permit {
                    p.finish_auth_failed(auth_scope.as_ref(), msg.clone());
                }
                return Err(msg);
            }
            NewznabErrorKind::RateLimit => {
                let retry_after = parse_retry_after_header(&headers, scheduler);
                let wait = match permit {
                    Some(p) => p.finish_rate_limited(retry_after),
                    None => retry_after.unwrap_or_else(|| std::time::Duration::from_secs(2)),
                };
                let secs = duration_ceil_secs(wait).max(1);
                return Err(format!("Rate limited; retry after {secs}s ({msg})"));
            }
            NewznabErrorKind::Other => {
                drop(permit);
                return Err(msg);
            }
        }
    }

    let parsed = parse_rss_xml(&body).map_err(|e| redact_urls_in_text(&e.to_string()))?;
    if let Some(p) = permit {
        p.finish_success();
    }
    Ok(parsed
        .into_iter()
        .map(|e| IndexerSearchItem {
            indexer: idx.name.clone(),
            guid: e.guid,
            title: e.title,
            download_url: e.url,
            category: e.category,
            size_bytes: e.size_bytes,
            pub_date: e.pub_date,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin_rate_limit::{OriginKey, OriginSchedulerConfig};
    use nzbrush_core::config::ProxyConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_delayed_mock(
        delay: Duration,
        body: String,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let resp_body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn search_budget_returns_partial_fast_results_and_releases_slow_permits() {
        let fast_xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Fast.Indexer.Release</title><guid>fast-1</guid><enclosure url="http://127.0.0.1:9/fast.nzb" length="2048" type="application/x-nzb"/></item></channel></rss>"#.to_string();
        let slow_xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><item><title>Slow.Indexer.Release</title><guid>slow-1</guid><enclosure url="http://127.0.0.1:9/slow.nzb" length="2048" type="application/x-nzb"/></item></channel></rss>"#.to_string();

        let (fast_port, fast_handle) =
            spawn_delayed_mock(Duration::from_millis(10), fast_xml).await;
        let (slow_port, slow_handle) = spawn_delayed_mock(Duration::from_secs(10), slow_xml).await;

        let scheduler = Arc::new(OriginHttpScheduler::new(OriginSchedulerConfig {
            min_start_interval: Duration::ZERO,
            ..Default::default()
        }));

        let slow_url = format!("http://127.0.0.1:{slow_port}/api");
        let origin_b = OriginKey::from_url_str(&slow_url).unwrap();

        let cfg = Config {
            search_enabled: true,
            proxy: ProxyConfig {
                no_proxy: vec!["127.0.0.1".into(), "localhost".into()],
                ..Default::default()
            },
            indexers: vec![
                IndexerConfig {
                    id: "fast-id".into(),
                    credential_version: 1,
                    name: "fast_idx".into(),
                    url: format!("http://127.0.0.1:{fast_port}/api"),
                    api_key: "FastKey1".into(),
                    enabled: true,
                    ..Default::default()
                },
                IndexerConfig {
                    id: "slow-id".into(),
                    credential_version: 1,
                    name: "slow_idx".into(),
                    url: slow_url,
                    api_key: "SlowKey1".into(),
                    enabled: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let started = std::time::Instant::now();
        let resp = search_indexers_scheduled_with_budget(
            &cfg,
            "sample",
            None,
            0,
            10,
            Some(&scheduler),
            None,
            Duration::from_millis(250),
        )
        .await;
        let elapsed = started.elapsed();

        fast_handle.abort();
        slow_handle.abort();

        assert!(
            elapsed < Duration::from_millis(600),
            "expected budgeted search to return < 600ms, took {elapsed:?}"
        );
        assert_eq!(resp.items.len(), 1, "items={:?}", resp.items);
        assert_eq!(resp.items[0].indexer, "fast_idx");
        assert_eq!(resp.items[0].title, "Fast.Indexer.Release");

        assert_eq!(resp.errors.len(), 1, "errors={:?}", resp.errors);
        assert_eq!(resp.errors[0].0, "slow_idx");
        assert!(
            resp.errors[0].1.contains(
                "Search timed out after 1s; partial results returned from faster indexers"
            ),
            "unexpected timeout error: {}",
            resp.errors[0].1
        );

        // Aborted slow task MUST have dropped its OriginPermitGuard cleanly (ZERO leaked permits).
        assert_eq!(scheduler.active_permits_for(&origin_b), 0);
        assert_eq!(scheduler.waiter_count_for(&origin_b), 0);
        let permit_after = scheduler
            .acquire(&origin_b, None, Duration::from_secs(1), None, false)
            .await
            .expect("origin B must accept new permits immediately after aborted slow search");
        permit_after.finish_success();
        assert_eq!(scheduler.active_permits_for(&origin_b), 0);
    }
}
