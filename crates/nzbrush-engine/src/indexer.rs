use crate::http_client::{
    parse_retry_after_header, read_bounded_response_text, send_http_get_scheduled,
};
use crate::http_redirect::{
    url_has_credentials_or_signature, validate_credentialed_http_scheme, RedirectRequestConfig,
};
use crate::origin_rate_limit::{duration_ceil_secs, AuthScopeKey, OriginHttpScheduler};
use crate::rss::{
    detect_newznab_xml_error, parse_rss_xml, NewznabErrorKind, MAX_XML_RESPONSE_BYTES,
};
use nzbrush_core::config::{redact_url_secrets, redact_urls_in_text, Config, IndexerConfig};
use nzbrush_core::error::NzbError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Notify;
use url::Url;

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
/// its remaining retry seconds without delaying other origins' completed search results.
pub async fn search_indexers_scheduled(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
    scheduler: Option<&Arc<OriginHttpScheduler>>,
    cancel: Option<&Arc<Notify>>,
) -> IndexerSearchResponse {
    let mut resp = IndexerSearchResponse::default();
    if !cfg.search_enabled {
        return resp;
    }

    let enabled: Vec<IndexerConfig> = cfg.indexers.iter().filter(|i| i.enabled).cloned().collect();
    if enabled.is_empty() {
        return resp;
    }

    let mut join_set = tokio::task::JoinSet::new();
    for (order_idx, idx) in enabled.into_iter().enumerate() {
        let cfg_clone = cfg.clone();
        let q = query.to_string();
        let cat = category.map(|s| s.to_string());
        let sched_clone = scheduler.cloned();
        let cancel_clone = cancel.cloned();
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
            )
            .await;
            (order_idx, name, result)
        });
    }

    let mut outcomes = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok(outcome) = joined {
            outcomes.push(outcome);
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
    let started = std::time::Instant::now();
    let items =
        query_single_indexer_scheduled(cfg, idx, "test", None, 0, 5, scheduler, cancel, None)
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
    let mut guarded =
        send_http_get_scheduled(&cfg.proxy, &url_str, &redirect_cfg, scheduler, cancel, true)
            .await
            .map_err(|e| match e {
                NzbError::Storage(msg) => redact_urls_in_text(&msg),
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
