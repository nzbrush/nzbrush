use crate::http_client::send_http_get_with_redirects;
use crate::http_redirect::{
    url_has_credentials, validate_credentialed_http_scheme, RedirectRequestConfig,
};
use crate::rss::parse_rss_xml;
use nzbrush_core::config::{Config, IndexerConfig};
use nzbrush_core::error::NzbError;
use serde::{Deserialize, Serialize};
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
        join_set.spawn(async move {
            let name = idx.name.clone();
            let result =
                query_single_indexer(&cfg_clone, &idx, &q, cat.as_deref(), offset, limit).await;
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
    let started = std::time::Instant::now();
    let items = query_single_indexer(cfg, idx, "test", None, 0, 5).await?;
    Ok((items.len(), started.elapsed().as_millis() as u64))
}

async fn query_single_indexer(
    cfg: &Config,
    idx: &IndexerConfig,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Vec<IndexerSearchItem>, String> {
    let mut url = Url::parse(&idx.url).map_err(|e| format!("Invalid indexer URL: {e}"))?;
    let has_credentials = !idx.api_key.is_empty() || url_has_credentials(&url);
    validate_credentialed_http_scheme(&url, has_credentials)
        .map_err(|e| nzbrush_core::config::redact_urls_in_text(&e.to_string()))?;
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
    let mut redirect_cfg = if has_credentials {
        RedirectRequestConfig::same_origin_strict(20)
    } else {
        RedirectRequestConfig::cross_origin_guarded(20, true)
    };
    if !idx.api_key.is_empty() {
        redirect_cfg.extra_secrets.push(idx.api_key.clone());
    }
    let http_resp = send_http_get_with_redirects(&cfg.proxy, &url_str, &redirect_cfg)
        .await
        .map_err(|e| match e {
            NzbError::Storage(msg) => {
                format!(
                    "Request failed: {}",
                    nzbrush_core::config::redact_urls_in_text(&msg)
                )
            }
            other => nzbrush_core::config::redact_urls_in_text(&other.to_string()),
        })?
        .response;
    if !http_resp.status().is_success() {
        return Err(format!("HTTP {}", http_resp.status()));
    }
    let body = http_resp
        .text()
        .await
        .map_err(|e| nzbrush_core::config::redact_urls_in_text(&e.without_url().to_string()))?;
    let parsed = parse_rss_xml(&body)
        .map_err(|e| nzbrush_core::config::redact_urls_in_text(&e.to_string()))?;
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
