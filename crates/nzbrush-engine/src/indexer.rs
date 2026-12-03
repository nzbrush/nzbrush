use crate::http_client::build_http_client;
use crate::rss::parse_rss_xml;
use nzbrush_core::config::{Config, IndexerConfig};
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

/// Query all enabled configured indexers with pagination and partial-failure tolerance.
pub async fn search_indexers(
    cfg: &Config,
    query: &str,
    category: Option<&str>,
    offset: usize,
    limit: usize,
) -> IndexerSearchResponse {
    let mut resp = IndexerSearchResponse::default();
    let mut seen_urls = std::collections::HashSet::new();

    for idx in cfg.indexers.iter().filter(|i| i.enabled) {
        match query_single_indexer(cfg, idx, query, category, offset, limit).await {
            Ok(items) => {
                for item in items {
                    if seen_urls.insert(item.download_url.clone()) {
                        resp.items.push(item);
                    }
                }
            }
            Err(err) => {
                resp.errors.push((idx.name.clone(), err));
            }
        }
    }

    resp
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
    let client = build_http_client(&cfg.proxy, &url_str, 20).map_err(|e| e.to_string())?;
    let http_resp = client
        .get(&url_str)
        .send()
        .await
        .map_err(|e| format!("Request failed: {e}"))?;
    if !http_resp.status().is_success() {
        return Err(format!("HTTP {}", http_resp.status()));
    }
    let body = http_resp.text().await.map_err(|e| e.to_string())?;
    let parsed = parse_rss_xml(&body).map_err(|e| e.to_string())?;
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
