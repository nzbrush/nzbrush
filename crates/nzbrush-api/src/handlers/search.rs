use super::upload::handle_add_managed_indexer_url;
use crate::auth::KeyScope;
use crate::search_cache::{
    scrub_indexer_caps, CachedIndexerCaps, CachedSearchItem, IndexerCapsCacheKey, SearchCacheKey,
    SEARCH_CACHE_TTL_SECS,
};
use crate::search_tokens::{
    collect_indexer_secrets, find_valid_indexer_for_entry, is_token_still_valid_in_config,
    sanitize_search_display_url, sanitize_search_guid, sanitize_thumbnail_url,
    sanitize_upstream_field, scrub_secrets_in_text, TokenResourceRef, SEARCH_TOKEN_INVALID_MSG,
};
use crate::ApiState;
use axum::http::StatusCode;
use nzbrush_core::config::{collect_url_secret_values, Config, IndexerConfig};
use nzbrush_engine::indexer::{
    IndexerCaps, IndexerCategoryCap, IndexerSearchQuery, DEFAULT_SEARCH_BUDGET,
};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(super) fn handle_addurl_download_token(
    state: &ApiState,
    params: &HashMap<String, String>,
    scope: KeyScope,
    tok: &str,
) -> (StatusCode, Value) {
    let engine = &state.engine;
    if scope != KeyScope::ApiKey {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "status": false,
                "error": "download_token requires full API key or web session",
            }),
        );
    }
    let now_ts = jiff::Timestamp::now().as_second();
    let entry = {
        let mut store = state.search_tokens.lock();
        store.take_valid(tok, now_ts)
    };
    let Some(entry) = entry else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
        );
    };
    let live_cfg = engine.config_snapshot();
    let Some(live_idx) = find_valid_indexer_for_entry(&entry, &live_cfg) else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
        );
    };
    // Re-verify indexer id, enabled state, and credential version immediately prior to enqueue.
    let verify_cfg = engine.config_snapshot();
    if !is_token_still_valid_in_config(&entry, &verify_cfg) {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
        );
    }
    let mut secrets = collect_indexer_secrets(&verify_cfg.indexers);
    let (resource_url_without_key, key_param) = match &entry.resource {
        TokenResourceRef::KeylessIndexerResource {
            base_url_without_key,
            key_param,
        } => {
            if key_param.is_some() && live_idx.api_key.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    json!({ "status": false, "error": SEARCH_TOKEN_INVALID_MSG }),
                );
            }
            (base_url_without_key.clone(), key_param.clone())
        }
        TokenResourceRef::ExternalUrl(raw_url) => (raw_url.clone(), None),
    };
    secrets.extend(collect_url_secret_values(&resource_url_without_key));
    let display_url =
        sanitize_search_display_url(&live_idx.name, &resource_url_without_key, &secrets);
    let fetch = nzbrush_engine::engine::ManagedIndexerFetch {
        indexer_id: entry.indexer_id.clone(),
        credential_version: entry.credential_version,
        resource_url_without_key,
        key_param,
        display_url,
    };
    let (status, mut body) = handle_add_managed_indexer_url(engine, params, fetch);
    if let Some(err_str) = body.get("error").and_then(|v| v.as_str()) {
        body["error"] = json!(scrub_secrets_in_text(err_str, &secrets));
    }
    (status, body)
}

pub(super) async fn handle_search_indexers(
    state: &ApiState,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    search_response(state, cfg, params, None).await
}

type ProgressTx = tokio::sync::mpsc::UnboundedSender<Value>;

/// The body owns the search future. Disconnecting drops the JoinSet and
/// releases unsent reservations without a background job or a polling ID.
pub(super) fn stream_search(
    state: ApiState,
    cfg: Config,
    params: HashMap<String, String>,
    epoch: u64,
) -> axum::response::Response {
    use std::future::Future;
    let engine = state.engine.clone();
    // One start frame, at most one update per configured indexer, then one final frame.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut work = Box::pin(async move {
        let started = std::time::Instant::now();
        let (_, mut payload) = search_response(&state, &cfg, &params, Some(&tx)).await;
        payload["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
        let _ = tx.send(payload);
    });
    let mut done = false;
    let stream = futures::stream::poll_fn(move |cx| {
        if engine.auth_epoch() != epoch {
            return std::task::Poll::Ready(None);
        }
        if !done {
            done = work.as_mut().poll(cx).is_ready();
        }
        if engine.auth_epoch() != epoch {
            return std::task::Poll::Ready(None);
        }
        rx.poll_recv(cx).map(|frame| {
            frame.map(|value| {
                let mut line = value.to_string();
                line.push('\n');
                Ok::<_, std::convert::Infallible>(line)
            })
        })
    });
    axum::response::Response::builder()
        .header("content-type", "application/x-ndjson")
        .header("cache-control", "no-store, no-transform")
        .header("x-accel-buffering", "no")
        .header("x-content-type-options", "nosniff")
        .body(axum::body::Body::from_stream(stream))
        .expect("static search response headers")
}

async fn search_response(
    state: &ApiState,
    cfg: &Config,
    params: &HashMap<String, String>,
    progress: Option<&ProgressTx>,
) -> (StatusCode, Value) {
    let engine = &state.engine;
    let search_query = match IndexerSearchQuery::from_raw_params(
        params
            .get("search_type")
            .or_else(|| params.get("t"))
            .map(|s| s.as_str()),
        params.get("q").map(|s| s.as_str()),
        params.get("cat").map(|s| s.as_str()),
        params.get("season").map(|s| s.as_str()),
        params.get("ep").map(|s| s.as_str()),
        params.get("imdbid").map(|s| s.as_str()),
        params.get("tvdbid").map(|s| s.as_str()),
        params.get("tmdbid").map(|s| s.as_str()),
    )
    .and_then(|query| {
        query.with_tv_ids(
            params.get("rid").map(String::as_str),
            params.get("traktid").map(String::as_str),
            params.get("tvmazeid").map(String::as_str),
        )
    }) {
        Ok(sq) => sq,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                json!({ "status": false, "error": msg }),
            );
        }
    };
    if let Err(msg) = search_query.validate_executable() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": msg }),
        );
    }
    let offset = params
        .get("offset")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50);
    let is_truthy = |v: &String| {
        let s = v.trim();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    };
    let nocache = params.get("nocache").is_some_and(is_truthy)
        || params.get("bypass_cache").is_some_and(is_truthy);
    let pre_indexers: HashMap<String, IndexerConfig> = cfg
        .indexers
        .iter()
        .filter(|i| i.enabled)
        .map(|i| (i.name.to_ascii_lowercase(), i.clone()))
        .collect();
    let enabled_count = pre_indexers.len();
    let pre_cache_key = SearchCacheKey::from_structured_request(&search_query, offset, limit, cfg);

    if !nocache && cfg.search_enabled && enabled_count > 0 {
        let cached_hit = {
            let mut cache = state.search_cache.lock();
            cache.get(&pre_cache_key)
        };
        if let Some((cached_items, total_available, cache_age_secs)) = cached_hit {
            let live_by_id: HashMap<&str, &IndexerConfig> = cfg
                .indexers
                .iter()
                .filter(|i| i.enabled && !i.id.is_empty())
                .map(|i| (i.id.as_str(), i))
                .collect();
            let now_ts = jiff::Timestamp::now().as_second();
            let mut safe_items: Vec<Value> = Vec::with_capacity(cached_items.len());
            {
                let mut token_store = state.search_tokens.lock();
                token_store.prune_expired(now_ts);
                for item in cached_items {
                    let Some(&live_idx) = live_by_id.get(item.indexer_id.as_str()) else {
                        continue;
                    };
                    if live_idx.credential_version != item.credential_version {
                        continue;
                    }
                    let tok = token_store.mint_from_resource(
                        &item.indexer_id,
                        item.credential_version,
                        item.resource,
                        item.release_id,
                        now_ts,
                    );
                    safe_items.push(json!({
                        "indexer": item.indexer,
                        "guid": item.guid,
                        "title": item.title,
                        "download_url": item.download_url,
                        "download_token": tok,
                        "thumbnail_url": item.thumbnail_url,
                        "details_url": item.details_url,
                        "metadata": item.metadata,
                        "metadata_key": item.metadata_key,
                        "password": item.password,
                        "category": item.category,
                        "size_bytes": item.size_bytes,
                        "pub_date": item.pub_date,
                    }));
                }
            }
            return (
                StatusCode::OK,
                json!({
                    "status": true,
                    "search": {
                        "enabled": cfg.search_enabled,
                        "enabled_indexers": enabled_count,
                        "items": safe_items,
                        "total_available": total_available,
                        "errors": [],
                        "quota_skipped": [],
                        "cached": true,
                        "cache_age_secs": cache_age_secs,
                        "cache_ttl_secs": SEARCH_CACHE_TTL_SECS,
                    }
                }),
            );
        }
    }

    let mut all_secrets = collect_indexer_secrets(&cfg.indexers);
    let res = if let Some(tx) = progress.filter(|_| cfg.search_enabled && enabled_count > 0) {
        let sources: Vec<_> = cfg.indexers.iter().filter(|i| i.enabled).collect();
        let names: Vec<_> = sources
            .iter()
            .map(|i| sanitize_upstream_field(&i.name, &all_secrets))
            .collect();
        let _ = tx.send(json!({"sources": names}));
        let mut seen = std::collections::HashSet::new();
        let mut observe = |step: nzbrush_engine::indexer::SearchStep<'_>| {
            let idx = sources[step.index];
            let live = engine.config_snapshot();
            let valid = live.search_enabled
                && !idx.id.is_empty()
                && live.indexers.iter().any(|i| {
                    i.enabled && i.id == idx.id && i.credential_version == idx.credential_version
                });
            // Preview only display text. Never send a raw resource or mint a
            // download token until the final, configuration-ordered merge.
            let mut items = Vec::new();
            if valid && !step.items.is_empty() {
                let mut secrets = collect_indexer_secrets(&live.indexers);
                secrets.extend(all_secrets.iter().cloned());
                for item in step.items {
                    if !seen.insert(item.download_url.clone()) {
                        continue;
                    }
                    let mut redactions = secrets.clone();
                    redactions.extend(collect_url_secret_values(&item.download_url));
                    items.push(json!({
                        "title": sanitize_upstream_field(&item.title, &redactions),
                        "category": sanitize_upstream_field(&item.category, &redactions),
                        "size_bytes": item.size_bytes, "pub_date": item.pub_date,
                    }));
                }
            }
            let _ = tx.send(
                json!({"index":step.index, "state":if valid {step.state} else {"failed"},
                "elapsed_ms":step.elapsed_ms, "items":items}),
            );
        };
        engine
            .search_indexers_observed(cfg, &search_query, offset, limit, &mut observe)
            .await
    } else {
        engine
            .search_indexers_query(&search_query, offset, limit)
            .await
    };

    // Slow-search race guard: capture a fresh config snapshot after the network calls
    // complete and only mint tokens for indexers whose id, enabled state, and
    // credential_version remained unchanged throughout the search.
    let post_cfg = engine.config_snapshot();
    all_secrets.extend(collect_indexer_secrets(&post_cfg.indexers));
    all_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    all_secrets.dedup();
    let post_by_id: HashMap<&str, &IndexerConfig> = post_cfg
        .indexers
        .iter()
        .filter(|i| i.enabled && !i.id.is_empty())
        .map(|i| (i.id.as_str(), i))
        .collect();

    let now_ts = jiff::Timestamp::now().as_second();
    let mut safe_items: Vec<Value> = Vec::with_capacity(res.items.len());
    let mut cacheable_items: Vec<CachedSearchItem> = Vec::with_capacity(res.items.len());
    let page_len = res.items.len();
    let mut all_items_cache_safe = true;
    {
        let mut token_store = state.search_tokens.lock();
        token_store.prune_expired(now_ts);
        for it in res.items {
            let Some(pre_idx) = pre_indexers.get(&it.indexer.to_ascii_lowercase()) else {
                continue;
            };
            let Some(&live_idx) = post_by_id.get(pre_idx.id.as_str()) else {
                continue;
            };
            if live_idx.credential_version != pre_idx.credential_version {
                continue;
            }
            let resource = TokenResourceRef::from_download_url(live_idx, &it.download_url);
            let mut item_secrets = all_secrets.clone();
            item_secrets.extend(collect_url_secret_values(&it.download_url));
            item_secrets.extend(collect_url_secret_values(&it.guid));
            let release_id =
                crate::search_tokens::release_id(live_idx, &resource, &it.guid, &item_secrets);
            if !resource.is_cache_safe(&item_secrets) {
                all_items_cache_safe = false;
            }
            let tok = token_store.mint_from_resource(
                &live_idx.id,
                live_idx.credential_version,
                resource.clone(),
                release_id.clone(),
                now_ts,
            );
            let safe_indexer = sanitize_upstream_field(&it.indexer, &item_secrets);
            let safe_guid = sanitize_search_guid(&it.guid, &item_secrets);
            let safe_title = sanitize_upstream_field(&it.title, &item_secrets);
            let safe_url =
                sanitize_search_display_url(&it.indexer, &it.download_url, &item_secrets);
            let details =
                sanitize_thumbnail_url(Some(&it.details_url), &item_secrets).unwrap_or_default();
            let thumb = it
                .thumbnail_candidates
                .iter()
                .find_map(|c| sanitize_thumbnail_url(Some(c.as_str()), &item_secrets))
                .or_else(|| sanitize_thumbnail_url(it.thumbnail_url.as_deref(), &item_secrets));
            let safe_category = sanitize_upstream_field(&it.category, &item_secrets);
            let mut metadata = it.metadata;
            metadata.nfo &= release_id.is_some();
            metadata.mediainfo &= release_id.is_some();
            metadata
                .fields
                .retain(|(_, value)| sanitize_upstream_field(value, &item_secrets) == *value);
            // Scope browser lookups to this result across token remints, never across refreshes.
            let metadata_key = (metadata.nfo || metadata.mediainfo)
                .then(|| uuid::Uuid::new_v4().simple().to_string());
            safe_items.push(json!({
                "indexer": safe_indexer,
                "guid": safe_guid,
                "title": safe_title,
                "download_url": safe_url,
                "download_token": tok,
                "thumbnail_url": thumb,
                "details_url": details,
                "metadata": metadata,
                "metadata_key": metadata_key,
                "password": it.password,
                "category": safe_category,
                "size_bytes": it.size_bytes,
                "pub_date": it.pub_date,
            }));
            if all_items_cache_safe {
                cacheable_items.push(CachedSearchItem {
                    indexer_id: live_idx.id.clone(),
                    credential_version: live_idx.credential_version,
                    resource,
                    indexer: safe_indexer,
                    guid: safe_guid,
                    release_id,
                    title: safe_title,
                    download_url: safe_url,
                    thumbnail_url: thumb,
                    details_url: details,
                    metadata,
                    metadata_key,
                    password: it.password,
                    category: safe_category,
                    size_bytes: it.size_bytes,
                    pub_date: it.pub_date,
                });
            }
        }
    }
    let total_available = if page_len == safe_items.len() {
        res.total_available
    } else {
        safe_items.len() as u64
    };
    let safe_errors: Vec<(String, String)> = res
        .errors
        .into_iter()
        .map(|(n, e)| {
            (
                sanitize_upstream_field(&n, &all_secrets),
                scrub_secrets_in_text(&e, &all_secrets),
            )
        })
        .collect();
    let safe_quota_skipped: Vec<Value> = res
        .quota_skipped
        .into_iter()
        .map(|s| {
            json!({
                "indexer": sanitize_upstream_field(&s.indexer, &all_secrets),
                "used": s.used,
                "limit": s.limit,
                "window_hours": s.window_hours,
                "retry_after_secs": s.retry_after_secs,
            })
        })
        .collect();

    if all_items_cache_safe
        && safe_errors.is_empty()
        && safe_quota_skipped.is_empty()
        && enabled_count > 0
        && post_cfg.search_enabled
    {
        let post_cache_key =
            SearchCacheKey::from_structured_request(&search_query, offset, limit, &post_cfg);
        if post_cache_key == pre_cache_key {
            let mut cache = state.search_cache.lock();
            cache.insert(post_cache_key, cacheable_items, total_available);
        }
    }

    (
        StatusCode::OK,
        json!({
            "status": true,
            "search": {
                "enabled": post_cfg.search_enabled,
                "enabled_indexers": enabled_count,
                "items": safe_items,
                "total_available": total_available,
                "errors": safe_errors,
                "quota_skipped": safe_quota_skipped,
                "cached": false,
                "cache_age_secs": 0,
                "cache_ttl_secs": SEARCH_CACHE_TTL_SECS,
            }
        }),
    )
}

fn default_newznab_categories() -> Vec<IndexerCategoryCap> {
    [
        ("1000", "Console"),
        ("2000", "Movies"),
        ("3000", "Audio"),
        ("4000", "PC"),
        ("5000", "TV"),
        ("7000", "Books"),
        ("8000", "Other"),
    ]
    .into_iter()
    .map(|(id, name)| IndexerCategoryCap {
        id: id.to_string(),
        name: name.to_string(),
        parent_id: None,
    })
    .collect()
}

fn push_unique_param(
    target: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
    p: &str,
) {
    if seen.insert(p.to_string()) {
        target.push(p.to_string());
    }
}

pub(super) async fn handle_indexer_caps(
    state: &ApiState,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let refresh = params.get("refresh").is_some_and(|v| {
        let s = v.trim();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    });

    let enabled: Vec<IndexerConfig> = cfg.indexers.iter().filter(|i| i.enabled).cloned().collect();
    let enabled_count = enabled.len();

    if !cfg.search_enabled || enabled.is_empty() {
        let defaults = default_newznab_categories();
        return (
            StatusCode::OK,
            json!({
                "status": true,
                "enabled": cfg.search_enabled,
                "enabled_indexers": enabled_count,
                "detected": false,
                "source": "default",
                "categories": defaults,
                "modes": {
                    "search": true,
                    "tvsearch": true,
                    "movie": true,
                },
                "supported_params": {
                    "tvsearch": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid", "rid", "traktid", "tvmazeid"],
                    "movie": ["q", "imdbid", "tmdbid"],
                    "all": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid", "rid", "traktid", "tvmazeid"],
                },
                "max_limit": Value::Null,
                "indexers": [],
            }),
        );
    }

    struct ResolvedIndexerCaps {
        order_idx: usize,
        name: String,
        cached: bool,
        caps: Option<IndexerCaps>,
    }

    let mut resolved: Vec<ResolvedIndexerCaps> = Vec::with_capacity(enabled.len());
    let mut to_probe: Vec<(usize, IndexerConfig)> = Vec::new();

    if !refresh {
        let mut cache = state.indexer_caps_cache().lock();
        for (order_idx, idx) in enabled.iter().enumerate() {
            if !idx.id.is_empty() {
                let key = IndexerCapsCacheKey {
                    indexer_id: idx.id.clone(),
                    revision: idx.revision,
                    credential_version: idx.credential_version,
                };
                if let Some((entry, _age)) = cache.get(&key) {
                    resolved.push(ResolvedIndexerCaps {
                        order_idx,
                        name: idx.name.clone(),
                        cached: true,
                        caps: entry.caps,
                    });
                    continue;
                }
            }
            to_probe.push((order_idx, idx.clone()));
        }
    } else {
        for (order_idx, idx) in enabled.iter().enumerate() {
            to_probe.push((order_idx, idx.clone()));
        }
    }

    let mut all_secrets = collect_indexer_secrets(&cfg.indexers);
    let mut probed_entries: Vec<(usize, IndexerConfig, Option<IndexerCaps>, bool)> = Vec::new();
    if !to_probe.is_empty() {
        let mut pending: std::collections::BTreeMap<usize, IndexerConfig> =
            std::collections::BTreeMap::new();
        let mut join_set = tokio::task::JoinSet::new();
        for (order_idx, idx) in to_probe {
            pending.insert(order_idx, idx.clone());
            let engine = std::sync::Arc::clone(&state.engine);
            join_set.spawn(async move {
                let res = engine.probe_indexer_caps(&idx).await;
                (order_idx, idx, res)
            });
        }
        let deadline = tokio::time::Instant::now() + DEFAULT_SEARCH_BUDGET;
        while !join_set.is_empty() {
            match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                Ok(Some(Ok((order_idx, idx, res)))) => {
                    pending.remove(&order_idx);
                    match res {
                        Ok(test_res) => probed_entries.push((order_idx, idx, test_res.caps, true)),
                        Err(_) => probed_entries.push((order_idx, idx, None, false)),
                    }
                }
                Ok(Some(Err(_))) => {}
                Ok(None) => break,
                Err(_elapsed) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    for (order_idx, idx) in pending {
                        probed_entries.push((order_idx, idx, None, false));
                    }
                    break;
                }
            }
        }
    }

    let post_cfg = state.engine.config_snapshot();
    all_secrets.extend(collect_indexer_secrets(&post_cfg.indexers));
    all_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    all_secrets.dedup();

    let mut cache_updates: Vec<(IndexerCapsCacheKey, CachedIndexerCaps)> = Vec::new();
    for (order_idx, idx, raw_caps, probe_ok) in probed_entries {
        let scrubbed = raw_caps.map(|c| scrub_indexer_caps(c, &all_secrets));
        if probe_ok && !idx.id.is_empty() && post_cfg.search_enabled {
            let still_matches = post_cfg.indexers.iter().any(|cur| {
                cur.enabled
                    && cur.id == idx.id
                    && cur.revision == idx.revision
                    && cur.credential_version == idx.credential_version
                    && cur.url == idx.url
                    && cur.api_key == idx.api_key
            });
            if still_matches {
                cache_updates.push((
                    IndexerCapsCacheKey {
                        indexer_id: idx.id.clone(),
                        revision: idx.revision,
                        credential_version: idx.credential_version,
                    },
                    CachedIndexerCaps {
                        caps: scrubbed.clone(),
                    },
                ));
            }
        }
        resolved.push(ResolvedIndexerCaps {
            order_idx,
            name: idx.name,
            cached: false,
            caps: scrubbed,
        });
    }

    if !cache_updates.is_empty() {
        let mut cache = state.indexer_caps_cache().lock();
        for (key, value) in cache_updates {
            cache.insert(key, value);
        }
    }

    resolved.sort_by_key(|r| r.order_idx);

    let mut any_caps = false;
    let mut mode_search = false;
    let mut mode_tvsearch = false;
    let mut mode_movie = false;
    let mut max_limit: Option<usize> = None;

    let mut tv_params: Vec<String> = Vec::new();
    let mut tv_seen = std::collections::HashSet::new();
    let mut movie_params: Vec<String> = Vec::new();
    let mut movie_seen = std::collections::HashSet::new();
    let mut all_params: Vec<String> = Vec::new();
    let mut all_seen = std::collections::HashSet::new();

    let mut cat_map: HashMap<String, IndexerCategoryCap> = HashMap::new();
    let mut indexer_summaries: Vec<Value> = Vec::with_capacity(resolved.len());

    for item in resolved {
        let safe_name = sanitize_upstream_field(&item.name, &all_secrets);
        if let Some(caps) = item.caps {
            any_caps = true;
            let idx_search = caps.search_available
                || (!caps.tv_search_available && !caps.movie_search_available);
            let idx_tv = caps.tv_search_available;
            let idx_movie = caps.movie_search_available;
            mode_search |= idx_search;
            mode_tvsearch |= idx_tv;
            mode_movie |= idx_movie;

            if let Some(m) = caps.max_limit {
                max_limit = Some(max_limit.map_or(m, |cur| cur.max(m)));
            }
            for p in &caps.tv_supported_params {
                push_unique_param(&mut tv_params, &mut tv_seen, p);
            }
            for p in &caps.movie_supported_params {
                push_unique_param(&mut movie_params, &mut movie_seen, p);
            }
            for p in &caps.supported_params {
                push_unique_param(&mut all_params, &mut all_seen, p);
            }
            let cats_count = caps.categories.len();
            for cat in caps.categories {
                cat_map.entry(cat.id.clone()).or_insert(cat);
            }
            indexer_summaries.push(json!({
                "name": safe_name,
                "has_caps": true,
                "cached": item.cached,
                "modes": {
                    "search": idx_search,
                    "tvsearch": idx_tv,
                    "movie": idx_movie,
                },
                "categories_count": cats_count,
            }));
        } else {
            indexer_summaries.push(json!({
                "name": safe_name,
                "has_caps": false,
                "cached": item.cached,
                "modes": {
                    "search": false,
                    "tvsearch": false,
                    "movie": false,
                },
                "categories_count": 0,
            }));
        }
    }

    let (categories, detected, source) = if !cat_map.is_empty() {
        let mut cats: Vec<IndexerCategoryCap> = cat_map.into_values().collect();
        cats.sort_by(|a, b| {
            let an = a.id.parse::<u64>().unwrap_or(u64::MAX);
            let bn = b.id.parse::<u64>().unwrap_or(u64::MAX);
            an.cmp(&bn).then_with(|| a.id.cmp(&b.id))
        });
        (cats, true, "detected")
    } else {
        (default_newznab_categories(), false, "default")
    };

    let (modes_json, supported_params_json) = if any_caps {
        (
            json!({
                "search": mode_search,
                "tvsearch": mode_tvsearch,
                "movie": mode_movie,
            }),
            json!({
                "tvsearch": tv_params,
                "movie": movie_params,
                "all": all_params,
            }),
        )
    } else {
        (
            json!({
                "search": true,
                "tvsearch": true,
                "movie": true,
            }),
            json!({
                "tvsearch": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid", "rid", "traktid", "tvmazeid"],
                "movie": ["q", "imdbid", "tmdbid"],
                "all": ["q", "season", "ep", "tvdbid", "imdbid", "tmdbid", "rid", "traktid", "tvmazeid"],
            }),
        )
    };

    (
        StatusCode::OK,
        json!({
            "status": true,
            "enabled": post_cfg.search_enabled,
            "enabled_indexers": enabled_count,
            "detected": detected,
            "source": source,
            "categories": categories,
            "modes": modes_json,
            "supported_params": supported_params_json,
            "max_limit": max_limit,
            "indexers": indexer_summaries,
        }),
    )
}

pub(super) const NZBSEARCH_TOKEN_PREFIX: &str = "nzbrush-token:";

/// Adapt only the already-sanitized search output. No indexer download URL
/// should leave the daemon, including when the compatibility response is XML.
pub(super) async fn handle_nzbsearch(
    state: &ApiState,
    cfg: &Config,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    if params
        .get("name")
        .is_some_and(|s| s.eq_ignore_ascii_case("caps"))
    {
        let (code, caps) = handle_indexer_caps(state, cfg, params).await;
        if !code.is_success() {
            return (code, caps);
        }
        let categories = category_tree(&caps["categories"]);
        let indexers: Vec<_> = caps["indexers"].as_array().into_iter().flatten().map(|idx| {
            // Do not expose configured endpoints, path components or notes.
            json!({"name":idx["name"],"enable":1,"host":"","api_path":"","api_key":"**********","notes":""})
        }).collect();
        return (
            code,
            json!({"nzbsearch":{"categories":categories,"indexers":indexers}}),
        );
    }

    let mut query = params.clone();
    if let Some(term) = params.get("search") {
        query.insert("q".into(), term.trim().into());
    }
    let (code, body) = handle_search_indexers(state, cfg, &query).await;
    if !code.is_success() || body["status"] != true {
        return (code, body);
    }
    let search = &body["search"];
    let now = jiff::Timestamp::now().as_second();
    let mut results = Vec::new();
    for item in search["items"].as_array().into_iter().flatten() {
        let Some(token) = item["download_token"].as_str().filter(|t| !t.is_empty()) else {
            continue;
        };
        let age = item["pub_date"]
            .as_i64()
            .filter(|t| *t > 0)
            .map(|t| {
                let seconds = (now - t).max(0);
                if seconds >= 86400 {
                    format!("{}d", seconds / 86400)
                } else if seconds >= 3600 {
                    format!("{}h", seconds / 3600)
                } else {
                    format!("{}m", seconds / 60)
                }
            })
            .unwrap_or_default();
        let size = item["size_bytes"].as_u64().unwrap_or_default();
        results.push(json!({
            "title":item["title"], "url": format!("{NZBSEARCH_TOKEN_PREFIX}{token}"),
            "baselink":item["indexer"], "category":item["category"],
            "size_str": search_size(size),
            "age":age,"details_url":item["details_url"],"password":item["password"]
        }));
    }
    let total = results.len();
    (
        code,
        json!({"nzbsearch":{
            "query":query.get("q").map(|s|s.trim()).unwrap_or_default(),
            "results":results,"total":total,"total_available":search["total_available"],
            "errors":search["errors"],"quota_skipped":search["quota_skipped"]
        }}),
    )
}

fn search_size(bytes: u64) -> String {
    // SAB displays binary units with decimal labels and rounds KiB to whole numbers.
    let mut size = bytes as f64;
    let mut unit = "B";
    for suffix in ["KB", "MB", "GB", "TB", "PB"] {
        if size < 1024.0 {
            break;
        }
        size /= 1024.0;
        unit = suffix;
    }
    if matches!(unit, "B" | "KB") {
        format!("{size:.0} {unit}")
    } else {
        format!("{size:.1} {unit}")
    }
}

fn category_tree(categories: &Value) -> Vec<Value> {
    let mut roots = Vec::new();
    let mut children = HashMap::<u64, Vec<Value>>::new();
    for category in categories.as_array().into_iter().flatten() {
        let id = |key: &str| category[key].as_str()?.parse::<u64>().ok();
        let Some(number) = id("id") else { continue };
        let value = json!({"id":number,"name":category["name"]});
        if let Some(parent) = id("parent_id") {
            children.entry(parent).or_default().push(value);
        } else {
            roots.push((number, value));
        }
    }
    roots
        .into_iter()
        .map(|(number, mut root)| {
            root["subcats"] = Value::Array(children.remove(&number).unwrap_or_default());
            root
        })
        .collect()
}

#[cfg(test)]
mod nzbsearch_tests;

pub(super) async fn handle_release_metadata(
    state: &ApiState,
    params: &HashMap<String, String>,
    scope: KeyScope,
) -> (StatusCode, Value) {
    use nzbrush_engine::indexer::metadata::{LookupError, ReleaseLookup};
    let fail = |status, code: &str| (status, json!({"status":false,"error":code}));
    if scope != KeyScope::ApiKey {
        return fail(StatusCode::FORBIDDEN, "access_denied");
    }
    let kind = match params.get("kind").map(String::as_str) {
        Some("details") => ReleaseLookup::Details,
        Some("mediainfo") => ReleaseLookup::MediaInfo,
        Some("nfo") => ReleaseLookup::Nfo,
        _ => return fail(StatusCode::BAD_REQUEST, "invalid_kind"),
    };
    let invalid = || fail(StatusCode::BAD_REQUEST, "expired_result");
    let Some(tok) = params.get("download_token") else {
        return invalid();
    };
    let Some(entry) = state
        .search_tokens
        .lock()
        .lookup_valid(tok, jiff::Timestamp::now().as_second())
    else {
        return invalid();
    };
    let cfg = state.engine.config_snapshot();
    let Some(idx) = find_valid_indexer_for_entry(&entry, &cfg) else {
        return invalid();
    };
    let Some(id) = entry.release_id.as_deref() else {
        return fail(StatusCode::NOT_FOUND, "no_release_id");
    };
    let rows = match state.engine.lookup_release(idx, kind, id).await {
        Ok(rows) => rows,
        Err(LookupError::Missing) => return fail(StatusCode::NOT_FOUND, "metadata_missing"),
        Err(LookupError::Quota) => return fail(StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"),
        Err(LookupError::Changed) => return invalid(),
        Err(LookupError::Unavailable) => {
            return fail(StatusCode::BAD_GATEWAY, "metadata_unavailable")
        }
    };
    let now = state.engine.config_snapshot();
    if !now.search_enabled || find_valid_indexer_for_entry(&entry, &now) != Some(idx) {
        return invalid();
    }
    let mut secrets = collect_indexer_secrets(&cfg.indexers);
    secrets.extend(collect_url_secret_values(&idx.url));
    if let Ok(url) = entry.resource.materialize(idx) {
        secrets.extend(collect_url_secret_values(&url));
    }
    if matches!(kind, ReleaseLookup::Nfo) {
        secrets.extend([
            cfg.api_key.clone(),
            cfg.nzb_key.clone(),
            cfg.web_password.clone(),
            tok.clone(),
        ]);
        secrets.extend(cfg.servers.iter().map(|s| s.password.clone()));
        let text = nzbrush_core::config::scrub_secrets_in_text(&rows[0].1, &secrets);
        return (StatusCode::OK, json!({"status":true,"nfo":text}));
    }
    let fields: Vec<_> = rows
        .into_iter()
        .map(|(k, v)| (k, sanitize_upstream_field(&v, &secrets)))
        .collect();
    (StatusCode::OK, json!({"status":true,"fields":fields}))
}
