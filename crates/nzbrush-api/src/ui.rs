use axum::extract::State;
use axum::response::Html;
use nzbrush_engine::engine::NzbEngine;
use std::sync::Arc;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLES_CSS: &str = include_str!("../ui/styles.css");
const I18N_JS: &str = include_str!("../ui/i18n.js");
const CORE_JS: &str = include_str!("../ui/core.js");
const MAIN_JS: &str = include_str!("../ui/views-main.js");
const CONFIG_JS: &str = include_str!("../ui/views-config.js");
const STATUS_JS: &str = include_str!("../ui/views-status.js");

/// Self-contained embedded Web UI honoring reverse-proxy `url_base` prefix.
pub async fn ui_index_handler(State(engine): State<Arc<NzbEngine>>) -> Html<String> {
    let cfg = engine.config_snapshot();
    let base = normalize_url_base(&cfg.url_base);
    let base_json = serde_json::to_string(&base).unwrap_or_else(|_| "\"\"".to_string());

    let html = INDEX_HTML
        .replace("/*__CSS__*/", STYLES_CSS)
        .replace("__BASE_JSON__", &base_json)
        .replace("__BASE__", &base)
        .replace("/*__I18N_JS__*/", I18N_JS)
        .replace("/*__CORE_JS__*/", CORE_JS)
        .replace("/*__MAIN_JS__*/", MAIN_JS)
        .replace("/*__CONFIG_JS__*/", CONFIG_JS)
        .replace("/*__STATUS_JS__*/", STATUS_JS);

    Html(html)
}

pub fn normalize_url_base(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}
