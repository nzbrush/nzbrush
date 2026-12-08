use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue};
use axum::response::{Html, IntoResponse, Response};
use nzbrush_engine::engine::NzbEngine;
use std::sync::Arc;
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLES_CSS: &str = include_str!("../ui/styles.css");
const I18N_JS: &str = include_str!("../ui/i18n.js");
const CORE_JS: &str = include_str!("../ui/core.js");
const MAIN_JS: &str = include_str!("../ui/views-main.js");
const CONFIG_JS: &str = include_str!("../ui/views-config.js");
const STATUS_JS: &str = include_str!("../ui/views-status.js");

/// Self-contained embedded Web UI honoring reverse-proxy `url_base` prefix,
/// served with strict nonce-based CSP and framing/MIME-sniffing protections.
pub async fn ui_index_handler(State(engine): State<Arc<NzbEngine>>) -> Response {
    let cfg = engine.config_snapshot();
    let base = normalize_url_base(&cfg.url_base);
    let base_json = serde_json::to_string(&base).unwrap_or_else(|_| "\"\"".to_string());
    let nonce = Uuid::new_v4().simple().to_string();

    let html = INDEX_HTML
        .replace("__CSP_NONCE__", &nonce)
        .replace("/*__CSS__*/", STYLES_CSS)
        .replace("__BASE_JSON__", &base_json)
        .replace("__BASE__", &base)
        .replace("/*__I18N_JS__*/", I18N_JS)
        .replace("/*__CORE_JS__*/", CORE_JS)
        .replace("/*__MAIN_JS__*/", MAIN_JS)
        .replace("/*__CONFIG_JS__*/", CONFIG_JS)
        .replace("/*__STATUS_JS__*/", STATUS_JS);

    let csp = format!(
        "default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
    );
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(HeaderName::from_static("content-security-policy"), val);
    }
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("SAMEORIGIN"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    (headers, Html(html)).into_response()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_category_dropdown_separates_auto_and_explicit_default_star() {
        assert!(
            MAIN_JS.contains(r#"<option value="">Auto (detect)</option>"#),
            "Web UI add dropdown must provide an explicit Auto option that omits cat"
        );
        assert!(
            MAIN_JS.contains(r#"<option value="*">Default (*)</option>"#),
            "Web UI add dropdown must provide an explicit Default (*) option"
        );
        assert!(
            MAIN_JS.contains("if (cat) p.cat = cat;"),
            "collectSharedAddParams must serialize explicit cat=* while omitting empty Auto"
        );
        assert!(
            !MAIN_JS.contains(r#"if (cat && cat !== "*") p.cat = cat;"#),
            "collectSharedAddParams must not drop explicit Default (*) selection"
        );
    }
}
