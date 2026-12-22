use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use nzbrush_engine::engine::NzbEngine;
use std::sync::{Arc, OnceLock};
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLES_CSS: &str = include_str!("../ui/styles.css");

/// Design themes selectable in the Web UI, in gallery order. The first id is the built-in
/// default used when the configured `ui_theme` is unknown. Every id must have a matching
/// `ui/themes/<id>.css` entry in [`THEME_CSS`] and a registry entry in `index.html`.
pub const UI_THEME_IDS: &[&str] = &["rush", "phosphor", "brutal", "aurora", "tonal"];

const THEME_CSS: &[(&str, &str)] = &[
    ("rush", include_str!("../ui/themes/rush.css")),
    ("phosphor", include_str!("../ui/themes/phosphor.css")),
    ("brutal", include_str!("../ui/themes/brutal.css")),
    ("aurora", include_str!("../ui/themes/aurora.css")),
    ("tonal", include_str!("../ui/themes/tonal.css")),
];

/// Whether `id` names a built-in Web UI design theme.
pub fn is_known_ui_theme(id: &str) -> bool {
    UI_THEME_IDS.contains(&id)
}

fn effective_ui_theme(configured: &str) -> &'static str {
    let id = configured.trim().to_ascii_lowercase();
    if id == "rusty" {
        return "rush";
    }
    UI_THEME_IDS
        .iter()
        .copied()
        .find(|known| *known == id)
        .unwrap_or(UI_THEME_IDS[0])
}

fn effective_color_scheme(configured: &str) -> &'static str {
    match configured.trim().to_ascii_lowercase().as_str() {
        "dark" => "dark",
        "light" => "light",
        _ => "auto",
    }
}

/// Base stylesheet plus every design theme, served as one immutable, cache-busted asset so
/// the (no-store) index page does not re-download ~100 KiB of CSS on every load.
struct UiStylesheet {
    body: String,
    version: String,
}

fn ui_stylesheet() -> &'static UiStylesheet {
    static SHEET: OnceLock<UiStylesheet> = OnceLock::new();
    SHEET.get_or_init(|| {
        let mut body = String::with_capacity(
            STYLES_CSS.len()
                + THEME_CSS
                    .iter()
                    .map(|(_, css)| css.len() + 64)
                    .sum::<usize>(),
        );
        body.push_str(STYLES_CSS);
        for (id, css) in THEME_CSS {
            body.push_str("\n/* ---- theme: ");
            body.push_str(id);
            body.push_str(" ---- */\n");
            body.push_str(css);
        }
        UiStylesheet {
            version: asset_version(&body),
            body,
        }
    })
}

fn asset_version(body: &str) -> String {
    // FNV-1a 64: stable across builds and processes, unlike `DefaultHasher`.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in body.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Per-language catalogs. English is the source language and needs no catalog. The key is the
/// language code used by `i18n.js` (`NZB_I18N.normalize`).
const LOCALE_JSON: &[(&str, &str)] = &[
    ("zh", include_str!("../ui/locales/zh.json")),
    ("zh-TW", include_str!("../ui/locales/zh-TW.json")),
    ("ja", include_str!("../ui/locales/ja.json")),
    ("ko", include_str!("../ui/locales/ko.json")),
    ("ru", include_str!("../ui/locales/ru.json")),
    ("es", include_str!("../ui/locales/es.json")),
    ("de", include_str!("../ui/locales/de.json")),
    ("fr", include_str!("../ui/locales/fr.json")),
    ("nl", include_str!("../ui/locales/nl.json")),
    ("pt", include_str!("../ui/locales/pt.json")),
    ("it", include_str!("../ui/locales/it.json")),
    ("th", include_str!("../ui/locales/th.json")),
];

/// Classic scripts of the Web UI in execution order. Each is served from `/ui/js/<name>` with a
/// content-hash `?v=` and referenced from `index.html` as
/// `<script nonce="__CSP_NONCE__" src="__BASE__/ui/js/<name>?v=__V:<name>__"></script>`.
/// Adding a script means adding one line here and one tag in `index.html`.
const JS_ASSETS: &[(&str, &str)] = &[
    ("i18n.js", include_str!("../ui/i18n.js")),
    ("core.js", include_str!("../ui/core.js")),
    ("views-main.js", include_str!("../ui/views-main.js")),
    ("views-queue.js", include_str!("../ui/views-queue.js")),
    ("views-history.js", include_str!("../ui/views-history.js")),
    ("views-search.js", include_str!("../ui/views-search.js")),
    ("views-wizard.js", include_str!("../ui/views-wizard.js")),
    (
        "views-config-fields.js",
        include_str!("../ui/views-config-fields.js"),
    ),
    ("views-config.js", include_str!("../ui/views-config.js")),
    (
        "views-config-providers.js",
        include_str!("../ui/views-config-providers.js"),
    ),
    (
        "views-config-automation.js",
        include_str!("../ui/views-config-automation.js"),
    ),
    ("views-status.js", include_str!("../ui/views-status.js")),
];

/// An embedded static asset plus its content hash for `?v=` cache busting.
struct VersionedAsset {
    name: &'static str,
    body: String,
    version: String,
}

fn versioned(name: &'static str, body: String) -> VersionedAsset {
    VersionedAsset {
        name,
        version: asset_version(&body),
        body,
    }
}

fn js_assets() -> &'static [VersionedAsset] {
    static ASSETS: OnceLock<Vec<VersionedAsset>> = OnceLock::new();
    ASSETS.get_or_init(|| {
        JS_ASSETS
            .iter()
            .map(|(name, body)| versioned(name, (*body).to_string()))
            .collect()
    })
}

/// One script per language registering its catalog on `window.NZB_LOCALES`.
fn locale_assets() -> &'static [VersionedAsset] {
    static ASSETS: OnceLock<Vec<VersionedAsset>> = OnceLock::new();
    ASSETS.get_or_init(|| {
        LOCALE_JSON
            .iter()
            .map(|(lang, json)| {
                versioned(
                    lang,
                    format!("(window.NZB_LOCALES=window.NZB_LOCALES||{{}})[\"{lang}\"]={json};\n"),
                )
            })
            .collect()
    })
}

fn immutable_asset_response(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

/// `/ui/js/<name>`: embedded Web UI scripts. The `?v=` hash is only a cache key.
pub async fn ui_script_handler(Path(file): Path<String>) -> Response {
    match js_assets().iter().find(|a| a.name == file) {
        Some(asset) => {
            immutable_asset_response("text/javascript; charset=utf-8", asset.body.as_str())
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `/ui/locales/<lang>.js`: the catalog of a single language.
pub async fn ui_locale_handler(Path(file): Path<String>) -> Response {
    let lang = file.strip_suffix(".js").unwrap_or("");
    match locale_assets().iter().find(|a| a.name == lang) {
        Some(asset) => {
            immutable_asset_response("text/javascript; charset=utf-8", asset.body.as_str())
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Language code used by the locale catalogs for an `<html lang>` value from [`html_language`].
fn catalog_language(html_lang: &str) -> &str {
    if html_lang == "zh-CN" {
        "zh"
    } else {
        html_lang
    }
}

fn html_language(value: &str) -> &'static str {
    let tag = value.trim().replace('_', "-").to_ascii_lowercase();
    let mut parts = tag.split('-');
    match parts.next() {
        Some("zh") => match parts.next() {
            Some("hant" | "tw" | "mo" | "hk") => "zh-TW",
            _ => "zh-CN",
        },
        Some("ja") => "ja",
        Some("ko") => "ko",
        Some("ru") => "ru",
        Some("es") => "es",
        Some("de") => "de",
        Some("fr") => "fr",
        Some("nl") => "nl",
        Some("pt") => "pt",
        Some("it") => "it",
        Some("th") => "th",
        _ => "en",
    }
}

/// Serves the combined Web UI stylesheet. Requests carry `?v=<hash>` from the index page, so
/// the response can be cached as immutable.
pub async fn ui_stylesheet_handler() -> Response {
    let sheet = ui_stylesheet();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    (headers, sheet.body.clone()).into_response()
}

/// Self-contained embedded Web UI honoring reverse-proxy `url_base` prefix,
/// served with strict nonce-based CSP and framing/MIME-sniffing protections.
pub async fn ui_index_handler(State(engine): State<Arc<NzbEngine>>) -> Response {
    let cfg = engine.config_snapshot();
    let base = normalize_url_base(&cfg.url_base);
    let base_json = serde_json::to_string(&base).unwrap_or_else(|_| "\"\"".to_string());
    let nonce = Uuid::new_v4().simple().to_string();

    let ui_theme = effective_ui_theme(&cfg.ui_theme);
    let ui_mode = effective_color_scheme(&cfg.ui_color_scheme);

    let language = html_language(&cfg.language);
    let catalog = catalog_language(language);
    let locale_urls: serde_json::Map<String, serde_json::Value> = locale_assets()
        .iter()
        .map(|a| {
            (
                a.name.to_string(),
                serde_json::Value::String(format!(
                    "{base}/ui/locales/{}.js?v={}",
                    a.name, a.version
                )),
            )
        })
        .collect();
    // The server language is rendered in `<head>`, so the first paint is already translated.
    // A different per-browser language is loaded synchronously by `i18n.js`.
    let locale_script = locale_assets()
        .iter()
        .find(|a| a.name == catalog)
        .map(|a| {
            format!(
                r#"<script nonce="{nonce}" src="{base}/ui/locales/{}.js?v={}"></script>"#,
                a.name, a.version
            )
        })
        .unwrap_or_default();

    let mut html = INDEX_HTML
        .replace("__CSP_NONCE__", &nonce)
        .replace("__CSS_VERSION__", &ui_stylesheet().version)
        .replace("__UI_THEME__", ui_theme)
        .replace("__UI_LANGUAGE__", language)
        .replace("__LOCALE_SCRIPT__", &locale_script)
        .replace(
            "__LOCALE_URLS_JSON__",
            &serde_json::Value::Object(locale_urls).to_string(),
        )
        .replace("__UI_MODE__", ui_mode)
        .replace("__BASE_JSON__", &base_json);
    for asset in js_assets() {
        html = html.replace(&format!("__V:{}__", asset.name), &asset.version);
    }
    let html = html.replace("__BASE__", &base);

    let origins = nzbrush_core::config::frame_origins(&cfg.frame_ancestors).unwrap_or_default();
    let mut ancestors = String::from("'self'");
    for origin in &origins {
        ancestors.push(' ');
        ancestors.push_str(origin);
    }
    let framing = if cfg.x_frame_options {
        format!("frame-ancestors {ancestors}; ")
    } else {
        String::new()
    };
    let csp = format!(
        "default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https: http:; connect-src 'self'; {framing}base-uri 'self'; form-action 'self'"
    );
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(HeaderName::from_static("content-security-policy"), val);
    }
    if cfg.x_frame_options && origins.is_empty() {
        headers.insert(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("SAMEORIGIN"),
        );
    }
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

    fn js_source(name: &str) -> &'static str {
        JS_ASSETS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, body)| *body)
            .unwrap_or_else(|| panic!("unknown UI script {name}"))
    }

    #[test]
    fn asset_version_tracks_content_and_every_asset_is_versioned() {
        assert_eq!(asset_version("a"), asset_version("a"));
        assert_ne!(asset_version("a"), asset_version("b"));
        for asset in js_assets().iter().chain(locale_assets()) {
            assert_eq!(asset.version, asset_version(&asset.body), "{}", asset.name);
            assert!(!asset.body.is_empty());
        }
        assert!(
            !INDEX_HTML.contains("/*__"),
            "unreplaced inline placeholder"
        );
        for (name, _) in JS_ASSETS {
            let tag = format!("/ui/js/{name}?v=__V:{name}__");
            assert!(INDEX_HTML.contains(&tag), "index.html must load {name}");
        }
    }

    #[test]
    fn ui_language_is_normalized_before_html_insertion() {
        for (input, expected) in [
            ("zh", "zh-CN"),
            ("zh_Hans", "zh-CN"),
            ("zh-Hant-HK", "zh-TW"),
            ("zh_TW", "zh-TW"),
            ("ja-JP", "ja"),
            ("ko", "ko"),
            ("ru", "ru"),
            ("es-MX", "es"),
            ("de-AT", "de"),
            ("fr-CA", "fr"),
            ("nl-BE", "nl"),
            ("pt-BR", "pt"),
            ("it-CH", "it"),
            ("th-TH", "th"),
            (r#"x" onclick="x"#, "en"),
        ] {
            assert_eq!(html_language(input), expected);
        }
    }

    #[test]
    fn locale_catalogs_have_matching_keys_and_interpolation_fields() {
        use std::collections::BTreeMap;
        type Catalog = BTreeMap<String, String>;
        fn fields(s: &str) -> Vec<&str> {
            let mut result: Vec<_> = s
                .split('{')
                .skip(1)
                .filter_map(|part| part.split_once('}').map(|(key, _)| key))
                .collect();
            result.sort_unstable();
            result
        }
        let reference: Catalog =
            serde_json::from_str(include_str!("../ui/locales/zh.json")).unwrap();
        for (lang, json) in [
            ("zh", include_str!("../ui/locales/zh.json")),
            ("zh-TW", include_str!("../ui/locales/zh-TW.json")),
            ("ja", include_str!("../ui/locales/ja.json")),
            ("ko", include_str!("../ui/locales/ko.json")),
            ("ru", include_str!("../ui/locales/ru.json")),
            ("es", include_str!("../ui/locales/es.json")),
            ("de", include_str!("../ui/locales/de.json")),
            ("fr", include_str!("../ui/locales/fr.json")),
            ("nl", include_str!("../ui/locales/nl.json")),
            ("pt", include_str!("../ui/locales/pt.json")),
            ("it", include_str!("../ui/locales/it.json")),
            ("th", include_str!("../ui/locales/th.json")),
        ] {
            let catalog: Catalog = serde_json::from_str(json).unwrap();
            let bundle = locale_assets()
                .iter()
                .find(|a| a.name == lang)
                .unwrap_or_else(|| panic!("missing bundle for {lang}"));
            assert!(bundle.body.contains(json), "stale bundle for {lang}");
            assert!(reference.keys().eq(catalog.keys()), "key mismatch: {lang}");
            // Examples must still work when typed into the UI. Some locales
            // use a narrow non-breaking space before the percent sign.
            let speed: String = catalog["Speed limit (5M, 50%)"]
                .split_whitespace()
                .collect();
            assert!(
                speed.contains("5M") && speed.contains("50%"),
                "{lang}: {speed}"
            );
            assert!(
                !catalog["Encrypted Archive Policy"].contains("pause_on_pwrar"),
                "{lang}: internal key in archive policy label"
            );
            for source in [
                "Encrypted Archive Policy",
                "Next request in {wait}",
                "{name} ({used}/{limit} in {hours}h, next request in {wait})",
                "No results. Indexers queried: {n}.",
                "Results: {count}. Indexers queried: {n}.",
            ] {
                assert!(catalog.contains_key(source), "{lang}: missing {source}");
                assert!(
                    JS_ASSETS.iter().any(|(_, body)| body.contains(source)),
                    "unused UI message: {source}"
                );
            }
            for (key, value) in &catalog {
                assert!(!value.trim().is_empty(), "{lang}: {key}");
                assert_eq!(fields(key), fields(value), "{lang}: {key}");
                assert!(!value.contains(['<', '>']), "markup in {lang}: {key}");
            }
            for key in [
                "Active Queue",
                "Download History",
                "Job",
                "Stage",
                "Progress",
                "Language",
            ] {
                assert_ne!(catalog[key], key, "{lang}: {key}");
            }
        }
    }

    #[test]
    fn every_theme_id_has_css_and_registry_entry() {
        assert_eq!(UI_THEME_IDS.len(), THEME_CSS.len());
        let gallery: Vec<_> = INDEX_HTML
            .lines()
            .filter_map(|line| line.trim().strip_prefix(r#"{ id: ""#))
            .filter_map(|line| line.split_once(r#"", layout: "#).map(|(id, _)| id))
            .collect();
        assert_eq!(gallery, UI_THEME_IDS, "gallery must match server themes");
        assert_eq!(
            nzbrush_core::config::Config::default().ui_theme,
            UI_THEME_IDS[0]
        );
        for (id, (css_id, css)) in UI_THEME_IDS.iter().zip(THEME_CSS) {
            assert_eq!(id, css_id, "THEME_CSS must follow UI_THEME_IDS order");
            let light = format!(r#"[data-ui="{id}"]"#);
            let dark = format!(r#"[data-ui="{id}"][data-mode="dark"]"#);
            assert!(css.contains(&light), "theme {id} must declare light tokens");
            assert!(css.contains(&dark), "theme {id} must declare dark tokens");
        }
    }

    #[test]
    fn unknown_or_hostile_theme_config_falls_back_to_default() {
        assert_eq!(effective_ui_theme("Phosphor "), "phosphor");
        assert_eq!(effective_ui_theme("rusty"), "rush");
        assert_eq!(effective_ui_theme("</script><script>alert(1)"), "rush");
        assert_eq!(effective_ui_theme(""), "rush");
        assert_eq!(effective_color_scheme("DARK"), "dark");
        assert_eq!(effective_color_scheme("sepia"), "auto");
    }

    #[test]
    fn stylesheet_bundles_base_and_all_themes_with_stable_version() {
        let sheet = ui_stylesheet();
        assert!(sheet.body.starts_with(STYLES_CSS));
        for (id, _) in THEME_CSS {
            assert!(sheet.body.contains(&format!("/* ---- theme: {id} ---- */")));
        }
        assert_eq!(sheet.version.len(), 16);
        assert!(INDEX_HTML.contains("/ui/app.css?v=__CSS_VERSION__"));
    }

    #[test]
    fn add_category_dropdown_separates_auto_and_explicit_default_star() {
        assert!(
            js_source("views-wizard.js")
                .contains(r#"<option value="">${esc(I18N.t("Auto (detect)"))}</option>"#),
            "Web UI add dropdown must provide an explicit Auto option that omits cat"
        );
        assert!(
            js_source("views-wizard.js")
                .contains(r#"<option value="*">${esc(I18N.t("Default (*)"))}</option>"#),
            "Web UI add dropdown must provide an explicit Default (*) option"
        );
        assert!(
            js_source("views-wizard.js").contains("if (cat) p.cat = cat;"),
            "collectSharedAddParams must serialize explicit cat=* while omitting empty Auto"
        );
        assert!(
            !js_source("views-wizard.js").contains(r#"if (cat && cat !== "*") p.cat = cat;"#),
            "collectSharedAddParams must not drop explicit Default (*) selection"
        );
    }

    #[tokio::test]
    async fn trusted_frames_only_allow_exact_https_origins() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut cfg = nzbrush_core::config::Config::with_base_dir(tmp.path().join("data"));
        cfg.frame_ancestors = vec![
            "https://Dashboard.example:443/".into(),
            "https://ui.example:9443".into(),
        ];
        let engine = NzbEngine::with_config_path(cfg, tmp.path().join("n.toml")).unwrap();
        let resp = ui_index_handler(State(engine.clone())).await;
        assert!(resp.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'self' https://dashboard.example https://ui.example:9443;"));
        assert!(!resp.headers().contains_key("x-frame-options"));
        for bad in [
            "*",
            "http://dashboard.example",
            "https://example.org/abc",
            "https://foo@bar.test",
            "https://*.example",
            "https://ui.test; script-src *",
        ] {
            engine.update_config(|cfg| cfg.frame_ancestors = vec![bad.into()]);
            let resp = ui_index_handler(State(engine.clone())).await;
            assert_eq!(resp.headers()["x-frame-options"], "SAMEORIGIN");
            assert!(resp.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'self';"));
        }
        engine.update_config(|cfg| cfg.x_frame_options = false);
        let resp = ui_index_handler(State(engine.clone())).await;
        assert!(!resp.headers().contains_key("x-frame-options"));
        let csp = resp.headers()["content-security-policy"].to_str().unwrap();
        assert!(!csp.contains("frame-ancestors"));
        assert!(csp.contains("base-uri 'self'"));
    }

    #[tokio::test]
    async fn ui_index_csp_allows_external_thumbnails_while_keeping_other_directives_strict() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let cfg = nzbrush_core::config::Config::with_base_dir(tmp.path().join("data"));
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();

        let resp = ui_index_handler(State(engine)).await;
        let csp = resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .expect("ui_index_handler must emit Content-Security-Policy header");

        let directives: Vec<&str> = csp.split(';').map(str::trim).collect();
        assert!(
            directives.contains(&"img-src 'self' data: https: http:"),
            "img-src must allow self, data:, https:, and http: thumbnails: {csp}"
        );
        assert!(
            directives.contains(&"default-src 'self'"),
            "default-src must stay strictly 'self': {csp}"
        );
        assert!(
            directives.iter().any(|d| {
                d.starts_with("script-src 'nonce-")
                    && !d.contains("unsafe-inline")
                    && !d.contains("https:")
                    && !d.contains("http:")
            }),
            "script-src must remain nonce-only: {csp}"
        );
        assert!(
            directives.contains(&"style-src 'self' 'unsafe-inline'"),
            "style-src must remain unchanged: {csp}"
        );
        assert!(
            directives.contains(&"connect-src 'self'"),
            "connect-src must stay strictly 'self': {csp}"
        );
        assert!(
            directives.contains(&"frame-ancestors 'self'"),
            "frame-ancestors must stay strictly 'self': {csp}"
        );
        assert!(
            directives.contains(&"base-uri 'self'"),
            "base-uri must stay strictly 'self': {csp}"
        );
        assert!(
            directives.contains(&"form-action 'self'"),
            "form-action must stay strictly 'self': {csp}"
        );
    }
}
