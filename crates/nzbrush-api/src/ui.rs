use axum::extract::State;
use axum::response::Html;
use nzbrush_engine::engine::NzbEngine;
use std::sync::Arc;

/// Self-contained embedded Web UI honoring reverse-proxy `url_base` prefix.
pub async fn ui_index_handler(State(engine): State<Arc<NzbEngine>>) -> Html<String> {
    let cfg = engine.config_snapshot();
    let base = normalize_url_base(&cfg.url_base);
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NZBrush — Rust NZB Downloader</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
    .card {{ background: #1e293b; border-radius: 8px; padding: 1rem 1.5rem; margin-bottom: 1rem; }}
    h1 {{ margin-top: 0; color: #38bdf8; }}
    button {{ background: #0284c7; color: #fff; border: none; border-radius: 4px; padding: 0.5rem 1rem; cursor: pointer; margin-right: 0.5rem; }}
    pre {{ background: #020617; padding: 0.75rem; border-radius: 6px; overflow-x: auto; }}
  </style>
</head>
<body>
  <h1>NZBrush</h1>
  <div class="card">
    <p>Base URL: <code>{base}</code></p>
    <button onclick="apiCall('pause')">Pause Queue</button>
    <button onclick="apiCall('resume')">Resume Queue</button>
    <button onclick="refresh()">Refresh</button>
  </div>
  <div class="card">
    <h2>Queue</h2>
    <pre id="queue">Loading...</pre>
  </div>
  <div class="card">
    <h2>History</h2>
    <pre id="history">Loading...</pre>
  </div>
  <script>
    const API = "{base}/api";
    const KEY = localStorage.getItem("nzbrush_apikey") || "";
    async function apiCall(mode) {{
      await fetch(`${{API}}?mode=${{mode}}&apikey=${{encodeURIComponent(KEY)}}`);
      await refresh();
    }}
    async function refresh() {{
      const q = await fetch(`${{API}}?mode=queue&apikey=${{encodeURIComponent(KEY)}}`).then(r => r.json());
      const h = await fetch(`${{API}}?mode=history&apikey=${{encodeURIComponent(KEY)}}`).then(r => r.json());
      document.getElementById("queue").textContent = JSON.stringify(q, null, 2);
      document.getElementById("history").textContent = JSON.stringify(h, null, 2);
    }}
    refresh();
  </script>
</body>
</html>"#
    );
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
