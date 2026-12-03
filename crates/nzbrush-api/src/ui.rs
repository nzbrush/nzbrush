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
  <title>NZBrush — Self-Contained Rust NZB Downloader</title>
  <style>
    :root {{ --bg:#0f172a; --card:#1e293b; --muted:#94a3b8; --text:#e2e8f0; --accent:#38bdf8; --btn:#0284c7; --danger:#dc2626; --ok:#16a34a; --border:#334155; }}
    * {{ box-sizing:border-box; }}
    body {{ font-family:system-ui,-apple-system,sans-serif; margin:0; padding:1.25rem; background:var(--bg); color:var(--text); }}
    header {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:0.75rem; margin-bottom:1rem; }}
    h1 {{ margin:0; color:var(--accent); font-size:1.5rem; }}
    h2 {{ margin:0 0 0.75rem; font-size:1.1rem; color:#bae6fd; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:1rem 1.25rem; margin-bottom:1rem; }}
    .row {{ display:flex; flex-wrap:wrap; gap:0.5rem; align-items:center; }}
    .tabs {{ display:flex; flex-wrap:wrap; gap:0.5rem; margin-bottom:1rem; }}
    .tab {{ background:#1e293b; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:0.45rem 0.9rem; cursor:pointer; }}
    .tab.active {{ background:var(--btn); border-color:var(--accent); color:#fff; }}
    button {{ background:var(--btn); color:#fff; border:none; border-radius:5px; padding:0.4rem 0.75rem; cursor:pointer; font-size:0.85rem; }}
    button.secondary {{ background:#334155; }}
    button.danger {{ background:var(--danger); }}
    input, select {{ background:#020617; color:var(--text); border:1px solid var(--border); border-radius:5px; padding:0.4rem 0.6rem; font-size:0.85rem; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.85rem; }}
    th, td {{ text-align:left; padding:0.45rem 0.5rem; border-bottom:1px solid var(--border); }}
    th {{ color:var(--muted); font-weight:600; }}
    .pill {{ display:inline-block; padding:0.15rem 0.45rem; border-radius:999px; background:#0f172a; border:1px solid var(--border); font-size:0.75rem; }}
    .warn {{ background:#451a03; border-color:#f59e0b; color:#fde68a; padding:0.5rem 0.75rem; border-radius:6px; margin-bottom:0.75rem; }}
    .panel {{ display:none; }}
    .panel.active {{ display:block; }}
    .grid2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:1rem; }}
    pre {{ background:#020617; padding:0.75rem; border-radius:6px; overflow-x:auto; font-size:0.8rem; max-height:260px; }}
    .muted {{ color:var(--muted); font-size:0.8rem; }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>NZBrush</h1>
      <div class="muted">Base URL: <code>{base}</code> | Speed: <strong id="stat-speed">0 B/s</strong> | ETA: <strong id="stat-eta">0:00:00</strong> | Status: <strong id="stat-state">Idle</strong></div>
    </div>
    <div class="row">
      <input id="apikey-input" type="password" placeholder="API Key" />
      <button class="secondary" onclick="saveKey()">Save Key</button>
      <button onclick="refreshAll()">Refresh</button>
    </div>
  </header>

  <div id="expiry-banner" class="warn" style="display:none"></div>

  <div class="card row">
    <button onclick="apiCall('pause')">Pause Queue</button>
    <button onclick="apiCall('resume')">Resume Queue</button>
    <button class="secondary" onclick="apiCall('pause_pp')">Pause PP</button>
    <button class="secondary" onclick="apiCall('resume_pp')">Resume PP</button>
    <button class="secondary" onclick="apiCall('watched_now')">Scan Watch</button>
    <button class="secondary" onclick="apiCall('rss_now')">Poll RSS</button>
    <input id="speedlimit-val" placeholder="Limit (e.g. 5M or 0)" style="width:150px" />
    <button onclick="setSpeedLimit()">Set Limit</button>
    <select id="sort-field">
      <option value="name">Sort: Name</option>
      <option value="size">Sort: Size</option>
      <option value="avg_age">Sort: Age</option>
      <option value="priority">Sort: Priority</option>
      <option value="cat">Sort: Category</option>
    </select>
    <select id="sort-dir">
      <option value="asc">Asc</option>
      <option value="desc">Desc</option>
    </select>
    <button class="secondary" onclick="sortQueue()">Sort</button>
  </div>

  <div class="tabs">
    <button class="tab active" onclick="showTab('queue', this)">Queue</button>
    <button class="tab" onclick="showTab('upload', this)">Add NZB / URL</button>
    <button class="tab" onclick="showTab('history', this)">History</button>
    <button class="tab" onclick="showTab('search', this)">Indexer Search</button>
    <button class="tab" onclick="showTab('settings', this)">Providers &amp; Categories</button>
  </div>

  <section id="panel-queue" class="panel active card">
    <h2>Active Queue</h2>
    <table>
      <thead><tr><th>Name</th><th>Status</th><th>Cat</th><th>Priority</th><th>Progress</th><th>ETA</th><th>Actions</th></tr></thead>
      <tbody id="queue-body"><tr><td colspan="7" class="muted">Loading...</td></tr></tbody>
    </table>
    <div id="files-drawer" style="display:none; margin-top:1rem;">
      <h3>Job Files (<span id="files-job-id"></span>)</h3>
      <table>
        <thead><tr><th>NZF ID</th><th>Filename</th><th>Size</th><th>Status</th><th>Actions</th></tr></thead>
        <tbody id="files-body"></tbody>
      </table>
    </div>
  </section>

  <section id="panel-upload" class="panel grid2">
    <div class="card">
      <h2>Upload NZB File</h2>
      <form id="upload-form" onsubmit="uploadNzb(event)">
        <div class="row" style="margin-bottom:0.5rem"><input id="up-file" type="file" name="nzbfile" required /></div>
        <div class="row" style="margin-bottom:0.5rem">
          <input id="up-name" placeholder="Override name (optional)" />
          <input id="up-cat" placeholder="Category (e.g. tv)" />
          <input id="up-pw" placeholder="Archive password (optional)" />
        </div>
        <button type="submit">Upload &amp; Enqueue</button>
      </form>
      <pre id="upload-result" style="display:none"></pre>
    </div>
    <div class="card">
      <h2>Add NZB by URL</h2>
      <form id="url-form" onsubmit="addNzbUrl(event)">
        <div class="row" style="margin-bottom:0.5rem"><input id="url-input" placeholder="https://indexer.example/get?id=..." style="width:100%" required /></div>
        <div class="row" style="margin-bottom:0.5rem">
          <input id="url-name" placeholder="Override name (optional)" />
          <input id="url-cat" placeholder="Category (optional)" />
          <input id="url-pw" placeholder="Password (optional)" />
        </div>
        <button type="submit">Fetch &amp; Enqueue</button>
      </form>
      <pre id="url-result" style="display:none"></pre>
    </div>
  </section>

  <section id="panel-history" class="panel card">
    <h2>Download History</h2>
    <table>
      <thead><tr><th>Name</th><th>Status</th><th>Cat</th><th>Size</th><th>Storage</th><th>Actions</th></tr></thead>
      <tbody id="history-body"><tr><td colspan="6" class="muted">Loading...</td></tr></tbody>
    </table>
    <pre id="scriptlog-box" style="display:none"></pre>
  </section>

  <section id="panel-search" class="panel card">
    <h2>Indexer Search</h2>
    <form class="row" style="margin-bottom:0.75rem" onsubmit="runIndexerSearch(event)">
      <input id="search-q" placeholder="Search query..." style="flex:1; min-width:220px" required />
      <input id="search-cat" placeholder="Category (optional)" />
      <button type="submit">Search Indexers</button>
    </form>
    <table>
      <thead><tr><th>Title</th><th>Indexer</th><th>Size</th><th>Category</th><th>Action</th></tr></thead>
      <tbody id="search-body"><tr><td colspan="5" class="muted">Enter a query above.</td></tr></tbody>
    </table>
  </section>

  <section id="panel-settings" class="panel grid2">
    <div class="card">
      <h2>NNTP Providers</h2>
      <table>
        <thead><tr><th>Name</th><th>Host:Port</th><th>Conns</th><th>TLS</th><th>Expiry</th><th>Action</th></tr></thead>
        <tbody id="servers-body"></tbody>
      </table>
      <h3 style="margin-top:1rem">Add / Update Provider</h3>
      <form class="row" onsubmit="saveServer(event)">
        <input id="srv-name" placeholder="Name" required />
        <input id="srv-host" placeholder="Host" required />
        <input id="srv-port" type="number" value="563" style="width:80px" />
        <input id="srv-conns" type="number" value="8" style="width:70px" />
        <input id="srv-prio" type="number" value="0" style="width:70px" />
        <select id="srv-ssl"><option value="1">TLS On</option><option value="0">Plain</option></select>
        <select id="srv-verify"><option value="2">Verify: Medium</option><option value="3">Strict</option><option value="1">Minimal</option><option value="0">Disabled</option></select>
        <input id="srv-ciphers" placeholder="ssl_ciphers (optional)" />
        <input id="srv-expire" placeholder="YYYY-MM-DD expiry" />
        <input id="srv-user" placeholder="Username" />
        <input id="srv-pass" type="password" placeholder="Password" />
        <button type="submit">Save Provider</button>
      </form>
    </div>
    <div class="card">
      <h2>Categories</h2>
      <table>
        <thead><tr><th>Name</th><th>Dir</th><th>PP</th><th>Priority</th><th>Groups</th><th>Action</th></tr></thead>
        <tbody id="cats-body"></tbody>
      </table>
      <h3 style="margin-top:1rem">Add / Update Category</h3>
      <form class="row" onsubmit="saveCategory(event)">
        <input id="cat-name" placeholder="Category name" required />
        <input id="cat-dir" placeholder="Subdirectory (optional)" />
        <select id="cat-pp"><option value="3">PP: Delete (3)</option><option value="2">Unpack (2)</option><option value="1">Repair (1)</option><option value="0">Download (0)</option></select>
        <input id="cat-script" placeholder="Script (optional)" />
        <input id="cat-groups" placeholder="Groups CSV (optional)" />
        <button type="submit">Save Category</button>
      </form>
    </div>
  </section>

  <script>
    const API = "{base}/api";
    let KEY = localStorage.getItem("nzbrush_apikey") || "";
    document.getElementById("apikey-input").value = KEY;
    function saveKey() {{ KEY = document.getElementById("apikey-input").value; localStorage.setItem("nzbrush_apikey", KEY); refreshAll(); }}
    function qUrl(qs) {{ return `${{API}}?${{qs}}&apikey=${{encodeURIComponent(KEY)}}`; }}
    function esc(s) {{ return String(s ?? "").replace(/[&<>"]/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;"}})[c]); }}
    function showTab(id, btn) {{
      document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
      document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
      document.getElementById("panel-" + id).classList.add("active");
      if (btn) btn.classList.add("active");
    }}
    async function apiCall(mode, extra = "") {{
      await fetch(qUrl(`mode=${{mode}}${{extra}}`));
      await refreshAll();
    }}
    async function setSpeedLimit() {{
      const v = document.getElementById("speedlimit-val").value.trim();
      if (!v) return;
      await apiCall("queue", `&name=speedlimit&value=${{encodeURIComponent(v)}}`);
    }}
    async function sortQueue() {{
      const f = document.getElementById("sort-field").value;
      const d = document.getElementById("sort-dir").value;
      await apiCall("queue", `&name=sort&sort=${{encodeURIComponent(f)}}&dir=${{encodeURIComponent(d)}}`);
    }}
    async function showFiles(nzoId) {{
      const res = await fetch(qUrl(`mode=get_files&value=${{encodeURIComponent(nzoId)}}`)).then(r => r.json());
      document.getElementById("files-job-id").textContent = nzoId;
      document.getElementById("files-drawer").style.display = "block";
      const rows = (res.files || []).map(f => `<tr><td><code>${{esc(f.nzf_id)}}</code></td><td>${{esc(f.filename)}}</td><td>${{esc(f.mb)}} MB</td><td>${{esc(f.status)}}</td><td><button class="secondary" onclick="moveFileTop('${{esc(nzoId)}}','${{esc(f.nzf_id)}}')">Top</button> <button class="danger" onclick="delFile('${{esc(nzoId)}}','${{esc(f.nzf_id)}}')">Delete</button></td></tr>`).join("");
      document.getElementById("files-body").innerHTML = rows || '<tr><td colspan="5" class="muted">No active files</td></tr>';
    }}
    async function delFile(nzoId, nzfId) {{
      await fetch(qUrl(`mode=queue&name=delete_nzf&value=${{encodeURIComponent(nzoId)}}&value2=${{encodeURIComponent(nzfId)}}`));
      await showFiles(nzoId);
    }}
    async function moveFileTop(nzoId, nzfId) {{
      await fetch(qUrl(`mode=move_nzf_bulk&value=${{encodeURIComponent(nzoId)}}&nzf_ids=${{encodeURIComponent(nzfId)}}&pos=0`));
      await showFiles(nzoId);
    }}
    async function uploadNzb(ev) {{
      ev.preventDefault();
      const fd = new FormData();
      fd.append("nzbfile", document.getElementById("up-file").files[0]);
      const name = document.getElementById("up-name").value.trim();
      const cat = document.getElementById("up-cat").value.trim();
      const pw = document.getElementById("up-pw").value.trim();
      if (name) fd.append("nzbname", name);
      if (cat) fd.append("cat", cat);
      if (pw) fd.append("password", pw);
      const res = await fetch(qUrl("mode=addfile"), {{ method: "POST", body: fd }}).then(r => r.json());
      const box = document.getElementById("upload-result");
      box.style.display = "block"; box.textContent = JSON.stringify(res, null, 2);
      await refreshAll();
    }}
    async function addNzbUrl(ev) {{
      ev.preventDefault();
      const u = document.getElementById("url-input").value.trim();
      const name = document.getElementById("url-name").value.trim();
      const cat = document.getElementById("url-cat").value.trim();
      const pw = document.getElementById("url-pw").value.trim();
      let qs = `mode=addurl&name=${{encodeURIComponent(u)}}`;
      if (name) qs += `&nzbname=${{encodeURIComponent(name)}}`;
      if (cat) qs += `&cat=${{encodeURIComponent(cat)}}`;
      if (pw) qs += `&password=${{encodeURIComponent(pw)}}`;
      const res = await fetch(qUrl(qs)).then(r => r.json());
      const box = document.getElementById("url-result");
      box.style.display = "block"; box.textContent = JSON.stringify(res, null, 2);
      await refreshAll();
    }}
    async function viewScriptLog(nzoId) {{
      const res = await fetch(qUrl(`mode=scriptlog&name=${{encodeURIComponent(nzoId)}}`)).then(r => r.json());
      const box = document.getElementById("scriptlog-box");
      box.style.display = "block";
      box.textContent = res.scriptlog || "(no script output)";
    }}
    async function runIndexerSearch(ev) {{
      ev.preventDefault();
      const q = document.getElementById("search-q").value.trim();
      const cat = document.getElementById("search-cat").value.trim();
      const res = await fetch(qUrl(`mode=search_indexers&q=${{encodeURIComponent(q)}}&cat=${{encodeURIComponent(cat)}}`)).then(r => r.json());
      const items = (res.search && res.search.items) || [];
      document.getElementById("search-body").innerHTML = items.map(it => `<tr><td>${{esc(it.title)}}</td><td>${{esc(it.indexer)}}</td><td>${{esc(it.size_bytes)}}</td><td>${{esc(it.category)}}</td><td><button onclick="apiCall('addurl','&name=${{encodeURIComponent(it.download_url)}}&nzbname=${{encodeURIComponent(it.title)}}')">Add</button></td></tr>`).join("") || '<tr><td colspan="5" class="muted">No results</td></tr>';
    }}
    async function saveServer(ev) {{
      ev.preventDefault();
      const qs = `mode=set_server&name=${{encodeURIComponent(document.getElementById("srv-name").value)}}&host=${{encodeURIComponent(document.getElementById("srv-host").value)}}&port=${{encodeURIComponent(document.getElementById("srv-port").value)}}&connections=${{encodeURIComponent(document.getElementById("srv-conns").value)}}&priority=${{encodeURIComponent(document.getElementById("srv-prio").value)}}&ssl=${{document.getElementById("srv-ssl").value}}&ssl_verify=${{document.getElementById("srv-verify").value}}&ssl_ciphers=${{encodeURIComponent(document.getElementById("srv-ciphers").value)}}&expire_date=${{encodeURIComponent(document.getElementById("srv-expire").value)}}&username=${{encodeURIComponent(document.getElementById("srv-user").value)}}&password=${{encodeURIComponent(document.getElementById("srv-pass").value)}}`;
      await fetch(qUrl(qs));
      await refreshAll();
    }}
    async function saveCategory(ev) {{
      ev.preventDefault();
      const qs = `mode=set_category&name=${{encodeURIComponent(document.getElementById("cat-name").value)}}&dir=${{encodeURIComponent(document.getElementById("cat-dir").value)}}&pp=${{document.getElementById("cat-pp").value}}&script=${{encodeURIComponent(document.getElementById("cat-script").value)}}&groups=${{encodeURIComponent(document.getElementById("cat-groups").value)}}`;
      await fetch(qUrl(qs));
      await refreshAll();
    }}
    async function refreshAll() {{
      try {{
        const [qRes, hRes, cRes, sRes] = await Promise.all([
          fetch(qUrl("mode=queue")).then(r => r.json()),
          fetch(qUrl("mode=history")).then(r => r.json()),
          fetch(qUrl("mode=get_config")).then(r => r.json()),
          fetch(qUrl("mode=status")).then(r => r.json()),
        ]);
        const q = qRes.queue || {{}};
        document.getElementById("stat-speed").textContent = (q.speed || "0 B") + "/s (" + (q.kbpersec || "0.00") + " KB/s)";
        document.getElementById("stat-eta").textContent = q.timeleft || "0:00:00";
        document.getElementById("stat-state").textContent = q.status || "Idle";

        const warnings = (sRes.status && sRes.status.expiry_warnings) || [];
        const banner = document.getElementById("expiry-banner");
        if (warnings.length) {{ banner.style.display = "block"; banner.textContent = warnings.join(" | "); }} else {{ banner.style.display = "none"; }}

        const qRows = (q.slots || []).map(s => `<tr><td>${{esc(s.filename)}}</td><td><span class="pill">${{esc(s.status)}}</span></td><td>${{esc(s.cat)}}</td><td>${{esc(s.priority)}}</td><td>${{esc(s.percentage)}}% (${{esc(s.sizeleft)}} left)</td><td>${{esc(s.timeleft)}}</td><td><button class="secondary" onclick="apiCall('queue','&name=pause&value=${{esc(s.nzo_id)}}')">Pause</button> <button class="secondary" onclick="apiCall('queue','&name=resume&value=${{esc(s.nzo_id)}}')">Resume</button> <button class="secondary" onclick="showFiles('${{esc(s.nzo_id)}}')">Files</button> <button class="danger" onclick="apiCall('queue','&name=delete&value=${{esc(s.nzo_id)}}&del_files=1')">Del</button></td></tr>`).join("");
        document.getElementById("queue-body").innerHTML = qRows || '<tr><td colspan="7" class="muted">Queue is empty</td></tr>';

        const hRows = ((hRes.history && hRes.history.slots) || []).map(h => `<tr><td>${{esc(h.name)}}</td><td><span class="pill">${{esc(h.status)}}</span></td><td>${{esc(h.category)}}</td><td>${{esc(h.size)}}</td><td><code>${{esc(h.storage)}}</code></td><td><button class="secondary" onclick="apiCall('retry','&value=${{esc(h.nzo_id)}}')">Retry</button> <button class="secondary" onclick="viewScriptLog('${{esc(h.nzo_id)}}')">Log</button> <button class="danger" onclick="apiCall('history','&name=delete&value=${{esc(h.nzo_id)}}')">Del</button></td></tr>`).join("");
        document.getElementById("history-body").innerHTML = hRows || '<tr><td colspan="6" class="muted">No history entries</td></tr>';

        const cfg = cRes.config || {{}};
        document.getElementById("servers-body").innerHTML = (cfg.servers || []).map(sv => `<tr><td>${{esc(sv.name)}}</td><td>${{esc(sv.host)}}:${{esc(sv.port)}}</td><td>${{esc(sv.connections)}}</td><td>${{sv.ssl ? "TLS(" + sv.ssl_verify + ")" : "Plain"}}</td><td>${{esc(sv.expire_date || "-")}}</td><td><button class="danger" onclick="apiCall('del_server','&name=${{encodeURIComponent(sv.name)}}')">Delete</button></td></tr>`).join("") || '<tr><td colspan="6" class="muted">No providers configured</td></tr>';
        document.getElementById("cats-body").innerHTML = (cfg.categories || []).map(c => `<tr><td>${{esc(c.name)}}</td><td>${{esc(c.dir || "-")}}</td><td>${{esc(c.pp ?? "-")}}</td><td>${{esc(c.priority ?? "-")}}</td><td>${{esc((c.groups || []).join(", "))}}</td><td>${{c.name === "*" ? "" : `<button class="danger" onclick="apiCall('del_category','&name=${{encodeURIComponent(c.name)}}')">Delete</button>`}}</td></tr>`).join("");
      }} catch (e) {{
        console.error(e);
      }}
    }}
    refreshAll();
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
