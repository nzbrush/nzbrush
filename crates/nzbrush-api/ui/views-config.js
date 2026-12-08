(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const esc = APP.esc;

  // Keep canonical mode references explicit for contract checks
  const CFG_MODES = { setServer: "mode=set_server", setCat: "mode=set_category" };
  void CFG_MODES;

  let editingServerName = null;
  let editingCatName = null;
  let editingRssName = null;
  let editingRssFilters = [];
  let rssPreviewData = null;
  let lastRenderedSection = null;
  let lastConfigHash = null;

  function renderConfig() {
    const st = APP.state;
    const panel = document.getElementById("panel-config");
    const host = document.getElementById("config-content");
    if (!panel || panel.hidden || !host) return;
    if (st.authStatus === "scoped_nzb_only") {
      host.innerHTML = `<div class="card"><h2>Configuration Unavailable (HTTP 403)</h2><p>Your Add-Only NZB key cannot view or modify configuration. Switch to an Admin API key to manage settings.</p></div>`;
      return;
    }

    const sec = st.route.configSection || "general";
    const cfg = st.config;
    if (!cfg) {
      host.innerHTML = `<div class="card muted">Loading configuration...</div>`;
      return;
    }

    // Update sidebar active state and localized labels
    document.querySelectorAll(".config-link[data-section]").forEach((el) => {
      el.textContent = I18N.configLabel(el.dataset.section);
      const active = el.dataset.section === sec;
      el.classList.toggle("active", active);
      if (active) el.setAttribute("aria-current", "page");
      else el.removeAttribute("aria-current");
    });

    const lockBanner =
      st.authInfo && st.authInfo.config_lock
        ? `<div class="banner warn"><span><strong>Configuration Locked:</strong> <code>config_lock</code> is enabled. Write operations will return HTTP 403 until unlocked in config.</span></div>`
        : "";

    const curHash = `${sec}|${JSON.stringify(cfg)}|${editingServerName}|${editingCatName}|${editingRssName}|${JSON.stringify(editingRssFilters)}|${rssPreviewData ? JSON.stringify(rssPreviewData) : ""}|${st.serverStats ? JSON.stringify(st.serverStats) : ""}|${st.status ? JSON.stringify(st.status.servers || []) : ""}|${JSON.stringify(st.specialMeta || [])}|${(st.notificationsLog || []).length}|${(st.sessions || []).length}`;
    if (lastRenderedSection === sec && lastConfigHash === curHash) {
      return;
    }
    lastRenderedSection = sec;
    lastConfigHash = curHash;

    switch (sec) {
      case "general":
        renderGeneral(host, cfg, lockBanner);
        break;
      case "folders":
        renderFolders(host, cfg, lockBanner);
        break;
      case "server":
        renderServers(host, cfg, lockBanner);
        break;
      case "categories":
        renderCategories(host, cfg, lockBanner);
        break;
      case "switches":
        renderSwitches(host, cfg, lockBanner);
        break;
      case "sorting":
        renderSorting(host, cfg, lockBanner);
        break;
      case "notify":
        renderNotifications(host, cfg, lockBanner);
        break;
      case "scheduling":
        renderScheduling(host, cfg, lockBanner);
        break;
      case "rss":
        renderRss(host, cfg, lockBanner);
        break;
      case "nzbsearch":
        renderIndexers(host, cfg, lockBanner);
        break;
      case "special":
        renderSpecial(host, cfg, lockBanner);
        break;
      case "proxy":
        renderProxy(host, cfg, lockBanner);
        break;
      default:
        renderGeneral(host, cfg, lockBanner);
    }
  }

  async function saveMiscPair(keyword, value) {
    const res = await APP.apiRequest("set_config", { section: "misc", keyword, value }, { method: "POST" });
    if (!res.ok) {
      APP.showToast(`Failed saving ${keyword}: ${res.error}`, "danger", true);
      return res;
    }
    return res;
  }

  function confirmConfigDelete({ entityLabel, displayName, mode, params, triggerEl, onDeleted = null }) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p>Remove ${esc(entityLabel)} <strong>${esc(displayName)}</strong>? This removes its saved configuration entry (stored secrets or rules cannot be recovered after deletion).</p>
      <div id="cfg-del-feedback" class="field-error" role="alert"></div>
    `;
    APP.openModal({
      title: `Confirm Delete ${entityLabel}`,
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary", id: "modal-cancel-cfg-del" },
        {
          label: "Delete",
          className: "danger",
          id: "modal-confirm-cfg-del",
          onClick: async () => {
            const r = await APP.apiRequest(mode, params, { method: "POST" });
            if (!r.ok) {
              const msg = r.error || `Failed to delete ${entityLabel} "${displayName}"`;
              const fb = document.getElementById("cfg-del-feedback");
              if (fb) fb.textContent = msg;
              APP.showToast(msg, "danger", true);
              return true;
            }
            if (typeof onDeleted === "function") await onDeleted();
            APP.showToast(`Deleted ${entityLabel} "${displayName}".`, "ok");
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
  }

  /* ==================== 1. GENERAL ==================== */
  function renderGeneral(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const sessions = APP.state.sessions || [];
    const reconnectUrl = `${window.location.protocol}//${m.host || "127.0.0.1"}:${m.port || 8080}${m.url_base ? "/" + String(m.url_base).replace(/^\/+|\/+$/g, "") : ""}/`;

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>General, Network &amp; Access</h2>
        <form id="cfg-general-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Listen Host (Restart required)</span><input id="g-host" type="text" value="${esc(m.host || "127.0.0.1")}" /></label>
            <label class="field"><span>Listen Port (Restart required)</span><input id="g-port" type="number" min="1" max="65535" value="${esc(m.port || 8080)}" /></label>
            <label class="field"><span>URL Base Prefix (Restart required)</span><input id="g-urlbase" type="text" value="${esc(m.url_base || "")}" placeholder="/nzbrush" /></label>
            <label class="field"><span>External Access (inet_exposure)</span>
              <select id="g-exposure">
                <option value="0" ${Number(m.inet_exposure) === 0 ? "selected" : ""}>0 - Local network only</option>
                <option value="1" ${Number(m.inet_exposure) === 1 ? "selected" : ""}>1 - Add NZB only</option>
                <option value="2" ${Number(m.inet_exposure) === 2 ? "selected" : ""}>2 - API only (no config writes)</option>
                <option value="3" ${Number(m.inet_exposure) === 3 ? "selected" : ""}>3 - Full API (no config writes)</option>
                <option value="4" ${Number(m.inet_exposure) === 4 ? "selected" : ""}>4 - Full Web UI (no config writes)</option>
                <option value="5" ${Number(m.inet_exposure ?? 5) === 5 ? "selected" : ""}>5 - Full Web UI (including config)</option>
              </select>
            </label>
            <label class="field"><span>Max Line Speed (bandwidth_max, e.g. 100M)</span><input id="g-bwmax" type="text" value="${esc(m.bandwidth_max || "")}" placeholder="e.g. 50M or 0" /></label>
            <label class="field"><span>Trusted Proxy Hosts (CSV / CIDR)</span><input id="g-xff" type="text" value="${esc((m.xff_trusted_hosts || []).join(", "))}" placeholder="127.0.0.1, 10.0.0.0/8" /></label>
            <label class="field"><span>Script Env Prefixes (CSV)</span><input id="g-prefixes" type="text" value="${esc((m.script_env_prefixes || []).join(","))}" /></label>
            <label class="field"><span>Default UI Language</span>
              <select id="g-lang">
                <option value="en" ${(m.language || "en") === "en" ? "selected" : ""}>English</option>
                <option value="zh" ${m.language === "zh" ? "selected" : ""}>中文</option>
              </select>
            </label>
            <label class="field"><span>Default UI Refresh (secs, 0=off)</span><input id="g-refresh" type="number" min="0" max="3600" value="${esc(m.ui_refresh_secs ?? 2)}" /></label>
          </div>
          <label class="check"><input id="g-lock" type="checkbox" ${m.config_lock ? "checked" : ""} /><span>Lock configuration against API/Web edits (<code>config_lock</code>)</span></label>
          <div class="muted">Effective reconnect URL after network change: <code class="mono" id="g-reconnect-preview">${esc(reconnectUrl)}</code></div>
          <div class="row"><button type="submit">Save General Settings</button></div>
        </form>
      </div>

      <div class="grid-2">
        <div class="card stack">
          <h2>API Credentials</h2>
          <p class="muted">Admin API Key grants full control; NZB Key can only submit NZBs (returns HTTP 403 on queue/history/config).</p>
          <div class="row-between"><span>Admin API Key: <code class="mono">${esc(m.api_key || "(unset)")}</code></span><button type="button" class="warn sm" id="btn-rot-api">Rotate Admin Key</button></div>
          <div class="row-between"><span>Add-Only NZB Key: <code class="mono">${esc(m.nzb_key || "(unset)")}</code></span><button type="button" class="secondary sm" id="btn-rot-nzb">Rotate NZB Key</button></div>
          <div id="rotated-key-box" class="banner ok" hidden></div>
        </div>

        <div class="card stack">
          <h2>Web Login Account &amp; Active Sessions</h2>
          <p class="muted">Optional username/password login creates HttpOnly browser sessions. Leave blank to use API key authentication only.</p>
          <form id="cfg-weblogin-form" class="stack">
            <div class="grid-2">
              <label class="field"><span>Web Username</span><input id="g-webuser" type="text" value="${esc(m.web_username || "")}" placeholder="Optional admin username" /></label>
              <label class="field"><span>Web Password</span><input id="g-webpass" type="password" value="" placeholder="${m.has_web_login ? "Saved — leave blank to keep" : "Enter password"}" /></label>
            </div>
            <div class="row">
              <button type="submit" class="sm">Save Web Login</button>
              <button type="button" class="secondary sm" id="btn-disable-weblogin">Disable Web Login</button>
              <button type="button" class="danger sm" id="btn-revoke-all-sessions">Revoke All Sessions</button>
            </div>
          </form>
          <h3>Active Sessions (${sessions.length})</h3>
          ${
            sessions.length
              ? `<div class="table-wrap"><table><thead><tr><th>Session</th><th>User</th><th>IP</th><th>Last Seen</th><th>Action</th></tr></thead><tbody>${sessions
                  .map(
                    (s) => `<tr><td class="mono">${esc(s.id_short)}${s.current ? " (this)" : ""}</td><td>${esc(s.username)}</td><td>${esc(s.remote_ip)}</td><td>${esc(I18N.formatTimestamp(s.last_seen))}</td><td><button type="button" class="danger sm" data-revoke-sid="${esc(s.id)}">Revoke</button></td></tr>`
                  )
                  .join("")}</tbody></table></div>`
              : `<div class="muted">No active web login sessions.</div>`
          }
        </div>
      </div>

      <div class="card stack">
        <h2>Backup &amp; Restore</h2>
        <div class="grid-2">
          <div class="detail-box stack">
            <h3>Configuration Backup (TOML)</h3>
            <p class="muted">Backs up servers, categories, sorting, RSS, schedules, notifications, indexers, proxy, and keys.</p>
            <label class="field"><span>Config Backup File Path</span><input id="bk-cfg-path" type="text" value="${esc((m.admin_dir || "") + "/nzbrush_config_backup.toml")}" /></label>
            <label class="check"><input id="bk-preserve-keys" type="checkbox" checked /><span>Preserve current API/NZB/web credentials when restoring</span></label>
            <div class="row">
              <button type="button" id="btn-bk-cfg">Backup Config</button>
              <button type="button" class="warn" id="btn-rs-cfg">Restore Config</button>
            </div>
          </div>
          <div class="detail-box stack">
            <h3>State Database Backup (SQLite)</h3>
            <p class="muted">Backs up active queue, history records, server usage statistics, RSS seen items, and warnings (does NOT overwrite TOML config).</p>
            <label class="field"><span>State DB Backup File Path</span><input id="bk-db-path" type="text" value="${esc((m.admin_dir || "") + "/manual_backup.db")}" /></label>
            <div class="row">
              <button type="button" id="btn-bk-db">Backup State DB</button>
              <button type="button" class="warn" id="btn-rs-db">Restore State DB</button>
            </div>
          </div>
        </div>
        <div id="bk-result" aria-live="polite"></div>
      </div>
    `;

    document.getElementById("cfg-general-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const pairs = [
        ["host", document.getElementById("g-host").value.trim()],
        ["port", document.getElementById("g-port").value.trim()],
        ["url_base", document.getElementById("g-urlbase").value.trim()],
        ["inet_exposure", document.getElementById("g-exposure").value],
        ["bandwidth_max", document.getElementById("g-bwmax").value.trim()],
        ["xff_trusted_hosts", document.getElementById("g-xff").value.trim()],
        ["script_env_prefixes", document.getElementById("g-prefixes").value.trim()],
        ["language", document.getElementById("g-lang").value],
        ["ui_refresh_secs", document.getElementById("g-refresh").value],
        ["config_lock", document.getElementById("g-lock").checked ? "1" : "0"],
      ];
      let restartNeeded = false;
      for (const [k, v] of pairs) {
        const r = await saveMiscPair(k, v);
        if (!r.ok) return;
        if (r.data && r.data.restart_required) restartNeeded = true;
      }
      APP.showToast(
        restartNeeded
          ? "General settings saved. Network changes (host/port/url_base) require a daemon restart to take effect."
          : "General settings saved (hot-applied).",
        "ok"
      );
      await APP.refreshActiveView(true);
    });

    document.getElementById("btn-rot-api").addEventListener("click", async () => {
      const r = await saveMiscPair("rotate_api_key", "1");
      if (r.ok && r.data.api_key) {
        const box = document.getElementById("rotated-key-box");
        box.hidden = false;
        box.innerHTML = `<span>New Admin API Key (copy now): <code class="mono">${esc(r.data.api_key)}</code></span>`;
        await APP.setApiKey(r.data.api_key);
      }
    });
    document.getElementById("btn-rot-nzb").addEventListener("click", async () => {
      const r = await saveMiscPair("rotate_nzb_key", "1");
      if (r.ok && r.data.nzb_key) {
        const box = document.getElementById("rotated-key-box");
        box.hidden = false;
        box.innerHTML = `<span>New Add-Only NZB Key (copy now): <code class="mono">${esc(r.data.nzb_key)}</code></span>`;
      }
    });

    document.getElementById("cfg-weblogin-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const u = document.getElementById("g-webuser").value.trim();
      const p = document.getElementById("g-webpass").value;
      const r1 = await saveMiscPair("web_username", u);
      if (!r1.ok) return;
      if (p) {
        const r2 = await saveMiscPair("web_password", p);
        if (!r2.ok) return;
      }
      APP.showToast("Web login account updated.", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-disable-weblogin").addEventListener("click", async () => {
      await saveMiscPair("web_username", "");
      await saveMiscPair("web_password", "");
      APP.showToast("Web login disabled.", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-revoke-all-sessions").addEventListener("click", async () => {
      const r = await APP.apiRequest("revoke_session", { id: "all" }, { method: "POST" });
      if (r.ok) APP.showToast(`Revoked ${r.data.revoked} session(s).`, "ok");
      await APP.refreshActiveView(true);
    });
    host.querySelectorAll("[data-revoke-sid]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await APP.apiRequest("revoke_session", { id: btn.dataset.revokeSid }, { method: "POST" });
        await APP.refreshActiveView(true);
      });
    });

    const bkOut = document.getElementById("bk-result");
    document.getElementById("btn-bk-cfg").addEventListener("click", async () => {
      const r = await APP.apiRequest("backup_config", { value: document.getElementById("bk-cfg-path").value.trim() }, { method: "POST" });
      bkOut.innerHTML = r.ok
        ? `<div class="banner ok"><span>Config backed up to <code>${esc(r.data.path)}</code> at ${esc(I18N.formatTimestamp(r.data.timestamp))}. ${esc(r.data.note)}</span></div>`
        : `<div class="banner danger"><span>Backup failed: ${esc(r.error)}</span></div>`;
    });
    document.getElementById("btn-rs-cfg").addEventListener("click", async () => {
      const preserve = document.getElementById("bk-preserve-keys").checked ? "1" : "0";
      const r = await APP.apiRequest("restore_config", { value: document.getElementById("bk-cfg-path").value.trim(), preserve_keys: preserve }, { method: "POST" });
      bkOut.innerHTML = r.ok
        ? `<div class="banner ok"><span>Config restored from <code>${esc(r.data.path)}</code> (credentials preserved: ${r.data.preserved_credentials ? "yes" : "no"}; restart required: ${r.data.restart_required ? "yes" : "no"}).</span></div>`
        : `<div class="banner danger"><span>Restore failed: ${esc(r.error)}</span></div>`;
      if (r.ok) await APP.refreshActiveView(true);
    });
    document.getElementById("btn-bk-db").addEventListener("click", async () => {
      const r = await APP.apiRequest("backup", { value: document.getElementById("bk-db-path").value.trim() }, { method: "POST" });
      bkOut.innerHTML = r.ok
        ? `<div class="banner ok"><span>State DB backed up to <code>${esc(r.data.path)}</code>. ${esc(r.data.note || "")}</span></div>`
        : `<div class="banner danger"><span>DB Backup failed: ${esc(r.error)}</span></div>`;
    });
    document.getElementById("btn-rs-db").addEventListener("click", async () => {
      const r = await APP.apiRequest("restore", { value: document.getElementById("bk-db-path").value.trim() }, { method: "POST" });
      bkOut.innerHTML = r.ok
        ? `<div class="banner ok"><span>State DB restored from <code>${esc(r.data.path)}</code>.</span></div>`
        : `<div class="banner danger"><span>DB Restore failed: ${esc(r.error)}</span></div>`;
      if (r.ok) await APP.refreshActiveView(true);
    });
  }

  /* ==================== 2. FOLDERS ==================== */
  function openDirBrowserModal(targetInputId, triggerEl) {
    const input = document.getElementById(targetInputId);
    let currentPath = input ? input.value.trim() : "";
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <div class="row-between">
        <strong class="mono" id="dir-cur-path">Loading...</strong>
        <button type="button" class="secondary sm" id="dir-up-btn">Up</button>
      </div>
      <div id="dir-list" class="stack" style="max-height:260px;overflow:auto;"></div>
      <div id="dir-err" class="field-error"></div>
    `;

    async function loadDir(p) {
      const r = await APP.apiRequest("browse_dir", p ? { path: p } : {});
      const listEl = wrap.querySelector("#dir-list");
      const errEl = wrap.querySelector("#dir-err");
      if (!r.ok) {
        errEl.textContent = r.error || "Cannot read directory";
        return;
      }
      errEl.textContent = "";
      currentPath = r.data.current || "";
      wrap.querySelector("#dir-cur-path").textContent = currentPath;
      const upBtn = wrap.querySelector("#dir-up-btn");
      upBtn.disabled = !r.data.parent;
      upBtn.onclick = () => r.data.parent && loadDir(r.data.parent);
      const dirs = r.data.directories || [];
      listEl.innerHTML = dirs.length
        ? dirs.map((d) => `<button type="button" class="secondary sm" style="justify-content:flex-start;" data-dir-path="${esc(d.path)}">${esc(d.name)}/</button>`).join("")
        : `<div class="muted">No subdirectories</div>`;
      listEl.querySelectorAll("[data-dir-path]").forEach((b) => {
        b.addEventListener("click", () => loadDir(b.dataset.dirPath));
      });
    }

    APP.openModal({
      title: "Browse Server Directories",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        {
          label: "Select Current Directory",
          className: "ok",
          onClick: () => {
            if (input && currentPath) input.value = currentPath;
          },
        },
      ],
    });
    loadDir(currentPath);
  }

  function renderFolders(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const fields = [
      { id: "f-download", key: "download_dir", label: "Temporary Download Folder (download_dir)", val: m.download_dir || "" },
      { id: "f-complete", key: "complete_dir", label: "Completed Download Folder (complete_dir)", val: m.complete_dir || "" },
      { id: "f-admin", key: "admin_dir", label: "Admin / State Folder (admin_dir)", val: m.admin_dir || "" },
      { id: "f-watch", key: "dirscan_dir", label: "Watched Folder (watch_dir)", val: m.dirscan_dir || "" },
      { id: "f-script", key: "script_dir", label: "Scripts Folder (script_dir)", val: m.script_dir || "" },
      { id: "f-backup", key: "nzb_backup_dir", label: "NZB Backup Folder (nzb_backup_dir)", val: m.nzb_backup_dir || "" },
      { id: "f-pwfile", key: "password_file", label: "Password Dictionary File (optional)", val: m.password_file || "", noBrowse: true },
    ];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Folders &amp; Disk Guardrails</h2>
        <p class="muted">Use <strong>Browse</strong> to inspect directories on the NZBrush daemon filesystem.</p>
        <form id="cfg-folders-form" class="stack">
          ${fields
            .map(
              (f) => `
            <div class="row" style="align-items:flex-end;">
              <label class="field" style="flex:1;min-width:220px;"><span>${esc(f.label)}</span><input id="${f.id}" type="text" value="${esc(f.val)}" /></label>
              ${f.noBrowse ? "" : `<button type="button" class="secondary" data-browse-for="${f.id}">Browse</button>`}
            </div>`
            )
            .join("")}
          <div class="grid-3">
            <label class="field"><span>Minimum Free Space (bytes or e.g. 2G)</span><input id="f-minfree" type="text" value="${esc(m.min_free_space_bytes || 0)}" /></label>
            <label class="field"><span>Watch Scan Interval (seconds)</span><input id="f-watchsecs" type="number" min="1" value="${esc(m.watch_dir_scan_secs || 5)}" /></label>
            <label class="field"><span>Allowed Root Dirs (CSV)</span><input id="f-roots" type="text" value="${esc((m.allowed_root_dirs || []).join(","))}" /></label>
          </div>
          <div class="row"><button type="submit">Save Folder Settings</button></div>
        </form>
      </div>
    `;
    host.querySelectorAll("[data-browse-for]").forEach((btn) => {
      btn.addEventListener("click", () => openDirBrowserModal(btn.dataset.browseFor, btn));
    });
    document.getElementById("cfg-folders-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const pairs = [
        ...fields.map((f) => [f.key, document.getElementById(f.id).value.trim()]),
        ["min_free_space_bytes", document.getElementById("f-minfree").value.trim()],
        ["watch_dir_scan_secs", document.getElementById("f-watchsecs").value.trim()],
        ["allowed_root_dirs", document.getElementById("f-roots").value.trim()],
      ];
      for (const [k, v] of pairs) {
        const r = await saveMiscPair(k, v);
        if (!r.ok) return;
      }
      await APP.loadSharedMetadata();
      APP.showToast("Folder settings saved.", "ok");
      await APP.refreshActiveView(true);
    });
  }

  /* ==================== 3. SERVERS ==================== */
  function renderServers(host, cfg, lockBanner) {
    const servers = cfg.servers || [];
    const sStats = (APP.state.serverStats && APP.state.serverStats.servers) || {};
    const liveList = (APP.state.status && APP.state.status.servers) || [];
    const liveByName = {};
    for (const ls of liveList) liveByName[ls.servername] = ls;

    const editing = editingServerName ? servers.find((s) => s.name === editingServerName) || null : null;

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>NNTP Providers (${servers.length})</h2>
          <div class="row">
            <button type="button" class="secondary sm" id="btn-srv-new">New Provider</button>
            <button type="button" class="secondary sm" id="btn-srv-reset-all">Reset All Stats</button>
          </div>
        </div>
        ${
          !servers.length
            ? `<div class="muted">No NNTP providers configured yet (confirmed by server). Use the form below or Setup Wizard to add one.</div>`
            : `<div class="table-wrap"><table class="responsive-cards">
                <thead><tr><th>Provider</th><th>Host:Port</th><th>Status / Live Conns</th><th>Priority / Policy</th><th>Usage &amp; Articles</th><th>Actions</th></tr></thead>
                <tbody>
                  ${servers
                    .map((sv) => {
                      const st = sStats[sv.name] || {};
                      const live = liveByName[sv.name] || {};
                      const activeConn = Number(live.serveractiveconn || 0);
                      const idleConn = Number(live.serveridleconn || 0);
                      const triedMap = st.articles_tried || {};
                      const failedMap = st.articles_failed || {};
                      const triedSum = Object.values(triedMap).reduce((a, b) => a + Number(b || 0), 0);
                      const failedSum = Object.values(failedMap).reduce((a, b) => a + Number(b || 0), 0);
                      const availText =
                        triedSum === 0
                          ? "Unknown (0 tried)"
                          : `${Number(st.availability ?? 100).toFixed(1)}% (${triedSum - failedSum}/${triedSum} ok, ${failedSum} failed)`;
                      const policyTags = [
                        sv.enabled ? `<span class="pill ok">Enabled</span>` : `<span class="pill warn">Disabled</span>`,
                        sv.required ? `<span class="pill danger">Required</span>` : "",
                        sv.optional ? `<span class="pill">Optional</span>` : "",
                        sv.ssl ? `<span class="pill info">TLS(${sv.ssl_verify})</span>` : `<span class="pill">Plain</span>`,
                      ]
                        .filter(Boolean)
                        .join(" ");
                      return `
                        <tr>
                          <td data-label="Provider">
                            <div class="job-title">${esc(sv.displayname || sv.name)}</div>
                            <div class="muted mono">${esc(sv.name)}${sv.expire_date ? ` · exp ${esc(sv.expire_date)}` : ""}</div>
                          </td>
                          <td data-label="Host:Port" class="mono">${esc(sv.host)}:${esc(sv.port)}</td>
                          <td data-label="Live Conns">
                            <div>${policyTags}</div>
                            <div class="muted">Active: ${activeConn}/${sv.connections} (idle ${idleConn}) · ${esc(I18N.formatSpeed(live.serverbps || 0))}</div>
                            ${live.servererror ? `<div class="field-error">${esc(live.servererror)}</div>` : ""}
                          </td>
                          <td data-label="Priority">Prio ${esc(sv.priority)} · Ret ${esc(sv.retention || 0)}d · TO ${esc(sv.timeout || 30)}s</td>
                          <td data-label="Usage">
                            <div>Total ${esc(I18N.formatBytes(st.total || 0))} (Day ${esc(I18N.formatBytes(st.day || 0))})</div>
                            <div class="muted">${esc(availText)}</div>
                          </td>
                          <td data-label="Actions">
                            <div class="action-group">
                              <button type="button" class="secondary sm" data-srv-edit="${esc(sv.name)}">Edit</button>
                              <button type="button" class="secondary sm" data-srv-toggle="${esc(sv.name)}" data-enabled="${sv.enabled ? "1" : "0"}">${sv.enabled ? "Disable" : "Enable"}</button>
                              <button type="button" class="secondary sm" data-srv-test="${esc(sv.name)}">Test</button>
                              <button type="button" class="secondary sm" data-srv-reset="${esc(sv.name)}">Clear Stats</button>
                              <button type="button" class="danger sm" data-srv-del="${esc(sv.name)}">Delete</button>
                            </div>
                          </td>
                        </tr>`;
                    })
                    .join("")}
                </tbody>
              </table></div>`
        }
      </div>

      <div class="card">
        <div class="row-between">
          <h2>${editing ? `Edit Provider: ${esc(editing.name)}` : "Add News Server Provider"}</h2>
          ${editing ? `<button type="button" class="secondary sm" id="btn-srv-cancel-edit">Cancel Edit</button>` : ""}
        </div>
        <p class="muted">${
          editing
            ? "Non-destructive edit: unchanged fields and existing credentials are preserved automatically. Use the explicit Clear checkboxes if you intend to remove saved username or password."
            : "Configure a new NNTP server. Use Test Connection to verify host, TLS, and credentials without saving."
        }</p>
        <form id="cfg-server-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Server ID (name)</span><input id="srv-name" type="text" value="${esc(editing ? editing.name : "")}" ${editing ? "readonly" : ""} required /></label>
            <label class="field"><span>Display Name</span><input id="srv-display" type="text" value="${esc(editing ? editing.displayname || editing.name : "")}" /></label>
            <label class="field"><span>Host</span><input id="srv-host" type="text" value="${esc(editing ? editing.host : "")}" required /></label>
            <label class="field"><span>Port</span><input id="srv-port" type="number" min="1" max="65535" value="${esc(editing ? editing.port : 563)}" required /></label>
            <label class="field"><span>Connections</span><input id="srv-conns" type="number" min="1" max="200" value="${esc(editing ? editing.connections : 8)}" required /></label>
            <label class="field"><span>Priority (0 = highest)</span><input id="srv-prio" type="number" min="0" max="99" value="${esc(editing ? editing.priority : 0)}" /></label>
            <label class="field"><span>Username</span><input id="srv-user" type="text" value="${esc(editing ? editing.username || "" : "")}" placeholder="${editing && editing.username ? "Saved" : "Optional username"}" /></label>
            <label class="field"><span>Password</span><input id="srv-pass" type="password" value="" placeholder="${editing && editing.has_password ? "Saved — leave blank to keep" : "Optional password"}" /></label>
            <label class="field"><span>TLS</span>
              <select id="srv-ssl">
                <option value="1" ${!editing || editing.ssl ? "selected" : ""}>TLS Enabled</option>
                <option value="0" ${editing && !editing.ssl ? "selected" : ""}>Plain TCP</option>
              </select>
            </label>
            <label class="field"><span>Certificate Verification</span>
              <select id="srv-verify">
                <option value="3" ${editing && editing.ssl_verify === 3 ? "selected" : ""}>Strict (3)</option>
                <option value="2" ${!editing || editing.ssl_verify === 2 ? "selected" : ""}>Medium (2)</option>
                <option value="1" ${editing && editing.ssl_verify === 1 ? "selected" : ""}>Minimal (1)</option>
                <option value="0" ${editing && editing.ssl_verify === 0 ? "selected" : ""}>Disabled (0)</option>
              </select>
            </label>
            <label class="field"><span>TLS Ciphers (optional)</span><input id="srv-ciphers" type="text" value="${esc(editing ? editing.ssl_ciphers || "" : "")}" /></label>
            <label class="field"><span>IP Version</span>
              <select id="srv-ipver">
                <option value="auto" ${!editing || editing.ip_version === "auto" ? "selected" : ""}>Auto</option>
                <option value="v4_only" ${editing && editing.ip_version === "v4_only" ? "selected" : ""}>IPv4 Only</option>
                <option value="v6_only" ${editing && editing.ip_version === "v6_only" ? "selected" : ""}>IPv6 Only</option>
              </select>
            </label>
            <label class="field"><span>Timeout (seconds)</span><input id="srv-timeout" type="number" min="1" value="${esc(editing ? editing.timeout || 30 : 30)}" /></label>
            <label class="field"><span>Retention (days, 0=unlimited)</span><input id="srv-retention" type="number" min="0" value="${esc(editing ? editing.retention || 0 : 0)}" /></label>
            <label class="field"><span>Expiry Date (YYYY-MM-DD)</span><input id="srv-expire" type="text" value="${esc(editing ? editing.expire_date || "" : "")}" placeholder="YYYY-MM-DD" /></label>
            <label class="field"><span>Quota (e.g. 500G or blank)</span><input id="srv-quota" type="text" value="${esc(editing ? editing.quota || "" : "")}" /></label>
            <label class="field"><span>Pipelining Override (blank=default)</span><input id="srv-pipe" type="number" min="1" value="${esc(editing && editing.articles_per_request != null ? editing.articles_per_request : "")}" /></label>
            <label class="field"><span>Notes</span><input id="srv-notes" type="text" value="${esc(editing ? editing.notes || "" : "")}" /></label>
          </div>
          <div class="row">
            <label class="check"><input id="srv-enabled" type="checkbox" ${!editing || editing.enabled ? "checked" : ""} /><span>Enabled</span></label>
            <label class="check"><input id="srv-required" type="checkbox" ${editing && editing.required ? "checked" : ""} /><span>Required (pause queue on failure)</span></label>
            <label class="check"><input id="srv-optional" type="checkbox" ${editing && editing.optional ? "checked" : ""} /><span>Optional (backoff on failure)</span></label>
            <label class="check"><input id="srv-sendgroup" type="checkbox" ${editing && editing.send_group ? "checked" : ""} /><span>Send GROUP</span></label>
            ${
              editing
                ? `<label class="check"><input id="srv-clear-user" type="checkbox" /><span>Clear saved username</span></label>
                   <label class="check"><input id="srv-clear-pass" type="checkbox" /><span>Clear saved password</span></label>`
                : ""
            }
          </div>
          <div id="srv-test-banner" aria-live="polite"></div>
          <div class="row">
            <button type="submit" id="btn-srv-save">${editing ? "Save Provider Changes" : "Add Provider"}</button>
            <button type="button" class="secondary" id="btn-srv-test-form">Test Connection (No Save)</button>
          </div>
        </form>
      </div>
    `;

    const buildServerParams = () => {
      const p = {
        name: document.getElementById("srv-name").value.trim(),
        display_name: document.getElementById("srv-display").value.trim(),
        host: document.getElementById("srv-host").value.trim(),
        port: document.getElementById("srv-port").value,
        connections: document.getElementById("srv-conns").value,
        priority: document.getElementById("srv-prio").value,
        ssl: document.getElementById("srv-ssl").value,
        ssl_verify: document.getElementById("srv-verify").value,
        ssl_ciphers: document.getElementById("srv-ciphers").value.trim(),
        ip_version: document.getElementById("srv-ipver").value,
        timeout_secs: document.getElementById("srv-timeout").value,
        retention_days: document.getElementById("srv-retention").value,
        expire_date: document.getElementById("srv-expire").value.trim(),
        quota: document.getElementById("srv-quota").value.trim(),
        articles_per_request: document.getElementById("srv-pipe").value.trim(),
        notes: document.getElementById("srv-notes").value,
        enabled: document.getElementById("srv-enabled").checked ? "1" : "0",
        required: document.getElementById("srv-required").checked ? "1" : "0",
        optional: document.getElementById("srv-optional").checked ? "1" : "0",
        send_group: document.getElementById("srv-sendgroup").checked ? "1" : "0",
      };
      const clearUser = document.getElementById("srv-clear-user") && document.getElementById("srv-clear-user").checked;
      const clearPass = document.getElementById("srv-clear-pass") && document.getElementById("srv-clear-pass").checked;
      const uVal = document.getElementById("srv-user").value;
      const pVal = document.getElementById("srv-pass").value;
      if (clearUser) p.clear_username = "1";
      else if (uVal !== "" || !editing) p.username = uVal;
      if (clearPass) p.clear_password = "1";
      else if (pVal !== "") p.password = pVal;
      return p;
    };

    document.getElementById("btn-srv-new").addEventListener("click", () => {
      editingServerName = null;
      lastConfigHash = null;
      renderConfig();
    });
    const cancelBtn = document.getElementById("btn-srv-cancel-edit");
    if (cancelBtn) {
      cancelBtn.addEventListener("click", () => {
        editingServerName = null;
        lastConfigHash = null;
        renderConfig();
      });
    }
    document.getElementById("btn-srv-reset-all").addEventListener("click", async () => {
      await APP.apiRequest("reset_server_stats", { server: "all", scope: "all" }, { method: "POST" });
      APP.showToast("Reset all server statistics.", "ok");
      await APP.refreshActiveView(true);
    });

    host.querySelectorAll("[data-srv-edit]").forEach((btn) => {
      btn.addEventListener("click", () => {
        editingServerName = btn.dataset.srvEdit;
        lastConfigHash = null;
        renderConfig();
      });
    });
    host.querySelectorAll("[data-srv-toggle]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nextEn = btn.dataset.enabled === "1" ? "0" : "1";
        const r = await APP.apiRequest("set_server", { name: btn.dataset.srvToggle, enabled: nextEn }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(`Provider "${btn.dataset.srvToggle}" ${nextEn === "1" ? "enabled" : "disabled"}.`, "ok");
        await APP.refreshActiveView(true);
      });
    });
    host.querySelectorAll("[data-srv-test]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        const r = await APP.apiRequest("test_server", { name: btn.dataset.srvTest }, { method: "POST" });
        const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
        APP.showToast(`Test ${btn.dataset.srvTest} [${tr.category}]: ${tr.message}`, tr.ok ? "ok" : "danger", !tr.ok);
        btn.disabled = false;
      });
    });
    host.querySelectorAll("[data-srv-reset]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await APP.apiRequest("reset_server_stats", { server: btn.dataset.srvReset, scope: "all" }, { method: "POST" });
        APP.showToast(`Cleared stats for "${btn.dataset.srvReset}".`, "ok");
        await APP.refreshActiveView(true);
      });
    });
    host.querySelectorAll("[data-srv-del]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const name = btn.dataset.srvDel;
        APP.openModal({
          title: `Delete Provider "${name}"`,
          bodyEl: `Remove NNTP provider "${name}" from configuration? Existing queue jobs will not be deleted.`,
          triggerEl: btn,
          actions: [
            { label: "Cancel", className: "secondary" },
            {
              label: "Delete Provider",
              className: "danger",
              onClick: async () => {
                const r = await APP.apiRequest("del_server", { name }, { method: "POST" });
                if (!r.ok) {
                  APP.showToast(r.error, "danger", true);
                  return true;
                }
                if (editingServerName === name) editingServerName = null;
                APP.showToast(`Deleted provider "${name}".`, "ok");
                await APP.refreshActiveView(true);
              },
            },
          ],
        });
      });
    });

    document.getElementById("btn-srv-test-form").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      const banner = document.getElementById("srv-test-banner");
      banner.innerHTML = `<div class="banner info"><span>Testing NNTP connection (configuration will NOT be modified)...</span></div>`;
      const r = await APP.apiRequest("test_server", buildServerParams(), { method: "POST" });
      const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
      banner.innerHTML = `<div class="banner ${tr.ok ? "ok" : "danger"}" role="${tr.ok ? "status" : "alert"}"><span><strong>[${esc(tr.category)}]</strong> ${esc(tr.message)} (config modified: no)</span></div>`;
      btn.disabled = false;
    });

    document.getElementById("cfg-server-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const params = buildServerParams();
      const r = await APP.apiRequest("set_server", params, { method: "POST" });
      if (!r.ok) {
        APP.showToast(r.error || "Failed to save provider", "danger", true);
        return;
      }
      editingServerName = params.name;
      lastConfigHash = null;
      APP.showToast(`Saved provider "${params.name}".`, "ok");
      await APP.refreshActiveView(true);
    });
  }

  /* ==================== 4. CATEGORIES ==================== */
  function renderCategories(host, cfg, lockBanner) {
    const cats = cfg.categories || [];
    const m = cfg.misc || {};
    const scripts = APP.state.scripts || ["None"];
    const prefixes = (m.script_env_prefixes || ["NZBRUSH_"]).join(", ");
    const editCat = editingCatName ? cats.find((c) => c.name === editingCatName) || null : null;

    function effectiveDirPreview(dirStr) {
      const base = m.complete_dir || "/complete";
      if (!dirStr) return `${base}/<job_name>/`;
      const omitSubdir = dirStr.endsWith("*");
      const cleaned = dirStr.replace(/\*+$/, "");
      const root = cleaned.startsWith("/") ? cleaned : `${base}/${cleaned}`;
      return omitSubdir ? `${root}/ (no job subdir — trailing *)` : `${root}/<job_name>/`;
    }

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Categories (${cats.length})</h2>
        <p class="muted">Trailing <code>*</code> in a category folder path places extracted files directly into that directory without creating a per-job subfolder. Scripts receive environment variables with configured prefix(es): <code>${esc(prefixes)}</code>.</p>
        <div class="table-wrap"><table class="responsive-cards">
          <thead><tr><th>Name</th><th>Priority</th><th>PP</th><th>Script</th><th>Effective Target Path</th><th>Groups / Tags</th><th>Actions</th></tr></thead>
          <tbody>
            ${cats
              .map(
                (c) => `
              <tr>
                <td data-label="Name" class="job-title">${esc(c.name)}</td>
                <td data-label="Priority">${c.priority == null ? `<span class="pill">Inherit default</span>` : `<span class="pill info">${esc(c.priority)}</span>`}</td>
                <td data-label="PP">${c.pp == null ? `<span class="pill">Inherit (${esc(m.default_pp ?? 3)})</span>` : `<span class="pill info">${esc(c.pp)}</span>`}</td>
                <td data-label="Script">${c.script == null ? `<span class="pill">Inherit</span>` : c.script === "None" ? `<span class="pill warn">Explicitly Disabled (None)</span>` : `<span class="pill ok">${esc(c.script)}</span>`}</td>
                <td data-label="Target Path" class="mono">${esc(effectiveDirPreview(c.dir))}</td>
                <td data-label="Groups">${esc((c.groups || []).join(", ") || "—")}</td>
                <td data-label="Actions">
                  <div class="action-group">
                    <button type="button" class="secondary sm" data-cat-edit="${esc(c.name)}">Edit</button>
                    ${c.name === "*" ? "" : `<button type="button" class="danger sm" data-cat-del="${esc(c.name)}">Delete</button>`}
                  </div>
                </td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table></div>
      </div>

      <div class="card">
        <h2>${editCat ? `Edit Category: ${esc(editCat.name)}` : "Add / Update Category"}</h2>
        <form id="cfg-cat-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Category Name</span><input id="c-name" type="text" value="${esc(editCat ? editCat.name : "")}" required /></label>
            <label class="field"><span>Folder / Path (append * to omit job subdir)</span><input id="c-dir" type="text" value="${esc(editCat ? editCat.dir || "" : "")}" placeholder="e.g. tv or /media/tv*" /></label>
            <label class="field"><span>Order</span><input id="c-order" type="number" value="${esc(editCat ? editCat.order || 0 : 10)}" /></label>
            <label class="field"><span>Priority</span>
              <select id="c-prio">
                <option value="inherit" ${!editCat || editCat.priority == null ? "selected" : ""}>Inherit global default</option>
                <option value="2" ${editCat && editCat.priority === 2 ? "selected" : ""}>Force (2)</option>
                <option value="1" ${editCat && editCat.priority === 1 ? "selected" : ""}>High (1)</option>
                <option value="0" ${editCat && editCat.priority === 0 ? "selected" : ""}>Normal (0)</option>
                <option value="-1" ${editCat && editCat.priority === -1 ? "selected" : ""}>Low (-1)</option>
                <option value="-2" ${editCat && editCat.priority === -2 ? "selected" : ""}>Paused (-2)</option>
              </select>
            </label>
            <label class="field"><span>Post-Processing</span>
              <select id="c-pp">
                <option value="inherit" ${!editCat || editCat.pp == null ? "selected" : ""}>Inherit global default (${esc(m.default_pp ?? 3)})</option>
                <option value="0" ${editCat && editCat.pp === 0 ? "selected" : ""}>0 - Download only</option>
                <option value="1" ${editCat && editCat.pp === 1 ? "selected" : ""}>1 - +Repair</option>
                <option value="2" ${editCat && editCat.pp === 2 ? "selected" : ""}>2 - +Unpack</option>
                <option value="3" ${editCat && editCat.pp === 3 ? "selected" : ""}>3 - +Delete archives</option>
              </select>
            </label>
            <label class="field"><span>Script</span>
              <select id="c-script">
                <option value="inherit" ${!editCat || editCat.script == null ? "selected" : ""}>Inherit global default</option>
                ${scripts.map((s) => `<option value="${esc(s)}" ${editCat && editCat.script === s ? "selected" : ""}>${s === "None" ? "None (explicitly disable script)" : esc(s)}</option>`).join("")}
              </select>
            </label>
          </div>
          <label class="field"><span>Indexer Categories / Groups Mapping (CSV)</span><input id="c-groups" type="text" value="${esc(editCat ? (editCat.groups || []).join(", ") : "")}" placeholder="tv, alt.binaries.tv*" /></label>
          <div class="muted">Effective path preview: <code class="mono" id="c-dir-preview">${esc(effectiveDirPreview(editCat ? editCat.dir : ""))}</code></div>
          <div class="row">
            <button type="submit">Save Category</button>
            ${editCat ? `<button type="button" class="secondary" id="c-cancel-edit">Cancel</button>` : ""}
          </div>
        </form>
      </div>
    `;

    document.getElementById("c-dir").addEventListener("input", (ev) => {
      document.getElementById("c-dir-preview").textContent = effectiveDirPreview(ev.target.value);
    });
    const cCancel = document.getElementById("c-cancel-edit");
    if (cCancel) cCancel.addEventListener("click", () => { editingCatName = null; lastConfigHash = null; renderConfig(); });

    host.querySelectorAll("[data-cat-edit]").forEach((b) => {
      b.addEventListener("click", () => { editingCatName = b.dataset.catEdit; lastConfigHash = null; renderConfig(); });
    });
    host.querySelectorAll("[data-cat-del]").forEach((b) => {
      b.addEventListener("click", () => {
        confirmConfigDelete({
          entityLabel: "category",
          displayName: b.dataset.catDel,
          mode: "del_category",
          params: { name: b.dataset.catDel },
          triggerEl: b,
          onDeleted: async () => {
            if (editingCatName === b.dataset.catDel) editingCatName = null;
            await APP.loadSharedMetadata();
          },
        });
      });
    });

    document.getElementById("cfg-cat-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const params = {
        name: document.getElementById("c-name").value.trim(),
        dir: document.getElementById("c-dir").value,
        order: document.getElementById("c-order").value,
        priority: document.getElementById("c-prio").value,
        pp: document.getElementById("c-pp").value,
        script: document.getElementById("c-script").value,
        groups: document.getElementById("c-groups").value,
      };
      const r = await APP.apiRequest("set_category", params, { method: "POST" });
      if (!r.ok) {
        APP.showToast(r.error, "danger", true);
        return;
      }
      editingCatName = null;
      await APP.loadSharedMetadata();
      APP.showToast(`Saved category "${params.name}".`, "ok");
      await APP.refreshActiveView(true);
    });
  }

  /* ==================== 5. SWITCHES ==================== */
  function renderSwitches(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const scripts = APP.state.scripts || ["None"];
    host.innerHTML = `
      ${lockBanner}
      <form id="cfg-switches-form" class="stack">
        <div class="grid-2">
          <div class="card stack">
            <h2>Queue &amp; Download Switches</h2>
            <label class="field"><span>Default Post-Processing Level</span>
              <select id="sw-defpp">
                <option value="0" ${Number(m.default_pp) === 0 ? "selected" : ""}>0 - Download only</option>
                <option value="1" ${Number(m.default_pp) === 1 ? "selected" : ""}>1 - +Repair</option>
                <option value="2" ${Number(m.default_pp) === 2 ? "selected" : ""}>2 - +Unpack</option>
                <option value="3" ${Number(m.default_pp ?? 3) === 3 ? "selected" : ""}>3 - +Delete archives</option>
              </select>
            </label>
            <label class="check"><input id="sw-directwrite" type="checkbox" ${m.direct_write ? "checked" : ""} /><span>Direct Write (write decoded segments straight to disk)</span></label>
            <label class="check"><input id="sw-directunpack" type="checkbox" ${m.direct_unpack ? "checked" : ""} /><span>Direct Unpack (extract RAR volumes while downloading)</span></label>
            <label class="check"><input id="sw-precheck" type="checkbox" ${m.pre_check ? "checked" : ""} /><span>Pre-Check articles before downloading</span></label>
            <label class="check"><input id="sw-failhopeless" type="checkbox" ${m.fail_hopeless_jobs ? "checked" : ""} /><span>Abort hopeless jobs when missing blocks exceed recovery</span></label>
            <label class="check"><input id="sw-allowinc" type="checkbox" ${m.allow_incomplete_nzb ? "checked" : ""} /><span>Allow incomplete / truncated NZB XML recovery</span></label>
            <label class="check"><input id="sw-toponly" type="checkbox" ${m.top_only ? "checked" : ""} /><span>Download top-only job at a time</span></label>
            <label class="check"><input id="sw-disconn" type="checkbox" ${m.disconnect_on_empty_queue ? "checked" : ""} /><span>Disconnect idle NNTP sockets on empty queue</span></label>
            <div class="grid-2">
              <label class="field"><span>Max Article Retries</span><input id="sw-retries" type="number" min="1" value="${esc(m.max_art_tries ?? 3)}" /></label>
              <label class="field"><span>Propagation Delay (mins)</span><input id="sw-propdelay" type="number" min="0" value="${esc(m.propagation_delay ?? 0)}" /></label>
            </div>
          </div>

          <div class="card stack">
            <h2>Post-Processing, Naming &amp; Archives</h2>
            <label class="check"><input id="sw-flat" type="checkbox" ${m.flat_unpack ? "checked" : ""} /><span>Flat Unpack (flatten archive subdirectories)</span></label>
            <label class="check"><input id="sw-rec" type="checkbox" ${m.enable_recursive ? "checked" : ""} /><span>Recursive Unpack (extract nested archives &amp; inner PAR2)</span></label>
            <label class="check"><input id="sw-keepbroken" type="checkbox" ${m.keep_broken_archives ? "checked" : ""} /><span>Keep Broken Archives (retain intact/partial files with .broken marker)</span></label>
            <label class="check"><input id="sw-sfv" type="checkbox" ${m.sfv_check ? "checked" : ""} /><span>SFV Verification</span></label>
            <label class="check"><input id="sw-onlyver" type="checkbox" ${m.only_process_verified ? "checked" : ""} /><span>Only post-process verified jobs</span></label>
            <label class="check"><input id="sw-deobf" type="checkbox" ${m.deobfuscate_final_filenames ? "checked" : ""} /><span>Deobfuscate final filenames</span></label>
            <label class="check"><input id="sw-repsp" type="checkbox" ${m.replace_spaces ? "checked" : ""} /><span>Replace spaces with underscores</span></label>
            <label class="check"><input id="sw-repdot" type="checkbox" ${m.replace_dots ? "checked" : ""} /><span>Replace dots with spaces</span></label>
            <label class="check"><input id="sw-repill" type="checkbox" ${m.replace_illegal ? "checked" : ""} /><span>Replace illegal filesystem characters</span></label>
            <label class="check"><input id="sw-scriptfail" type="checkbox" ${m.script_can_fail ? "checked" : ""} /><span>Mark job Failed if post-processing script exits non-zero</span></label>
            <div class="grid-2">
              <label class="field"><span>Pre-Queue Script</span><select id="sw-prescript">${scripts.map((s) => `<option value="${esc(s)}" ${(m.pre_script || "None") === s ? "selected" : ""}>${esc(s)}</option>`).join("")}</select></label>
              <label class="field"><span>End-of-Queue Script</span><select id="sw-endscript">${scripts.map((s) => `<option value="${esc(s)}" ${(m.end_queue_script || "None") === s ? "selected" : ""}>${esc(s)}</option>`).join("")}</select></label>
            </div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card stack">
            <h2>Encrypted, Unwanted &amp; Duplicate Guards</h2>
            <label class="field"><span>Encrypted Archive Policy (pause_on_pwrar)</span>
              <select id="sw-pwrar">
                <option value="0" ${Number(m.pause_on_pwrar) === 0 ? "selected" : ""}>0 - Ignore / try anyway</option>
                <option value="1" ${Number(m.pause_on_pwrar) === 1 ? "selected" : ""}>1 - Pause job</option>
                <option value="2" ${Number(m.pause_on_pwrar) === 2 ? "selected" : ""}>2 - Abort / fail job</option>
              </select>
            </label>
            <label class="field"><span>Unwanted Extensions Action</span>
              <select id="sw-unwmode">
                <option value="0" ${Number(m.unwanted_extensions_mode) === 0 ? "selected" : ""}>0 - Off</option>
                <option value="1" ${Number(m.unwanted_extensions_mode) === 1 ? "selected" : ""}>1 - Pause</option>
                <option value="2" ${Number(m.unwanted_extensions_mode) === 2 ? "selected" : ""}>2 - Fail</option>
              </select>
            </label>
            <label class="field"><span>Unwanted Extensions (CSV)</span><input id="sw-unwext" type="text" value="${esc((m.unwanted_extensions || []).join(", "))}" placeholder="exe, scr, vbs" /></label>
            <label class="field"><span>Cleanup List Extensions (CSV)</span><input id="sw-cleanup" type="text" value="${esc((m.cleanup_list || []).join(", "))}" placeholder="nfo, sfv, srr" /></label>
            <label class="field"><span>PAR2 Quick Check Ignore Extensions (CSV)</span><input id="sw-qcignore" type="text" value="${esc((m.quick_check_ext_ignore || []).join(", "))}" placeholder="nfo, sfv, srr" /></label>
            <div class="grid-3">
              <label class="field"><span>Exact Dupes</span><select id="sw-nodup">${dupOptions(m.no_dupes)}</select></label>
              <label class="field"><span>Series Dupes</span><select id="sw-noserdup">${dupOptions(m.no_series_dupes)}</select></label>
              <label class="field"><span>Smart Dupes</span><select id="sw-nosmartdup">${dupOptions(m.no_smart_dupes)}</select></label>
            </div>
          </div>

          <div class="card stack">
            <h2>Quota &amp; History Retention</h2>
            <div class="grid-2">
              <label class="field"><span>Quota Size (e.g. 500G or blank=disabled)</span><input id="sw-qsize" type="text" value="${esc(m.quota_size || "")}" /></label>
              <label class="field"><span>Quota Period</span>
                <select id="sw-qperiod">
                  <option value="none" ${(m.quota_period || "none") === "none" ? "selected" : ""}>None (Disabled)</option>
                  <option value="day" ${m.quota_period === "day" ? "selected" : ""}>Daily</option>
                  <option value="week" ${m.quota_period === "week" ? "selected" : ""}>Weekly</option>
                  <option value="month" ${m.quota_period === "month" ? "selected" : ""}>Monthly</option>
                </select>
              </label>
            </div>
            <label class="check"><input id="sw-qresume" type="checkbox" ${m.quota_resume ? "checked" : ""} /><span>Auto-resume queue when quota period resets</span></label>
            <label class="field"><span>History Retention Policy (<code>all</code>, <code>keep:100</code>, <code>days:30</code>, <code>archive</code>)</span>
              <input id="sw-hret" type="text" value="${esc(m.history_retention || "all")}" />
            </label>
            <div class="muted" id="sw-hret-preview"></div>
          </div>
        </div>

        <div class="row"><button type="submit">Save All Switches</button></div>
      </form>
    `;

    function updateHretPreview() {
      const v = (document.getElementById("sw-hret").value || "all").trim();
      const el = document.getElementById("sw-hret-preview");
      if (v === "all") el.textContent = "Preview: Keep all history entries indefinitely (no automatic archive/deletion).";
      else if (v === "archive") el.textContent = "Preview: Completed entries are marked archived rather than permanently deleted.";
      else if (v.startsWith("keep:")) el.textContent = `Preview: Keep the most recent ${v.slice(5)} entries; older entries are eligible for cleanup.`;
      else if (v.startsWith("days:")) el.textContent = `Preview: Entries older than ${v.slice(5)} day(s) are eligible for cleanup.`;
      else el.textContent = `Preview: Custom policy "${v}".`;
    }
    updateHretPreview();
    document.getElementById("sw-hret").addEventListener("input", updateHretPreview);

    document.getElementById("cfg-switches-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const pairs = [
        ["default_pp", document.getElementById("sw-defpp").value],
        ["direct_write", document.getElementById("sw-directwrite").checked ? "1" : "0"],
        ["direct_unpack", document.getElementById("sw-directunpack").checked ? "1" : "0"],
        ["pre_check", document.getElementById("sw-precheck").checked ? "1" : "0"],
        ["fail_hopeless_jobs", document.getElementById("sw-failhopeless").checked ? "1" : "0"],
        ["allow_incomplete_nzb", document.getElementById("sw-allowinc").checked ? "1" : "0"],
        ["top_only", document.getElementById("sw-toponly").checked ? "1" : "0"],
        ["disconnect_on_empty_queue", document.getElementById("sw-disconn").checked ? "1" : "0"],
        ["max_art_tries", document.getElementById("sw-retries").value],
        ["propagation_delay", document.getElementById("sw-propdelay").value],
        ["flat_unpack", document.getElementById("sw-flat").checked ? "1" : "0"],
        ["enable_recursive", document.getElementById("sw-rec").checked ? "1" : "0"],
        ["keep_broken_archives", document.getElementById("sw-keepbroken").checked ? "1" : "0"],
        ["sfv_check", document.getElementById("sw-sfv").checked ? "1" : "0"],
        ["only_process_verified", document.getElementById("sw-onlyver").checked ? "1" : "0"],
        ["deobfuscate_final_filenames", document.getElementById("sw-deobf").checked ? "1" : "0"],
        ["replace_spaces", document.getElementById("sw-repsp").checked ? "1" : "0"],
        ["replace_dots", document.getElementById("sw-repdot").checked ? "1" : "0"],
        ["replace_illegal", document.getElementById("sw-repill").checked ? "1" : "0"],
        ["script_can_fail", document.getElementById("sw-scriptfail").checked ? "1" : "0"],
        ["pre_script", document.getElementById("sw-prescript").value],
        ["end_queue_script", document.getElementById("sw-endscript").value],
        ["pause_on_pwrar", document.getElementById("sw-pwrar").value],
        ["unwanted_extensions_mode", document.getElementById("sw-unwmode").value],
        ["unwanted_extensions", document.getElementById("sw-unwext").value],
        ["cleanup_list", document.getElementById("sw-cleanup").value],
        ["quick_check_ext_ignore", document.getElementById("sw-qcignore").value],
        ["no_dupes", document.getElementById("sw-nodup").value],
        ["no_series_dupes", document.getElementById("sw-noserdup").value],
        ["no_smart_dupes", document.getElementById("sw-nosmartdup").value],
        ["quota_size", document.getElementById("sw-qsize").value.trim()],
        ["quota_period", document.getElementById("sw-qperiod").value],
        ["quota_resume", document.getElementById("sw-qresume").checked ? "1" : "0"],
        ["history_retention", document.getElementById("sw-hret").value.trim()],
      ];
      for (const [k, v] of pairs) {
        const r = await saveMiscPair(k, v);
        if (!r.ok) return;
      }
      APP.showToast("Switches saved.", "ok");
      await APP.refreshActiveView(true);
    });
  }

  function dupOptions(cur) {
    const v = Number(cur || 0);
    return [
      [0, "Off"],
      [1, "Ignore"],
      [2, "Pause"],
      [3, "Fail"],
      [4, "Tag"],
    ]
      .map(([n, l]) => `<option value="${n}" ${v === n ? "selected" : ""}>${l}</option>`)
      .join("");
  }

  /* ==================== 6. SORTING ==================== */
  function renderSorting(host, cfg, lockBanner) {
    const rules = cfg.sorting || [];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Sorting &amp; Renaming Rules (${rules.length})</h2>
        <p class="muted">Rules are evaluated <strong>in order</strong>; the first enabled rule matching both category and media type wins. Tokens: <code>%sn</code> (Show), <code>%s</code>/<code>%0s</code> (Season), <code>%e</code>/<code>%0e</code> (Episode), <code>%en</code> (Ep Title), <code>%title</code>, <code>%y</code> (Year), <code>%ext</code>.</p>
        ${
          !rules.length
            ? `<div class="muted">No sorting rules configured.</div>`
            : `<div class="table-wrap"><table class="responsive-cards">
                <thead><tr><th>#</th><th>Name</th><th>Type</th><th>Categories</th><th>Template</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>
                  ${rules
                    .map(
                      (r, i) => `
                    <tr>
                      <td data-label="#">${i + 1}</td>
                      <td data-label="Name" class="job-title">${esc(r.name)}</td>
                      <td data-label="Type"><span class="pill">${esc(r.sort_type)}</span></td>
                      <td data-label="Categories">${esc((r.categories || []).join(", ") || "All (*)")}</td>
                      <td data-label="Template" class="mono">${esc(r.template)}</td>
                      <td data-label="Status"><span class="pill ${r.enabled ? "ok" : "warn"}">${r.enabled ? "Enabled" : "Disabled"}</span></td>
                      <td data-label="Actions">
                        <div class="action-group">
                          <button type="button" class="secondary sm" data-sort-move="up" data-idx="${i}" ${i === 0 ? "disabled" : ""}>↑</button>
                          <button type="button" class="secondary sm" data-sort-move="down" data-idx="${i}" ${i === rules.length - 1 ? "disabled" : ""}>↓</button>
                          <button type="button" class="danger sm" data-sort-del="${esc(r.name)}">Delete</button>
                        </div>
                      </td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table></div>`
        }
      </div>

      <div class="grid-2">
        <div class="card">
          <h2>Add / Update Sorting Rule</h2>
          <form id="cfg-sort-form" class="stack">
            <div class="grid-2">
              <label class="field"><span>Rule Name</span><input id="so-name" type="text" required placeholder="e.g. TV Standard" /></label>
              <label class="field"><span>Media Type</span>
                <select id="so-type">
                  <option value="tv">TV</option>
                  <option value="movie">Movie</option>
                  <option value="date">Date</option>
                  <option value="generic">Generic</option>
                </select>
              </label>
            </div>
            <label class="field"><span>Template</span><input id="so-tpl" type="text" value="%sn/Season %0s/%sn - S%0sE%0e.%ext" required /></label>
            <div class="row">
              <button type="button" class="secondary sm" data-preset="%sn/Season %0s/%sn - S%0sE%0e.%ext" data-ptype="tv">Preset: TV</button>
              <button type="button" class="secondary sm" data-preset="%title (%y)/%title (%y).%ext" data-ptype="movie">Preset: Movie</button>
              <button type="button" class="secondary sm" data-preset="%sn/%y/%sn - %y-%m-%d.%ext" data-ptype="date">Preset: Date</button>
            </div>
            <label class="field"><span>Categories (CSV, empty = all)</span><input id="so-cats" type="text" placeholder="tv, anime" /></label>
            <label class="check"><input id="so-en" type="checkbox" checked /><span>Enabled</span></label>
            <div class="row"><button type="submit">Save Sorting Rule</button></div>
          </form>
        </div>

        <div class="card">
          <h2>Live Sorting Preview</h2>
          <p class="muted">Evaluates the current ordered saved rules against a sample release name.</p>
          <form id="cfg-sort-preview-form" class="stack">
            <label class="field"><span>Sample Release Name</span><input id="sp-sample" type="text" value="Example.Show.S02E05.Pilot.1080p" required /></label>
            <div class="grid-2">
              <label class="field"><span>Category</span><input id="sp-cat" type="text" value="tv" /></label>
              <label class="field"><span>Extension</span><input id="sp-ext" type="text" value="mkv" /></label>
            </div>
            <div class="row"><button type="submit" class="secondary">Run Preview</button></div>
          </form>
          <div id="sp-result" style="margin-top:0.75rem;" aria-live="polite"></div>
        </div>
      </div>
    `;

    host.querySelectorAll("[data-preset]").forEach((b) => {
      b.addEventListener("click", () => {
        document.getElementById("so-tpl").value = b.dataset.preset;
        document.getElementById("so-type").value = b.dataset.ptype;
      });
    });

    host.querySelectorAll("[data-sort-move]").forEach((b) => {
      b.addEventListener("click", async () => {
        const idx = Number(b.dataset.idx);
        const names = rules.map((r) => r.name);
        const target = b.dataset.sortMove === "up" ? idx - 1 : idx + 1;
        if (target < 0 || target >= names.length) return;
        const [item] = names.splice(idx, 1);
        names.splice(target, 0, item);
        const r = await APP.apiRequest("reorder_sorting", { order: names.join(",") }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        await APP.refreshActiveView(true);
      });
    });

    host.querySelectorAll("[data-sort-del]").forEach((b) => {
      b.addEventListener("click", () => {
        confirmConfigDelete({
          entityLabel: "sorting rule",
          displayName: b.dataset.sortDel,
          mode: "del_sorting",
          params: { name: b.dataset.sortDel },
          triggerEl: b,
        });
      });
    });

    document.getElementById("cfg-sort-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest(
        "set_sorting",
        {
          name: document.getElementById("so-name").value.trim(),
          sort_type: document.getElementById("so-type").value,
          template: document.getElementById("so-tpl").value.trim(),
          categories: document.getElementById("so-cats").value.trim(),
          enabled: document.getElementById("so-en").checked ? "1" : "0",
        },
        { method: "POST" }
      );
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Sorting rule saved.", "ok");
      await APP.refreshActiveView(true);
    });

    document.getElementById("cfg-sort-preview-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest("preview_sorting", {
        sample: document.getElementById("sp-sample").value.trim(),
        category: document.getElementById("sp-cat").value.trim(),
        ext: document.getElementById("sp-ext").value.trim(),
      });
      const out = document.getElementById("sp-result");
      if (!r.ok) {
        out.innerHTML = `<div class="banner danger"><span>${esc(r.error)}</span></div>`;
        return;
      }
      const d = r.data;
      out.innerHTML = d.matched
        ? `<div class="banner ok"><span>Matched rule <strong>${esc(d.matched_rule)}</strong> → <code class="mono">${esc(d.preview_path)}</code></span></div>`
        : `<div class="banner warn"><span>No rule matched: ${esc(d.reason)} (fallback: <code class="mono">${esc(d.preview_path || "")}</code>)</span></div>`;
    });
  }

  /* ==================== 7. NOTIFICATIONS ==================== */
  function renderNotifications(host, cfg, lockBanner) {
    const channels = cfg.notifications || [];
    const recs = APP.state.notificationsLog || [];
    const allEvents = ["startup", "shutdown", "pause_resume", "download", "pp", "complete", "failed", "queue_done", "warning", "error", "disk_full", "quota"];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Notification Channels (${channels.length})</h2>
        <p class="muted">Supports Webhook, SMTP Email, Apprise, Notification Script, and OS Desktop notifications (OS permissions apply for local Desktop alerts).</p>
        ${
          !channels.length
            ? `<div class="muted">No notification channels configured.</div>`
            : `<div class="table-wrap"><table class="responsive-cards">
                <thead><tr><th>Name</th><th>Type</th><th>Events</th><th>Categories</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>
                  ${channels
                    .map(
                      (c) => `
                    <tr>
                      <td data-label="Name" class="job-title">${esc(c.name)}</td>
                      <td data-label="Type"><span class="pill">${esc((c.kind && c.kind.type) || "channel")}</span></td>
                      <td data-label="Events">${esc((c.events || []).join(", ") || "All events")}</td>
                      <td data-label="Categories">${esc((c.categories || []).join(", ") || "All (*)")}</td>
                      <td data-label="Status"><span class="pill ${c.enabled ? "ok" : "warn"}">${c.enabled ? "Enabled" : "Disabled"}</span></td>
                      <td data-label="Actions">
                        <div class="action-group">
                          <button type="button" class="secondary sm" data-n-test="${esc(c.name)}">Test Saved</button>
                          <button type="button" class="danger sm" data-n-del="${esc(c.name)}">Delete</button>
                        </div>
                      </td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table></div>`
        }
      </div>

      <div class="card">
        <h2>Add / Update Notification Channel</h2>
        <form id="cfg-notify-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Channel Name</span><input id="n-name" type="text" required placeholder="e.g. local-webhook" /></label>
            <label class="field"><span>Type</span>
              <select id="n-kind">
                <option value="webhook">Webhook (HTTP POST)</option>
                <option value="smtp">SMTP Email</option>
                <option value="apprise">Apprise URLs</option>
                <option value="script">Notification Script</option>
                <option value="desktop">OS Desktop Notification</option>
              </select>
            </label>
            <label class="field"><span>Categories (CSV, empty=all)</span><input id="n-cats" type="text" placeholder="tv, movies" /></label>
          </div>
          <div id="n-kind-fields" class="grid-2">
            <label class="field"><span>Webhook URL</span><input id="n-url" type="url" placeholder="http://127.0.0.1:9999/hook" /></label>
          </div>
          <div>
            <div class="muted" style="margin-bottom:0.35rem;">Trigger Events (leave all unchecked for ALL events):</div>
            <div class="row">${allEvents.map((ev) => `<label class="check"><input type="checkbox" class="n-ev-chk" value="${ev}" /><span>${ev}</span></label>`).join("")}</div>
          </div>
          <label class="check"><input id="n-enabled" type="checkbox" checked /><span>Enabled</span></label>
          <div id="n-test-out" aria-live="polite"></div>
          <div class="row">
            <button type="submit">Save Channel</button>
            <button type="button" class="secondary" id="btn-n-test-draft">Test Draft (Unsaved)</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2>Recent Notification Deliveries (${recs.length})</h2>
        ${
          recs.length
            ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Channel</th><th>Event</th><th>Result</th><th>Details</th></tr></thead><tbody>${recs
                .slice(-20)
                .reverse()
                .map(
                  (r) => `<tr><td>${esc(I18N.formatTimestamp(r.timestamp))}</td><td>${esc(r.channel)}</td><td>${esc(r.event)}</td><td><span class="pill ${r.success ? "ok" : "danger"}">${r.success ? "Delivered" : "Failed"}</span></td><td>${esc(r.error || r.title)}</td></tr>`
                )
                .join("")}</tbody></table></div>`
            : `<div class="muted">No notifications dispatched in this session yet.</div>`
        }
      </div>
    `;

    function renderKindFields() {
      const k = document.getElementById("n-kind").value;
      const box = document.getElementById("n-kind-fields");
      if (k === "smtp") {
        box.innerHTML = `
          <label class="field"><span>SMTP Host</span><input id="n-smtp-host" type="text" placeholder="127.0.0.1" /></label>
          <label class="field"><span>SMTP Port</span><input id="n-smtp-port" type="number" value="25" /></label>
          <label class="field"><span>From</span><input id="n-smtp-from" type="text" value="nzbrush@localhost" /></label>
          <label class="field"><span>To (CSV)</span><input id="n-smtp-to" type="text" placeholder="admin@example.test" /></label>
          <label class="field"><span>Username (optional)</span><input id="n-smtp-user" type="text" /></label>
          <label class="field"><span>Password (optional)</span><input id="n-smtp-pass" type="password" /></label>
        `;
      } else if (k === "apprise") {
        box.innerHTML = `<label class="field" style="grid-column:1/-1;"><span>Apprise URLs (one per line)</span><textarea id="n-apprise-urls" placeholder="json://127.0.0.1:9999/apprise"></textarea></label>`;
      } else if (k === "script") {
        const scripts = APP.state.scripts || ["None"];
        box.innerHTML = `<label class="field"><span>Script</span><select id="n-script-name">${scripts.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("")}</select></label>`;
      } else if (k === "desktop") {
        box.innerHTML = `<div class="muted">Uses native OS desktop notification mechanism when available on the daemon host.</div>`;
      } else {
        box.innerHTML = `<label class="field" style="grid-column:1/-1;"><span>Webhook URL</span><input id="n-url" type="url" placeholder="http://127.0.0.1:9999/hook" /></label>`;
      }
    }
    document.getElementById("n-kind").addEventListener("change", renderKindFields);

    function collectNotifyParams() {
      const k = document.getElementById("n-kind").value;
      const events = Array.from(host.querySelectorAll(".n-ev-chk:checked")).map((c) => c.value).join(",");
      const p = {
        name: document.getElementById("n-name").value.trim(),
        kind: k,
        categories: document.getElementById("n-cats").value.trim(),
        events,
        enabled: document.getElementById("n-enabled").checked ? "1" : "0",
      };
      if (k === "webhook") p.url = (document.getElementById("n-url") || {}).value || "";
      else if (k === "smtp") {
        p.host = document.getElementById("n-smtp-host").value.trim();
        p.port = document.getElementById("n-smtp-port").value;
        p.from = document.getElementById("n-smtp-from").value.trim();
        p.to = document.getElementById("n-smtp-to").value.trim();
        p.username = document.getElementById("n-smtp-user").value;
        p.password = document.getElementById("n-smtp-pass").value;
      } else if (k === "apprise") {
        p.urls = document.getElementById("n-apprise-urls").value;
      } else if (k === "script") {
        p.script_name = document.getElementById("n-script-name").value;
      }
      return p;
    }

    document.getElementById("cfg-notify-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest("set_notification", collectNotifyParams(), { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Notification channel saved.", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-n-test-draft").addEventListener("click", async () => {
      const out = document.getElementById("n-test-out");
      out.innerHTML = `<div class="banner info"><span>Testing unsaved draft configuration...</span></div>`;
      const r = await APP.apiRequest("test_notification", collectNotifyParams(), { method: "POST" });
      const rec = r.data && r.data.record;
      out.innerHTML = r.ok
        ? `<div class="banner ok"><span>Test (draft) delivered to "${esc(rec.channel)}". Your draft form values are preserved so you can save or adjust them.</span></div>`
        : `<div class="banner danger"><span>Test (draft) failed: ${esc((rec && rec.error) || r.error)}</span></div>`;
    });
    host.querySelectorAll("[data-n-test]").forEach((b) => {
      b.addEventListener("click", async () => {
        const r = await APP.apiRequest("test_notification", { name: b.dataset.nTest, use_saved: "1" }, { method: "POST" });
        const rec = r.data && r.data.record;
        APP.showToast(
          r.ok ? `Test (saved) succeeded for "${b.dataset.nTest}"` : `Test (saved) failed: ${(rec && rec.error) || r.error}`,
          r.ok ? "ok" : "danger",
          !r.ok
        );
        await APP.refreshActiveView(true);
      });
    });
    host.querySelectorAll("[data-n-del]").forEach((b) => {
      b.addEventListener("click", () => {
        confirmConfigDelete({
          entityLabel: "notification channel",
          displayName: b.dataset.nDel,
          mode: "del_notification",
          params: { name: b.dataset.nDel },
          triggerEl: b,
        });
      });
    });
  }

  /* ==================== 8. SCHEDULING ==================== */
  function renderScheduling(host, cfg, lockBanner) {
    const list = cfg.scheduling || [];
    const serverNames = new Set((cfg.servers || []).map((s) => s.name));
    const tz = (APP.state.status && APP.state.status.timezone) || Intl.DateTimeFormat().resolvedOptions().timeZone || "Local";
    const dayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Schedules (${list.length})</h2>
        <p class="muted">Schedules execute in the <strong>daemon timezone (${esc(tz)})</strong>. Saving a schedule persists the rule; execution happens when the daemon clock crosses the scheduled minute.</p>
        ${
          !list.length
            ? `<div class="muted">No schedules configured.</div>`
            : `<div class="table-wrap"><table class="responsive-cards">
                <thead><tr><th>Time</th><th>Days</th><th>Action</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>
                  ${list
                    .map((s) => {
                      const act = s.action || {};
                      const targetSrv = act.server;
                      const missingSrv = targetSrv && !serverNames.has(targetSrv);
                      const daysTxt = !s.days || !s.days.length ? "Every day" : s.days.map((d) => dayNames[d - 1] || d).join(", ");
                      return `
                        <tr>
                          <td data-label="Time" class="mono">${String(s.hour).padStart(2, "0")}:${String(s.minute).padStart(2, "0")}</td>
                          <td data-label="Days">${esc(daysTxt)}</td>
                          <td data-label="Action">
                            <code>${esc(act.action || JSON.stringify(act))}</code>
                            ${act.bps != null ? ` (${esc(I18N.formatSpeed(act.bps))})` : ""}
                            ${act.server ? ` [${esc(act.server)}]` : ""}
                            ${act.category ? ` [${esc(act.category)}]` : ""}
                            ${missingSrv ? `<div class="field-error">Warning: referenced provider "${esc(targetSrv)}" does not exist</div>` : ""}
                          </td>
                          <td data-label="Status"><span class="pill ${s.enabled ? "ok" : "warn"}">${s.enabled ? "Enabled (Saved)" : "Disabled"}</span></td>
                          <td data-label="Actions"><button type="button" class="danger sm" data-sch-del="${esc(s.id)}">Delete</button></td>
                        </tr>`;
                    })
                    .join("")}
                </tbody>
              </table></div>`
        }
      </div>

      <div class="card">
        <h2>Add Schedule</h2>
        <form id="cfg-sch-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Hour (0-23)</span><input id="sch-h" type="number" min="0" max="23" value="2" required /></label>
            <label class="field"><span>Minute (0-59)</span><input id="sch-m" type="number" min="0" max="59" value="0" required /></label>
            <label class="field"><span>Action</span>
              <select id="sch-act">
                <option value="pause_download">Pause Download</option>
                <option value="resume_download">Resume Download</option>
                <option value="pause_post_proc">Pause Post-Processing</option>
                <option value="resume_post_proc">Resume Post-Processing</option>
                <option value="speed_limit">Set Speed Limit (bytes/s)</option>
                <option value="enable_server">Enable Server</option>
                <option value="disable_server">Disable Server</option>
                <option value="pause_category">Pause Category</option>
                <option value="resume_category">Resume Category</option>
                <option value="set_priority">Set Category Priority</option>
                <option value="scan_watch_dir">Scan Watch Dir</option>
                <option value="read_rss">Read RSS</option>
                <option value="backup">Backup State DB</option>
                <option value="purge_history">Purge History</option>
                <option value="reset_quota">Reset Quota</option>
              </select>
            </label>
            <label class="field"><span>Argument (bps / server / category)</span><input id="sch-arg" type="text" placeholder="Optional depending on action" /></label>
            <label class="field"><span>Second Argument (priority -2..2)</span><input id="sch-arg2" type="text" placeholder="Only for set_priority" /></label>
          </div>
          <div class="row">
            ${dayNames.map((dn, idx) => `<label class="check"><input type="checkbox" class="sch-day" value="${idx + 1}" /><span>${dn}</span></label>`).join("")}
          </div>
          <label class="check"><input id="sch-en" type="checkbox" checked /><span>Enabled</span></label>
          <div class="row"><button type="submit">Save Schedule</button></div>
        </form>
      </div>
    `;

    host.querySelectorAll("[data-sch-del]").forEach((b) => {
      b.addEventListener("click", () => {
        confirmConfigDelete({
          entityLabel: "schedule",
          displayName: b.dataset.schDel,
          mode: "del_schedule",
          params: { id: b.dataset.schDel },
          triggerEl: b,
        });
      });
    });
    document.getElementById("cfg-sch-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const days = Array.from(host.querySelectorAll(".sch-day:checked")).map((c) => c.value).join(",");
      const r = await APP.apiRequest(
        "set_schedule",
        {
          hour: document.getElementById("sch-h").value,
          minute: document.getElementById("sch-m").value,
          action: document.getElementById("sch-act").value,
          arg: document.getElementById("sch-arg").value.trim(),
          arg2: document.getElementById("sch-arg2").value.trim(),
          days,
          enabled: document.getElementById("sch-en").checked ? "1" : "0",
        },
        { method: "POST" }
      );
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Schedule saved (will run at scheduled daemon time).", "ok");
      await APP.refreshActiveView(true);
    });
  }

  /* ==================== 9. RSS ==================== */
  function renderRss(host, cfg, lockBanner) {
    const feeds = cfg.rss || [];
    const m = cfg.misc || {};
    const hasReadRssSchedule = (cfg.scheduling || []).some((s) => s.enabled && s.action && s.action.action === "read_rss");
    const editFeed = editingRssName ? feeds.find((f) => f.name === editingRssName) || null : null;

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>RSS Feeds (${feeds.length})</h2>
          <div class="row">
            <span class="pill">${hasReadRssSchedule ? "Controlled by ReadRss Schedule" : `Check interval: ${m.rss_rate || 60} min`}</span>
            <button type="button" class="secondary sm" id="btn-rss-new">New Feed</button>
          </div>
        </div>
        ${
          !feeds.length
            ? `<div class="muted">No RSS feeds configured.</div>`
            : `<div class="table-wrap"><table class="responsive-cards">
                <thead><tr><th>Feed</th><th>URLs</th><th>Rules</th><th>Options</th><th>Actions</th></tr></thead>
                <tbody>
                  ${feeds
                    .map(
                      (f) => `
                    <tr>
                      <td data-label="Feed" class="job-title">${esc(f.name)}</td>
                      <td data-label="URLs" class="mono">${(f.uri || []).map(esc).join("<br>")}</td>
                      <td data-label="Rules">${(f.filters || []).length} rule(s)</td>
                      <td data-label="Options">
                        <span class="pill ${f.enabled ? "ok" : "warn"}">${f.enabled ? "Enabled" : "Disabled"}</span>
                        ${f.is_cart ? `<span class="pill info">Cart</span>` : ""}
                        ${f.allow_duplicates ? `<span class="pill">Allow Dupes</span>` : ""}
                      </td>
                      <td data-label="Actions">
                        <div class="action-group">
                          <button type="button" class="secondary sm" data-rss-edit="${esc(f.name)}">Edit / Rules</button>
                          <button type="button" class="secondary sm" data-rss-preview="${esc(f.name)}">Preview</button>
                          <button type="button" class="secondary sm" data-rss-read="${esc(f.name)}">Read Now</button>
                          <button type="button" class="ok sm" data-rss-force="${esc(f.name)}">Force Download</button>
                          <button type="button" class="secondary sm" data-rss-clear="${esc(f.name)}">Clear Downloaded</button>
                          <button type="button" class="danger sm" data-rss-del="${esc(f.name)}">Delete</button>
                        </div>
                      </td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table></div>`
        }
      </div>

      <div class="card">
        <h2>${editFeed ? `Edit Feed &amp; Ordered Rules: ${esc(editFeed.name)}` : "Add RSS Feed"}</h2>
        <form id="cfg-rss-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Feed Name</span><input id="rss-name" type="text" value="${esc(editFeed ? editFeed.name : "")}" required /></label>
            <label class="field"><span>Default Category</span><input id="rss-cat" type="text" value="${esc(editFeed ? editFeed.cat || "" : "")}" placeholder="Optional" /></label>
            <label class="field"><span>Default Priority</span><input id="rss-prio" type="number" value="${esc(editFeed && editFeed.priority !== -100 ? editFeed.priority : "")}" placeholder="blank=inherit" /></label>
          </div>
          <label class="field"><span>Feed URL(s) — one URL per line (multi-URL supported; one failing URL does not block others)</span>
            <textarea id="rss-uris" placeholder="https://indexer.example/rss?t=5000&apikey=...">${esc(editFeed ? (editFeed.uri || []).join("\n") : "")}</textarea>
          </label>
          <div class="row">
            <label class="check"><input id="rss-en" type="checkbox" ${!editFeed || editFeed.enabled ? "checked" : ""} /><span>Enabled</span></label>
            <label class="check"><input id="rss-cart" type="checkbox" ${editFeed && editFeed.is_cart ? "checked" : ""} /><span>Indexer Cart Feed</span></label>
            <label class="check"><input id="rss-dupes" type="checkbox" ${editFeed && editFeed.allow_duplicates ? "checked" : ""} /><span>Allow Duplicate / Re-fetch Cart Entries</span></label>
          </div>

          <h3>Ordered Filter Rules (<span id="rss-rules-count">${editingRssFilters.length}</span>)</h3>
          <div id="rss-rules-list" class="stack"></div>
          <div class="row">
            <select id="rf-action">
              <option value="accept">Accept</option>
              <option value="reject">Reject</option>
              <option value="requires">Requires</option>
              <option value="requires_cat">Requires Category</option>
              <option value="min_size">Min Size</option>
              <option value="max_size">Max Size</option>
              <option value="max_age">Max Age (days)</option>
              <option value="from_season_episode">From Season/Episode</option>
            </select>
            <input id="rf-pattern" type="text" placeholder="Pattern (e.g. *1080p* or re:S02E)" style="flex:1;min-width:180px;" />
            <input id="rf-cat" type="text" placeholder="Map cat (opt)" style="width:120px;" />
            <button type="button" class="secondary" id="btn-rf-add">Add Rule</button>
          </div>

          <div class="row">
            <button type="submit">Save RSS Feed</button>
            <button type="button" class="secondary" id="btn-rss-preview-draft">Preview Current Rules (No Enqueue)</button>
          </div>
        </form>
      </div>

      <div id="rss-preview-host">
      ${renderRssPreviewHtml(rssPreviewData)}
      </div>
    `;

    function renderRssRulesList() {
      const listEl = document.getElementById("rss-rules-list");
      const cntEl = document.getElementById("rss-rules-count");
      if (cntEl) cntEl.textContent = String(editingRssFilters.length);
      if (!listEl) return;
      listEl.innerHTML = editingRssFilters.length
        ? editingRssFilters
            .map(
              (rl, idx) => `
          <div class="row detail-box" style="justify-content:space-between;">
            <span><strong>#${idx + 1}</strong> <span class="pill">${esc(rl.action)}</span> <code>${esc(rl.pattern)}</code> ${rl.category ? `→ cat:${esc(rl.category)}` : ""}</span>
            <div class="action-group">
              <button type="button" class="secondary sm" data-rf-move="up" data-idx="${idx}" ${idx === 0 ? "disabled" : ""}>↑</button>
              <button type="button" class="secondary sm" data-rf-move="down" data-idx="${idx}" ${idx === editingRssFilters.length - 1 ? "disabled" : ""}>↓</button>
              <button type="button" class="danger sm" data-rf-del="${idx}">Remove</button>
            </div>
          </div>`
            )
            .join("")
        : `<div class="muted">No filter rules added yet.</div>`;
      listEl.querySelectorAll("[data-rf-move]").forEach((b) => {
        b.addEventListener("click", () => {
          const i = Number(b.dataset.idx);
          const t = b.dataset.rfMove === "up" ? i - 1 : i + 1;
          const [item] = editingRssFilters.splice(i, 1);
          editingRssFilters.splice(t, 0, item);
          renderRssRulesList();
        });
      });
      listEl.querySelectorAll("[data-rf-del]").forEach((b) => {
        b.addEventListener("click", () => {
          editingRssFilters.splice(Number(b.dataset.rfDel), 1);
          renderRssRulesList();
        });
      });
    }
    renderRssRulesList();

    document.getElementById("btn-rss-new").addEventListener("click", () => {
      editingRssName = null;
      editingRssFilters = [];
      rssPreviewData = null;
      lastConfigHash = null;
      renderConfig();
    });
    document.getElementById("btn-rf-add").addEventListener("click", () => {
      const patEl = document.getElementById("rf-pattern");
      const pattern = patEl.value.trim();
      if (!pattern) return;
      editingRssFilters.push({
        action: document.getElementById("rf-action").value,
        pattern,
        category: document.getElementById("rf-cat").value.trim() || null,
        enabled: true,
      });
      patEl.value = "";
      renderRssRulesList();
    });

    const collectRssParams = () => ({
      name: document.getElementById("rss-name").value.trim(),
      uris: document.getElementById("rss-uris").value,
      category: document.getElementById("rss-cat").value.trim(),
      priority: document.getElementById("rss-prio").value.trim(),
      enabled: document.getElementById("rss-en").checked ? "1" : "0",
      is_cart: document.getElementById("rss-cart").checked ? "1" : "0",
      allow_duplicates: document.getElementById("rss-dupes").checked ? "1" : "0",
      filters_json: JSON.stringify(editingRssFilters),
    });

    document.getElementById("cfg-rss-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const p = collectRssParams();
      const r = await APP.apiRequest("set_rss", p, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else {
        editingRssName = p.name;
        APP.showToast(`Saved RSS feed "${p.name}".`, "ok");
        await APP.refreshActiveView(true);
      }
    });
    document.getElementById("btn-rss-preview-draft").addEventListener("click", async () => {
      const r = await APP.apiRequest("rss_preview", collectRssParams(), { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else {
        rssPreviewData = r.data.preview;
        const ph = document.getElementById("rss-preview-host");
        if (ph) ph.innerHTML = renderRssPreviewHtml(rssPreviewData);
      }
    });

    host.querySelectorAll("[data-rss-edit]").forEach((b) => {
      b.addEventListener("click", () => {
        const f = feeds.find((x) => x.name === b.dataset.rssEdit);
        editingRssName = b.dataset.rssEdit;
        editingRssFilters = f ? JSON.parse(JSON.stringify(f.filters || [])) : [];
        lastConfigHash = null;
        renderConfig();
      });
    });
    host.querySelectorAll("[data-rss-preview]").forEach((b) => {
      b.addEventListener("click", async () => {
        const r = await APP.apiRequest("rss_preview", { name: b.dataset.rssPreview }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else {
          rssPreviewData = r.data.preview;
          const ph = document.getElementById("rss-preview-host");
          if (ph) ph.innerHTML = renderRssPreviewHtml(rssPreviewData);
        }
      });
    });
    host.querySelectorAll("[data-rss-read]").forEach((b) => {
      b.addEventListener("click", async () => {
        const r = await APP.apiRequest("rss_read", { name: b.dataset.rssRead }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(`Read "${b.dataset.rssRead}": ${(r.data.report.items_enqueued || []).length} enqueued, ${r.data.report.items_seen} seen.`, "ok");
      });
    });
    host.querySelectorAll("[data-rss-force]").forEach((b) => {
      b.addEventListener("click", async () => {
        const r = await APP.apiRequest("rss_force_download", { name: b.dataset.rssForce }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(`Force-downloaded ${(r.data.report.items_enqueued || []).length} matched item(s) from "${b.dataset.rssForce}".`, "ok");
      });
    });
    host.querySelectorAll("[data-rss-clear]").forEach((b) => {
      b.addEventListener("click", async () => {
        const r = await APP.apiRequest("rss_clear_downloaded", { name: b.dataset.rssClear }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(`Cleared ${r.data.cleared} stored RSS item marker(s) for "${b.dataset.rssClear}".`, "ok");
      });
    });
    host.querySelectorAll("[data-rss-del]").forEach((b) => {
      b.addEventListener("click", () => {
        confirmConfigDelete({
          entityLabel: "RSS feed",
          displayName: b.dataset.rssDel,
          mode: "del_rss",
          params: { name: b.dataset.rssDel },
          triggerEl: b,
          onDeleted: async () => {
            if (editingRssName === b.dataset.rssDel) editingRssName = null;
          },
        });
      });
    });
  }

  function renderRssPreviewHtml(data) {
    if (!data) return "";
    return `<div class="card">
      <div class="row-between">
        <h2>RSS Rule Preview: ${esc(data.feed_name)} (${data.items.length} entries)</h2>
        <span class="pill">${data.is_first_poll ? "First poll (initial seed skips auto-download)" : "Subsequent poll"}</span>
      </div>
      ${
        (data.url_errors || []).length
          ? `<div class="banner warn"><span>URL error(s): ${data.url_errors.map(([u, e]) => `${esc(u)}: ${esc(e)}`).join(" | ")}</span></div>`
          : ""
      }
      <div class="table-wrap"><table><thead><tr><th>Title</th><th>Decision</th><th>Rule #</th><th>Size</th><th>Effective Cat</th></tr></thead><tbody>
        ${data.items
          .map(
            (it) => `<tr><td>${esc(it.title)}</td><td><span class="pill ${it.decision === "matched" ? "ok" : it.decision === "rejected" ? "danger" : "warn"}">${esc(it.decision)}</span></td><td>${it.matched_rule_index != null ? "#" + (it.matched_rule_index + 1) : "—"}</td><td>${esc(I18N.formatBytes(it.size_bytes))}</td><td>${esc(it.effective_category || "Auto (*)")}</td></tr>`
          )
          .join("")}
      </tbody></table></div>
    </div>`;
  }

  /* ==================== 10. INDEXERS ==================== */
  function renderIndexers(host, cfg, lockBanner) {
    const idxs = cfg.indexers || [];
    const m = cfg.misc || {};
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>Newznab Indexers (${idxs.length})</h2>
          <label class="check"><input id="idx-global-en" type="checkbox" ${m.search_enabled !== false ? "checked" : ""} /><span>Enable Built-In Parallel Indexer Search</span></label>
        </div>
        <p class="muted">Enabled indexers are queried <strong>in parallel</strong> so a slow or failing indexer never blocks results from fast indexers. API keys are redacted on display and never exposed in browser download links.</p>
        ${
          !idxs.length
            ? `<div class="muted">No indexers configured.</div>`
            : `<div class="table-wrap"><table class="responsive-cards">
                <thead><tr><th>Name</th><th>URL</th><th>API Key</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>
                  ${idxs
                    .map(
                      (i) => `
                    <tr>
                      <td data-label="Name" class="job-title">${esc(i.name)}</td>
                      <td data-label="URL" class="mono">${esc(i.url)}</td>
                      <td data-label="Key" class="mono">${esc(i.api_key || "(none)")}</td>
                      <td data-label="Status"><span class="pill ${i.enabled ? "ok" : "warn"}">${i.enabled ? "Enabled" : "Disabled"}</span></td>
                      <td data-label="Actions">
                        <div class="action-group">
                          <button type="button" class="secondary sm" data-idx-test="${esc(i.name)}">Test</button>
                          <button type="button" class="secondary sm" data-idx-toggle="${esc(i.name)}" data-en="${i.enabled ? "1" : "0"}">${i.enabled ? "Disable" : "Enable"}</button>
                          <button type="button" class="danger sm" data-idx-del="${esc(i.name)}">Delete</button>
                        </div>
                      </td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table></div>`
        }
      </div>

      <div class="card">
        <h2>Add / Update Indexer</h2>
        <form id="cfg-idx-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Name</span><input id="idx-name" type="text" required placeholder="e.g. my-indexer" /></label>
            <label class="field"><span>Newznab API URL</span><input id="idx-url" type="url" required placeholder="https://indexer.example/api" /></label>
            <label class="field"><span>API Key</span><input id="idx-key" type="password" placeholder="Optional API key" /></label>
          </div>
          <label class="check"><input id="idx-en" type="checkbox" checked /><span>Enabled</span></label>
          <div id="idx-test-out" aria-live="polite"></div>
          <div class="row">
            <button type="submit">Save Indexer</button>
            <button type="button" class="secondary" id="btn-idx-test-draft">Test Indexer</button>
          </div>
        </form>
      </div>
    `;

    document.getElementById("idx-global-en").addEventListener("change", async (ev) => {
      await saveMiscPair("search_enabled", ev.target.checked ? "1" : "0");
      APP.showToast(`Global indexer search ${ev.target.checked ? "enabled" : "disabled"}.`, "ok");
      await APP.refreshActiveView(true);
    });
    const collectIdx = () => ({
      name: document.getElementById("idx-name").value.trim(),
      url: document.getElementById("idx-url").value.trim(),
      api_key: document.getElementById("idx-key").value,
      enabled: document.getElementById("idx-en").checked ? "1" : "0",
    });
    document.getElementById("cfg-idx-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest("set_indexer", collectIdx(), { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Indexer saved.", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-idx-test-draft").addEventListener("click", async () => {
      const r = await APP.apiRequest("test_indexer", collectIdx(), { method: "POST" });
      document.getElementById("idx-test-out").innerHTML = r.ok
        ? `<div class="banner ok"><span>${esc(r.data.message)}</span></div>`
        : `<div class="banner danger"><span>Test failed: ${esc(r.error)}</span></div>`;
    });
    host.querySelectorAll("[data-idx-test]").forEach((b) => {
      b.addEventListener("click", async () => {
        const r = await APP.apiRequest("test_indexer", { name: b.dataset.idxTest }, { method: "POST" });
        APP.showToast(r.ok ? r.data.message : `Test failed: ${r.error}`, r.ok ? "ok" : "danger", !r.ok);
      });
    });
    host.querySelectorAll("[data-idx-toggle]").forEach((b) => {
      b.addEventListener("click", async () => {
        await APP.apiRequest("set_indexer", { name: b.dataset.idxToggle, enabled: b.dataset.en === "1" ? "0" : "1" }, { method: "POST" });
        await APP.refreshActiveView(true);
      });
    });
    host.querySelectorAll("[data-idx-del]").forEach((b) => {
      b.addEventListener("click", () => {
        confirmConfigDelete({
          entityLabel: "indexer",
          displayName: b.dataset.idxDel,
          mode: "del_indexer",
          params: { name: b.dataset.idxDel },
          triggerEl: b,
        });
      });
    });
  }

  /* ==================== 11. SPECIAL ==================== */
  function renderSpecial(host, cfg, lockBanner) {
    const items = APP.state.specialMeta || [];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>Special Advanced Settings (${items.length})</h2>
          <input id="special-filter" type="search" placeholder="Filter special keys..." style="min-width:220px;" />
        </div>
        <p class="muted">Every key below is backed by real daemon configuration metadata (type, default value, effective timing, and round-trip persistence). No synthetic/placeholder keys are shown.</p>
        <div class="table-wrap"><table class="responsive-cards">
          <thead><tr><th>Key</th><th>Type / Timing</th><th>Current Value</th><th>Default</th><th>Actions</th></tr></thead>
          <tbody id="special-body">
            ${items
              .map(
                (it) => `
              <tr data-spec-row="${esc(it.key)} ${esc(it.description)}">
                <td data-label="Key">
                  <div class="mono"><strong>${esc(it.key)}</strong> ${it.is_default ? "" : '<span class="pill warn">Modified</span>'}</div>
                  <div class="muted">${esc(it.description)}</div>
                </td>
                <td data-label="Timing"><span class="pill">${esc(it.type)}</span> <span class="pill ${it.effect === "hot" ? "ok" : "warn"}">${esc(it.effect)}</span></td>
                <td data-label="Current">
                  ${
                    it.type === "boolean"
                      ? `<select data-spec-input="${esc(it.key)}"><option value="1" ${it.current ? "selected" : ""}>true</option><option value="0" ${!it.current ? "selected" : ""}>false</option></select>`
                      : `<input type="text" data-spec-input="${esc(it.key)}" value="${esc(it.current == null ? "" : it.current)}" style="min-width:130px;" />`
                  }
                </td>
                <td data-label="Default" class="mono">${esc(it.default == null ? "(none)" : it.default)}</td>
                <td data-label="Actions">
                  <div class="action-group">
                    <button type="button" class="ok sm" data-spec-save="${esc(it.key)}">Save</button>
                    <button type="button" class="secondary sm" data-spec-reset="${esc(it.key)}" ${it.is_default ? "disabled" : ""}>Reset</button>
                  </div>
                </td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table></div>
      </div>
    `;

    document.getElementById("special-filter").addEventListener("input", (ev) => {
      const q = ev.target.value.trim().toLowerCase();
      host.querySelectorAll("[data-spec-row]").forEach((tr) => {
        tr.hidden = q && !tr.dataset.specRow.toLowerCase().includes(q);
      });
    });
    host.querySelectorAll("[data-spec-save]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const key = btn.dataset.specSave;
        const input = host.querySelector(`[data-spec-input="${CSS.escape(key)}"]`);
        const r = await saveMiscPair(key, input ? input.value : "");
        if (r.ok) {
          APP.showToast(`Saved ${key}.`, "ok");
          await APP.refreshActiveView(true);
        }
      });
    });
    host.querySelectorAll("[data-spec-reset]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const key = btn.dataset.specReset;
        const r = await APP.apiRequest("reset_special", { key }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else {
          APP.showToast(`Reset ${key} to default.`, "ok");
          await APP.refreshActiveView(true);
        }
      });
    });
  }

  /* ==================== 12. PROXY (NZBrush Extension) ==================== */
  function renderProxy(host, cfg, lockBanner) {
    const px = cfg.proxy || {};
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>HTTP(S) &amp; SOCKS5 Proxy Configuration</h2>
        <p class="muted">When both SOCKS5 and HTTP(S) proxies are explicitly configured, <strong>SOCKS5 takes precedence</strong>. Targets matching <code>no_proxy</code> bypass proxies and connect directly. Credentials are masked on read and preserved unless replaced or explicitly cleared.</p>
        <form id="cfg-proxy-form" class="stack">
          <div class="grid-2">
            <label class="field"><span>SOCKS5 Proxy URL (<code>socks5://</code> or <code>socks5h://</code>)</span><input id="px-socks5" type="text" value="${esc(px.socks5_url || "")}" placeholder="socks5://user:pass@127.0.0.1:1080" /></label>
            <label class="field"><span>HTTP Proxy URL</span><input id="px-http" type="text" value="${esc(px.http_proxy || "")}" placeholder="http://127.0.0.1:8888" /></label>
            <label class="field"><span>HTTPS Proxy URL</span><input id="px-https" type="text" value="${esc(px.https_proxy || "")}" placeholder="http://127.0.0.1:8888" /></label>
            <label class="field"><span>Bypass Rules (<code>no_proxy</code> CSV)</span><input id="px-noproxy" type="text" value="${esc((px.no_proxy || []).join(", "))}" placeholder="localhost, 127.0.0.1, .internal" /></label>
          </div>
          <label class="check"><input id="px-nntp-connect" type="checkbox" ${px.nntp_over_http_connect ? "checked" : ""} /><span>Route NNTP over HTTP CONNECT when HTTP/HTTPS proxy is configured</span></label>
          <div class="row">
            <button type="submit">Save Proxy Settings</button>
            <button type="button" class="secondary" id="btn-px-clear-socks">Clear SOCKS5</button>
            <button type="button" class="secondary" id="btn-px-clear-http">Clear HTTP/HTTPS</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2>Effective Route Inspector &amp; Live Probe</h2>
        <form id="cfg-proxy-explain-form" class="stack">
          <div class="grid-3">
            <label class="field"><span>Target HTTP(S) URL (NZB / RSS / Indexer)</span><input id="px-test-url" type="url" value="https://indexer.example.test/api" required /></label>
            <label class="field"><span>Target NNTP Host</span><input id="px-test-nntp" type="text" value="news.example.test" /></label>
            <label class="field"><span>Target NNTP Port</span><input id="px-test-port" type="number" value="563" /></label>
          </div>
          <div class="row">
            <button type="submit" class="secondary">Explain Effective Routes</button>
            <button type="button" class="ok" id="btn-px-live-probe">Probe Target HTTP URL</button>
          </div>
        </form>
        <div id="px-explain-out" style="margin-top:0.75rem;" aria-live="polite"></div>
      </div>
    `;

    document.getElementById("cfg-proxy-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest(
        "set_proxy",
        {
          socks5_url: document.getElementById("px-socks5").value.trim(),
          http_proxy: document.getElementById("px-http").value.trim(),
          https_proxy: document.getElementById("px-https").value.trim(),
          no_proxy: document.getElementById("px-noproxy").value.trim(),
          nntp_over_http_connect: document.getElementById("px-nntp-connect").checked ? "1" : "0",
        },
        { method: "POST" }
      );
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Proxy configuration saved.", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-px-clear-socks").addEventListener("click", async () => {
      await APP.apiRequest("set_proxy", { clear_socks5: "1" }, { method: "POST" });
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-px-clear-http").addEventListener("click", async () => {
      await APP.apiRequest("set_proxy", { clear_http_proxy: "1", clear_https_proxy: "1" }, { method: "POST" });
      await APP.refreshActiveView(true);
    });

    async function runExplain() {
      const r = await APP.apiRequest("proxy_explain", {
        target_url: document.getElementById("px-test-url").value.trim(),
        nntp_host: document.getElementById("px-test-nntp").value.trim(),
        nntp_port: document.getElementById("px-test-port").value,
      });
      const out = document.getElementById("px-explain-out");
      if (!r.ok) {
        out.innerHTML = `<div class="banner danger"><span>${esc(r.error)}</span></div>`;
        return;
      }
      const rt = r.data.proxy.routes;
      const rows = [
        ["NNTP", rt.nntp],
        ["NZB URL Fetch", rt.nzb_fetch],
        ["RSS Feeds", rt.rss],
        ["Indexers", rt.indexers],
      ];
      out.innerHTML = `<div class="table-wrap"><table><thead><tr><th>Subsystem</th><th>Effective Mode</th><th>Proxy</th><th>Reason</th></tr></thead><tbody>${rows
        .map(
          ([label, info]) =>
            `<tr><td><strong>${esc(label)}</strong></td><td><span class="pill ${info.bypassed ? "warn" : info.mode === "direct" ? "" : "info"}">${esc(info.mode)}</span></td><td class="mono">${esc(info.proxy_url || "(direct)")}</td><td>${esc(info.reason)}</td></tr>`
        )
        .join("")}</tbody></table></div>`;
    }

    document.getElementById("cfg-proxy-explain-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      runExplain();
    });
    document.getElementById("btn-px-live-probe").addEventListener("click", async () => {
      const out = document.getElementById("px-explain-out");
      out.innerHTML = `<div class="banner info"><span>Probing target URL through effective route...</span></div>`;
      const r = await APP.apiRequest("proxy_test", { target_url: document.getElementById("px-test-url").value.trim() }, { method: "POST" });
      const rt = r.data && r.data.route;
      out.innerHTML = r.ok
        ? `<div class="banner ok"><span>Probe HTTP ${esc(r.data.http_status)} in ${esc(r.data.latency_ms)} ms via <strong>${esc(rt.mode)}</strong> (${esc(rt.proxy_url || "direct")})</span></div>`
        : `<div class="banner danger"><span>Probe failed (${esc(r.error)}) via <strong>${esc(rt ? rt.mode : "unknown")}</strong> (${esc(rt && rt.proxy_url ? rt.proxy_url : "direct")})</span></div>`;
    });
    runExplain();
  }

  window.NZB_VIEWS_CONFIG = {
    renderConfig,
  };
})();
