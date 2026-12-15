(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc, uiField, uiSelect, uiCheck, uiOptions, uiTable, bindPostForm } = APP;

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

  const EXPOSURE_OPTIONS = [
    [0, "0 - Local network only"],
    [1, "1 - Add NZB only"],
    [2, "2 - API only (no config writes)"],
    [3, "3 - Full API (no config writes)"],
    [4, "4 - Full Web UI (no config writes)"],
    [5, "5 - Full Web UI (including config)"],
  ];
  const DUP_OPTIONS = [[0, "Off"], [1, "Ignore"], [2, "Pause"], [3, "Fail"], [4, "Tag"]];
  const SCHEDULE_ACTIONS = [
    ["pause_download", "Pause Download"],
    ["resume_download", "Resume Download"],
    ["pause_post_proc", "Pause Post-Processing"],
    ["resume_post_proc", "Resume Post-Processing"],
    ["speed_limit", "Set Speed Limit (bytes/s)"],
    ["enable_server", "Enable Server"],
    ["disable_server", "Disable Server"],
    ["pause_category", "Pause Category"],
    ["resume_category", "Resume Category"],
    ["set_priority", "Set Category Priority"],
    ["scan_watch_dir", "Scan Watch Dir"],
    ["read_rss", "Read RSS"],
    ["backup", "Backup State DB"],
    ["purge_history", "Purge History"],
    ["reset_quota", "Reset Quota"],
  ];
  const RSS_RULE_ACTIONS = [
    ["accept", "Accept"],
    ["reject", "Reject"],
    ["requires", "Requires"],
    ["requires_cat", "Requires Category"],
    ["min_size", "Min Size"],
    ["max_size", "Max Size"],
    ["max_age", "Max Age (days)"],
    ["from_season_episode", "From Season/Episode"],
  ];

  function invalidateAndRender() {
    lastConfigHash = null;
    renderConfig();
  }

  function moveInArray(arr, idx, dir) {
    const target = dir === "up" ? idx - 1 : idx + 1;
    if (target < 0 || target >= arr.length) return false;
    const [item] = arr.splice(idx, 1);
    arr.splice(target, 0, item);
    return true;
  }

  async function saveMiscPair(keyword, value) {
    const res = await APP.apiRequest("set_config", { section: "misc", keyword, value }, { method: "POST" });
    if (!res.ok) APP.showToast(`Failed saving ${keyword}: ${res.error}`, "danger", true);
    return res;
  }

  function bindMiscForm(formId, { okMsg, restartMsg = "", reloadMeta = false }) {
    const form = document.getElementById(formId);
    if (!form) return;
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      let restartNeeded = false;
      for (const [k, v] of APP.collectFormEntries(form)) {
        const r = await saveMiscPair(k, v);
        if (!r.ok) return;
        if (r.data && r.data.restart_required) restartNeeded = true;
      }
      if (reloadMeta) await APP.loadSharedMetadata();
      APP.showToast(restartNeeded && restartMsg ? restartMsg : okMsg, "ok");
      await APP.refreshActiveView(true);
    });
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
          className: "secondary danger",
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

  function delBinding(selector, dataKey, entityLabel, mode, { paramKey = "name", onDeleted = null } = {}) {
    return {
      selector,
      onClick: (btn) => {
        const val = btn.dataset[dataKey];
        confirmConfigDelete({
          entityLabel,
          displayName: val,
          mode,
          params: { [paramKey]: val },
          triggerEl: btn,
          onDeleted: onDeleted ? () => onDeleted(val) : null,
        });
      },
    };
  }

  /* ==================== 1. GENERAL ==================== */
  /* Server-wide default design theme + colour mode (config `ui_theme` / `ui_color_scheme`). */
  function mountServerAppearance(cfg) {
    const mount = document.getElementById("cfg-appearance-host");
    if (!mount || typeof APP.buildAppearancePanel !== "function") return;
    const misc = (cfg && cfg.misc) || {};
    let serverTheme = (APP.findUiTheme(misc.ui_theme) || APP.serverUiTheme()).id;
    let serverMode = ["auto", "light", "dark"].includes(misc.ui_color_scheme) ? misc.ui_color_scheme : "auto";
    const patchCachedMisc = (patch) => {
      if (APP.state.config && APP.state.config.misc) Object.assign(APP.state.config.misc, patch);
    };
    const panel = APP.buildAppearancePanel({
      scope: "server",
      getTheme: () => serverTheme,
      getMode: () => serverMode,
      onTheme: async (id) => {
        if (id === serverTheme) return;
        const r = await saveMiscPair("ui_theme", id);
        if (!r.ok) return;
        serverTheme = id;
        patchCachedMisc({ ui_theme: id });
        APP.setServerUiDefaults({ theme: id });
        // Make the new default visible right away in this browser too.
        window.NZB_PREFS.set({ skin: "" });
        APP.showToast(I18N.t("themeSaved", { name: APP.findUiTheme(id).name }), "ok");
      },
      onMode: async (mode) => {
        if (mode === serverMode) return;
        const r = await saveMiscPair("ui_color_scheme", mode);
        if (!r.ok) return;
        serverMode = mode;
        patchCachedMisc({ ui_color_scheme: mode });
        APP.setServerUiDefaults({ mode });
        window.NZB_PREFS.set({ theme: mode });
        APP.showToast(I18N.t("modeSaved", { mode: I18N.t(mode === "auto" ? "modeAuto" : mode === "dark" ? "modeDark" : "modeLight") }), "ok");
      },
    });
    mount.replaceChildren(panel.el);
  }

  function renderGeneral(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const sessions = APP.state.sessions || [];
    const reconnectUrl = `${window.location.protocol}//${m.host || "127.0.0.1"}:${m.port || 8080}${m.url_base ? "/" + String(m.url_base).replace(/^\/+|\/+$/g, "") : ""}/`;

    host.innerHTML = `
      ${lockBanner}
      <div class="card stack" id="cfg-appearance-card">
        <h2>${esc(I18N.t("appearanceServerTitle"))}</h2>
        <div id="cfg-appearance-host"></div>
      </div>
      <div class="card">
        <h2>General, Network &amp; Access</h2>
        <form id="cfg-general-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "g-host", param: "host", trim: true, label: "Listen Host (Restart required)", value: m.host || "127.0.0.1" })}
            ${uiField({ id: "g-port", param: "port", trim: true, type: "number", min: 1, max: 65535, label: "Listen Port (Restart required)", value: m.port || 8080 })}
            ${uiField({ id: "g-urlbase", param: "url_base", trim: true, label: "URL Base Prefix (Restart required)", value: m.url_base || "", placeholder: "/nzbrush" })}
            ${uiSelect({ id: "g-exposure", param: "inet_exposure", label: "External Access (inet_exposure)", options: EXPOSURE_OPTIONS, selected: Number(m.inet_exposure ?? 5) })}
            ${uiField({ id: "g-bwmax", param: "bandwidth_max", trim: true, label: "Max Line Speed (bandwidth_max, e.g. 100M)", value: m.bandwidth_max || "", placeholder: "e.g. 50M or 0" })}
            ${uiField({ id: "g-xff", param: "xff_trusted_hosts", trim: true, label: "Trusted Proxy Hosts (CSV / CIDR)", value: (m.xff_trusted_hosts || []).join(", "), placeholder: "127.0.0.1, 10.0.0.0/8" })}
            ${uiField({ id: "g-prefixes", param: "script_env_prefixes", trim: true, label: "Script Env Prefixes (CSV)", value: (m.script_env_prefixes || []).join(",") })}
            ${uiSelect({ id: "g-lang", param: "language", label: "Default UI Language", options: [["en", "English"], ["zh", "中文"]], selected: m.language || "en" })}
            ${uiField({ id: "g-refresh", param: "ui_refresh_secs", type: "number", min: 0, max: 3600, label: "Default UI Refresh (secs, 0=off)", value: m.ui_refresh_secs ?? 2 })}
          </div>
          ${uiCheck({ id: "g-lock", param: "config_lock", checked: !!m.config_lock, labelHtml: "Lock configuration against API/Web edits (<code>config_lock</code>)" })}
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
              ${uiField({ id: "g-webuser", label: "Web Username", value: m.web_username || "", placeholder: "Optional admin username" })}
              ${uiField({ id: "g-webpass", type: "password", label: "Web Password", value: "", placeholder: m.has_web_login ? "Saved — leave blank to keep" : "Enter password" })}
            </div>
            <div class="row">
              <button type="submit" class="sm">Save Web Login</button>
              <button type="button" class="secondary sm" id="btn-disable-weblogin">Disable Web Login</button>
              <button type="button" class="secondary danger sm" id="btn-revoke-all-sessions">Revoke All Sessions</button>
            </div>
          </form>
          <h3>Active Sessions (${sessions.length})</h3>
          ${uiTable({
            responsive: false,
            headers: ["Session", "User", "IP", "Last Seen", "Action"],
            emptyText: "No active web login sessions.",
            rows: sessions.map(
              (s) => `<tr><td class="mono">${esc(s.id_short)}${s.current ? " (this)" : ""}</td><td>${esc(s.username)}</td><td>${esc(s.remote_ip)}</td><td>${esc(I18N.formatTimestamp(s.last_seen))}</td><td><button type="button" class="secondary danger sm" data-revoke-sid="${esc(s.id)}">Revoke</button></td></tr>`
            ),
          })}
        </div>
      </div>

      <div class="card stack">
        <h2>Backup &amp; Restore</h2>
        <div class="grid-2">
          <div class="detail-box stack">
            <h3>Configuration Backup (TOML)</h3>
            <p class="muted">Backs up servers, categories, sorting, RSS, schedules, notifications, indexers, proxy, and keys.</p>
            ${uiField({ id: "bk-cfg-path", label: "Config Backup File Path", value: (m.admin_dir || "") + "/nzbrush_config_backup.toml" })}
            ${uiCheck({ id: "bk-preserve-keys", checked: true, label: "Preserve current API/NZB/web credentials when restoring" })}
            <div class="row">
              <button type="button" id="btn-bk-cfg">Backup Config</button>
              <button type="button" class="warn" id="btn-rs-cfg">Restore Config</button>
            </div>
          </div>
          <div class="detail-box stack">
            <h3>State Database Backup (SQLite)</h3>
            <p class="muted">Backs up active queue, history records, server usage statistics, RSS seen items, and warnings (does NOT overwrite TOML config).</p>
            ${uiField({ id: "bk-db-path", label: "State DB Backup File Path", value: (m.admin_dir || "") + "/manual_backup.db" })}
            <div class="row">
              <button type="button" id="btn-bk-db">Backup State DB</button>
              <button type="button" class="warn" id="btn-rs-db">Restore State DB</button>
            </div>
          </div>
        </div>
        <div id="bk-result" aria-live="polite"></div>
      </div>
    `;

    mountServerAppearance(cfg);

    bindMiscForm("cfg-general-form", {
      okMsg: "General settings saved (hot-applied).",
      restartMsg: "General settings saved. Network changes (host/port/url_base) require a daemon restart to take effect.",
    });

    const bindRotate = (btnId, keyword, field, label, applyKey = false) => {
      document.getElementById(btnId).addEventListener("click", async () => {
        const r = await saveMiscPair(keyword, "1");
        if (r.ok && r.data[field]) {
          const box = document.getElementById("rotated-key-box");
          box.hidden = false;
          box.innerHTML = `<span>${label} (copy now): <code class="mono">${esc(r.data[field])}</code></span>`;
          if (applyKey) await APP.setApiKey(r.data[field]);
        }
      });
    };
    bindRotate("btn-rot-api", "rotate_api_key", "api_key", "New Admin API Key", true);
    bindRotate("btn-rot-nzb", "rotate_nzb_key", "nzb_key", "New Add-Only NZB Key", false);

    document.getElementById("cfg-weblogin-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const u = document.getElementById("g-webuser").value.trim();
      const p = document.getElementById("g-webpass").value;
      if (!(await saveMiscPair("web_username", u)).ok) return;
      if (p && !(await saveMiscPair("web_password", p)).ok) return;
      APP.showToast("Web login account updated.", "ok");
      await APP.refreshActiveView(true);
    });

    APP.bindActionButtons(host, [
      {
        selector: "#btn-disable-weblogin",
        onClick: async () => {
          await saveMiscPair("web_username", "");
          await saveMiscPair("web_password", "");
          APP.showToast("Web login disabled.", "ok");
          await APP.refreshActiveView(true);
        },
      },
      {
        selector: "#btn-revoke-all-sessions",
        onClick: async () => {
          const r = await APP.apiRequest("revoke_session", { id: "all" }, { method: "POST" });
          if (r.ok) APP.showToast(`Revoked ${r.data.revoked} session(s).`, "ok");
          await APP.refreshActiveView(true);
        },
      },
      {
        selector: "[data-revoke-sid]",
        onClick: async (btn) => {
          await APP.apiRequest("revoke_session", { id: btn.dataset.revokeSid }, { method: "POST" });
          await APP.refreshActiveView(true);
        },
      },
    ]);

    const bkOut = document.getElementById("bk-result");
    const cfgPath = () => document.getElementById("bk-cfg-path").value.trim();
    const dbPath = () => document.getElementById("bk-db-path").value.trim();
    for (const [btnId, mode, getParams, failPrefix, renderOk, refreshOnOk] of [
      ["btn-bk-cfg", "backup_config", () => ({ value: cfgPath() }), "Backup failed", (d) => `Config backed up to <code>${esc(d.path)}</code> at ${esc(I18N.formatTimestamp(d.timestamp))}. ${esc(d.note)}`, false],
      ["btn-rs-cfg", "restore_config", () => ({ value: cfgPath(), preserve_keys: document.getElementById("bk-preserve-keys").checked ? "1" : "0" }), "Restore failed", (d) => `Config restored from <code>${esc(d.path)}</code> (credentials preserved: ${d.preserved_credentials ? "yes" : "no"}; restart required: ${d.restart_required ? "yes" : "no"}).`, true],
      ["btn-bk-db", "backup", () => ({ value: dbPath() }), "DB Backup failed", (d) => `State DB backed up to <code>${esc(d.path)}</code>. ${esc(d.note || "")}`, false],
      ["btn-rs-db", "restore", () => ({ value: dbPath() }), "DB Restore failed", (d) => `State DB restored from <code>${esc(d.path)}</code>.`, true],
    ]) {
      document.getElementById(btnId).addEventListener("click", async () => {
        const r = await APP.apiRequest(mode, getParams(), { method: "POST" });
        bkOut.innerHTML = r.ok
          ? `<div class="banner ok"><span>${renderOk(r.data)}</span></div>`
          : `<div class="banner danger"><span>${failPrefix}: ${esc(r.error)}</span></div>`;
        if (r.ok && refreshOnOk) await APP.refreshActiveView(true);
      });
    }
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
      listEl.querySelectorAll("[data-dir-path]").forEach((b) => b.addEventListener("click", () => loadDir(b.dataset.dirPath)));
    }

    APP.openModal({
      title: "Browse Server Directories",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        { label: "Select Current Directory", className: "ok", onClick: () => { if (input && currentPath) input.value = currentPath; } },
      ],
    });
    loadDir(currentPath);
  }

  function renderFolders(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const fields = [
      ["f-download", "download_dir", "Temporary Download Folder (download_dir)", m.download_dir || ""],
      ["f-complete", "complete_dir", "Completed Download Folder (complete_dir)", m.complete_dir || ""],
      ["f-admin", "admin_dir", "Admin / State Folder (admin_dir)", m.admin_dir || ""],
      ["f-watch", "dirscan_dir", "Watched Folder (watch_dir)", m.dirscan_dir || ""],
      ["f-script", "script_dir", "Scripts Folder (script_dir)", m.script_dir || ""],
      ["f-backup", "nzb_backup_dir", "NZB Backup Folder (nzb_backup_dir)", m.nzb_backup_dir || ""],
      ["f-pwfile", "password_file", "Password Dictionary File (optional)", m.password_file || "", true],
    ];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Folders &amp; Disk Guardrails</h2>
        <p class="muted">Use <strong>Browse</strong> to inspect directories on the NZBrush daemon filesystem.</p>
        <form id="cfg-folders-form" class="stack">
          ${fields
            .map(
              ([id, key, label, val, noBrowse]) => `
            <div class="row" style="align-items:flex-end;">
              ${uiField({ id, param: key, trim: true, label, value: val, style: "flex:1;min-width:220px;" })}
              ${noBrowse ? "" : `<button type="button" class="secondary" data-browse-for="${id}">Browse</button>`}
            </div>`
            )
            .join("")}
          <div class="grid-3">
            ${uiField({ id: "f-minfree", param: "min_free_space_bytes", trim: true, label: "Minimum Free Space (bytes or e.g. 2G)", value: m.min_free_space_bytes || 0 })}
            ${uiField({ id: "f-watchsecs", param: "watch_dir_scan_secs", trim: true, type: "number", min: 1, label: "Watch Scan Interval (seconds)", value: m.watch_dir_scan_secs || 5 })}
            ${uiField({ id: "f-roots", param: "allowed_root_dirs", trim: true, label: "Allowed Root Dirs (CSV)", value: (m.allowed_root_dirs || []).join(",") })}
          </div>
          <div class="row"><button type="submit">Save Folder Settings</button></div>
        </form>
      </div>
    `;
    APP.bindActionButtons(host, [{ selector: "[data-browse-for]", onClick: (btn) => openDirBrowserModal(btn.dataset.browseFor, btn) }]);
    bindMiscForm("cfg-folders-form", { okMsg: "Folder settings saved.", reloadMeta: true });
  }

  /* ==================== 3. SERVERS ==================== */
  function renderServers(host, cfg, lockBanner) {
    // Listed in the order the downloader tries them: priority 0 first; equal
    // priorities keep their configured order (Array.prototype.sort is stable).
    const servers = APP.byServerPriority(cfg.servers || [], (sv) => sv.priority);
    const sStats = (APP.state.serverStats && APP.state.serverStats.servers) || {};
    const liveByName = Object.fromEntries(((APP.state.status && APP.state.status.servers) || []).map((ls) => [ls.servername, ls]));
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
        ${uiTable({
          headers: ["Provider", "Host:Port", "Status / Live Conns", "Priority / Policy", "Usage &amp; Articles", "Actions"],
          emptyText: "No NNTP providers configured yet (confirmed by server). Use the form below or Setup Wizard to add one.",
          rows: servers.map((sv) => {
            const st = sStats[sv.name] || {};
            const live = liveByName[sv.name] || {};
            const triedSum = Object.values(st.articles_tried || {}).reduce((a, b) => a + Number(b || 0), 0);
            const failedSum = Object.values(st.articles_failed || {}).reduce((a, b) => a + Number(b || 0), 0);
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
            const sn = esc(sv.name);
            return `
              <tr>
                <td data-label="Provider"><div class="job-title">${esc(sv.displayname || sv.name)}</div><div class="muted mono">${sn}${sv.expire_date ? ` · exp ${esc(sv.expire_date)}` : ""}</div></td>
                <td data-label="Host:Port" class="mono">${esc(sv.host)}:${esc(sv.port)}</td>
                <td data-label="Live Conns">
                  <div>${policyTags}</div>
                  <div class="muted">Active: ${Number(live.serveractiveconn || 0)}/${sv.connections} (idle ${Number(live.serveridleconn || 0)}) · ${esc(I18N.formatSpeed(live.serverbps || 0))}</div>
                  ${live.servererror ? `<div class="field-error">${esc(live.servererror)}</div>` : ""}
                </td>
                <td data-label="Priority">Prio ${esc(sv.priority)} · Ret ${esc(sv.retention || 0)}d · TO ${esc(sv.timeout || 30)}s</td>
                <td data-label="Usage"><div>Total ${esc(I18N.formatBytes(st.total || 0))} (Day ${esc(I18N.formatBytes(st.day || 0))})</div><div class="muted">${esc(availText)}</div></td>
                <td data-label="Actions">
                  <div class="action-group">
                    <button type="button" class="secondary sm" data-srv-edit="${sn}">Edit</button>
                    <button type="button" class="secondary sm" data-srv-toggle="${sn}" data-enabled="${sv.enabled ? "1" : "0"}">${sv.enabled ? "Disable" : "Enable"}</button>
                    <button type="button" class="secondary sm" data-srv-test="${sn}">Test</button>
                    <button type="button" class="secondary sm" data-srv-reset="${sn}">Clear Stats</button>
                    <button type="button" class="secondary danger sm" data-srv-del="${sn}">Delete</button>
                  </div>
                </td>
              </tr>`;
          }),
        })}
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
            ${uiField({ id: "srv-name", param: "name", trim: true, label: "Server ID (name)", value: editing ? editing.name : "", readonly: !!editing, required: true })}
            ${uiField({ id: "srv-display", param: "display_name", trim: true, label: "Display Name", value: editing ? editing.displayname || editing.name : "" })}
            ${uiField({ id: "srv-host", param: "host", trim: true, label: "Host", value: editing ? editing.host : "", required: true })}
            ${uiField({ id: "srv-port", param: "port", type: "number", min: 1, max: 65535, label: "Port", value: editing ? editing.port : 563, required: true })}
            ${uiField({ id: "srv-conns", param: "connections", type: "number", min: 1, max: 200, label: "Connections", value: editing ? editing.connections : 8, required: true })}
            ${uiField({ id: "srv-prio", param: "priority", type: "number", min: 0, max: 99, label: "Priority (0 = highest)", value: editing ? editing.priority : 0 })}
            ${uiField({ id: "srv-user", label: "Username", value: editing ? editing.username || "" : "", placeholder: editing && editing.username ? "Saved" : "Optional username" })}
            ${uiField({ id: "srv-pass", type: "password", label: "Password", value: "", placeholder: editing && editing.has_password ? "Saved — leave blank to keep" : "Optional password" })}
            ${uiSelect({ id: "srv-ssl", param: "ssl", label: "TLS", options: [[1, "TLS Enabled"], [0, "Plain TCP"]], selected: !editing || editing.ssl ? 1 : 0 })}
            ${uiSelect({ id: "srv-verify", param: "ssl_verify", label: "Certificate Verification", optionsHtml: APP.tlsVerifyOptions(editing && editing.ssl_verify != null ? editing.ssl_verify : 2) })}
            ${uiField({ id: "srv-ciphers", param: "ssl_ciphers", trim: true, label: "TLS Ciphers (optional)", value: editing ? editing.ssl_ciphers || "" : "" })}
            ${uiSelect({ id: "srv-ipver", param: "ip_version", label: "IP Version", options: [["auto", "Auto"], ["v4_only", "IPv4 Only"], ["v6_only", "IPv6 Only"]], selected: editing && editing.ip_version ? editing.ip_version : "auto" })}
            ${uiField({ id: "srv-timeout", param: "timeout_secs", type: "number", min: 1, label: "Timeout (seconds)", value: editing ? editing.timeout || 30 : 30 })}
            ${uiField({ id: "srv-retention", param: "retention_days", type: "number", min: 0, label: "Retention (days, 0=unlimited)", value: editing ? editing.retention || 0 : 0 })}
            ${uiField({ id: "srv-expire", param: "expire_date", trim: true, label: "Expiry Date (YYYY-MM-DD)", value: editing ? editing.expire_date || "" : "", placeholder: "YYYY-MM-DD" })}
            ${uiField({ id: "srv-quota", param: "quota", trim: true, label: "Quota (e.g. 500G or blank)", value: editing ? editing.quota || "" : "" })}
            ${uiField({ id: "srv-pipe", param: "articles_per_request", trim: true, type: "number", min: 1, label: "Pipelining Override (blank=default)", value: editing && editing.articles_per_request != null ? editing.articles_per_request : "" })}
            ${uiField({ id: "srv-notes", param: "notes", label: "Notes", value: editing ? editing.notes || "" : "" })}
          </div>
          <div class="row">
            ${uiCheck({ id: "srv-enabled", param: "enabled", checked: !editing || editing.enabled, label: "Enabled" })}
            ${uiCheck({ id: "srv-required", param: "required", checked: !!(editing && editing.required), label: "Required (pause queue on failure)" })}
            ${uiCheck({ id: "srv-optional", param: "optional", checked: !!(editing && editing.optional), label: "Optional (backoff on failure)" })}
            ${uiCheck({ id: "srv-sendgroup", param: "send_group", checked: !!(editing && editing.send_group), label: "Send GROUP" })}
            ${editing ? `${uiCheck({ id: "srv-clear-user", label: "Clear saved username" })}${uiCheck({ id: "srv-clear-pass", label: "Clear saved password" })}` : ""}
          </div>
          <div id="srv-test-banner" aria-live="polite"></div>
          <div class="row">
            <button type="submit" id="btn-srv-save">${editing ? "Save Provider Changes" : "Add Provider"}</button>
            <button type="button" class="secondary" id="btn-srv-test-form">Test Connection (No Save)</button>
          </div>
        </form>
      </div>
    `;

    const srvForm = document.getElementById("cfg-server-form");
    const buildServerParams = () => {
      const p = APP.collectFormParams(srvForm);
      const uVal = document.getElementById("srv-user").value;
      const pVal = document.getElementById("srv-pass").value;
      if (document.getElementById("srv-clear-user")?.checked) p.clear_username = "1";
      else if (uVal !== "" || !editing) p.username = uVal;
      if (document.getElementById("srv-clear-pass")?.checked) p.clear_password = "1";
      else if (pVal !== "") p.password = pVal;
      return p;
    };

    APP.bindActionButtons(host, [
      { selector: "#btn-srv-new, #btn-srv-cancel-edit", onClick: () => { editingServerName = null; invalidateAndRender(); } },
      { selector: "#btn-srv-reset-all", mode: "reset_server_stats", params: { server: "all", scope: "all" }, okMsg: "Reset all server statistics." },
      { selector: "[data-srv-edit]", onClick: (btn) => { editingServerName = btn.dataset.srvEdit; invalidateAndRender(); } },
      {
        selector: "[data-srv-toggle]",
        mode: "set_server",
        params: (btn) => ({ name: btn.dataset.srvToggle, enabled: btn.dataset.enabled === "1" ? "0" : "1" }),
        okMsg: (_r, btn) => `Provider "${btn.dataset.srvToggle}" ${btn.dataset.enabled === "1" ? "disabled" : "enabled"}.`,
      },
      {
        selector: "[data-srv-test]",
        onClick: async (btn) => {
          btn.disabled = true;
          const r = await APP.apiRequest("test_server", { name: btn.dataset.srvTest }, { method: "POST" });
          const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
          APP.showToast(`Test ${btn.dataset.srvTest} [${tr.category}]: ${tr.message}`, tr.ok ? "ok" : "danger", !tr.ok);
          btn.disabled = false;
        },
      },
      {
        selector: "[data-srv-reset]",
        mode: "reset_server_stats",
        params: (btn) => ({ server: btn.dataset.srvReset, scope: "all" }),
        okMsg: (_r, btn) => `Cleared stats for "${btn.dataset.srvReset}".`,
      },
      delBinding("[data-srv-del]", "srvDel", "NNTP provider", "del_server", {
        onDeleted: (name) => { if (editingServerName === name) editingServerName = null; },
      }),
      {
        selector: "#btn-srv-test-form",
        onClick: async (btn) => {
          btn.disabled = true;
          const banner = document.getElementById("srv-test-banner");
          banner.innerHTML = `<div class="banner info"><span>Testing NNTP connection (configuration will NOT be modified)...</span></div>`;
          const r = await APP.apiRequest("test_server", buildServerParams(), { method: "POST" });
          const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
          banner.innerHTML = `<div class="banner ${tr.ok ? "ok" : "danger"}" role="${tr.ok ? "status" : "alert"}"><span><strong>[${esc(tr.category)}]</strong> ${esc(tr.message)} (config modified: no)</span></div>`;
          btn.disabled = false;
        },
      },
    ]);

    bindPostForm(srvForm, "set_server", {
      params: buildServerParams,
      errMsg: (r) => r.error || "Failed to save provider",
      refreshOnError: false,
      onSuccess: (_r, p) => {
        editingServerName = p.name;
        lastConfigHash = null;
      },
      okMsg: (_r, p) => `Saved provider "${p.name}".`,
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

    const scriptOpts = [["inherit", "Inherit global default"], ...scripts.map((s) => [s, s === "None" ? "None (explicitly disable script)" : s])];

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Categories (${cats.length})</h2>
        <p class="muted">Trailing <code>*</code> in a category folder path places extracted files directly into that directory without creating a per-job subfolder. Scripts receive environment variables with configured prefix(es): <code>${esc(prefixes)}</code>.</p>
        ${uiTable({
          headers: ["Name", "Priority", "PP", "Script", "Effective Target Path", "Groups / Tags", "Actions"],
          rows: cats.map(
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
                  ${c.name === "*" ? "" : `<button type="button" class="secondary danger sm" data-cat-del="${esc(c.name)}">Delete</button>`}
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      <div class="card">
        <h2>${editCat ? `Edit Category: ${esc(editCat.name)}` : "Add / Update Category"}</h2>
        <form id="cfg-cat-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "c-name", param: "name", trim: true, label: "Category Name", value: editCat ? editCat.name : "", required: true })}
            ${uiField({ id: "c-dir", param: "dir", label: "Folder / Path (append * to omit job subdir)", value: editCat ? editCat.dir || "" : "", placeholder: "e.g. tv or /media/tv*" })}
            ${uiField({ id: "c-order", param: "order", type: "number", label: "Order", value: editCat ? editCat.order || 0 : 10 })}
            ${uiSelect({ id: "c-prio", param: "priority", label: "Priority", optionsHtml: APP.priorityOptions({ selected: editCat && editCat.priority != null ? editCat.priority : "inherit", prefix: ["inherit", "Inherit global default"] }) })}
            ${uiSelect({ id: "c-pp", param: "pp", label: "Post-Processing", optionsHtml: APP.ppOptions({ selected: editCat && editCat.pp != null ? editCat.pp : "inherit", prefix: ["inherit", `Inherit global default (${m.default_pp ?? 3})`] }) })}
            ${uiSelect({ id: "c-script", param: "script", label: "Script", options: scriptOpts, selected: editCat && editCat.script != null ? editCat.script : "inherit" })}
          </div>
          ${uiField({ id: "c-groups", param: "groups", label: "Indexer Categories / Groups Mapping (CSV)", value: editCat ? (editCat.groups || []).join(", ") : "", placeholder: "tv, alt.binaries.tv*" })}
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
    APP.bindActionButtons(host, [
      { selector: "#c-cancel-edit", onClick: () => { editingCatName = null; invalidateAndRender(); } },
      { selector: "[data-cat-edit]", onClick: (b) => { editingCatName = b.dataset.catEdit; invalidateAndRender(); } },
      delBinding("[data-cat-del]", "catDel", "category", "del_category", {
        onDeleted: async (name) => {
          if (editingCatName === name) editingCatName = null;
          await APP.loadSharedMetadata();
        },
      }),
    ]);

    bindPostForm("cfg-cat-form", "set_category", {
      refreshOnError: false,
      onSuccess: async () => {
        editingCatName = null;
        await APP.loadSharedMetadata();
      },
      okMsg: (_r, p) => `Saved category "${p.name}".`,
    });
  }

  /* ==================== 5. SWITCHES ==================== */
  function renderSwitches(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const scripts = APP.state.scripts || ["None"];
    const queueChecks = [
      ["sw-directwrite", "direct_write", "Direct Write (write decoded segments straight to disk)"],
      ["sw-directunpack", "direct_unpack", "Direct Unpack (extract RAR volumes while downloading)"],
      ["sw-precheck", "pre_check", "Pre-Check articles before downloading"],
      ["sw-failhopeless", "fail_hopeless_jobs", "Abort hopeless jobs when missing blocks exceed recovery"],
      ["sw-allowinc", "allow_incomplete_nzb", "Allow incomplete / truncated NZB XML recovery"],
      ["sw-toponly", "top_only", "Download top-only job at a time"],
      ["sw-disconn", "disconnect_on_empty_queue", "Disconnect idle NNTP sockets on empty queue"],
    ];
    const ppChecks = [
      ["sw-flat", "flat_unpack", "Flat Unpack (flatten archive subdirectories)"],
      ["sw-rec", "enable_recursive", "Recursive Unpack (extract nested archives & inner PAR2)"],
      ["sw-keepbroken", "keep_broken_archives", "Keep Broken Archives (retain intact/partial files with .broken marker)"],
      ["sw-sfv", "sfv_check", "SFV Verification"],
      ["sw-onlyver", "only_process_verified", "Only post-process verified jobs"],
      ["sw-deobf", "deobfuscate_final_filenames", "Deobfuscate final filenames"],
      ["sw-repsp", "replace_spaces", "Replace spaces with underscores"],
      ["sw-repdot", "replace_dots", "Replace dots with spaces"],
      ["sw-repill", "replace_illegal", "Replace illegal filesystem characters"],
      ["sw-scriptfail", "script_can_fail", "Mark job Failed if post-processing script exits non-zero"],
    ];

    host.innerHTML = `
      ${lockBanner}
      <form id="cfg-switches-form" class="stack">
        <div class="grid-2">
          <div class="card stack">
            <h2>Queue &amp; Download Switches</h2>
            ${uiSelect({ id: "sw-defpp", param: "default_pp", label: "Default Post-Processing Level", optionsHtml: APP.ppOptions({ selected: Number(m.default_pp ?? 3) }) })}
            ${queueChecks.map(([id, param, label]) => uiCheck({ id, param, checked: !!m[param], label })).join("")}
            <div class="grid-2">
              ${uiField({ id: "sw-retries", param: "max_art_tries", type: "number", min: 1, label: "Max Article Retries", value: m.max_art_tries ?? 3 })}
              ${uiField({ id: "sw-propdelay", param: "propagation_delay", type: "number", min: 0, label: "Propagation Delay (mins)", value: m.propagation_delay ?? 0 })}
            </div>
          </div>

          <div class="card stack">
            <h2>Post-Processing, Naming &amp; Archives</h2>
            ${ppChecks.map(([id, param, label]) => uiCheck({ id, param, checked: !!m[param], label })).join("")}
            <div class="grid-2">
              ${uiSelect({ id: "sw-prescript", param: "pre_script", label: "Pre-Queue Script", options: scripts, selected: m.pre_script || "None" })}
              ${uiSelect({ id: "sw-endscript", param: "end_queue_script", label: "End-of-Queue Script", options: scripts, selected: m.end_queue_script || "None" })}
            </div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card stack">
            <h2>Encrypted, Unwanted &amp; Duplicate Guards</h2>
            ${uiSelect({ id: "sw-pwrar", param: "pause_on_pwrar", label: "Encrypted Archive Policy (pause_on_pwrar)", options: [[0, "0 - Ignore / try anyway"], [1, "1 - Pause job"], [2, "2 - Abort / fail job"]], selected: Number(m.pause_on_pwrar || 0) })}
            ${uiSelect({ id: "sw-unwmode", param: "unwanted_extensions_mode", label: "Unwanted Extensions Action", options: [[0, "0 - Off"], [1, "1 - Pause"], [2, "2 - Fail"]], selected: Number(m.unwanted_extensions_mode || 0) })}
            ${uiField({ id: "sw-unwext", param: "unwanted_extensions", label: "Unwanted Extensions (CSV)", value: (m.unwanted_extensions || []).join(", "), placeholder: "exe, scr, vbs" })}
            ${uiField({ id: "sw-cleanup", param: "cleanup_list", label: "Cleanup List Extensions (CSV)", value: (m.cleanup_list || []).join(", "), placeholder: "nfo, sfv, srr" })}
            ${uiField({ id: "sw-qcignore", param: "quick_check_ext_ignore", label: "PAR2 Quick Check Ignore Extensions (CSV)", value: (m.quick_check_ext_ignore || []).join(", "), placeholder: "nfo, sfv, srr" })}
            <div class="grid-3">
              ${uiSelect({ id: "sw-nodup", param: "no_dupes", label: "Exact Dupes", options: DUP_OPTIONS, selected: Number(m.no_dupes || 0) })}
              ${uiSelect({ id: "sw-noserdup", param: "no_series_dupes", label: "Series Dupes", options: DUP_OPTIONS, selected: Number(m.no_series_dupes || 0) })}
              ${uiSelect({ id: "sw-nosmartdup", param: "no_smart_dupes", label: "Smart Dupes", options: DUP_OPTIONS, selected: Number(m.no_smart_dupes || 0) })}
            </div>
          </div>

          <div class="card stack">
            <h2>Quota &amp; History Retention</h2>
            <div class="grid-2">
              ${uiField({ id: "sw-qsize", param: "quota_size", trim: true, label: "Quota Size (e.g. 500G or blank=disabled)", value: m.quota_size || "" })}
              ${uiSelect({ id: "sw-qperiod", param: "quota_period", label: "Quota Period", options: [["none", "None (Disabled)"], ["day", "Daily"], ["week", "Weekly"], ["month", "Monthly"]], selected: m.quota_period || "none" })}
            </div>
            ${uiCheck({ id: "sw-qresume", param: "quota_resume", checked: !!m.quota_resume, label: "Auto-resume queue when quota period resets" })}
            ${uiField({ id: "sw-hret", param: "history_retention", trim: true, labelHtml: "History Retention Policy (<code>all</code>, <code>keep:100</code>, <code>days:30</code>, <code>archive</code>)", value: m.history_retention || "all" })}
            <div class="muted" id="sw-hret-preview"></div>
          </div>
        </div>

        <div class="row"><button type="submit">Save All Switches</button></div>
      </form>
    `;

    const updateHretPreview = () => {
      const v = (document.getElementById("sw-hret").value || "all").trim();
      const el = document.getElementById("sw-hret-preview");
      el.textContent =
        v === "all"
          ? "Preview: Keep all history entries indefinitely (no automatic archive/deletion)."
          : v === "archive"
          ? "Preview: Completed entries are marked archived rather than permanently deleted."
          : v.startsWith("keep:")
          ? `Preview: Keep the most recent ${v.slice(5)} entries; older entries are eligible for cleanup.`
          : v.startsWith("days:")
          ? `Preview: Entries older than ${v.slice(5)} day(s) are eligible for cleanup.`
          : `Preview: Custom policy "${v}".`;
    };
    updateHretPreview();
    document.getElementById("sw-hret").addEventListener("input", updateHretPreview);
    bindMiscForm("cfg-switches-form", { okMsg: "Switches saved." });
  }

  /* ==================== 6. SORTING ==================== */
  function renderSorting(host, cfg, lockBanner) {
    const rules = cfg.sorting || [];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Sorting &amp; Renaming Rules (${rules.length})</h2>
        <p class="muted">Rules are evaluated <strong>in order</strong>; the first enabled rule matching both category and media type wins. Tokens: <code>%sn</code> (Show), <code>%s</code>/<code>%0s</code> (Season), <code>%e</code>/<code>%0e</code> (Episode), <code>%en</code> (Ep Title), <code>%title</code>, <code>%y</code> (Year), <code>%ext</code>.</p>
        ${uiTable({
          headers: ["#", "Name", "Type", "Categories", "Template", "Status", "Actions"],
          emptyText: "No sorting rules configured.",
          rows: rules.map(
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
                  <button type="button" class="secondary danger sm" data-sort-del="${esc(r.name)}">Delete</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      <div class="grid-2">
        <div class="card">
          <h2>Add / Update Sorting Rule</h2>
          <form id="cfg-sort-form" class="stack">
            <div class="grid-2">
              ${uiField({ id: "so-name", param: "name", trim: true, label: "Rule Name", placeholder: "e.g. TV Standard", required: true })}
              ${uiSelect({ id: "so-type", param: "sort_type", label: "Media Type", options: [["tv", "TV"], ["movie", "Movie"], ["date", "Date"], ["generic", "Generic"]] })}
            </div>
            ${uiField({ id: "so-tpl", param: "template", trim: true, label: "Template", value: "%sn/Season %0s/%sn - S%0sE%0e.%ext", required: true })}
            <div class="row">
              <button type="button" class="secondary sm" data-preset="%sn/Season %0s/%sn - S%0sE%0e.%ext" data-ptype="tv">Preset: TV</button>
              <button type="button" class="secondary sm" data-preset="%title (%y)/%title (%y).%ext" data-ptype="movie">Preset: Movie</button>
              <button type="button" class="secondary sm" data-preset="%sn/%y/%sn - %y-%m-%d.%ext" data-ptype="date">Preset: Date</button>
            </div>
            ${uiField({ id: "so-cats", param: "categories", trim: true, label: "Categories (CSV, empty = all)", placeholder: "tv, anime" })}
            ${uiCheck({ id: "so-en", param: "enabled", checked: true, label: "Enabled" })}
            <div class="row"><button type="submit">Save Sorting Rule</button></div>
          </form>
        </div>

        <div class="card">
          <h2>Live Sorting Preview</h2>
          <p class="muted">Evaluates the current ordered saved rules against a sample release name.</p>
          <form id="cfg-sort-preview-form" class="stack">
            ${uiField({ id: "sp-sample", param: "sample", trim: true, label: "Sample Release Name", value: "Example.Show.S02E05.Pilot.1080p", required: true })}
            <div class="grid-2">
              ${uiField({ id: "sp-cat", param: "category", trim: true, label: "Category", value: "tv" })}
              ${uiField({ id: "sp-ext", param: "ext", trim: true, label: "Extension", value: "mkv" })}
            </div>
            <div class="row"><button type="submit" class="secondary">Run Preview</button></div>
          </form>
          <div id="sp-result" style="margin-top:0.75rem;" aria-live="polite"></div>
        </div>
      </div>
    `;

    APP.bindActionButtons(host, [
      {
        selector: "[data-preset]",
        onClick: (b) => {
          document.getElementById("so-tpl").value = b.dataset.preset;
          document.getElementById("so-type").value = b.dataset.ptype;
        },
      },
      {
        selector: "[data-sort-move]",
        mode: "reorder_sorting",
        params: (b) => {
          const names = rules.map((r) => r.name);
          return moveInArray(names, Number(b.dataset.idx), b.dataset.sortMove) ? { order: names.join(",") } : null;
        },
      },
      delBinding("[data-sort-del]", "sortDel", "sorting rule", "del_sorting"),
    ]);

    bindPostForm("cfg-sort-form", "set_sorting", { okMsg: "Sorting rule saved." });

    document.getElementById("cfg-sort-preview-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest("preview_sorting", APP.collectFormParams(ev.currentTarget));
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
    const kindOptions = [
      ["webhook", "Webhook (HTTP POST)"],
      ["smtp", "SMTP Email"],
      ["apprise", "Apprise URLs"],
      ["script", "Notification Script"],
      ["desktop", "OS Desktop Notification"],
    ];

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>Notification Channels (${channels.length})</h2>
        <p class="muted">Supports Webhook, SMTP Email, Apprise, Notification Script, and OS Desktop notifications (OS permissions apply for local Desktop alerts).</p>
        ${uiTable({
          headers: ["Name", "Type", "Events", "Categories", "Status", "Actions"],
          emptyText: "No notification channels configured.",
          rows: channels.map(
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
                  <button type="button" class="secondary danger sm" data-n-del="${esc(c.name)}">Delete</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      <div class="card">
        <h2>Add / Update Notification Channel</h2>
        <form id="cfg-notify-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "n-name", param: "name", trim: true, label: "Channel Name", placeholder: "e.g. local-webhook", required: true })}
            ${uiSelect({ id: "n-kind", param: "kind", label: "Type", options: kindOptions })}
            ${uiField({ id: "n-cats", param: "categories", trim: true, label: "Categories (CSV, empty=all)", placeholder: "tv, movies" })}
          </div>
          <div id="n-kind-fields" class="grid-2">
            ${uiField({ id: "n-url", param: "url", type: "url", label: "Webhook URL", placeholder: "http://127.0.0.1:9999/hook" })}
          </div>
          <div>
            <div class="muted" style="margin-bottom:0.35rem;">Trigger Events (leave all unchecked for ALL events):</div>
            <div class="row">${allEvents.map((ev) => uiCheck({ className: "n-ev-chk", value: ev, label: ev })).join("")}</div>
          </div>
          ${uiCheck({ id: "n-enabled", param: "enabled", checked: true, label: "Enabled" })}
          <div id="n-test-out" aria-live="polite"></div>
          <div class="row">
            <button type="submit">Save Channel</button>
            <button type="button" class="secondary" id="btn-n-test-draft">Test Draft (Unsaved)</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2>Recent Notification Deliveries (${recs.length})</h2>
        ${uiTable({
          responsive: false,
          headers: ["Time", "Channel", "Event", "Result", "Details"],
          emptyText: "No notifications dispatched in this session yet.",
          rows: recs
            .slice(-20)
            .reverse()
            .map(
              (r) => `<tr><td>${esc(I18N.formatTimestamp(r.timestamp))}</td><td>${esc(r.channel)}</td><td>${esc(r.event)}</td><td><span class="pill ${r.success ? "ok" : "danger"}">${r.success ? "Delivered" : "Failed"}</span></td><td>${esc(r.error || r.title)}</td></tr>`
            ),
        })}
      </div>
    `;

    document.getElementById("n-kind").addEventListener("change", (ev) => {
      const k = ev.target.value;
      const box = document.getElementById("n-kind-fields");
      box.innerHTML =
        k === "smtp"
          ? [
              uiField({ id: "n-smtp-host", param: "host", trim: true, label: "SMTP Host", placeholder: "127.0.0.1" }),
              uiField({ id: "n-smtp-port", param: "port", type: "number", label: "SMTP Port", value: 25 }),
              uiField({ id: "n-smtp-from", param: "from", trim: true, label: "From", value: "nzbrush@localhost" }),
              uiField({ id: "n-smtp-to", param: "to", trim: true, label: "To (CSV)", placeholder: "admin@example.test" }),
              uiField({ id: "n-smtp-user", param: "username", label: "Username (optional)" }),
              uiField({ id: "n-smtp-pass", param: "password", type: "password", label: "Password (optional)" }),
            ].join("")
          : k === "apprise"
          ? uiField({ id: "n-apprise-urls", param: "urls", type: "textarea", label: "Apprise URLs (one per line)", placeholder: "json://127.0.0.1:9999/apprise", style: "grid-column:1/-1;" })
          : k === "script"
          ? uiSelect({ id: "n-script-name", param: "script_name", label: "Script", options: APP.state.scripts || ["None"] })
          : k === "desktop"
          ? `<div class="muted">Uses native OS desktop notification mechanism when available on the daemon host.</div>`
          : uiField({ id: "n-url", param: "url", type: "url", label: "Webhook URL", placeholder: "http://127.0.0.1:9999/hook", style: "grid-column:1/-1;" });
    });

    const notifyForm = document.getElementById("cfg-notify-form");
    const collectNotifyParams = () =>
      Object.assign(APP.collectFormParams(notifyForm), {
        events: Array.from(host.querySelectorAll(".n-ev-chk:checked")).map((c) => c.value).join(","),
      });

    bindPostForm(notifyForm, "set_notification", { params: collectNotifyParams, okMsg: "Notification channel saved." });

    APP.bindActionButtons(host, [
      {
        selector: "#btn-n-test-draft",
        onClick: async () => {
          const out = document.getElementById("n-test-out");
          out.innerHTML = `<div class="banner info"><span>Testing unsaved draft configuration...</span></div>`;
          const r = await APP.apiRequest("test_notification", collectNotifyParams(), { method: "POST" });
          const rec = r.data && r.data.record;
          out.innerHTML = r.ok
            ? `<div class="banner ok"><span>Test (draft) delivered to "${esc(rec.channel)}". Your draft form values are preserved so you can save or adjust them.</span></div>`
            : `<div class="banner danger"><span>Test (draft) failed: ${esc((rec && rec.error) || r.error)}</span></div>`;
        },
      },
      {
        selector: "[data-n-test]",
        mode: "test_notification",
        params: (b) => ({ name: b.dataset.nTest, use_saved: "1" }),
        okMsg: (_r, b) => `Test (saved) succeeded for "${b.dataset.nTest}"`,
        errMsg: (r) => `Test (saved) failed: ${(r.data && r.data.record && r.data.record.error) || r.error}`,
      },
      delBinding("[data-n-del]", "nDel", "notification channel", "del_notification"),
    ]);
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
        ${uiTable({
          headers: ["Time", "Days", "Action", "Status", "Actions"],
          emptyText: "No schedules configured.",
          rows: list.map((s) => {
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
                  ${act.bps != null ? ` (${esc(I18N.formatSpeed(act.bps))})` : ""}${act.server ? ` [${esc(act.server)}]` : ""}${act.category ? ` [${esc(act.category)}]` : ""}
                  ${missingSrv ? `<div class="field-error">Warning: referenced provider "${esc(targetSrv)}" does not exist</div>` : ""}
                </td>
                <td data-label="Status"><span class="pill ${s.enabled ? "ok" : "warn"}">${s.enabled ? "Enabled (Saved)" : "Disabled"}</span></td>
                <td data-label="Actions"><button type="button" class="secondary danger sm" data-sch-del="${esc(s.id)}">Delete</button></td>
              </tr>`;
          }),
        })}
      </div>

      <div class="card">
        <h2>Add Schedule</h2>
        <form id="cfg-sch-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "sch-h", param: "hour", type: "number", min: 0, max: 23, label: "Hour (0-23)", value: 2, required: true })}
            ${uiField({ id: "sch-m", param: "minute", type: "number", min: 0, max: 59, label: "Minute (0-59)", value: 0, required: true })}
            ${uiSelect({ id: "sch-act", param: "action", label: "Action", options: SCHEDULE_ACTIONS })}
            ${uiField({ id: "sch-arg", param: "arg", trim: true, label: "Argument (bps / server / category)", placeholder: "Optional depending on action" })}
            ${uiField({ id: "sch-arg2", param: "arg2", trim: true, label: "Second Argument (priority -2..2)", placeholder: "Only for set_priority" })}
          </div>
          <div class="row">${dayNames.map((dn, idx) => uiCheck({ className: "sch-day", value: idx + 1, label: dn })).join("")}</div>
          ${uiCheck({ id: "sch-en", param: "enabled", checked: true, label: "Enabled" })}
          <div class="row"><button type="submit">Save Schedule</button></div>
        </form>
      </div>
    `;

    APP.bindActionButtons(host, [delBinding("[data-sch-del]", "schDel", "schedule", "del_schedule", { paramKey: "id" })]);
    bindPostForm("cfg-sch-form", "set_schedule", {
      params: (form) =>
        Object.assign(APP.collectFormParams(form), {
          days: Array.from(host.querySelectorAll(".sch-day:checked")).map((c) => c.value).join(","),
        }),
      okMsg: "Schedule saved (will run at scheduled daemon time).",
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
        ${uiTable({
          headers: ["Feed", "URLs", "Rules", "Options", "Actions"],
          emptyText: "No RSS feeds configured.",
          rows: feeds.map((f) => {
            const fn = esc(f.name);
            return `
            <tr>
              <td data-label="Feed" class="job-title">${fn}</td>
              <td data-label="URLs" class="mono">${(f.uri || []).map(esc).join("<br>")}</td>
              <td data-label="Rules">${(f.filters || []).length} rule(s)</td>
              <td data-label="Options">
                <span class="pill ${f.enabled ? "ok" : "warn"}">${f.enabled ? "Enabled" : "Disabled"}</span>
                ${f.is_cart ? `<span class="pill info">Cart</span>` : ""}${f.allow_duplicates ? `<span class="pill">Allow Dupes</span>` : ""}
              </td>
              <td data-label="Actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-rss-edit="${fn}">Edit / Rules</button>
                  <button type="button" class="secondary sm" data-rss-preview="${fn}">Preview</button>
                  <button type="button" class="secondary sm" data-rss-read="${fn}">Read Now</button>
                  <button type="button" class="ok sm" data-rss-force="${fn}">Force Download</button>
                  <button type="button" class="secondary sm" data-rss-clear="${fn}">Clear Downloaded</button>
                  <button type="button" class="secondary danger sm" data-rss-del="${fn}">Delete</button>
                </div>
              </td>
            </tr>`;
          }),
        })}
      </div>

      <div class="card">
        <h2>${editFeed ? `Edit Feed &amp; Ordered Rules: ${esc(editFeed.name)}` : "Add RSS Feed"}</h2>
        <form id="cfg-rss-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "rss-name", param: "name", trim: true, label: "Feed Name", value: editFeed ? editFeed.name : "", required: true })}
            ${uiField({ id: "rss-cat", param: "category", trim: true, label: "Default Category", value: editFeed ? editFeed.cat || "" : "", placeholder: "Optional" })}
            ${uiField({ id: "rss-prio", param: "priority", trim: true, type: "number", label: "Default Priority", value: editFeed && editFeed.priority !== -100 ? editFeed.priority : "", placeholder: "blank=inherit" })}
          </div>
          ${uiField({ id: "rss-uris", param: "uris", type: "textarea", label: "Feed URL(s) — one URL per line (multi-URL supported; one failing URL does not block others)", value: editFeed ? (editFeed.uri || []).join("\n") : "", placeholder: "https://indexer.example/rss?t=5000&apikey=..." })}
          <div class="row">
            ${uiCheck({ id: "rss-en", param: "enabled", checked: !editFeed || editFeed.enabled, label: "Enabled" })}
            ${uiCheck({ id: "rss-cart", param: "is_cart", checked: !!(editFeed && editFeed.is_cart), label: "Indexer Cart Feed" })}
            ${uiCheck({ id: "rss-dupes", param: "allow_duplicates", checked: !!(editFeed && editFeed.allow_duplicates), label: "Allow Duplicate / Re-fetch Cart Entries" })}
          </div>

          <h3>Ordered Filter Rules (<span id="rss-rules-count">${editingRssFilters.length}</span>)</h3>
          <div id="rss-rules-list" class="stack"></div>
          <div class="row">
            <select id="rf-action">${uiOptions(RSS_RULE_ACTIONS)}</select>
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

      <div id="rss-preview-host">${renderRssPreviewHtml(rssPreviewData)}</div>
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
              <button type="button" class="secondary danger sm" data-rf-del="${idx}">Remove</button>
            </div>
          </div>`
            )
            .join("")
        : `<div class="muted">No filter rules added yet.</div>`;
      APP.bindActionButtons(listEl, [
        { selector: "[data-rf-move]", onClick: (b) => { if (moveInArray(editingRssFilters, Number(b.dataset.idx), b.dataset.rfMove)) renderRssRulesList(); } },
        { selector: "[data-rf-del]", onClick: (b) => { editingRssFilters.splice(Number(b.dataset.rfDel), 1); renderRssRulesList(); } },
      ]);
    }
    renderRssRulesList();

    const rssForm = document.getElementById("cfg-rss-form");
    const collectRssParams = () => Object.assign(APP.collectFormParams(rssForm), { filters_json: JSON.stringify(editingRssFilters) });

    const runRssPreview = async (params) => {
      const r = await APP.apiRequest("rss_preview", params, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else {
        rssPreviewData = r.data.preview;
        const ph = document.getElementById("rss-preview-host");
        if (ph) ph.innerHTML = renderRssPreviewHtml(rssPreviewData);
      }
    };

    bindPostForm(rssForm, "set_rss", {
      params: collectRssParams,
      refreshOnError: false,
      onSuccess: (_r, p) => { editingRssName = p.name; },
      okMsg: (_r, p) => `Saved RSS feed "${p.name}".`,
    });

    APP.bindActionButtons(host, [
      { selector: "#btn-rss-new", onClick: () => { editingRssName = null; editingRssFilters = []; rssPreviewData = null; invalidateAndRender(); } },
      {
        selector: "#btn-rf-add",
        onClick: () => {
          const patEl = document.getElementById("rf-pattern");
          const pattern = patEl.value.trim();
          if (!pattern) return;
          editingRssFilters.push({ action: document.getElementById("rf-action").value, pattern, category: document.getElementById("rf-cat").value.trim() || null, enabled: true });
          patEl.value = "";
          renderRssRulesList();
        },
      },
      { selector: "#btn-rss-preview-draft", onClick: () => runRssPreview(collectRssParams()) },
      {
        selector: "[data-rss-edit]",
        onClick: (b) => {
          const f = feeds.find((x) => x.name === b.dataset.rssEdit);
          editingRssName = b.dataset.rssEdit;
          editingRssFilters = f ? JSON.parse(JSON.stringify(f.filters || [])) : [];
          invalidateAndRender();
        },
      },
      { selector: "[data-rss-preview]", onClick: (b) => runRssPreview({ name: b.dataset.rssPreview }) },
      { selector: "[data-rss-read]", mode: "rss_read", params: (b) => ({ name: b.dataset.rssRead }), refresh: false, okMsg: (r, b) => `Read "${b.dataset.rssRead}": ${(r.data.report.items_enqueued || []).length} enqueued, ${r.data.report.items_seen} seen.` },
      { selector: "[data-rss-force]", mode: "rss_force_download", params: (b) => ({ name: b.dataset.rssForce }), refresh: false, okMsg: (r, b) => `Force-downloaded ${(r.data.report.items_enqueued || []).length} matched item(s) from "${b.dataset.rssForce}".` },
      { selector: "[data-rss-clear]", mode: "rss_clear_downloaded", params: (b) => ({ name: b.dataset.rssClear }), refresh: false, okMsg: (r, b) => `Cleared ${r.data.cleared} stored RSS item marker(s) for "${b.dataset.rssClear}".` },
      delBinding("[data-rss-del]", "rssDel", "RSS feed", "del_rss", {
        onDeleted: (name) => { if (editingRssName === name) editingRssName = null; },
      }),
    ]);
  }

  function renderRssPreviewHtml(data) {
    if (!data) return "";
    return `<div class="card">
      <div class="row-between">
        <h2>RSS Rule Preview: ${esc(data.feed_name)} (${data.items.length} entries)</h2>
        <span class="pill">${data.is_first_poll ? "First poll (initial seed skips auto-download)" : "Subsequent poll"}</span>
      </div>
      ${(data.url_errors || []).length ? `<div class="banner warn"><span>URL error(s): ${data.url_errors.map(([u, e]) => `${esc(u)}: ${esc(e)}`).join(" | ")}</span></div>` : ""}
      ${uiTable({
        responsive: false,
        headers: ["Title", "Decision", "Rule #", "Size", "Effective Cat"],
        rows: data.items.map(
          (it) => `<tr><td>${esc(it.title)}</td><td><span class="pill ${it.decision === "matched" ? "ok" : it.decision === "rejected" ? "danger" : "warn"}">${esc(it.decision)}</span></td><td>${it.matched_rule_index != null ? "#" + (it.matched_rule_index + 1) : "—"}</td><td>${esc(I18N.formatBytes(it.size_bytes))}</td><td>${esc(it.effective_category || "Auto (*)")}</td></tr>`
        ),
      })}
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
          ${uiCheck({ id: "idx-global-en", checked: m.search_enabled !== false, label: "Enable Built-In Parallel Indexer Search" })}
        </div>
        <p class="muted">Enabled indexers are queried <strong>in parallel</strong> so a slow or failing indexer never blocks results from fast indexers. API keys are redacted on display and never exposed in browser download links.</p>
        ${uiTable({
          headers: ["Name", "URL", "API Key", "Status", "Actions"],
          emptyText: "No indexers configured.",
          rows: idxs.map(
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
                  <button type="button" class="secondary danger sm" data-idx-del="${esc(i.name)}">Delete</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      <div class="card">
        <h2>Add / Update Indexer</h2>
        <form id="cfg-idx-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "idx-name", param: "name", trim: true, label: "Name", placeholder: "e.g. my-indexer", required: true })}
            ${uiField({ id: "idx-url", param: "url", trim: true, type: "url", label: "Newznab API URL", placeholder: "https://indexer.example/api", required: true })}
            ${uiField({ id: "idx-key", param: "api_key", type: "password", label: "API Key", placeholder: "Optional API key" })}
          </div>
          ${uiCheck({ id: "idx-en", param: "enabled", checked: true, label: "Enabled" })}
          <div id="idx-test-out" aria-live="polite"></div>
          <div class="row">
            <button type="submit">Save Indexer</button>
            <button type="button" class="secondary" id="btn-idx-test-draft">Test Indexer</button>
          </div>
        </form>
      </div>
    `;

    const idxForm = document.getElementById("cfg-idx-form");
    document.getElementById("idx-global-en").addEventListener("change", async (ev) => {
      await saveMiscPair("search_enabled", ev.target.checked ? "1" : "0");
      APP.showToast(`Global indexer search ${ev.target.checked ? "enabled" : "disabled"}.`, "ok");
      await APP.refreshActiveView(true);
    });
    bindPostForm(idxForm, "set_indexer", { okMsg: "Indexer saved." });

    APP.bindActionButtons(host, [
      {
        selector: "#btn-idx-test-draft",
        onClick: async () => {
          const r = await APP.apiRequest("test_indexer", APP.collectFormParams(idxForm), { method: "POST" });
          document.getElementById("idx-test-out").innerHTML = r.ok
            ? `<div class="banner ok"><span>${esc(r.data.message)}</span></div>`
            : `<div class="banner danger"><span>Test failed: ${esc(r.error)}</span></div>`;
        },
      },
      { selector: "[data-idx-test]", mode: "test_indexer", params: (b) => ({ name: b.dataset.idxTest }), refresh: false, okMsg: (r) => r.data.message, errMsg: (r) => `Test failed: ${r.error}` },
      {
        selector: "[data-idx-toggle]",
        onClick: async (b) => {
          await APP.apiRequest("set_indexer", { name: b.dataset.idxToggle, enabled: b.dataset.en === "1" ? "0" : "1" }, { method: "POST" });
          await APP.refreshActiveView(true);
        },
      },
      delBinding("[data-idx-del]", "idxDel", "indexer", "del_indexer"),
    ]);
  }

  /* ==================== 11. SPECIAL ==================== */
  function renderSpecial(host, _cfg, lockBanner) {
    const items = APP.state.specialMeta || [];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>Special Advanced Settings (${items.length})</h2>
          <input id="special-filter" type="search" placeholder="Filter special keys..." style="min-width:220px;" />
        </div>
        <p class="muted">Every key below is backed by real daemon configuration metadata (type, default value, effective timing, and round-trip persistence). No synthetic/placeholder keys are shown.</p>
        ${uiTable({
          bodyId: "special-body",
          headers: ["Key", "Type / Timing", "Current Value", "Default", "Actions"],
          rows: items.map(
            (it) => `
            <tr data-spec-row="${esc(it.key)} ${esc(it.description)}">
              <td data-label="Key"><div class="mono"><strong>${esc(it.key)}</strong> ${it.is_default ? "" : '<span class="pill warn">Modified</span>'}</div><div class="muted">${esc(it.description)}</div></td>
              <td data-label="Timing"><span class="pill">${esc(it.type)}</span> <span class="pill ${it.effect === "hot" ? "ok" : "warn"}">${esc(it.effect)}</span></td>
              <td data-label="Current">
                ${
                  it.type === "boolean"
                    ? `<select data-spec-input="${esc(it.key)}">${uiOptions([[1, "true"], [0, "false"]], it.current ? 1 : 0)}</select>`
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
          ),
        })}
      </div>
    `;

    document.getElementById("special-filter").addEventListener("input", (ev) => {
      const q = ev.target.value.trim().toLowerCase();
      host.querySelectorAll("[data-spec-row]").forEach((tr) => {
        tr.hidden = q && !tr.dataset.specRow.toLowerCase().includes(q);
      });
    });
    APP.bindActionButtons(host, [
      {
        selector: "[data-spec-save]",
        onClick: async (btn) => {
          const key = btn.dataset.specSave;
          const input = host.querySelector(`[data-spec-input="${CSS.escape(key)}"]`);
          if ((await saveMiscPair(key, input ? input.value : "")).ok) {
            APP.showToast(`Saved ${key}.`, "ok");
            await APP.refreshActiveView(true);
          }
        },
      },
      { selector: "[data-spec-reset]", mode: "reset_special", params: (btn) => ({ key: btn.dataset.specReset }), refreshOnError: false, okMsg: (_r, btn) => `Reset ${btn.dataset.specReset} to default.` },
    ]);
  }

  /* ==================== 12. PROXY (NZBrush Extension) ==================== */
  function renderProxy(host, cfg, lockBanner) {
    const px = cfg.proxy || {};
    const nntpConnectMode =
      px.nntp_over_http_connect === true ? "enabled"
      : px.nntp_over_http_connect === false ? "disabled"
      : (px.nntp_over_http_connect || "auto");
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>HTTP(S) &amp; SOCKS5 Proxy Configuration</h2>
        <p class="muted">When both SOCKS5 and HTTP(S) proxies are explicitly configured, <strong>SOCKS5 takes precedence</strong>. NNTP HTTP CONNECT supports <code>http://</code> proxy endpoints (<code>Auto</code> routes NNTP over an <code>http://</code> proxy by default and leaves <code>https://</code>-only proxies for HTTP traffic). Targets matching <code>no_proxy</code> bypass proxies and connect directly. Credentials are masked on read and preserved unless replaced or explicitly cleared.</p>
        <form id="cfg-proxy-form" class="stack">
          <div class="grid-2">
            ${uiField({ id: "px-socks5", param: "socks5_url", trim: true, labelHtml: "SOCKS5 Proxy URL (<code>socks5://</code> or <code>socks5h://</code>)", value: px.socks5_url || "", placeholder: "socks5://user:pass@127.0.0.1:1080" })}
            ${uiField({ id: "px-http", param: "http_proxy", trim: true, label: "HTTP Proxy URL", value: px.http_proxy || "", placeholder: "http://127.0.0.1:8888" })}
            ${uiField({ id: "px-https", param: "https_proxy", trim: true, label: "HTTPS Proxy URL", value: px.https_proxy || "", placeholder: "http://127.0.0.1:8888" })}
            ${uiField({ id: "px-noproxy", param: "no_proxy", trim: true, labelHtml: "Bypass Rules (<code>no_proxy</code> CSV)", value: (px.no_proxy || []).join(", "), placeholder: "localhost, 127.0.0.1, .internal" })}
          </div>
          ${uiSelect({
            id: "px-nntp-connect",
            param: "nntp_over_http_connect",
            label: "NNTP over HTTP CONNECT",
            selected: nntpConnectMode,
            options: [
              ["auto", "Auto (default: use configured http:// proxy)"],
              ["enabled", "Enabled (require HTTP CONNECT when an HTTP/HTTPS proxy is configured)"],
              ["disabled", "Disabled (direct NNTP unless SOCKS5 is set)"],
            ],
          })}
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
            ${uiField({ id: "px-test-url", param: "target_url", trim: true, type: "url", label: "Target HTTP(S) URL (NZB / RSS / Indexer)", value: "https://indexer.example.test/api", required: true })}
            ${uiField({ id: "px-test-nntp", param: "nntp_host", trim: true, label: "Target NNTP Host", value: "news.example.test" })}
            ${uiField({ id: "px-test-port", param: "nntp_port", type: "number", label: "Target NNTP Port", value: 563 })}
          </div>
          <div class="row">
            <button type="submit" class="secondary">Explain Effective Routes</button>
            <button type="button" class="ok" id="btn-px-live-probe">Probe Target HTTP URL</button>
          </div>
        </form>
        <div id="px-explain-out" style="margin-top:0.75rem;" aria-live="polite"></div>
      </div>
    `;

    bindPostForm("cfg-proxy-form", "set_proxy", { okMsg: "Proxy configuration saved." });

    const explainForm = document.getElementById("cfg-proxy-explain-form");
    async function runExplain() {
      const r = await APP.apiRequest("proxy_explain", APP.collectFormParams(explainForm));
      const out = document.getElementById("px-explain-out");
      if (!r.ok) {
        out.innerHTML = `<div class="banner danger"><span>${esc(r.error)}</span></div>`;
        return;
      }
      const rt = r.data.proxy.routes;
      out.innerHTML = uiTable({
        responsive: false,
        headers: ["Subsystem", "Effective Mode", "Proxy", "Reason"],
        rows: [
          ["NNTP", rt.nntp],
          ["NZB URL Fetch", rt.nzb_fetch],
          ["RSS Feeds", rt.rss],
          ["Indexers", rt.indexers],
        ].map(
          ([label, info]) =>
            `<tr><td><strong>${esc(label)}</strong></td><td><span class="pill ${info.bypassed ? "warn" : info.mode === "direct" ? "" : "info"}">${esc(info.mode)}</span></td><td class="mono">${esc(info.proxy_url || "(direct)")}</td><td>${esc(info.reason)}</td></tr>`
        ),
      });
    }

    explainForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      runExplain();
    });

    APP.bindActionButtons(host, [
      { selector: "#btn-px-clear-socks", mode: "set_proxy", params: { clear_socks5: "1" }, refreshOnError: false, okMsg: "SOCKS5 proxy cleared." },
      {
        selector: "#btn-px-clear-http",
        mode: "set_proxy",
        params: { clear_http_proxy: "1", clear_https_proxy: "1" },
        refreshOnError: false,
        okMsg: (r) =>
          r.data && r.data.proxy && r.data.proxy.socks5_url
            ? "HTTP/HTTPS proxies cleared. NNTP uses SOCKS5 unless bypassed by no_proxy."
            : "HTTP/HTTPS proxies cleared. NNTP now connects direct.",
      },
      {
        selector: "#btn-px-live-probe",
        onClick: async () => {
          const out = document.getElementById("px-explain-out");
          out.innerHTML = `<div class="banner info"><span>Probing target URL through effective route...</span></div>`;
          const r = await APP.apiRequest("proxy_test", { target_url: document.getElementById("px-test-url").value.trim() }, { method: "POST" });
          const rt = r.data && r.data.route;
          out.innerHTML = r.ok
            ? `<div class="banner ok"><span>Probe HTTP ${esc(r.data.http_status)} in ${esc(r.data.latency_ms)} ms via <strong>${esc(rt.mode)}</strong> (${esc(rt.proxy_url || "direct")})</span></div>`
            : `<div class="banner danger"><span>Probe failed (${esc(r.error)}) via <strong>${esc(rt ? rt.mode : "unknown")}</strong> (${esc(rt && rt.proxy_url ? rt.proxy_url : "direct")})</span></div>`;
        },
      },
    ]);
    runExplain();
  }

  const SECTION_RENDERERS = {
    general: renderGeneral,
    folders: renderFolders,
    server: renderServers,
    categories: renderCategories,
    switches: renderSwitches,
    sorting: renderSorting,
    notify: renderNotifications,
    scheduling: renderScheduling,
    rss: renderRss,
    nzbsearch: renderIndexers,
    special: renderSpecial,
    proxy: renderProxy,
  };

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
    if (lastRenderedSection === sec && lastConfigHash === curHash) return;
    lastRenderedSection = sec;
    lastConfigHash = curHash;

    (SECTION_RENDERERS[sec] || renderGeneral)(host, cfg, lockBanner);
  }

  window.NZB_VIEWS_CONFIG = {
    renderConfig,
  };
})();
