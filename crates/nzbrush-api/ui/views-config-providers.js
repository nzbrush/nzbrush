(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const CFG = window.NZB_VIEWS_CONFIG_SHARED;
  const { esc, uiField, uiSelect, uiCheck, uiTable, bindPostForm } = APP;
  const {
    listField,
    revealEditor,
    invalidateHash,
    invalidateAndRender,
    getCreatingSection,
    setCreatingSection,
    confirmChange,
    confirmClear,
    confirmConfigDelete,
    delBinding,
    saveMiscPair,
    bindSave,
    timingNote,
  } = CFG;

  const confirmProxyRemoval = btn => confirmChange(btn,
    I18N.t("This removes the saved proxy settings. New connections may go directly to the destination."));

  let editingServerName = null;
  let editingIndexer = null;

  // Keep the lock across table re-renders, never retaining credentials or URLs.
  const indexerTests = new Map();
  function indexerTestKey(btn) {
    return (btn.dataset.idxTest ?? editingIndexer?.name ?? document.getElementById("idx-name")?.value ?? "").trim().toLowerCase();
  }
  function syncIndexerTests() {
    for (const btn of document.querySelectorAll("[data-idx-test], #btn-idx-test-draft")) {
      const test = indexerTests.get(indexerTestKey(btn));
      const busy = Boolean(test?.pending);
      btn.disabled = Boolean(test);
      btn.setAttribute("aria-busy", String(busy));
      btn.textContent = busy ? I18N.t("Testing…")
        : btn.dataset.idxTest != null ? I18N.t("Test") : I18N.t("Test Indexer (No Save)");
    }
  }
  async function runIndexerTest(btn, action) {
    const key = indexerTestKey(btn);
    if (indexerTests.has(key)) return;
    const token = { pending: true };
    indexerTests.set(key, token);
    syncIndexerTests();
    try {
      await action();
    } finally {
      token.pending = false;
      syncIndexerTests();
      setTimeout(() => {
        if (indexerTests.get(key) !== token) return;
        indexerTests.delete(key);
        syncIndexerTests();
      }, 800);
    }
  }

  /* ==================== 3. SERVERS ==================== */
  function renderServers(host, cfg, lockBanner) {
    const inherit = I18N.t("Inherit global default");
    const policyOptions = [[ "inherit", inherit ], ["1", I18N.t("Enabled")], ["0", I18N.t("Disabled")]];
    const modes = [["inherit", inherit], ["1", I18N.t("Automatic")], ["pipelined", I18N.t("Pipelined")], ["sequential", I18N.t("Sequential")], ["0", I18N.t("Fixed depth")]];
    const policy = v => v == null ? "inherit" : String(Number(v));
    // Listed in the order the downloader tries them: priority 0 first; equal
    // priorities keep their configured order (Array.prototype.sort is stable).
    const servers = APP.byServerPriority(cfg.servers || [], (sv) => sv.priority, (sv) => sv.enabled);
    const sStats = (APP.state.serverStats && APP.state.serverStats.servers) || {};
    const liveByName = Object.fromEntries(((APP.state.status && APP.state.status.servers) || []).map((ls) => [ls.servername, ls]));
    const days = new Intl.NumberFormat(I18N.locale(), { style: "unit", unit: "day" });
    const seconds = new Intl.NumberFormat(I18N.locale(), { style: "unit", unit: "second" });
    const editing = editingServerName ? servers.find((s) => s.name === editingServerName) || null : null;
    const proxyNames = new Set(cfg.proxy?.named_proxies || []);
    if (editing?.proxy_name) proxyNames.add(editing.proxy_name);
    const serverLabel = id => servers.find(s => s.name === id)?.displayname || id;
    const showServerForm = getCreatingSection() === "server" || Boolean(editing);

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.configLabel("server"))} (${servers.length})</h2>
          <div class="row">
            <button type="button" class="primary sm" id="btn-srv-new">${esc(I18N.t("Add Server"))}</button>
            ${servers.length ? `<button type="button" class="ghost icon-btn sm" id="btn-srv-more" aria-haspopup="menu" aria-expanded="${APP.isMenuOpen("btn-srv-more")}" aria-label="${esc(I18N.t("More actions"))}" title="${esc(I18N.t("More actions"))}"><svg class="icon" aria-hidden="true"><use href="#i-more"/></svg></button>` : ""}
          </div>
        </div>
        <p class="muted">${esc(I18N.t("Connection settings apply to new connections. Active transfers may continue on existing connections."))}</p>
        ${uiTable({
          headers: [I18N.t("Server"), I18N.t("Host"), I18N.t("Status / Live Conns"), I18N.t("Priority / Policy"), I18N.t("Usage & Articles"), I18N.t("Actions")],
          emptyText: I18N.t("No servers configured."),
          rows: servers.map((sv) => {
            const st = sStats[sv.name] || {};
            const live = liveByName[sv.name] || {};
            const triedSum = Object.values(st.articles_tried || {}).reduce((a, b) => a + Number(b || 0), 0);
            const failedSum = Object.values(st.articles_failed || {}).reduce((a, b) => a + Number(b || 0), 0);
            const availText =
              triedSum === 0
                ? I18N.t("Unknown (0 tried)")
                : `${Number(st.availability ?? 100).toFixed(1)}% (${triedSum - failedSum}/${triedSum}, ${I18N.t("Failed")} ${failedSum})`;
            const policyTags = [
              sv.enabled ? `<span class="pill ok">${esc(I18N.t("Enabled"))}</span>` : `<span class="pill">${esc(I18N.t("Disabled"))}</span>`,
              sv.use_proxy === false ? `<span class="pill">${esc(I18N.t("Direct"))}</span>` : sv.proxy_name ? `<span class="pill">${esc(I18N.t("Proxy"))} · ${esc(sv.proxy_name)}</span>` : "",
              sv.required ? `<span class="pill">${esc(I18N.t("Required server"))}</span>` : "",
              sv.optional ? `<span class="pill">${esc(I18N.t("Optional"))}</span>` : "",
              sv.ssl ? `<span class="pill info">TLS(${sv.ssl_verify})</span>` : `<span class="pill">${esc(I18N.t("Plain"))}</span>`,
            ]
              .filter(Boolean)
              .join(" ");
            const sn = esc(sv.name);
            return `
              <tr>
                <td data-label="${esc(I18N.t("Server"))}" class="col-job"><div class="job-title">${esc(sv.displayname || sv.name)}</div>${sv.expire_date ? `<div class="muted mono">${esc(I18N.t("Expiry date"))} ${esc(sv.expire_date)}</div>` : ""}</td>
                <td data-label="${esc(I18N.t("Host"))}" class="mono server-host"><span>${esc(sv.host)}<span class="server-port">:${esc(sv.port)}</span></span></td>
                <td data-label="${esc(I18N.t("Live Conns"))}">
                  <div>${policyTags}</div>
                  <div class="muted">${esc(I18N.t("Active"))}: ${Number(live.serveractiveconn || 0)}/${sv.connections} (${esc(I18N.t("Idle"))} ${Number(live.serveridleconn || 0)}) · ${esc(I18N.formatSpeed(live.serverbps || 0))}</div>
                  ${live.pipeline?.pipeline_blocked ? `<div class="field-error">${esc(I18N.t("Pipelining rejected · Server suspended"))}</div>` : live.pipeline?.pipeline_rejected ? `<div class="muted">${esc(I18N.t("Pipelining rejected · Sequential"))}</div>` : ""}
                  ${live.servererror ? `<div class="field-error">${esc(live.servererror)}</div>` : ""}
                </td>
                <td data-label="${esc(I18N.t("Priority / Policy"))}" class="server-policy">
                  <div>${esc(I18N.t("Priority"))} ${esc(sv.priority)}</div>
                  <div>${esc(I18N.t("Retention"))} ${esc(sv.retention ? days.format(sv.retention) : I18N.t("No retention limit"))}</div>
                  <div>${esc(I18N.t("Timeout"))} ${esc(seconds.format(sv.timeout ?? 30))}</div>
                </td>
                <td data-label="${esc(I18N.t("Usage"))}"><div>${esc(I18N.t("Total"))} ${esc(I18N.formatBytes(st.total || 0))} (${esc(I18N.t("Today"))} ${esc(I18N.formatBytes(st.day || 0))})</div><div class="muted">${esc(availText)}</div></td>
                <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                  <div class="action-group">
                    <button type="button" class="secondary sm" data-srv-edit="${sn}">${esc(I18N.t("editJob"))}</button>
                    <button type="button" class="secondary sm" data-srv-toggle="${sn}" data-enabled="${sv.enabled ? "1" : "0"}">${sv.enabled ? I18N.t("Disable") : I18N.t("Enable")}</button>
                    <button type="button" class="secondary sm" data-srv-test="${sn}">${esc(I18N.t("Test"))}</button>
                    <button type="button" class="secondary caution sm" data-srv-reset="${sn}">${esc(I18N.t("Clear Stats"))}</button>
                    <button type="button" class="secondary danger sm" data-srv-del="${sn}">${esc(I18N.t("delete"))}</button>
                  </div>
                </td>
              </tr>`;
          }),
        })}
      </div>

      ${
        showServerForm
          ? `<div class="card">
        <h2>${editing ? esc(I18N.t("Edit server: {name}", { name: serverLabel(editing.name) })) : esc(I18N.t("Add Server"))}</h2>
        <p class="muted">${
          editing
            ? I18N.t("Leave credentials blank to keep them. Select Clear to remove them.")
            : I18N.t("Configure a new NNTP server. Use Test Connection to verify host, TLS, and credentials without saving.")
        }</p>
        <form id="cfg-server-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "srv-display", param: "display_name", trim: true, label: I18N.t("Name"), value: editing ? editing.displayname || editing.name : "" })}
            ${uiField({ id: "srv-host", param: "host", trim: true, label: I18N.t("Host (domain or IP)"), value: editing ? editing.host : "", required: true })}
            ${uiField({ id: "srv-port", param: "port", type: "number", min: 1, max: 65535, label: I18N.t("Port"), value: editing ? editing.port : 563, required: true })}
            ${uiField({ id: "srv-conns", param: "connections", type: "number", min: 1, max: 200, label: I18N.t("Connections"), value: editing ? editing.connections : 8, required: true })}
            ${uiField({ id: "srv-prio", param: "priority", type: "number", min: 0, max: 99, label: I18N.t("Priority (0 = highest)"), value: editing ? editing.priority : 0 })}
            ${uiField({ id: "srv-user", label: I18N.t("Username"), value: editing ? editing.username || "" : "", placeholder: editing && editing.username ? I18N.t("Saved") : I18N.t("Optional username") })}
            ${uiField({ id: "srv-pass", type: "password", label: I18N.t("Password"), value: "", placeholder: editing && editing.has_password ? I18N.t("Saved — leave blank to keep") : I18N.t("Optional password") })}
            ${uiSelect({ id: "srv-ssl", param: "ssl", label: "TLS", options: [[1, I18N.t("TLS Enabled")], [0, I18N.t("Plain TCP")]], selected: !editing || editing.ssl ? 1 : 0 })}
            ${uiSelect({ id: "srv-verify", param: "ssl_verify", label: I18N.t("Certificate Verification"), optionsHtml: APP.tlsVerifyOptions(editing && editing.ssl_verify != null ? editing.ssl_verify : 2) })}
            ${uiField({ id: "srv-ciphers", param: "ssl_ciphers", trim: true, label: I18N.t("TLS Ciphers (optional)"), value: editing ? editing.ssl_ciphers || "" : "" })}
            ${uiSelect({ id: "srv-ipver", param: "ip_version", label: I18N.t("IP Version"), options: [["auto", I18N.t("Automatic")], ["v4_only", I18N.t("IPv4 Only")], ["v6_only", I18N.t("IPv6 Only")]], selected: editing && editing.ip_version ? editing.ip_version : "auto" })}
            ${uiField({ id: "srv-timeout", param: "timeout_secs", type: "number", min: 1, label: I18N.t("Timeout (seconds)"), value: editing ? editing.timeout || 30 : 30 })}
            ${uiField({ id: "srv-group", param: "server_group", type: "number", min: 0, max: 65535, label: I18N.t("Shared article group"), help: I18N.t("Shared article group (skip peers on 430, 0 = off)") + " · " + I18N.t("Changes apply to new downloads"), value: editing ? editing.server_group || 0 : 0 })}
            ${uiField({ id: "srv-retention", param: "retention_days", type: "number", min: 0, label: I18N.t("Retention (days, 0=unlimited)"), value: editing ? editing.retention || 0 : 0 })}
            ${uiField({ id: "srv-expire", param: "expire_date", trim: true, label: I18N.t("Expiry Date (YYYY-MM-DD)"), value: editing ? editing.expire_date || "" : "", placeholder: "YYYY-MM-DD" })}
            ${uiField({ id: "srv-quota", param: "quota", trim: true, label: I18N.t("Quota"), help: I18N.t("Quota (e.g. 500G or blank)"), value: editing ? editing.quota || "" : "" })}
            ${uiField({ id: "srv-pipe", param: "articles_per_request", trim: true, type: "number", min: 1, max: 64, placeholder: inherit, label: I18N.t("Pipelining Override"), help: I18N.t("Pipelining Override (blank=default)"), value: editing && editing.articles_per_request != null ? editing.articles_per_request : "" })}
            ${uiSelect({ id: "srv-adapt", param: "adaptive_pipeline", label: I18N.t("NNTP request mode"), help: I18N.t("Automatic and Pipelined adapt the depth. After repeated refusals, Automatic switches to Sequential and Pipelined suspends the server until configuration reload."), options: modes, selected: ({ auto: "1", fixed: "0" })[editing?.pipeline_mode] ?? editing?.pipeline_mode ?? policy(editing?.adaptive_pipeline) })}
            ${uiField({ id: "srv-depth", param: "max_pipeline_depth", type: "number", min: 1, max: 64, placeholder: inherit, label: I18N.t("Maximum pipeline depth"), value: editing?.max_pipeline_depth || "" })}
            ${uiSelect({ id: "srv-conns-auto", param: "adaptive_connections", label: I18N.t("Adaptive connections"), options: policyOptions, selected: policy(editing?.adaptive_connections) })}
            ${uiSelect({ id: "srv-use-proxy", param: "proxy_name", label: I18N.t("NNTP proxy"), options: [["global", inherit], ["direct", I18N.t("Direct")], ...Array.from(proxyNames, name => [name, name])], selected: editing?.use_proxy === false ? "direct" : editing?.proxy_name || "global" })}
            ${uiField({ id: "srv-notes", param: "notes", label: I18N.t("Notes"), value: editing ? editing.notes || "" : "" })}
          </div>
          <div class="row">
            ${uiCheck({ id: "srv-enabled", param: "enabled", checked: !editing || editing.enabled, label: I18N.t("Enabled") })}
            ${uiCheck({ id: "srv-required", param: "required", checked: !!(editing && editing.required), label: I18N.t("Pause the queue if this server fails") })}
            ${uiCheck({ id: "srv-optional", param: "optional", checked: !!(editing && editing.optional), label: I18N.t("Temporarily skip this server on failure") })}
            ${uiCheck({ id: "srv-sendgroup", param: "send_group", checked: !!(editing && editing.send_group), label: I18N.t("Send GROUP") })}
            ${editing ? `${uiCheck({ id: "srv-clear-user", label: I18N.t("Clear saved username") })}${uiCheck({ id: "srv-clear-pass", label: I18N.t("Clear saved password") })}` : ""}
          </div>
          <div id="srv-test-banner" aria-live="polite"></div>
          <div class="row form-actions">
            <button type="button" data-aux class="secondary" id="btn-srv-test-form">${esc(I18N.t("Test Connection (No Save)"))}</button>
            <button type="button" class="secondary" id="btn-srv-cancel-edit">${esc(editing ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
            <button type="submit" id="btn-srv-save">${editing ? I18N.t("save") : I18N.t("Add Server")}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    const srvForm = document.getElementById("cfg-server-form");
    const mode = document.getElementById("srv-adapt");
    if (srvForm && mode) {
      const syncDepth = () => {
        document.getElementById("srv-pipe").disabled = mode.value === "sequential";
        document.getElementById("srv-depth").disabled = mode.value === "sequential";
      };
      mode.addEventListener("change", syncDepth);
      syncDepth();
    }
    let serverId = editing?.name;
    const buildServerParams = () => {
      const p = APP.collectFormParams(srvForm);
      serverId ??= APP.newServerId();
      p.name = serverId;
      p.display_name ||= p.host;
      const uVal = document.getElementById("srv-user").value;
      const pVal = document.getElementById("srv-pass").value;
      if (document.getElementById("srv-clear-user")?.checked) p.clear_username = "1";
      else if (uVal !== "" || !editing) p.username = uVal;
      if (document.getElementById("srv-clear-pass")?.checked) p.clear_password = "1";
      else if (pVal !== "") p.password = pVal;
      return p;
    };

    APP.bindActionButtons(host, [
      {
        selector: "#btn-srv-new",
        onClick: () => {
          editingServerName = null;
          setCreatingSection("server");
          revealEditor("cfg-server-form", "srv-display");
        },
      },
      {
        selector: "#btn-srv-cancel-edit",
        onClick: () => {
          editingServerName = null;
          setCreatingSection(null);
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-srv-more",
        onClick: btn => APP.openMenu(btn, [{
          label: I18N.t("Reset All Stats"), tone: "danger",
          onSelect: async trigger => {
            const title = I18N.t("Reset All Stats");
            if (await confirmChange(trigger, I18N.t("This cannot be undone."), "", title, title)) {
              await APP.postAction("reset_server_stats", { server: "all", scope: "all" }, { okMsg: I18N.t("Reset all server statistics.") });
            }
          },
        }]),
      },
      {
        selector: "[data-srv-edit]",
        onClick: (btn) => {
          setCreatingSection(null);
          editingServerName = btn.dataset.srvEdit;
          revealEditor("cfg-server-form");
        },
      },
      {
        selector: "[data-srv-toggle]",
        mode: "set_server",
        params: (btn) => ({ name: btn.dataset.srvToggle, enabled: btn.dataset.enabled === "1" ? "0" : "1" }),
        okMsg: (_r, btn) => `${serverLabel(btn.dataset.srvToggle)} · ${I18N.t(btn.dataset.enabled === "1" ? "Disabled" : "Enabled")}`,
      },
      {
        selector: "[data-srv-test]",
        onClick: async (btn) => {
          btn.disabled = true;
          const r = await APP.apiRequest("test_server", { name: btn.dataset.srvTest }, { method: "POST" });
          const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
          APP.showToast(`${I18N.t("Test")} ${serverLabel(btn.dataset.srvTest)} [${tr.category}]: ${tr.message}`, tr.ok ? "ok" : "danger", !tr.ok);
          btn.disabled = false;
        },
      },
      {
        selector: "[data-srv-reset]",
        confirm: btn => confirmClear(btn, serverLabel(btn.dataset.srvReset)),
        mode: "reset_server_stats",
        params: (btn) => ({ server: btn.dataset.srvReset, scope: "all" }),
        okMsg: (_r, btn) => I18N.t("Statistics cleared for {name}.", { name: serverLabel(btn.dataset.srvReset) }),
      },
      delBinding("[data-srv-del]", "srvDel", I18N.t("Server"), "del_server", {
        labelFor: serverLabel,
        onDeleted: (name) => { if (editingServerName === name) editingServerName = null; },
      }),
      {
        selector: "#btn-srv-test-form",
        onClick: async (btn) => {
          btn.disabled = true;
          const banner = document.getElementById("srv-test-banner");
          banner.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Testing NNTP connection (configuration will NOT be modified)..."))}</span></div>`;
          const r = await APP.apiRequest("test_server", buildServerParams(), { method: "POST" });
          const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
          banner.innerHTML = `<div class="banner ${tr.ok ? "ok" : "danger"}" role="${tr.ok ? "status" : "alert"}"><span><strong>[${esc(tr.category)}]</strong> ${esc(tr.message)} (${esc(I18N.t("Configuration unchanged"))})</span></div>`;
          btn.disabled = false;
        },
      },
    ]);

    if (srvForm) {
      bindPostForm(srvForm, "set_server", {
        params: buildServerParams,
        errMsg: (r) => r.error || I18N.t("Failed to save server"),
        refreshOnError: false,
        onSuccess: () => {
          setCreatingSection(null);
          editingServerName = null;
          invalidateHash();
        },
        okMsg: (_r, p) => I18N.t("Saved server “{name}”.", { name: p.display_name }),
      });
    }
  }

  /* ==================== 10. INDEXERS ==================== */
  function clearIndexerSecretInput() {
    const el = document.getElementById("idx-key");
    if (el) {
      el.value = "";
      el.disabled = false;
    }
    const chk = document.getElementById("idx-clear-key");
    if (chk) chk.checked = false;
  }

  function indexerTestFailure(r) {
    const d = r.data?.diagnostics;
    if (!d) return r.error;
    const parts = [d.search_probe ? "t=search" : "t=caps"];
    if (d.http_status != null) parts.push(`HTTP ${d.http_status}`);
    if (d.api_code != null) parts.push(`Newznab ${d.api_code}`);
    if (d.decoded_bytes != null) parts.push(`${d.decoded_bytes} B`);
    if (r.data.latency_ms != null) parts.push(`${r.data.latency_ms} ms`);
    const hint = d.connection?.page_hint;
    if (hint === "challenge") parts.push(I18N.t("Possible browser verification"));
    else if (hint === "login") parts.push(I18N.t("Possible login page"));
    else if (hint === "captcha") parts.push(I18N.t("Possible CAPTCHA"));
    else if (hint === "denied" || d.http_status === 403) parts.push(I18N.t("Access denied by the server"));
    else if (d.stage === "html" || hint === "html") parts.push(I18N.t("Received an HTML page. Check the API URL and access restrictions."));
    else if (d.stage === "parse") parts.push(I18N.t("Invalid XML response. Check the API URL."));
    else if (d.http_status === 404) parts.push(I18N.t("Domain only? NZBrush adds /api. Custom paths stay unchanged. Testing sends up to two requests."));
    else parts.push(r.error);
    return parts.join(" · ");
  }

  function indexerTestPath(data, input) {
    const c = data?.diagnostics?.connection;
    if (!c) return "";
    let path = c.path;
    // Only display custom paths already visible in the form, never a server-supplied token.
    if (path === "custom") {
      try { path = new URL(input).pathname; } catch { path = I18N.t("Custom"); }
    }
    return c.final_path ? path + " → " + (c.final_path === "custom" ? I18N.t("Custom") : c.final_path) : path;
  }

  function indexerConnectionDetails(data, input) {
    const c = data?.diagnostics?.connection;
    if (!c) return "";
    const route = value => value === "direct" ? I18N.t("Direct") : value;
    const path = indexerTestPath(data, input);
    const query = data.diagnostics.search_probe ? "t=search&limit=1&o=xml" : "t=caps";
    const lines = [
      `GET · ${path} · ${query}${c.has_api_key ? " · apikey=•••" : ""}`,
      `User-Agent · ${c.user_agent}`,
      [route(c.route), c.final_route && c.final_route !== c.route ? "→ " + route(c.final_route) : "", c.peer_family, c.server_hint].filter(Boolean).join(" · "),
    ];
    if (c.redirects != null) {
      lines.push(I18N.t("Redirects: {n}", { n: c.redirects }) + (c.path_changed ? " · " + I18N.t("Path changed") : ""));
    }
    const summary = lines.map(line => `<div>${esc(line)}</div>`).join("");
    const preview = data.response_preview;
    if (!preview) return summary;
    const headers = preview.headers.map(line => `<div class="mono">${esc(line)}</div>`).join("");
    const excerpts = preview.excerpts.map(line => `<div dir="auto">${esc(line)}</div>`).join("");
    return summary + `<details class="disclosure response-preview">
      <summary>${esc(I18N.t("Response diagnostics"))}</summary>
      ${headers ? `<strong>${esc(I18N.t("Response headers"))}</strong>${headers}` : ""}
      <strong>${esc(I18N.t("Recognized error text"))}</strong>
      ${excerpts || `<div class="muted">${esc(I18N.t("No recognized error text in the response."))}</div>`}
    </details>`;
  }

  function indexerTestSummary(data) {
    if (data && data.caps) {
      const maxLimit = data.caps.max_limit;
      const catCount = Array.isArray(data.caps.categories) ? data.caps.categories.length : 0;
      if (maxLimit != null && catCount > 0) {
        return I18N.t("Indexer reachable. Max limit: {max}, {cats} categories ({ms} ms)", {
          max: maxLimit,
          cats: catCount,
          ms: data.latency_ms,
        });
      }
      if (maxLimit != null) {
        return I18N.t("Indexer reachable. Max limit: {max} ({ms} ms)", {
          max: maxLimit,
          ms: data.latency_ms,
        });
      }
      if (catCount > 0) {
        return I18N.t("Indexer reachable. {cats} categories detected ({ms} ms)", {
          cats: catCount,
          ms: data.latency_ms,
        });
      }
      return I18N.t("Indexer reachable ({ms} ms)", { ms: data.latency_ms });
    }
    return I18N.t("Indexer reachable. Sample results: {count} ({ms} ms)", {
      count: data.items_found,
      ms: data.latency_ms,
    });
  }

  function renderIndexers(host, cfg, lockBanner) {
    const idxs = cfg.indexers || [];
    const m = cfg.misc || {};
    const editingRecord = editingIndexer ? idxs.find((i) => i.id === editingIndexer.id) || null : null;
    if (editingRecord) {
      editingIndexer = {
        id: editingRecord.id,
        name: editingRecord.name,
        originalUrl: String(editingRecord.url || "").trim(),
        credentialVersion: editingRecord.credential_version,
        revision: editingRecord.revision,
        apiKeyConfigured: Boolean(editingRecord.api_key_configured),
      };
    } else if (editingIndexer) {
      editingIndexer = null;
    }
    const editing = editingRecord;
    const editingKeyConfigured = Boolean(editing && editing.api_key_configured);
    const keyLabel = editingKeyConfigured ? I18N.t("Replace API key") : I18N.t("API Key");
    const showIndexerForm = getCreatingSection() === "nzbsearch" || Boolean(editing);
    const WINDOW_PRESETS = ["1", "6", "12", "24", "168"];
    const useProxyChecked = editing ? editing.use_proxy !== false : true;
    const limitEnabled = Boolean(editing && editing.api_limit_count != null);
    const limitWindowHours =
      editing && editing.api_limit_window_hours != null ? Number(editing.api_limit_window_hours) : 24;
    const limitCountVal = editing && editing.api_limit_count != null ? String(editing.api_limit_count) : "";
    const selectedWindowPreset = WINDOW_PRESETS.includes(String(limitWindowHours))
      ? String(limitWindowHours)
      : "custom";

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Newznab Indexers"))} (${idxs.length})</h2>
          <div class="row">
            <button type="button" class="primary sm" id="btn-idx-new">${esc(I18N.t("Add Indexer"))}</button>
            ${uiCheck({ id: "idx-global-en", checked: m.search_enabled !== false, label: I18N.t("Enable Built-In Parallel Indexer Search") })}
          </div>
        </div>
        <p class="muted">${esc(I18N.t("Enabled indexers are queried in parallel so a slow or failing indexer never blocks results from fast indexers. API keys are redacted on display and never exposed in browser download links."))}</p>
        ${uiTable({
          headers: [I18N.t("Name"), "URL", I18N.t("API Key"), I18N.t("API Quota"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No indexers configured."),
          rows: idxs.map((i) => {
            const configured = Boolean(i.api_key_configured);
            const iname = esc(i.name);
            const ver = i.credential_version != null ? String(i.credential_version) : "";
            const rev = i.revision != null ? String(i.revision) : "";
            const quotaHtml =
              i.api_limit_count != null
                ? (() => {
                    const used = Number(i.api_calls_used || 0);
                    const limit = Number(i.api_limit_count);
                    const winHours = Number(i.api_limit_window_hours || 24);
                    const cls = i.api_limit_exceeded
                      ? "danger"
                      : limit > 0 && used / limit >= 0.8
                      ? "warn"
                      : "ok";
                    const retryHint =
                      i.api_limit_exceeded && i.api_limit_retry_after_secs != null
                        ? I18N.t("Next request in {wait}", { wait: I18N.formatQuotaWait(i.api_limit_retry_after_secs) })
                        : "";
                    return `<span class="pill ${cls}">${esc(`${used}/${limit} (${winHours}h)`)}</span>${retryHint ? ` <span class="muted">${esc(retryHint)}</span>` : ""}`;
                  })()
                : `<span class="muted">${esc(I18N.t("{used} / 24h (Unlimited)", { used: i.api_calls_used || 0 }))}</span>`;
            return `
            <tr>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${iname}</td>
              <td data-label="URL" class="mono">${esc(i.url)}</td>
              <td data-label="${esc(I18N.t("API Key"))}"><span class="pill ${configured ? "ok" : ""}">${esc(configured ? I18N.t("Configured") : I18N.t("Not set"))}</span></td>
              <td data-label="${esc(I18N.t("API Quota"))}">${quotaHtml}</td>
              <td data-label="${esc(I18N.t("metricStatus"))}">
                <div class="row">
                  <span class="pill ${i.enabled ? "ok" : ""}">${esc(i.enabled ? I18N.t("Enabled") : I18N.t("Disabled"))}</span>
                  <span class="pill">${esc(i.use_proxy === false ? I18N.t("Direct") : I18N.t("Proxy"))}</span>
                </div>
              </td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-idx-edit="${iname}">${esc(I18N.t("editJob"))}</button>
                  <button type="button" class="secondary sm" data-idx-test="${iname}">${esc(I18N.t("Test"))}</button>
                  <button type="button" class="secondary sm" data-idx-toggle="${iname}" data-en="${i.enabled ? "1" : "0"}" data-ver="${esc(ver)}" data-rev="${esc(rev)}">${i.enabled ? I18N.t("Disable") : I18N.t("Enable")}</button>
                  <button type="button" class="secondary danger sm" data-idx-del="${iname}" data-ver="${esc(ver)}" data-rev="${esc(rev)}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`;
          }),
        })}
      </div>

      ${
        showIndexerForm
          ? `<div class="card">
        <h2>${editing ? esc(I18N.t("Edit indexer: {name}", { name: editing.name })) : esc(I18N.t("Add Indexer"))}</h2>
        ${
          editing
            ? `<span class="pill ${editingKeyConfigured ? "ok" : ""}">${esc(editingKeyConfigured ? I18N.t("Configured") : I18N.t("Not set"))}</span>`
            : ""
        }
        <p class="muted">${esc(
          editing
            ? I18N.t("Non-destructive edit: unchanged fields and existing API key are preserved when the URL is unchanged. Changing the URL automatically clears the stored key.")
            : I18N.t("Configure a new generic Newznab indexer. Use Test Indexer to verify connectivity without saving.")
        )}</p>
        <form id="cfg-idx-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "idx-name", param: "name", trim: true, label: I18N.t("Name"), value: editing ? editing.name : "", placeholder: I18N.t("e.g. my-indexer"), required: true })}
            ${uiField({ id: "idx-url", param: "url", trim: true, type: "url", label: I18N.t("Newznab API URL"), value: editing ? editing.url : "", example: "https://indexer.example/api", required: true })}
            ${uiField({ id: "idx-key", type: "password", autocomplete: "new-password", label: keyLabel, value: "", placeholder: editingKeyConfigured ? I18N.t("Configured — leave blank to keep") : I18N.t("Optional API key") })}
          </div>
          <p class="muted" id="idx-url-hint">${esc(I18N.t("Domain only? NZBrush adds /api. Custom paths stay unchanged. Testing sends up to two requests."))}</p>
          <div id="idx-url-change-banner" aria-live="polite" hidden></div>
          <div class="row">
            ${uiCheck({ id: "idx-en", param: "enabled", checked: !editing || editing.enabled, label: I18N.t("Enabled") })}
            ${uiCheck({ id: "idx-use-proxy", checked: useProxyChecked, label: I18N.t("Use proxy for API calls") })}
            ${uiCheck({ id: "idx-limit-en", checked: limitEnabled, label: I18N.t("Limit API calls per rolling window") })}
            ${
              editingKeyConfigured
                ? `${uiCheck({ id: "idx-clear-key", label: I18N.t("Clear API key") })}<button type="button" class="secondary sm" id="btn-idx-replace-key">${esc(I18N.t("Replace API key"))}</button>`
                : ""
            }
          </div>
          <div id="idx-quota-fields" class="grid-3 idx-quota-fields"${limitEnabled ? "" : " hidden"}>
            ${uiSelect({
              id: "idx-limit-window-preset",
              label: I18N.t("Window preset"),
              selected: selectedWindowPreset,
              options: [
                ["1", "1h"],
                ["6", "6h"],
                ["12", "12h"],
                ["24", "24h"],
                ["168", I18N.t("7d (168h)")],
                ["custom", I18N.t("Custom")],
              ],
            })}
            <label class="field">
              <span>${esc(I18N.t("Window (hours)"))}</span>
              <input id="idx-limit-window" type="number" min="1" max="720" step="1" value="${esc(String(limitWindowHours))}"${limitEnabled ? " required" : " disabled"} />
            </label>
            <label class="field">
              <span>${esc(I18N.t("Max API calls"))}</span>
              <input id="idx-limit-count" type="number" min="1" step="1" placeholder="${esc(I18N.t("e.g. 1000"))}" value="${esc(limitCountVal)}"${limitEnabled ? " required" : " disabled"} />
            </label>
          </div>
          <div id="idx-test-out" aria-live="polite"></div>
          ${timingNote("http")}
          <div class="row form-actions">
            <button type="button" data-aux class="secondary" id="btn-idx-test-draft">${esc(I18N.t("Test Indexer (No Save)"))}</button>
            <button type="button" class="secondary" id="btn-idx-cancel-edit">${esc(editing ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
            <button type="submit" id="btn-idx-save">${esc(editing ? I18N.t("Save Indexer Changes") : I18N.t("Save Indexer"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    syncIndexerTests();
    document.getElementById("idx-name")?.addEventListener("input", syncIndexerTests);
    const idxForm = document.getElementById("cfg-idx-form");
    const urlInput = document.getElementById("idx-url");
    const keyInput = document.getElementById("idx-key");
    const clearChk = document.getElementById("idx-clear-key");
    const urlBanner = document.getElementById("idx-url-change-banner");
    const useProxyChk = document.getElementById("idx-use-proxy");
    const limitEnChk = document.getElementById("idx-limit-en");
    const quotaFields = document.getElementById("idx-quota-fields");
    const limitWindowPreset = document.getElementById("idx-limit-window-preset");
    const limitWindowInput = document.getElementById("idx-limit-window");
    const limitCountInput = document.getElementById("idx-limit-count");

    const syncQuotaFields = () => {
      const enabled = Boolean(limitEnChk && limitEnChk.checked);
      if (quotaFields) quotaFields.hidden = !enabled;
      if (limitWindowPreset) limitWindowPreset.disabled = !enabled;
      if (limitWindowInput) {
        limitWindowInput.disabled = !enabled;
        limitWindowInput.required = enabled;
      }
      if (limitCountInput) {
        limitCountInput.disabled = !enabled;
        limitCountInput.required = enabled;
      }
    };
    if (limitEnChk) {
      limitEnChk.addEventListener("change", syncQuotaFields);
    }
    if (limitWindowPreset && limitWindowInput) {
      limitWindowPreset.addEventListener("change", () => {
        if (limitWindowPreset.value !== "custom") {
          limitWindowInput.value = limitWindowPreset.value;
        }
      });
      const syncPresetFromWindow = () => {
        const val = String(limitWindowInput.value || "").trim();
        limitWindowPreset.value = WINDOW_PRESETS.includes(val) ? val : "custom";
      };
      limitWindowInput.addEventListener("input", syncPresetFromWindow);
      limitWindowInput.addEventListener("change", syncPresetFromWindow);
    }
    syncQuotaFields();

    let lastObservedUrl = editingIndexer ? editingIndexer.originalUrl : "";
    const syncUrlChangeNotice = () => {
      if (!urlInput) return;
      const currentUrl = String(urlInput.value || "").trim();
      if (currentUrl !== lastObservedUrl) {
        clearIndexerSecretInput();
        lastObservedUrl = currentUrl;
      }
      if (editingIndexer && urlBanner) {
        const changed = currentUrl !== editingIndexer.originalUrl;
        if (keyInput && editingKeyConfigured) {
          keyInput.placeholder = changed ? I18N.t("Optional API key") : I18N.t("Configured — leave blank to keep");
        }
        if (changed) {
          urlBanner.hidden = false;
          urlBanner.innerHTML = `<div class="banner warn" role="status"><span>${esc(
            editingIndexer.apiKeyConfigured
              ? I18N.t("The URL has changed. Saving will remove the old API key. If the new URL requires a key, enter it in “{field}”.", { field: keyLabel })
              : I18N.t("The URL has changed. If the new URL requires an API key, enter it in “{field}”.", { field: keyLabel })
          )}</span></div>`;
        } else {
          urlBanner.hidden = true;
          urlBanner.innerHTML = "";
        }
      }
    };
    if (urlInput) {
      urlInput.setAttribute("aria-describedby", "idx-url-hint");
      urlInput.addEventListener("input", syncUrlChangeNotice);
      urlInput.addEventListener("change", syncUrlChangeNotice);
    }
    if (clearChk && keyInput) {
      clearChk.addEventListener("change", () => {
        if (clearChk.checked) {
          keyInput.value = "";
          keyInput.disabled = true;
        } else {
          keyInput.disabled = false;
        }
      });
    }

    const nameInUse = () => {
      const input = document.getElementById("idx-name");
      const name = input.value.trim().toLowerCase();
      if (!idxs.some(i => i !== editing && i.name.toLowerCase() === name)) return false;
      CFG.revealError(CFG.markFieldError(input, I18N.t("Indexer name already in use.")));
      return true;
    };
    const buildIndexerParams = () => {
      const p = APP.collectFormParams(idxForm);
      if (editing) {
        p.expected_indexer_id = editing.id;
        p.expected_version = String(editing.credential_version);
        p.expected_revision = String(editing.revision);
        // The displayed URL may contain redacted values. Keep the stored URL on a rename.
        if (p.url === editing.url.trim()) delete p.url;
      }
      const kVal = keyInput ? keyInput.value : "";
      const clearChecked = Boolean(clearChk && clearChk.checked);
      if (clearChecked) {
        p.clear_api_key = "1";
      } else if (kVal !== "") {
        p.api_key = kVal;
      }
      p.use_proxy = useProxyChk && useProxyChk.checked ? "1" : "0";
      if (limitEnChk && limitEnChk.checked) {
        p.api_limit_enabled = "1";
        p.api_limit_count = String((limitCountInput && limitCountInput.value) || "").trim();
        p.api_limit_window_hours = String((limitWindowInput && limitWindowInput.value) || "24").trim();
      } else {
        p.api_limit_enabled = "0";
      }
      return p;
    };

    document.getElementById("idx-global-en").addEventListener("change", async (ev) => {
      await saveMiscPair("search_enabled", ev.target.checked ? "1" : "0");
      APP.showToast(ev.target.checked ? I18N.t("Indexer search enabled.") : I18N.t("Indexer search disabled."), "ok");
      await APP.refreshActiveView(true);
    });

    if (idxForm) {
      bindSave(idxForm, async (submitted) => {
        if (nameInUse()) return;
        const r = await APP.apiRequest("set_indexer", buildIndexerParams(), { method: "POST" });
        if (!r.ok) {
          if (r.httpStatus === 409) {
            clearIndexerSecretInput();
            APP.showToast(I18N.t("Indexer was modified elsewhere. Refresh and try again."), "danger", true);
            await APP.refreshActiveView(true);
          } else {
            idxForm.showSaveError(r);
            APP.showToast(r.error || I18N.t("Failed to save indexer"), "danger", true);
          }
          return;
        }
        APP.formSaved(submitted);
        clearIndexerSecretInput();
        setCreatingSection(null);
        editingIndexer = null;
        invalidateHash();
        APP.showToast(r.data && r.data.notice ? r.data.notice : I18N.t("Indexer saved."), "ok");
        await APP.refreshActiveView(true);
      });
    }

    APP.bindActionButtons(host, [
      {
        selector: "#btn-idx-new",
        onClick: () => {
          clearIndexerSecretInput();
          editingIndexer = null;
          setCreatingSection("nzbsearch");
          revealEditor("cfg-idx-form", "idx-name");
        },
      },
      {
        selector: "#btn-idx-cancel-edit",
        onClick: () => {
          clearIndexerSecretInput();
          setCreatingSection(null);
          editingIndexer = null;
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-idx-replace-key",
        onClick: () => {
          if (clearChk) clearChk.checked = false;
          if (keyInput) {
            keyInput.value = "";
            keyInput.disabled = false;
            keyInput.focus();
          }
        },
      },
      {
        selector: "[data-idx-edit]",
        onClick: (b) => {
          const rec = idxs.find((i) => i.name === b.dataset.idxEdit);
          if (!rec) return;
          clearIndexerSecretInput();
          setCreatingSection(null);
          editingIndexer = {
            id: rec.id,
            name: rec.name,
            originalUrl: String(rec.url || "").trim(),
            credentialVersion: rec.credential_version,
            revision: rec.revision,
            apiKeyConfigured: Boolean(rec.api_key_configured),
          };
          revealEditor("cfg-idx-form");
        },
      },
      {
        selector: "#btn-idx-test-draft",
        onClick: (btn) => runIndexerTest(btn, async () => {
          if (nameInUse()) return;
          const out = document.getElementById("idx-test-out");
          out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Testing indexer draft (configuration will NOT be modified)..."))}</span></div>`;
          const testedUrl = urlInput?.value;
          const r = await APP.apiRequest("test_indexer", { ...buildIndexerParams(), response_preview: "1" }, { method: "POST" });
          if (r.stale || !out.isConnected) return;
          if (!r.ok && r.httpStatus === 409) {
            const msg = I18N.t("Indexer was modified elsewhere. Refresh and try again.");
            out.innerHTML = `<div class="banner danger" role="alert"><span>${esc(msg)}</span></div>`;
            APP.showToast(msg, "danger", true);
            await APP.refreshActiveView(true);
          } else {
            out.innerHTML = r.ok
              ? `<div class="banner ok" role="status"><span>${esc(indexerTestSummary(r.data))} (${esc(I18N.t("Configuration unchanged"))})</span></div>`
              : `<div class="banner danger" role="alert"><span>${esc(I18N.t("Test failed"))}: ${esc(indexerTestFailure(r))} (${esc(I18N.t("Configuration unchanged"))})</span></div>`;
            const details = indexerConnectionDetails(r.data, testedUrl);
            if (details) out.insertAdjacentHTML("beforeend", `<div class="banner info"><div>${details}</div></div>`);
          }
        }),
      },
      {
        selector: "[data-idx-test]",
        onClick: (btn) => runIndexerTest(btn, async () => {
          const name = btn.dataset.idxTest;
          const testedUrl = idxs.find(i => i.name === name)?.url;
          const r = await APP.apiRequest("test_indexer", { name, response_preview: "1" }, { method: "POST" });
          if (r.stale || !btn.isConnected) return;
          if (r.ok) return APP.showToast([name, indexerTestPath(r.data, testedUrl), indexerTestSummary(r.data)].filter(Boolean).join(" · "), "ok");
          const message = indexerTestFailure(r);
          if (document.getElementById("active-modal-backdrop") || !btn.getClientRects().length) {
            return APP.showToast(message, "danger", true);
          }
          const body = document.createElement("div");
          const details = indexerConnectionDetails(r.data, testedUrl);
          body.innerHTML = `<div class="banner danger"><div>${esc(message)}</div></div>`
            + (details ? `<div class="banner info"><div>${details}</div></div>` : "");
          APP.openModal({ title: `${I18N.t("Test failed")} · ${name}`, bodyEl: body,
            triggerEl: btn, actions: [{ label: I18N.t("close") }] });
        }),
      },
      {
        selector: "[data-idx-toggle]",
        onClick: async (b) => {
          const p = { name: b.dataset.idxToggle, enabled: b.dataset.en === "1" ? "0" : "1" };
          if (b.dataset.ver) p.expected_version = b.dataset.ver;
          if (b.dataset.rev) p.expected_revision = b.dataset.rev;
          const r = await APP.apiRequest("set_indexer", p, { method: "POST" });
          if (!r.ok) {
            APP.showToast(
              r.httpStatus === 409 ? I18N.t("Indexer was modified elsewhere. Refresh and try again.") : r.error,
              "danger",
              true
            );
          }
          await APP.refreshActiveView(true);
        },
      },
      {
        selector: "[data-idx-del]",
        onClick: (btn) => {
          const val = btn.dataset.idxDel;
          const params = { name: val };
          if (btn.dataset.ver) params.expected_version = btn.dataset.ver;
          if (btn.dataset.rev) params.expected_revision = btn.dataset.rev;
          confirmConfigDelete({
            entityLabel: I18N.t("indexer"),
            displayName: val,
            mode: "del_indexer",
            params,
            triggerEl: btn,
            conflictMsg: I18N.t("Indexer was modified elsewhere. Refresh and try again."),
            onDeleted: () => {
              if (editingIndexer && editingIndexer.name === val) {
                clearIndexerSecretInput();
                editingIndexer = null;
              }
            },
          });
        },
      },
    ]);
  }

  /* ==================== 12. PROXY (NZBrush Extension) ==================== */
  // Preserve the endpoint verbatim (including explicit default ports and IPv6).
  function splitProxy(raw) {
    const match = raw.match(/^([a-z0-9]+:\/\/)([^/?#]*)@([^/?#]+.*)$/i);
    if (!match) return { address: raw, user: "", password: "" };
    const [, scheme, auth, rest] = match;
    const colon = auth.indexOf(":");
    const decode = value => {
      try { return decodeURIComponent(value); } catch { return value; }
    };
    return {
      address: scheme + rest,
      user: decode(colon < 0 ? auth : auth.slice(0, colon)),
      password: colon < 0 ? "" : decode(auth.slice(colon + 1)),
    };
  }

  function proxyFields(id, param, label, help, saved = "") {
    const initial = splitProxy(saved || "");
    const maskedUser = initial.user === "**********";
    const username = maskedUser ? "" : initial.user;
    const keep = I18N.t("Saved — leave blank to keep");
    const html = `<div class="grid-3 proxy-fields">
      ${uiField({ id, param, label, help, required: param === "proxy_url", trim: true, value: initial.address, autocomplete: "off" })}
      ${uiField({ id: id + "-user", label: I18N.t("Username (optional)"), value: username, placeholder: maskedUser ? keep : "", autocomplete: "off" })}
      ${uiField({ id: id + "-pass", label: I18N.t("Password (optional)"), type: "password", placeholder: initial.password ? keep : "", autocomplete: "new-password" })}
    </div>
    ${initial.password || maskedUser ? uiCheck({ id: id + "-clear", label: I18N.t("Clear proxy credentials") }) : ""}`;
    function bind() {
      const address = document.getElementById(id);
      const user = document.getElementById(id + "-user");
      const pass = document.getElementById(id + "-pass");
      const clear = document.getElementById(id + "-clear");
      const unpack = () => {
        const raw = address.value.trim();
        const parts = splitProxy(raw);
        if (parts.address === raw) return;
        address.value = parts.address;
        user.value = parts.user;
        pass.value = parts.password;
        if (clear) clear.checked = false;
      };
      let previousAddress = initial.address;
      address.addEventListener("input", () => {
        if (previousAddress && address.value.trim() !== previousAddress) pass.value = "";
        unpack();
        previousAddress = address.value.trim();
      });
      for (const field of [user, pass]) {
        field.addEventListener("input", () => { if (clear) clear.checked = false; });
      }
      clear?.addEventListener("change", () => {
        user.value = clear.checked ? "" : username;
        pass.value = "";
      });
      return params => {
        unpack();
        const url = address.value.trim();
        const changed = url !== initial.address || user.value !== username;
        if (!changed && !clear?.checked && !pass.value) {
          delete params[param]; // Never send the redaction mask back as a credential.
          return true;
        }
        if (!url && (pass.value || (user.value && user.value !== username))) {
          CFG.revealError(CFG.markFieldError(address, I18N.t("Required")));
          return false;
        }
        if (url && !clear?.checked && !pass.value && changed && (initial.password || maskedUser)) {
          CFG.revealError(CFG.markFieldError(pass, I18N.t("Re-enter the proxy password or clear the credentials.")));
          return false;
        }
        const encode = value => encodeURIComponent(value).replaceAll("*", "%2A");
        const auth = encode(user.value) + (pass.value ? ":" + encode(pass.value) : "");
        params[param] = auth && !clear?.checked ? url.replace("://", "://" + auth + "@") : url;
        return true;
      };
    }
    return { html, bind };
  }

  function proxyParams(rows) {
    const collect = rows.map(row => row.bind());
    return form => {
      const params = APP.collectFormParams(form);
      return collect.every(write => write(params)) ? params : null;
    };
  }

  function renderProxy(host, cfg, lockBanner) {
    const px = cfg.proxy || {};
    const example = example => I18N.t("e.g. {example}", { example });
    const rows = [
      proxyFields("px-socks5", "socks5_url", I18N.t("SOCKS5 Proxy URL"), example("socks5://127.0.0.1:1080 · socks5h://127.0.0.1:1080"), px.socks5_url),
      proxyFields("px-http", "http_proxy", I18N.t("HTTP Proxy URL"), example("http://127.0.0.1:8888"), px.http_proxy),
      proxyFields("px-https", "https_proxy", I18N.t("HTTPS Proxy URL"), example("http://127.0.0.1:8888"), px.https_proxy),
    ];
    const named = proxyFields("px-url", "proxy_url", I18N.t("NNTP proxy") + " URL", "socks5:// · socks5h:// · http://");
    const nntpConnectMode =
      px.nntp_over_http_connect === true ? "enabled"
      : px.nntp_over_http_connect === false ? "disabled"
      : (px.nntp_over_http_connect || "auto");
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>${esc(I18N.t("HTTP(S) & SOCKS5 Proxy Configuration"))}</h2>
        <p class="muted">${esc(I18N.t("Proxy changes apply to new connections and requests. Transfers in progress are unaffected."))}
          ${esc(I18N.t("SOCKS5 takes precedence over HTTP and HTTPS proxies."))}
          ${esc(I18N.t("In Auto mode NNTP uses HTTP CONNECT with an http:// proxy. If only an https:// proxy is configured, NNTP connects directly."))}
          ${esc(I18N.t("Targets matching no_proxy connect directly. Saved credentials stay masked until you replace or clear them."))}</p>
        <form id="cfg-proxy-form" class="stack">
          ${rows.map(row => row.html).join("")}
          <div class="grid-2">
            ${uiField({ id: "px-noproxy", param: "no_proxy", trim: true, ...listField(I18N.t("Bypass Rules"), I18N.t("e.g. {example}", { example: "localhost, 127.0.0.1, .internal" })), value: (px.no_proxy || []).join(", ") })}
          </div>
          ${uiSelect({
            id: "px-nntp-connect",
            param: "nntp_over_http_connect",
            label: I18N.t("NNTP over HTTP CONNECT"),
            selected: nntpConnectMode,
            options: [
              ["auto", I18N.t("Auto (default: use configured http:// proxy)")],
              ["enabled", I18N.t("Enabled (require HTTP CONNECT when an HTTP/HTTPS proxy is configured)")],
              ["disabled", I18N.t("Disabled (direct NNTP unless SOCKS5 is set)")],
            ],
          })}
          <div class="row form-actions">
            <button type="button" data-aux class="secondary caution" id="btn-px-clear-socks">${esc(I18N.t("Clear SOCKS5"))}</button>
            <button type="button" data-aux class="secondary caution" id="btn-px-clear-http">${esc(I18N.t("Clear HTTP/HTTPS"))}</button>
            <button type="submit">${esc(I18N.t("save"))}</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2>${esc(I18N.t("Named NNTP proxies"))}</h2>
        ${(px.named_proxies || []).map(name => `<div class="row-between"><strong>${esc(name)}</strong>
          <button type="button" class="secondary danger" data-delete-proxy="${esc(name)}">${esc(I18N.t("Delete"))}</button></div>`).join("")}
        <p class="muted">${esc(I18N.t("Reuse a name to replace its proxy URL."))}</p>
        <form id="cfg-named-proxy-form" class="stack">
          <div class="grid-2">
            ${uiField({ id: "px-name", param: "proxy_name", required: true, trim: true, label: I18N.t("Name") })}
          </div>
          ${named.html}
          <div class="row form-actions"><button type="submit">${esc(I18N.t("save"))}</button></div>
        </form>
      </div>

      <div class="card">
        <h2>${esc(I18N.t("Proxy diagnostics"))}</h2>
        <form id="cfg-proxy-explain-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "px-test-url", param: "target_url", trim: true, type: "url", label: I18N.t("Target HTTP(S) URL"), help: I18N.t("Target HTTP(S) URL (NZB / RSS / Indexer)"), example: "https://indexer.example.test/api" })}
            ${uiField({ id: "px-test-nntp", param: "nntp_host", trim: true, label: I18N.t("Target NNTP Host"), example: "news.example.test" })}
            ${uiField({ id: "px-test-port", param: "nntp_port", type: "number", label: I18N.t("Target NNTP Port"), value: 563 })}
          </div>
          <div class="row">
            <button type="submit" class="secondary">${esc(I18N.t("Show connection methods"))}</button>
            <button type="button" class="secondary" id="btn-px-live-probe">${esc(I18N.t("Test HTTP connection"))}</button>
          </div>
        </form>
        <div id="px-explain-out" style="margin-top:0.75rem;" aria-live="polite"></div>
      </div>
    `;

    bindPostForm("cfg-named-proxy-form", "set_proxy", {
      params: proxyParams([named]),
      okMsg: I18N.t("Proxy configuration saved."),
      onSuccess: () => {
        const form = document.getElementById("cfg-named-proxy-form");
        if (form) { form.reset(); APP.formSaved?.(form); }
        invalidateHash();
      },
    });
    bindPostForm("cfg-proxy-form", "set_proxy", {
      params: proxyParams(rows),
      okMsg: I18N.t("Proxy configuration saved."),
      onSuccess: invalidateHash,
    });

    const explainForm = document.getElementById("cfg-proxy-explain-form");
    const target = document.getElementById("px-test-url");
    const probe = document.getElementById("btn-px-live-probe");
    const syncProbe = () => { probe.disabled = !target.value.trim(); };
    target.addEventListener("input", syncProbe);
    syncProbe();
    const modes = new Map([
      ["direct", I18N.t("Direct")], ["error", I18N.t("Error")],
      ["http_connect", "HTTP CONNECT"], ["socks5", "SOCKS5"],
      ["http_proxy", "HTTP"], ["https_proxy", "HTTPS"], ["env_proxy", I18N.t("System proxy")],
    ]);

    async function runExplain() {
      const r = await APP.apiRequest("proxy_explain", APP.collectFormParams(explainForm));
      const out = document.getElementById("px-explain-out");
      if (!r.ok) {
        out.innerHTML = `<div class="banner danger"><span>${esc(r.error)}</span></div>`;
        return;
      }
      const rt = r.data.proxy.routes;
      const reasons = new Map([
        ["Direct NNTP TCP/TLS (SOCKS5 unset and nntp_over_http_connect disabled)", I18N.t("Direct connection without SOCKS5 or HTTP tunneling")],
        ["nntp_over_http_connect enabled via http:// proxy", I18N.t("HTTP tunnel through the configured proxy")],
        ["nntp_over_http_connect enabled but no HTTP/HTTPS proxy URL configured", I18N.t("HTTP tunneling enabled without a proxy URL")],
      ]);
      out.innerHTML = uiTable({
        headers: [I18N.t("Subsystem"), I18N.t("Effective Mode"), I18N.t("Proxy"), I18N.t("Reason")],
        rows: [
          ["NNTP", rt.nntp],
          [I18N.t("NZB URL Fetch"), rt.nzb_fetch],
          [I18N.t("RSS Feeds"), rt.rss],
          [I18N.t("Indexers"), rt.indexers],
        ].map(
          ([label, info]) =>
            `<tr><td data-label="${esc(I18N.t("Subsystem"))}" class="col-job"><strong>${esc(label)}</strong></td><td data-label="${esc(I18N.t("Effective Mode"))}"><span class="pill ${info.mode === "error" ? "danger" : info.mode === "direct" ? "" : "info"}">${esc(modes.get(info.mode) || info.mode)}</span></td><td data-label="${esc(I18N.t("Proxy"))}" class="mono">${esc(info.proxy_url || "—")}</td><td data-label="${esc(I18N.t("Reason"))}">${esc(reasons.get(info.reason) || I18N.message(info.reason))}</td></tr>`
        ),
      });
    }

    explainForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      runExplain();
    });

    APP.bindActionButtons(host, [
      {
        selector: "[data-delete-proxy]",
        onClick: btn => confirmConfigDelete({
          entityLabel: I18N.t("NNTP proxy"), displayName: btn.dataset.deleteProxy, triggerEl: btn,
          mode: "set_proxy", params: { proxy_name: btn.dataset.deleteProxy, delete_named: "1" },
          conflictMsg: I18N.t("NNTP proxy is in use"),
        }),
      },
      { selector: "#btn-px-clear-socks", confirm: confirmProxyRemoval, mode: "set_proxy", params: { clear_socks5: "1" }, refreshOnError: false, okMsg: I18N.t("SOCKS5 proxy cleared.") },
      {
        selector: "#btn-px-clear-http", confirm: confirmProxyRemoval,
        mode: "set_proxy",
        params: { clear_http_proxy: "1", clear_https_proxy: "1" },
        refreshOnError: false,
        okMsg: (r) =>
          r.data && r.data.proxy && r.data.proxy.socks5_url
            ? I18N.t("HTTP/HTTPS proxies cleared. NNTP uses SOCKS5 unless bypassed by no_proxy.")
            : I18N.t("HTTP/HTTPS proxies cleared. NNTP now connects direct."),
      },
      {
        selector: "#btn-px-live-probe",
        onClick: async () => {
          if (!target.value.trim() || !target.checkValidity()) return;
          const out = document.getElementById("px-explain-out");
          out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Probing target URL through effective route..."))}</span></div>`;
          const r = await APP.apiRequest("proxy_test", { target_url: target.value.trim() }, { method: "POST" });
          const rt = r.data && r.data.route;
          const mode = modes.get(rt?.mode) || rt?.mode || I18N.t("Unknown");
          const route = `<strong>${esc(mode)}</strong>${rt?.proxy_url ? ` (${esc(rt.proxy_url)})` : ""}`;
          out.innerHTML = r.ok
            ? `<div class="banner ok"><span>HTTP ${esc(r.data.http_status)} · ${esc(r.data.latency_ms)} ms · ${route}</span></div>`
            : `<div class="banner danger"><span>${esc(I18N.t("Probe failed"))} (${esc(r.error)}) · ${route}</span></div>`;
        },
      },
    ]);
    runExplain();
  }

  CFG.registerSection("server", renderServers, {
    extraHash: (st, creatingFlag) =>
      `${creatingFlag}|${editingServerName}|${st.serverStats ? JSON.stringify(st.serverStats) : ""}|${st.status ? JSON.stringify(st.status.servers || []) : ""}`,
    onReset: () => {
      editingServerName = null;
    },
  });

  CFG.registerSection("nzbsearch", renderIndexers, {
    extraHash: (_st, creatingFlag) => {
      const sig = editingIndexer
        ? `${editingIndexer.id}|${editingIndexer.name}|${editingIndexer.credentialVersion}|${editingIndexer.revision}`
        : "";
      return `${creatingFlag}|${sig}`;
    },
    onLeave: () => {
      editingIndexer = null;
    },
    onReset: () => {
      indexerTests.clear();
      editingIndexer = null;
    },
  });

  CFG.registerSection("proxy", renderProxy);
})();
