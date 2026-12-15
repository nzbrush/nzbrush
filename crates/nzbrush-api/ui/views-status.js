(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc, uiSelect, uiCheck, uiOptions, uiTable } = APP;

  const PAGE_SIZE_OPTIONS = [5, 10, 20, 50, 100].map((n) => [n, `${n} items`]);
  const PREF_SELECTS = [
    {
      id: "pref-refresh",
      key: "refreshSecs",
      num: true,
      label: "Auto-Refresh Interval",
      options: [[0, "Off (Manual only)"], [2, "Every 2 seconds"], [5, "Every 5 seconds"], [10, "Every 10 seconds"], [30, "Every 30 seconds"]],
    },
    { id: "pref-qpage", key: "queuePageSize", num: true, label: "Queue Page Size", options: PAGE_SIZE_OPTIONS },
    { id: "pref-hpage", key: "historyPageSize", num: true, label: "History Page Size", options: PAGE_SIZE_OPTIONS },
    { id: "pref-date", key: "dateFormat", label: "Date Format", options: [["locale", "Local Date & Time"], ["iso", "ISO 8601 (UTC)"], ["relative", "Relative (e.g. 5m ago)"]] },
    { id: "pref-speed", key: "speedUnit", label: "Transfer Rate Unit", options: [["bytes", "Bytes/sec (KiB/s, MiB/s)"], ["bits", "Bits/sec (Kbit/s, Mbit/s)"]] },
    { id: "pref-size", key: "sizeUnit", label: "Size Unit", options: [["binary", "Binary (KiB / MiB / GiB)"], ["decimal", "Decimal (KB / MB / GB)"]] },
    { id: "pref-density", key: "density", label: "Layout Density", options: [["default", "Standard"], ["compact", "Compact"], ["wide", "Full-Width (Wide)"]] },
    { id: "pref-skin", key: "skin" },
    { id: "pref-theme", key: "theme", label: "Theme", options: APP.THEME_OPTIONS },
    { id: "pref-lang", key: "lang", label: "Language", options: APP.LANG_OPTIONS },
  ];

  const PREF_CHECKS = [
    { id: "pref-extra", key: "extraColumns", label: "Show extra Queue columns (Age / PP / Script)" },
    { id: "pref-shortcuts", key: "shortcuts", label: "Enable keyboard shortcuts (r, /, p, 1-6; disabled while typing)" },
    { id: "pref-confdel", key: "confirmDelete", label: "Require delete confirmation modal" },
  ];

  function formatBench(bench) {
    return bench
      ? `Write ${bench.write_mb_s} MiB/s · Read ${bench.read_mb_s} MiB/s (measured ${esc(I18N.formatTimestamp(bench.measured_at))})`
      : I18N.t("notMeasured");
  }

  function renderStatus() {
    const st = APP.state;
    const panel = document.getElementById("panel-status");
    const host = document.getElementById("status-content");
    if (!panel || panel.hidden || !host) return;
    if (st.authStatus === "scoped_nzb_only") {
      host.innerHTML = `<div class="card"><h2>Status &amp; Diagnostics Unavailable (HTTP 403)</h2><p>Your Add-Only NZB key cannot access diagnostics.</p></div>`;
      return;
    }

    const s = st.status;
    if (!s) {
      host.innerHTML = `<div class="card muted">Loading diagnostics...</div>`;
      return;
    }

    const prefs = window.NZB_PREFS.get();
    const orphans = st.orphans || [];
    const logs = st.logs || { loglevel: Number(s.loglevel || 1), entries: [] };
    const warnings = s.warnings || [];
    const servers = APP.byServerPriority(s.servers || [], (sv) => sv.serverpriority);
    const selects = PREF_SELECTS.map((f) => {
      if (f.key === "theme") return { ...f, label: I18N.t("colorMode") };
      if (f.key !== "skin") return f;
      return {
        ...f,
        label: I18N.t("designTheme"),
        options: [
          ["", I18N.t("followServerTheme", { name: APP.serverUiTheme().name })],
          ...APP.uiThemes.map((t) => [t.id, t.name + " — " + t.lineage]),
        ],
      };
    });

    host.innerHTML = `
      <div class="grid-2">
        <div class="card stack">
          <h2>Daemon &amp; Runtime Diagnostics</h2>
          <div class="table-wrap"><table><tbody>
            <tr><th>Version / PID</th><td class="mono">v${esc(s.version)} · PID ${esc(s.pid)} · uptime ${esc(s.uptime)}</td></tr>
            <tr><th>Timezone</th><td class="mono">${esc(s.timezone || "Local")}</td></tr>
            <tr><th>Active Config File</th><td class="mono">${esc(s.configfn)} ${s.configfn_explicit ? '<span class="pill ok">CLI / explicit</span>' : '<span class="pill">default admin_dir</span>'}</td></tr>
            <tr><th>Temp Folder Free</th><td>${esc(s.diskspace1_norm || s.diskspace1 + " GB")} / ${esc(s.diskspacetotal1)} GB <div class="muted mono">${esc(s.downloaddir)}</div></td></tr>
            <tr><th>Complete Folder Free</th><td>${esc(s.diskspace2_norm || s.diskspace2 + " GB")} / ${esc(s.diskspacetotal2)} GB <div class="muted mono">${esc(s.completedir)}</div></td></tr>
            <tr><th>Article Cache</th><td>${esc(s.cache_size)} (${esc(s.cache_art)} est. articles)</td></tr>
            <tr><th>Active Connections</th><td>${esc(s.active_connections)}</td></tr>
            <tr><th>Active Proxy</th><td class="mono">${esc(s.active_socks5_proxy || (s.proxy && (s.proxy.https_proxy || s.proxy.http_proxy)) || "Direct (no explicit proxy)")}</td></tr>
          </tbody></table></div>
          <div class="btn-grid">
            <button type="button" class="secondary" id="st-disconnect">Disconnect Idle Sockets</button>
            <button type="button" class="secondary" id="st-repair">Repair Queue</button>
            <button type="button" class="secondary caution" id="st-restart">Restart Daemon</button>
            <button type="button" class="secondary danger" id="st-shutdown">Shutdown Daemon</button>
          </div>
          <div id="st-maint-out" aria-live="polite"></div>
        </div>

        <div class="card stack">
          <h2>Explicit Directory Speed Benchmarks</h2>
          <p class="muted">Benchmarks are never faked and only run when you click below (writes &amp; reads a temporary 8 MiB file inside the directory and removes it immediately).</p>
          <div class="detail-box stack">
            <div class="row-between">
              <div><strong>Temporary Download Folder</strong><div class="muted">${formatBench(s.download_benchmark)}</div></div>
              <button type="button" class="secondary sm" id="st-bench-dl">Benchmark Download Dir</button>
            </div>
            <div class="row-between">
              <div><strong>Completed Download Folder</strong><div class="muted">${formatBench(s.complete_benchmark)}</div></div>
              <button type="button" class="secondary sm" id="st-bench-comp">Benchmark Complete Dir</button>
            </div>
          </div>

          <h3>Live Server Connections</h3>
          ${uiTable({
            responsive: false,
            headers: ["Server", "State", "Active / Max", "Speed", "Error"],
            emptyText: "No servers configured.",
            rows: servers.map(
              (sv) => `<tr><td>${esc(sv.servername)}</td><td><span class="pill ${sv.serveractive ? "ok" : "warn"}">${sv.serveractive ? "Enabled" : "Disabled"}</span></td><td>${sv.serveractiveconn} / ${sv.servertotalconn}</td><td>${esc(I18N.formatSpeed(sv.serverbps || 0))}</td><td class="field-error">${esc(sv.servererror || "")}</td></tr>`
            ),
          })}
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack">
          <div class="row-between">
            <h2>Orphan Folders in Download Dir (${orphans.length})</h2>
            <button type="button" class="secondary sm" id="st-refresh-orphans">Rescan</button>
          </div>
          <p class="muted">Orphan folders are listed first before any destructive action is executed.</p>
          ${uiTable({
            responsive: false,
            headers: ["Folder", "Files / Size", "NZB", "Actions"],
            emptyText: "No orphan folders detected.",
            rows: orphans.map(
              (o) => `<tr><td class="mono">${esc(o.folder)}</td><td>${o.file_count} file(s) · ${esc(I18N.formatBytes(o.size_bytes))}</td><td>${o.has_nzb ? '<span class="pill ok">Yes</span>' : '<span class="pill">No</span>'}</td><td><div class="action-group">${o.has_nzb ? `<button type="button" class="ok sm" data-orphan-act="add" data-folder="${esc(o.folder)}">Re-queue</button>` : ""}<button type="button" class="secondary danger sm" data-orphan-act="delete" data-folder="${esc(o.folder)}">Delete</button></div></td></tr>`
            ),
          })}
        </div>

        <div class="card stack">
          <div class="row-between">
            <h2>Warnings (${warnings.length})</h2>
            <button type="button" class="secondary sm" id="st-clear-warnings" ${warnings.length ? "" : "disabled"}>Clear Warnings</button>
          </div>
          ${
            warnings.length
              ? `<div class="stack" style="max-height:220px;overflow:auto;">${warnings
                  .slice(0, 30)
                  .map((w) => `<div class="detail-box"><span class="pill warn">${esc(w.type)}</span> <span class="muted">${esc(I18N.formatTimestamp(w.time))}</span><div>${esc(w.text)}</div></div>`)
                  .join("")}</div>`
              : `<div class="muted">No active warnings.</div>`
          }
        </div>
      </div>

      <div class="card stack">
        <div class="row-between">
          <h2>Runtime Logs &amp; Log Level</h2>
          <div class="row">
            <span class="muted">Output: ${esc(logs.output_mode || "stderr + in-memory ring buffer")}</span>
            <label class="row">
              <span class="muted">Level:</span>
              <select id="st-loglevel">${uiOptions([[0, "0 - Warnings / Errors"], [1, "1 - Info"], [2, "2 - Debug"]], Number(logs.loglevel))}</select>
            </label>
          </div>
        </div>
        <pre class="log-box" id="st-logs-pre">${esc(
          (logs.entries || []).length
            ? logs.entries.map((e) => `${I18N.formatTimestamp(e.time)} [${e.level_name}] (${e.component}) ${e.message}`).join("\n")
            : "(No runtime log entries recorded at this level yet. Raise level to Debug or perform an action to observe entries.)"
        )}</pre>
      </div>

      <div class="card stack">
        <h2>Interface Preferences</h2>
        <p class="muted">Changes apply immediately and are saved in <strong>this browser (<code>localStorage</code>)</strong>. Use the buttons below to optionally persist or load global server-wide UI preferences (<code>admin_dir/ui_prefs.json</code>).</p>
        <div class="grid-3">
          ${selects.map((f) => uiSelect({ id: f.id, label: f.label, options: f.options, selected: f.num ? Number(prefs[f.key]) : prefs[f.key] })).join("")}
        </div>
        <div class="row">
          ${PREF_CHECKS.map((c) => uiCheck({ id: c.id, checked: !!prefs[c.key], label: c.label })).join("")}
        </div>
        <div class="row">
          <button type="button" class="secondary" id="pref-save-global">Save as Global Server Prefs</button>
          <button type="button" class="secondary" id="pref-load-global">Load Global Server Prefs</button>
          <button type="button" class="secondary" id="pref-reset">Reset Local Prefs</button>
        </div>
      </div>
    `;

    const maintOut = document.getElementById("st-maint-out");
    const runBenchmark = async (btn, target, label) => {
      btn.disabled = true;
      btn.textContent = "Benchmarking (8 MiB)...";
      await APP.postAction("benchmark", { target }, {
        okMsg: (r) => `${label} dir benchmark: Write ${r.data.benchmark.write_mb_s} MiB/s, Read ${r.data.benchmark.read_mb_s} MiB/s`,
      });
    };

    APP.bindActionButtons(host, [
      { selector: "#st-disconnect", mode: "disconnect", okMsg: "Disconnected idle NNTP sockets." },
      {
        selector: "#st-repair",
        onClick: async () => {
          const r = await APP.apiRequest("queue_repair", {}, { method: "POST" });
          maintOut.innerHTML = r.ok
            ? `<div class="banner ok"><span>Queue repair completed: ${esc(JSON.stringify(r.data.report))}</span></div>`
            : `<div class="banner danger"><span>Queue repair failed: ${esc(r.error)}</span></div>`;
          await APP.refreshActiveView(true);
        },
      },
      {
        selector: "#st-restart",
        onClick: (btn) =>
          APP.openModal({
            title: "Restart NZBrush Daemon",
            bodyEl: "Request daemon restart? Active downloads will flush cleanly and the UI will poll until the daemon reconnects.",
            triggerEl: btn,
            actions: [
              { label: "Cancel", className: "secondary" },
              {
                label: "Restart Now",
                className: "secondary caution",
                onClick: async () => {
                  const r = await APP.apiRequest("restart", {}, { method: "POST" });
                  if (!r.ok) {
                    APP.showToast(r.error, "danger", true);
                    return true;
                  }
                  APP.showToast("Restart requested; polling for daemon reconnect...", "warn", true);
                  for (let i = 0; i < 20; i++) {
                    await new Promise((res) => setTimeout(res, 600));
                    const probe = await APP.apiRequest("version", {}, { allowErrorStatus: true });
                    if (probe.ok) {
                      APP.showToast(`Daemon reconnected (v${probe.data.version}).`, "ok");
                      await APP.refreshActiveView(true);
                      break;
                    }
                  }
                },
              },
            ],
          }),
      },
      {
        selector: "#st-shutdown",
        onClick: (btn) =>
          APP.openModal({
            title: "Shutdown NZBrush Daemon",
            bodyEl: "Gracefully stop the NZBrush daemon? You will need to start it again from the host.",
            triggerEl: btn,
            actions: [
              { label: "Cancel", className: "secondary" },
              {
                label: "Shutdown",
                className: "secondary danger",
                onClick: async () => {
                  const r = await APP.apiRequest("shutdown", {}, { method: "POST" });
                  if (!r.ok) {
                    APP.showToast(r.error, "danger", true);
                    return true;
                  }
                  APP.showToast("Shutdown requested.", "warn", true);
                },
              },
            ],
          }),
      },
      { selector: "#st-bench-dl", onClick: (btn) => runBenchmark(btn, "download", "Download") },
      { selector: "#st-bench-comp", onClick: (btn) => runBenchmark(btn, "complete", "Complete") },
      { selector: "#st-refresh-orphans", onClick: () => APP.refreshActiveView(true) },
      {
        selector: "[data-orphan-act]",
        onClick: async (btn) => {
          const folder = btn.dataset.folder;
          if (btn.dataset.orphanAct === "delete") {
            APP.openModal({
              title: `Delete Orphan Folder "${folder}"`,
              bodyEl: `Permanently delete orphan folder "${folder}" inside download_dir?`,
              triggerEl: btn,
              actions: [
                { label: "Cancel", className: "secondary" },
                { label: "Delete Folder", className: "secondary danger", onClick: () => APP.postAction("orphan_action", { folder, action: "delete" }, { okMsg: (r) => r.data.result.message }) },
              ],
            });
          } else {
            await APP.postAction("orphan_action", { folder, action: "add" }, {
              okMsg: (r) => r.data.result.message,
              errMsg: (r) => (r.data && r.data.result && r.data.result.message) || r.error,
            });
          }
        },
      },
      { selector: "#st-clear-warnings", mode: "warnings", params: { name: "clear" } },
      { selector: "#pref-save-global", mode: "set_ui_prefs", params: () => ({ prefs: JSON.stringify(window.NZB_PREFS.get()) }), refresh: false, okMsg: "Saved UI preferences to server (admin_dir/ui_prefs.json)." },
      {
        selector: "#pref-load-global",
        onClick: async () => {
          const r = await APP.apiRequest("get_ui_prefs", {});
          if (!r.ok) APP.showToast(r.error, "danger", true);
          else if (r.data && r.data.prefs && Object.keys(r.data.prefs).length) {
            window.NZB_PREFS.set(r.data.prefs);
            APP.showToast("Loaded global server UI preferences.", "ok");
          } else {
            APP.showToast("No global server UI preferences saved yet.", "warn");
          }
        },
      },
      { selector: "#pref-reset", onClick: () => { window.NZB_PREFS.reset(); APP.showToast("Reset local UI preferences to defaults.", "ok"); } },
    ]);

    document.getElementById("st-loglevel").addEventListener("change", async (ev) => {
      const label = ev.target.options[ev.target.selectedIndex].text;
      await APP.postAction("set_loglevel", { level: ev.target.value }, { okMsg: `Runtime log level updated to ${label}.` });
    });

    for (const f of [...PREF_SELECTS, ...PREF_CHECKS]) {
      document.getElementById(f.id)?.addEventListener("change", (ev) => {
        const el = ev.currentTarget;
        window.NZB_PREFS.set({ [f.key]: el.type === "checkbox" ? el.checked : f.num ? Number(el.value) : el.value });
        APP.showToast("Interface preference saved locally.", "ok");
      });
    }
  }

  window.NZB_VIEWS_STATUS = {
    renderStatus,
  };
})();
