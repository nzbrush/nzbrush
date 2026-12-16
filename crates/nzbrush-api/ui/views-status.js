(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc, uiSelect, uiCheck, uiOptions, uiTable } = APP;

  function formatBench(bench) {
    return bench
      ? esc(I18N.t("Write {write} MiB/s · Read {read} MiB/s ({time})", { write: bench.write_mb_s, read: bench.read_mb_s, time: I18N.formatTimestamp(bench.measured_at) }))
      : I18N.t("notMeasured");
  }

  let lastStatusShellKey = null;
  let lastTelemetryHtml = null;
  let lastDiagHtml = null;
  let lastServersHtml = null;
  let lastOrphansHtml = null;
  let lastWarningsHtml = null;
  let lastLogsText = null;

  function buildTelemetryHtml(telemetry) {
    const samples = telemetry && Array.isArray(telemetry.samples) ? telemetry.samples : [];
    if (samples.length < 2) {
      return `<div class="muted">${esc(I18N.t("Collecting telemetry samples..."))}</div>`;
    }

    let maxDl = 0;
    let maxDisk = 0;
    for (const pt of samples) {
      const dl = Number(pt.download_bps || 0);
      const dw = Number(pt.disk_write_bps || 0);
      if (dl > maxDl) maxDl = dl;
      if (dw > maxDisk) maxDisk = dw;
    }
    const allZero = maxDl === 0 && maxDisk === 0;
    const peak = Math.max(maxDl, maxDisk, 1);
    const latest = samples[samples.length - 1] || {};
    const firstTs = Number(samples[0].ts || 0);
    const lastTs = Number(latest.ts || 0);
    const spanSecs = Math.max(0, lastTs - firstTs);

    const vbW = 680;
    const vbH = 176;
    const padL = 82;
    const padR = 14;
    const padT = 14;
    const padB = 26;
    const plotW = vbW - padL - padR;
    const plotH = vbH - padT - padB;
    const baseY = padT + plotH;
    const denom = Math.max(1, samples.length - 1);

    const xAt = (i) => padL + (i / denom) * plotW;
    const yAt = (v) => (allZero ? baseY : baseY - (Math.max(0, Number(v || 0)) / peak) * plotH);

    const dlPts = [];
    const diskPts = [];
    for (let i = 0; i < samples.length; i++) {
      const x = xAt(i).toFixed(1);
      dlPts.push(`${x},${yAt(samples[i].download_bps).toFixed(1)}`);
      diskPts.push(`${x},${yAt(samples[i].disk_write_bps).toFixed(1)}`);
    }
    const firstX = xAt(0).toFixed(1);
    const lastX = xAt(samples.length - 1).toFixed(1);
    const areaPath = `M ${firstX},${baseY.toFixed(1)} L ${dlPts.join(" L ")} L ${lastX},${baseY.toFixed(1)} Z`;

    const midY = (padT + plotH / 2).toFixed(1);
    const topY = padT.toFixed(1);
    const btmY = baseY.toFixed(1);
    const leftLabel = spanSecs > 0 ? `-${I18N.formatDuration(spanSecs)}` : "0s";
    const midLabel = spanSecs > 1 ? `-${I18N.formatDuration(Math.floor(spanSecs / 2))}` : "";

    const provMap = new Map();
    for (const pt of samples) {
      for (const p of pt.providers || []) {
        let agg = provMap.get(p.name);
        if (!agg) {
          agg = { name: p.name, bps: 0, active_conns: 0, tried: 0, failed: 0 };
          provMap.set(p.name, agg);
        }
        agg.bps = Number(p.bps || 0);
        agg.active_conns = Number(p.active_conns || 0);
        agg.tried += Number(p.tried_delta || 0);
        agg.failed += Number(p.failed_delta || 0);
      }
    }
    const provRows = [...provMap.values()];
    const provHtml = provRows.length
      ? uiTable({
          responsive: false,
          headers: [I18N.t("Server"), I18N.t("Active Connections"), I18N.t("networkSpeed"), I18N.t("Availability"), I18N.t("Failure Rate")],
          emptyText: I18N.t("No servers configured."),
          rows: provRows.map((p) => {
            const availPct = p.tried > 0 ? ((Math.max(0, p.tried - p.failed) / p.tried) * 100) : 100;
            const failPct = p.tried > 0 ? ((p.failed / p.tried) * 100) : 0;
            const pill = availPct >= 99 ? "ok" : availPct >= 90 ? "warn" : "danger";
            return `<tr>
              <td>${esc(p.name)}</td>
              <td class="mono">${esc(p.active_conns)}</td>
              <td class="mono">${esc(I18N.formatSpeed(p.bps))}</td>
              <td><span class="pill ${pill}">${esc(availPct.toFixed(1))}%</span></td>
              <td class="mono">${esc(failPct.toFixed(1))}% <span class="muted">(${esc(p.failed)}/${esc(p.tried)})</span></td>
            </tr>`;
          }),
        })
      : "";

    return `
      <div class="row-between" style="flex-wrap:wrap;gap:0.5rem;">
        <div class="row" style="flex-wrap:wrap;gap:1rem;">
          <span class="row" style="gap:0.4rem;">
            <span style="display:inline-block;width:16px;height:3px;border-radius:2px;background:var(--accent);"></span>
            <strong>${esc(I18N.t("Download"))}:</strong>
            <span class="mono">${esc(I18N.formatSpeed(latest.download_bps || 0))}</span>
            <span class="muted mono">(${esc(I18N.t("Peak"))} ${esc(I18N.formatSpeed(maxDl))})</span>
          </span>
          <span class="row" style="gap:0.4rem;">
            <span style="display:inline-block;width:16px;height:0;border-top:2px dashed var(--warn);"></span>
            <strong>${esc(I18N.t("Disk Write"))}:</strong>
            <span class="mono">${esc(I18N.formatSpeed(latest.disk_write_bps || 0))}</span>
            <span class="muted mono">(${esc(I18N.t("Peak"))} ${esc(I18N.formatSpeed(maxDisk))})</span>
          </span>
        </div>
      </div>
      <div class="detail-box" style="padding:0.5rem;">
        <svg viewBox="0 0 ${vbW} ${vbH}" role="img" aria-label="${esc(I18N.t("Throughput & Provider Health (15m)"))}" style="width:100%;height:auto;max-height:220px;display:block;">
          <line x1="${padL}" y1="${topY}" x2="${vbW - padR}" y2="${topY}" stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3" />
          <line x1="${padL}" y1="${midY}" x2="${vbW - padR}" y2="${midY}" stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3" />
          <line x1="${padL}" y1="${btmY}" x2="${vbW - padR}" y2="${btmY}" stroke="var(--border)" stroke-width="1" />
          <text x="${padL - 8}" y="${(padT + 4).toFixed(1)}" text-anchor="end" fill="var(--muted)" font-size="11" font-family="var(--font-mono)">${esc(I18N.formatSpeed(allZero ? 0 : peak))}</text>
          <text x="${padL - 8}" y="${(padT + plotH / 2 + 4).toFixed(1)}" text-anchor="end" fill="var(--muted)" font-size="11" font-family="var(--font-mono)">${esc(I18N.formatSpeed(allZero ? 0 : peak / 2))}</text>
          <text x="${padL - 8}" y="${(baseY + 4).toFixed(1)}" text-anchor="end" fill="var(--muted)" font-size="11" font-family="var(--font-mono)">${esc(I18N.formatSpeed(0))}</text>
          <text x="${padL}" y="${vbH - 6}" text-anchor="start" fill="var(--muted)" font-size="11" font-family="var(--font-mono)">${esc(leftLabel)}</text>
          ${midLabel ? `<text x="${(padL + plotW / 2).toFixed(1)}" y="${vbH - 6}" text-anchor="middle" fill="var(--muted)" font-size="11" font-family="var(--font-mono)">${esc(midLabel)}</text>` : ""}
          <text x="${vbW - padR}" y="${vbH - 6}" text-anchor="end" fill="var(--muted)" font-size="11" font-family="var(--font-mono)">${esc(I18N.t("Now"))}</text>
          <path d="${areaPath}" fill="var(--accent)" fill-opacity="0.14" stroke="none" />
          <polyline points="${dlPts.join(" ")}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
          <polyline points="${diskPts.join(" ")}" fill="none" stroke="var(--warn)" stroke-width="1.75" stroke-dasharray="5 3" stroke-linejoin="round" stroke-linecap="round" />
        </svg>
      </div>
      ${provHtml}
    `;
  }

  function renderStatus() {
    const st = APP.state;
    const panel = document.getElementById("panel-status");
    const host = document.getElementById("status-content");
    if (!panel || panel.hidden || !host) return;
    if (st.authStatus === "scoped_nzb_only") {
      if (lastStatusShellKey !== "scoped_nzb_only") {
        lastStatusShellKey = "scoped_nzb_only";
        host.innerHTML = `<div class="card"><h2>${esc(I18N.t("Status & Diagnostics Unavailable (HTTP 403)"))}</h2><p>${esc(I18N.t("Your Add-Only NZB key cannot access diagnostics."))}</p></div>`;
      }
      return;
    }

    const s = st.status;
    if (!s) {
      if (lastStatusShellKey !== "loading") {
        lastStatusShellKey = "loading";
        host.innerHTML = `<div class="card muted">${esc(I18N.t("Loading diagnostics..."))}</div>`;
      }
      return;
    }

    const prefs = window.NZB_PREFS.get();
    const PAGE_SIZE_OPTIONS = [5, 10, 20, 50, 100].map((n) => [n, I18N.t("{n} items", { n })]);
    const PREF_SELECTS = [
      {
        id: "pref-refresh",
        key: "refreshSecs",
        num: true,
        label: I18N.t("Auto-Refresh Interval"),
        options: [[0, I18N.t("Off (Manual only)")], [2, I18N.t("Every 2 seconds")], [5, I18N.t("Every 5 seconds")], [10, I18N.t("Every 10 seconds")], [30, I18N.t("Every 30 seconds")]],
      },
      { id: "pref-qpage", key: "queuePageSize", num: true, label: I18N.t("Queue Page Size"), options: PAGE_SIZE_OPTIONS },
      { id: "pref-hpage", key: "historyPageSize", num: true, label: I18N.t("History Page Size"), options: PAGE_SIZE_OPTIONS },
      { id: "pref-date", key: "dateFormat", label: I18N.t("Date Format"), options: [["locale", I18N.t("Local Date & Time")], ["iso", "ISO 8601 (UTC)"], ["relative", I18N.t("Relative (e.g. 5m ago)")]] },
      { id: "pref-speed", key: "speedUnit", label: I18N.t("Transfer Rate Unit"), options: [["bytes", I18N.t("Bytes/sec (KiB/s, MiB/s)")], ["bits", I18N.t("Bits/sec (Kbit/s, Mbit/s)")]] },
      { id: "pref-size", key: "sizeUnit", label: I18N.t("Size Unit"), options: [["binary", I18N.t("Binary (KiB / MiB / GiB)")], ["decimal", I18N.t("Decimal (KB / MB / GB)")]] },
      { id: "pref-density", key: "density", label: I18N.t("Layout Density"), options: [["default", I18N.t("Standard")], ["compact", I18N.t("Compact")], ["wide", I18N.t("Full-Width (Wide)")]] },
      { id: "pref-skin", key: "skin" },
      { id: "pref-theme", key: "theme", label: I18N.t("colorMode"), options: APP.THEME_OPTIONS },
      { id: "pref-lang", key: "lang", label: I18N.t("Language"), options: APP.LANG_OPTIONS },
    ];

    const PREF_CHECKS = [
      { id: "pref-extra", key: "extraColumns", label: I18N.t("Show extra Queue columns (Age / PP / Script)") },
      { id: "pref-shortcuts", key: "shortcuts", label: I18N.t("Enable keyboard shortcuts (r, /, p, 1-6; disabled while typing)") },
      { id: "pref-confdel", key: "confirmDelete", label: I18N.t("Require delete confirmation modal") },
    ];
    const orphans = st.orphans || [];
    const logs = st.logs || { loglevel: Number(s.loglevel || 1), entries: [] };
    const warnings = s.warnings || [];
    const servers = APP.byServerPriority(s.servers || [], (sv) => sv.serverpriority);
    const selects = PREF_SELECTS.map((f) => {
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

    const shellKey = `${I18N.getLang()}|${APP.serverUiTheme().id}|${JSON.stringify(prefs)}`;
    if (shellKey !== lastStatusShellKey || !document.getElementById("st-diag-tbody")) {
      lastStatusShellKey = shellKey;
      lastTelemetryHtml = null;
      lastDiagHtml = null;
      lastServersHtml = null;
      lastOrphansHtml = null;
      lastWarningsHtml = null;
      lastLogsText = null;

      host.innerHTML = `
        <div class="card stack">
          <div class="row-between">
            <h2>${esc(I18N.t("Throughput & Provider Health (15m)"))}</h2>
            <span class="muted mono" id="st-telemetry-meta"></span>
          </div>
          <div id="st-telemetry-host" class="stack"></div>
        </div>

        <div class="grid-2">
          <div class="card stack">
            <h2>${esc(I18N.t("Daemon & Runtime Diagnostics"))}</h2>
            <div class="table-wrap"><table><tbody id="st-diag-tbody"></tbody></table></div>
            <div class="btn-grid">
              <button type="button" class="secondary" id="st-disconnect">${esc(I18N.t("Disconnect Idle Sockets"))}</button>
              <button type="button" class="secondary" id="st-repair">${esc(I18N.t("Repair Queue"))}</button>
              <button type="button" class="secondary caution" id="st-restart">${esc(I18N.t("Restart Daemon"))}</button>
              <button type="button" class="secondary danger" id="st-shutdown">${esc(I18N.t("Shutdown Daemon"))}</button>
            </div>
            <div id="st-maint-out" aria-live="polite"></div>
          </div>

          <div class="card stack">
            <h2>${esc(I18N.t("Explicit Directory Speed Benchmarks"))}</h2>
            <p class="muted">${esc(I18N.t("Benchmarks are never faked and only run when you click below (writes & reads a temporary 8 MiB file inside the directory and removes it immediately)."))}</p>
            <div class="detail-box stack">
              <div class="row-between">
                <div><strong>${esc(I18N.t("Temporary Download Folder"))}</strong><div class="muted" id="st-bench-dl-val"></div></div>
                <button type="button" class="secondary sm" id="st-bench-dl">${esc(I18N.t("Benchmark Download Dir"))}</button>
              </div>
              <div class="row-between">
                <div><strong>${esc(I18N.t("Completed Download Folder"))}</strong><div class="muted" id="st-bench-comp-val"></div></div>
                <button type="button" class="secondary sm" id="st-bench-comp">${esc(I18N.t("Benchmark Complete Dir"))}</button>
              </div>
            </div>

            <h3>${esc(I18N.t("Live Server Connections"))}</h3>
            <div id="st-servers-host"></div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card stack">
            <div class="row-between">
              <h2>${esc(I18N.t("Orphan Folders in Download Dir"))} (<span id="st-orphans-count">0</span>)</h2>
              <button type="button" class="secondary sm" id="st-refresh-orphans">${esc(I18N.t("Rescan"))}</button>
            </div>
            <p class="muted">${esc(I18N.t("Orphan folders are listed first before any destructive action is executed."))}</p>
            <div id="st-orphans-host"></div>
          </div>

          <div class="card stack">
            <div class="row-between">
              <h2>${esc(I18N.t("Warnings"))} (<span id="st-warnings-count">0</span>)</h2>
              <button type="button" class="secondary sm" id="st-clear-warnings" disabled>${esc(I18N.t("Clear Warnings"))}</button>
            </div>
            <div id="st-warnings-host"></div>
          </div>
        </div>

        <div class="card stack">
          <div class="row-between">
            <h2>${esc(I18N.t("Runtime Logs & Log Level"))}</h2>
            <div class="row">
              <span class="muted">${esc(I18N.t("Output"))}: <span id="st-logs-output-mode"></span></span>
              <label class="row">
                <span class="muted">${esc(I18N.t("Level:"))}</span>
                <select id="st-loglevel">${uiOptions([[0, I18N.t("0 - Warnings / Errors")], [1, I18N.t("1 - Info")], [2, I18N.t("2 - Debug")]], Number(logs.loglevel))}</select>
              </label>
            </div>
          </div>
          <pre class="log-box" id="st-logs-pre"></pre>
        </div>

        <div class="card stack">
          <h2>${esc(I18N.t("Interface Preferences"))}</h2>
          <p class="muted">${esc(I18N.t("Changes apply immediately in this browser. You can also save or load shared preferences on the server."))} <code>admin_dir/ui_prefs.json</code></p>
          <div class="grid-3">
            ${selects.map((f) => uiSelect({ id: f.id, label: f.label, options: f.options, selected: f.num ? Number(prefs[f.key]) : prefs[f.key] })).join("")}
          </div>
          <div class="row">
            ${PREF_CHECKS.map((c) => uiCheck({ id: c.id, checked: !!prefs[c.key], label: c.label })).join("")}
          </div>
          <div class="row">
            <button type="button" class="secondary" id="pref-save-global">${esc(I18N.t("Save as Global Server Prefs"))}</button>
            <button type="button" class="secondary" id="pref-load-global">${esc(I18N.t("Load Global Server Prefs"))}</button>
            <button type="button" class="secondary" id="pref-reset">${esc(I18N.t("Reset Local Prefs"))}</button>
          </div>
        </div>
      `;

      const maintOut = document.getElementById("st-maint-out");
      const runBenchmark = async (btn, target) => {
        const origLabel = btn.textContent;
        btn.disabled = true;
        btn.textContent = I18N.t("Benchmarking (8 MiB)...");
        try {
          await APP.postAction("benchmark", { target }, {
            okMsg: (r) => I18N.t("Write {write} MiB/s · Read {read} MiB/s", { write: r.data.benchmark.write_mb_s, read: r.data.benchmark.read_mb_s }),
          });
        } finally {
          btn.disabled = false;
          btn.textContent = origLabel;
        }
      };

      APP.bindActionButtons(host, [
        { selector: "#st-disconnect", mode: "disconnect", okMsg: I18N.t("Disconnected idle NNTP sockets.") },
        {
          selector: "#st-repair",
          onClick: async () => {
            const r = await APP.apiRequest("queue_repair", {}, { method: "POST" });
            maintOut.innerHTML = r.ok
              ? `<div class="banner ok"><span>${esc(I18N.t("Queue repair completed"))}: ${esc(JSON.stringify(r.data.report))}</span></div>`
              : `<div class="banner danger"><span>${esc(I18N.t("Queue repair failed"))}: ${esc(r.error)}</span></div>`;
            await APP.refreshActiveView(true);
          },
        },
        {
          selector: "#st-restart",
          onClick: (btn) =>
            APP.openModal({
              title: I18N.t("Restart NZBrush Daemon"),
              bodyEl: I18N.t("Request daemon restart? Active downloads will flush cleanly and the UI will poll until the daemon reconnects."),
              triggerEl: btn,
              actions: [
                { label: I18N.t("cancel"), className: "secondary" },
                {
                  label: I18N.t("Restart Now"),
                  className: "secondary caution",
                  onClick: async () => {
                    const r = await APP.apiRequest("restart", {}, { method: "POST" });
                    if (!r.ok) {
                      APP.showToast(r.error, "danger", true);
                      return true;
                    }
                    APP.showToast(I18N.t("Restart requested; polling for daemon reconnect..."), "warn", true);
                    for (let i = 0; i < 20; i++) {
                      await new Promise((res) => setTimeout(res, 600));
                      const probe = await APP.apiRequest("version", {}, { allowErrorStatus: true });
                      if (probe.ok) {
                        APP.showToast(I18N.t("Reconnected to NZBrush (v{version}).", { version: probe.data.version }), "ok");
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
              title: I18N.t("Shutdown NZBrush Daemon"),
              bodyEl: I18N.t("Gracefully stop the NZBrush daemon? You will need to start it again from the host."),
              triggerEl: btn,
              actions: [
                { label: I18N.t("cancel"), className: "secondary" },
                {
                  label: I18N.t("Shutdown"),
                  className: "secondary danger",
                  onClick: async () => {
                    const r = await APP.apiRequest("shutdown", {}, { method: "POST" });
                    if (!r.ok) {
                      APP.showToast(r.error, "danger", true);
                      return true;
                    }
                    APP.showToast(I18N.t("Shutdown requested."), "warn", true);
                  },
                },
              ],
            }),
        },
        { selector: "#st-bench-dl", onClick: (btn) => runBenchmark(btn, "download") },
        { selector: "#st-bench-comp", onClick: (btn) => runBenchmark(btn, "complete") },
        { selector: "#st-refresh-orphans", onClick: () => APP.refreshActiveView(true) },
        { selector: "#st-clear-warnings", mode: "warnings", params: { name: "clear" } },
        { selector: "#pref-save-global", mode: "set_ui_prefs", params: () => ({ prefs: JSON.stringify(window.NZB_PREFS.get()) }), refresh: false, okMsg: I18N.t("Saved UI preferences to server (admin_dir/ui_prefs.json).") },
        {
          selector: "#pref-load-global",
          onClick: async () => {
            const r = await APP.apiRequest("get_ui_prefs", {});
            if (!r.ok) APP.showToast(r.error, "danger", true);
            else if (r.data && r.data.prefs && Object.keys(r.data.prefs).length) {
              window.NZB_PREFS.set(r.data.prefs);
              APP.showToast(I18N.t("Loaded global server UI preferences."), "ok");
            } else {
              APP.showToast(I18N.t("No global server UI preferences saved yet."), "warn");
            }
          },
        },
        { selector: "#pref-reset", onClick: () => { window.NZB_PREFS.reset(); APP.showToast(I18N.t("Reset local UI preferences to defaults."), "ok"); } },
      ]);

      document.getElementById("st-orphans-host")?.addEventListener("click", async (ev) => {
        const btn = ev.target.closest("button[data-orphan-act]");
        if (!btn || btn.disabled) return;
        const folder = btn.dataset.folder;
        if (btn.dataset.orphanAct === "delete") {
          APP.openModal({
            title: I18N.t("Delete orphan folder “{name}”", { name: folder }),
            bodyEl: I18N.t("Permanently delete folder “{name}” from download_dir?", { name: folder }),
            triggerEl: btn,
            actions: [
              { label: I18N.t("cancel"), className: "secondary" },
              { label: I18N.t("Delete Folder"), className: "secondary danger", onClick: () => APP.postAction("orphan_action", { folder, action: "delete" }, { okMsg: (r) => r.data.result.message }) },
            ],
          });
        } else {
          await APP.postAction("orphan_action", { folder, action: "add" }, {
            okMsg: (r) => r.data.result.message,
            errMsg: (r) => (r.data && r.data.result && r.data.result.message) || r.error,
          });
        }
      });

      document.getElementById("st-loglevel")?.addEventListener("change", async (ev) => {
        const label = ev.target.options[ev.target.selectedIndex].text;
        await APP.postAction("set_loglevel", { level: ev.target.value }, { okMsg: I18N.t("Log level set to {level}.", { level: label }) });
      });

      for (const f of [...PREF_SELECTS, ...PREF_CHECKS]) {
        document.getElementById(f.id)?.addEventListener("change", (ev) => {
          const el = ev.currentTarget;
          window.NZB_PREFS.set({ [f.key]: el.type === "checkbox" ? el.checked : f.num ? Number(el.value) : el.value });
          APP.showToast(I18N.t("Interface preference saved locally."), "ok");
        });
      }
    }

    const telemetry = st.telemetryHistory;
    const telemetrySamples = telemetry && Array.isArray(telemetry.samples) ? telemetry.samples : [];
    const telemetryMetaEl = document.getElementById("st-telemetry-meta");
    if (telemetryMetaEl) {
      telemetryMetaEl.textContent = telemetrySamples.length
        ? I18N.t("{n} samples", { n: telemetrySamples.length })
        : "";
    }
    const telemetryHtml = buildTelemetryHtml(telemetry);
    const telemetryHost = document.getElementById("st-telemetry-host");
    if (telemetryHost && telemetryHtml !== lastTelemetryHtml) {
      lastTelemetryHtml = telemetryHtml;
      telemetryHost.innerHTML = telemetryHtml;
    }

    const commit = s.commit_id ? ` <span title="${esc(s.commit_id)}">(${esc(s.commit_id.slice(0, 7))})</span>` : "";
    const diagHtml = `
      <tr><th>${esc(I18N.t("Version / PID"))}</th><td class="mono">v${esc(s.version)}${commit} · PID ${esc(s.pid)} · ${esc(I18N.t("Uptime"))} ${esc(s.uptime)}</td></tr>
      <tr><th>${esc(I18N.t("Timezone"))}</th><td class="mono">${esc(s.timezone || "Local")}</td></tr>
      <tr><th>${esc(I18N.t("Active Config File"))}</th><td class="mono">${esc(s.configfn)} ${s.configfn_explicit ? `<span class="pill ok">${esc(I18N.t("CLI / explicit"))}</span>` : `<span class="pill">${esc(I18N.t("default admin_dir"))}</span>`}</td></tr>
      <tr><th>${esc(I18N.t("Temp Folder Free"))}</th><td>${esc(s.diskspace1_norm || s.diskspace1 + " GB")} / ${esc(s.diskspacetotal1)} GB <div class="muted mono">${esc(s.downloaddir)}</div></td></tr>
      <tr><th>${esc(I18N.t("Complete Folder Free"))}</th><td>${esc(s.diskspace2_norm || s.diskspace2 + " GB")} / ${esc(s.diskspacetotal2)} GB <div class="muted mono">${esc(s.completedir)}</div></td></tr>
      <tr><th>${esc(I18N.t("Article Cache"))}</th><td>${esc(s.cache_size)} (${esc(I18N.t("About {n} articles", { n: s.cache_art }))})</td></tr>
      <tr><th>${esc(I18N.t("Active Connections"))}</th><td>${esc(s.active_connections)}</td></tr>
      <tr><th>${esc(I18N.t("Active Proxy"))}</th><td class="mono">${esc(s.active_socks5_proxy || (s.proxy && (s.proxy.https_proxy || s.proxy.http_proxy)) || I18N.t("Direct (no explicit proxy)"))}</td></tr>
    `;
    const diagTbody = document.getElementById("st-diag-tbody");
    if (diagTbody && diagHtml !== lastDiagHtml) {
      lastDiagHtml = diagHtml;
      diagTbody.innerHTML = diagHtml;
    }

    const benchDlHtml = formatBench(s.download_benchmark);
    const benchDlEl = document.getElementById("st-bench-dl-val");
    if (benchDlEl && benchDlEl.dataset.html !== benchDlHtml) {
      benchDlEl.dataset.html = benchDlHtml;
      benchDlEl.innerHTML = benchDlHtml;
    }
    const benchCompHtml = formatBench(s.complete_benchmark);
    const benchCompEl = document.getElementById("st-bench-comp-val");
    if (benchCompEl && benchCompEl.dataset.html !== benchCompHtml) {
      benchCompEl.dataset.html = benchCompHtml;
      benchCompEl.innerHTML = benchCompHtml;
    }

    const serversHtml = uiTable({
      responsive: false,
      headers: [I18N.t("Server"), I18N.t("State"), I18N.t("Active / Max"), I18N.t("networkSpeed"), I18N.t("Error")],
      emptyText: I18N.t("No servers configured."),
      rows: servers.map(
        (sv) => `<tr><td>${esc(sv.servername)}</td><td><span class="pill ${sv.serveractive ? "ok" : "warn"}">${esc(I18N.t(sv.serveractive ? "Enabled" : "Disabled"))}</span></td><td>${sv.serveractiveconn} / ${sv.servertotalconn}</td><td>${esc(I18N.formatSpeed(sv.serverbps || 0))}</td><td class="field-error">${esc(sv.servererror || "")}</td></tr>`
      ),
    });
    const serversHost = document.getElementById("st-servers-host");
    if (serversHost && serversHtml !== lastServersHtml) {
      lastServersHtml = serversHtml;
      serversHost.innerHTML = serversHtml;
    }

    const orphansCountEl = document.getElementById("st-orphans-count");
    if (orphansCountEl) orphansCountEl.textContent = String(orphans.length);
    const orphansHtml = uiTable({
      responsive: false,
      headers: [I18N.t("Folder"), I18N.t("Files / Size"), "NZB", I18N.t("Actions")],
      emptyText: I18N.t("No orphan folders detected."),
      rows: orphans.map(
        (o) => `<tr><td class="mono">${esc(o.folder)}</td><td>${esc(I18N.t("{n} files", { n: o.file_count }))} · ${esc(I18N.formatBytes(o.size_bytes))}</td><td>${o.has_nzb ? `<span class="pill ok">${esc(I18N.t("Yes"))}</span>` : `<span class="pill">${esc(I18N.t("No"))}</span>`}</td><td><div class="action-group">${o.has_nzb ? `<button type="button" class="ok sm" data-orphan-act="add" data-folder="${esc(o.folder)}">${esc(I18N.t("Re-queue"))}</button>` : ""}<button type="button" class="secondary danger sm" data-orphan-act="delete" data-folder="${esc(o.folder)}">${esc(I18N.t("delete"))}</button></div></td></tr>`
      ),
    });
    const orphansHost = document.getElementById("st-orphans-host");
    if (orphansHost && orphansHtml !== lastOrphansHtml) {
      lastOrphansHtml = orphansHtml;
      orphansHost.innerHTML = orphansHtml;
    }

    const warningsCountEl = document.getElementById("st-warnings-count");
    if (warningsCountEl) warningsCountEl.textContent = String(warnings.length);
    const clearWarnBtn = document.getElementById("st-clear-warnings");
    if (clearWarnBtn) clearWarnBtn.disabled = !warnings.length;
    const warningsHtml = warnings.length
      ? `<div class="stack" id="st-warnings-scroll" style="max-height:220px;overflow:auto;">${warnings
          .slice(0, 30)
          .map((w) => `<div class="detail-box"><span class="pill warn">${esc(w.type)}</span> <span class="muted">${esc(I18N.formatTimestamp(w.time))}</span><div>${esc(w.text)}</div></div>`)
          .join("")}</div>`
      : `<div class="muted">${esc(I18N.t("No active warnings."))}</div>`;
    const warningsHost = document.getElementById("st-warnings-host");
    if (warningsHost && warningsHtml !== lastWarningsHtml) {
      const prevWarnScroll = document.getElementById("st-warnings-scroll");
      const prevTop = prevWarnScroll ? prevWarnScroll.scrollTop : 0;
      lastWarningsHtml = warningsHtml;
      warningsHost.innerHTML = warningsHtml;
      const nextWarnScroll = document.getElementById("st-warnings-scroll");
      if (nextWarnScroll && prevTop > 0) nextWarnScroll.scrollTop = prevTop;
    }

    const outModeEl = document.getElementById("st-logs-output-mode");
    if (outModeEl) outModeEl.textContent = logs.output_mode || "stderr + in-memory ring buffer";
    const levelSel = document.getElementById("st-loglevel");
    if (levelSel && document.activeElement !== levelSel) {
      levelSel.value = String(Number(logs.loglevel));
    }
    const logsText = (logs.entries || []).length
      ? logs.entries.map((e) => `${I18N.formatTimestamp(e.time)} [${e.level_name}] (${e.component}) ${e.message}`).join("\n")
      : "(No runtime log entries recorded at this level yet. Raise level to Debug or perform an action to observe entries.)";
    const logsPre = document.getElementById("st-logs-pre");
    if (logsPre && logsText !== lastLogsText) {
      const prevTop = logsPre.scrollTop;
      const prevLeft = logsPre.scrollLeft;
      lastLogsText = logsText;
      logsPre.textContent = logsText;
      logsPre.scrollTop = prevTop;
      logsPre.scrollLeft = prevLeft;
    }
  }

  window.NZB_VIEWS_STATUS = {
    renderStatus,
  };
})();
