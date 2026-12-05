(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const esc = APP.esc;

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
    const servers = s.servers || [];
    const dlBench = s.download_benchmark;
    const compBench = s.complete_benchmark;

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
          <div class="row">
            <button type="button" class="secondary" id="st-disconnect">Disconnect Idle Sockets</button>
            <button type="button" class="secondary" id="st-repair">Repair Queue</button>
            <button type="button" class="warn" id="st-restart">Restart Daemon</button>
            <button type="button" class="danger" id="st-shutdown">Shutdown Daemon</button>
          </div>
          <div id="st-maint-out" aria-live="polite"></div>
        </div>

        <div class="card stack">
          <h2>Explicit Directory Speed Benchmarks</h2>
          <p class="muted">Benchmarks are never faked and only run when you click below (writes &amp; reads a temporary 8 MiB file inside the directory and removes it immediately).</p>
          <div class="detail-box stack">
            <div class="row-between">
              <div>
                <strong>Temporary Download Folder</strong>
                <div class="muted">${
                  dlBench
                    ? `Write ${dlBench.write_mb_s} MiB/s · Read ${dlBench.read_mb_s} MiB/s (measured ${esc(I18N.formatTimestamp(dlBench.measured_at))})`
                    : I18N.t("notMeasured")
                }</div>
              </div>
              <button type="button" class="secondary sm" id="st-bench-dl">Benchmark Download Dir</button>
            </div>
            <div class="row-between">
              <div>
                <strong>Completed Download Folder</strong>
                <div class="muted">${
                  compBench
                    ? `Write ${compBench.write_mb_s} MiB/s · Read ${compBench.read_mb_s} MiB/s (measured ${esc(I18N.formatTimestamp(compBench.measured_at))})`
                    : I18N.t("notMeasured")
                }</div>
              </div>
              <button type="button" class="secondary sm" id="st-bench-comp">Benchmark Complete Dir</button>
            </div>
          </div>

          <h3>Live Server Connections</h3>
          ${
            servers.length
              ? `<div class="table-wrap"><table><thead><tr><th>Server</th><th>State</th><th>Active / Max</th><th>Speed</th><th>Error</th></tr></thead><tbody>${servers
                  .map(
                    (sv) => `<tr><td>${esc(sv.servername)}</td><td><span class="pill ${sv.serveractive ? "ok" : "warn"}">${sv.serveractive ? "Enabled" : "Disabled"}</span></td><td>${sv.serveractiveconn} / ${sv.servertotalconn}</td><td>${esc(I18N.formatSpeed(sv.serverbps || 0))}</td><td class="field-error">${esc(sv.servererror || "")}</td></tr>`
                  )
                  .join("")}</tbody></table></div>`
              : `<div class="muted">No servers configured.</div>`
          }
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack">
          <div class="row-between">
            <h2>Orphan Folders in Download Dir (${orphans.length})</h2>
            <button type="button" class="secondary sm" id="st-refresh-orphans">Rescan</button>
          </div>
          <p class="muted">Orphan folders are listed first before any destructive action is executed.</p>
          ${
            orphans.length
              ? `<div class="table-wrap"><table><thead><tr><th>Folder</th><th>Files / Size</th><th>NZB</th><th>Actions</th></tr></thead><tbody>${orphans
                  .map(
                    (o) => `<tr><td class="mono">${esc(o.folder)}</td><td>${o.file_count} file(s) · ${esc(I18N.formatBytes(o.size_bytes))}</td><td>${o.has_nzb ? '<span class="pill ok">Yes</span>' : '<span class="pill">No</span>'}</td><td><div class="action-group">${o.has_nzb ? `<button type="button" class="ok sm" data-orphan-act="add" data-folder="${esc(o.folder)}">Re-queue</button>` : ""}<button type="button" class="danger sm" data-orphan-act="delete" data-folder="${esc(o.folder)}">Delete</button></div></td></tr>`
                  )
                  .join("")}</tbody></table></div>`
              : `<div class="muted">No orphan folders detected.</div>`
          }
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
                  .map(
                    (w) => `<div class="detail-box"><span class="pill warn">${esc(w.type)}</span> <span class="muted">${esc(I18N.formatTimestamp(w.time))}</span><div>${esc(w.text)}</div></div>`
                  )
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
              <select id="st-loglevel">
                <option value="0" ${Number(logs.loglevel) === 0 ? "selected" : ""}>0 - Warnings / Errors</option>
                <option value="1" ${Number(logs.loglevel) === 1 ? "selected" : ""}>1 - Info</option>
                <option value="2" ${Number(logs.loglevel) === 2 ? "selected" : ""}>2 - Debug</option>
              </select>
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
          <label class="field"><span>Auto-Refresh Interval</span>
            <select id="pref-refresh">
              <option value="0" ${Number(prefs.refreshSecs) === 0 ? "selected" : ""}>Off (Manual only)</option>
              <option value="2" ${Number(prefs.refreshSecs) === 2 ? "selected" : ""}>Every 2 seconds</option>
              <option value="5" ${Number(prefs.refreshSecs) === 5 ? "selected" : ""}>Every 5 seconds</option>
              <option value="10" ${Number(prefs.refreshSecs) === 10 ? "selected" : ""}>Every 10 seconds</option>
              <option value="30" ${Number(prefs.refreshSecs) === 30 ? "selected" : ""}>Every 30 seconds</option>
            </select>
          </label>
          <label class="field"><span>Queue Page Size</span>
            <select id="pref-qpage">
              ${[5, 10, 20, 50, 100].map((n) => `<option value="${n}" ${Number(prefs.queuePageSize) === n ? "selected" : ""}>${n} items</option>`).join("")}
            </select>
          </label>
          <label class="field"><span>History Page Size</span>
            <select id="pref-hpage">
              ${[5, 10, 20, 50, 100].map((n) => `<option value="${n}" ${Number(prefs.historyPageSize) === n ? "selected" : ""}>${n} items</option>`).join("")}
            </select>
          </label>
          <label class="field"><span>Date Format</span>
            <select id="pref-date">
              <option value="locale" ${prefs.dateFormat === "locale" ? "selected" : ""}>Local Date &amp; Time</option>
              <option value="iso" ${prefs.dateFormat === "iso" ? "selected" : ""}>ISO 8601 (UTC)</option>
              <option value="relative" ${prefs.dateFormat === "relative" ? "selected" : ""}>Relative (e.g. 5m ago)</option>
            </select>
          </label>
          <label class="field"><span>Transfer Rate Unit</span>
            <select id="pref-speed">
              <option value="bytes" ${prefs.speedUnit === "bytes" ? "selected" : ""}>Bytes/sec (KiB/s, MiB/s)</option>
              <option value="bits" ${prefs.speedUnit === "bits" ? "selected" : ""}>Bits/sec (Kbit/s, Mbit/s)</option>
            </select>
          </label>
          <label class="field"><span>Size Unit</span>
            <select id="pref-size">
              <option value="binary" ${prefs.sizeUnit === "binary" ? "selected" : ""}>Binary (KiB / MiB / GiB)</option>
              <option value="decimal" ${prefs.sizeUnit === "decimal" ? "selected" : ""}>Decimal (KB / MB / GB)</option>
            </select>
          </label>
          <label class="field"><span>Layout Density</span>
            <select id="pref-density">
              <option value="default" ${prefs.density === "default" ? "selected" : ""}>Standard</option>
              <option value="compact" ${prefs.density === "compact" ? "selected" : ""}>Compact</option>
              <option value="wide" ${prefs.density === "wide" ? "selected" : ""}>Full-Width (Wide)</option>
            </select>
          </label>
          <label class="field"><span>Theme</span>
            <select id="pref-theme">
              <option value="auto" ${prefs.theme === "auto" ? "selected" : ""}>System Auto</option>
              <option value="dark" ${prefs.theme === "dark" ? "selected" : ""}>Dark</option>
              <option value="light" ${prefs.theme === "light" ? "selected" : ""}>Light</option>
            </select>
          </label>
          <label class="field"><span>Language</span>
            <select id="pref-lang">
              <option value="en" ${prefs.lang === "en" ? "selected" : ""}>English</option>
              <option value="zh" ${prefs.lang === "zh" ? "selected" : ""}>中文 (Chinese)</option>
            </select>
          </label>
        </div>
        <div class="row">
          <label class="check"><input id="pref-extra" type="checkbox" ${prefs.extraColumns ? "checked" : ""} /><span>Show extra Queue columns (Age / PP / Script)</span></label>
          <label class="check"><input id="pref-shortcuts" type="checkbox" ${prefs.shortcuts ? "checked" : ""} /><span>Enable keyboard shortcuts (r, /, p, 1-6; disabled while typing)</span></label>
          <label class="check"><input id="pref-confdel" type="checkbox" ${prefs.confirmDelete ? "checked" : ""} /><span>Require delete confirmation modal</span></label>
        </div>
        <div class="row">
          <button type="button" class="secondary" id="pref-save-global">Save as Global Server Prefs</button>
          <button type="button" class="secondary" id="pref-load-global">Load Global Server Prefs</button>
          <button type="button" class="secondary" id="pref-reset">Reset Local Prefs</button>
        </div>
      </div>
    `;

    const maintOut = document.getElementById("st-maint-out");
    document.getElementById("st-disconnect").addEventListener("click", async () => {
      const r = await APP.apiRequest("disconnect", {}, { method: "POST" });
      APP.showToast(r.ok ? "Disconnected idle NNTP sockets." : r.error, r.ok ? "ok" : "danger", !r.ok);
      await APP.refreshActiveView(true);
    });
    document.getElementById("st-repair").addEventListener("click", async () => {
      const r = await APP.apiRequest("queue_repair", {}, { method: "POST" });
      maintOut.innerHTML = r.ok
        ? `<div class="banner ok"><span>Queue repair completed: ${esc(JSON.stringify(r.data.report))}</span></div>`
        : `<div class="banner danger"><span>Queue repair failed: ${esc(r.error)}</span></div>`;
      await APP.refreshActiveView(true);
    });
    document.getElementById("st-restart").addEventListener("click", (ev) => {
      APP.openModal({
        title: "Restart NZBrush Daemon",
        bodyEl: "Request daemon restart? Active downloads will flush cleanly and the UI will poll until the daemon reconnects.",
        triggerEl: ev.currentTarget,
        actions: [
          { label: "Cancel", className: "secondary" },
          {
            label: "Restart Now",
            className: "warn",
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
      });
    });
    document.getElementById("st-shutdown").addEventListener("click", (ev) => {
      APP.openModal({
        title: "Shutdown NZBrush Daemon",
        bodyEl: "Gracefully stop the NZBrush daemon? You will need to start it again from the host.",
        triggerEl: ev.currentTarget,
        actions: [
          { label: "Cancel", className: "secondary" },
          {
            label: "Shutdown",
            className: "danger",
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
      });
    });

    document.getElementById("st-bench-dl").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      btn.textContent = "Benchmarking (8 MiB)...";
      const r = await APP.apiRequest("benchmark", { target: "download" }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast(`Download dir benchmark: Write ${r.data.benchmark.write_mb_s} MiB/s, Read ${r.data.benchmark.read_mb_s} MiB/s`, "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("st-bench-comp").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      btn.textContent = "Benchmarking (8 MiB)...";
      const r = await APP.apiRequest("benchmark", { target: "complete" }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast(`Complete dir benchmark: Write ${r.data.benchmark.write_mb_s} MiB/s, Read ${r.data.benchmark.read_mb_s} MiB/s`, "ok");
      await APP.refreshActiveView(true);
    });

    document.getElementById("st-refresh-orphans").addEventListener("click", () => APP.refreshActiveView(true));
    host.querySelectorAll("[data-orphan-act]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const folder = btn.dataset.folder;
        const act = btn.dataset.orphanAct;
        if (act === "delete") {
          APP.openModal({
            title: `Delete Orphan Folder "${folder}"`,
            bodyEl: `Permanently delete orphan folder "${folder}" inside download_dir?`,
            triggerEl: btn,
            actions: [
              { label: "Cancel", className: "secondary" },
              {
                label: "Delete Folder",
                className: "danger",
                onClick: async () => {
                  const r = await APP.apiRequest("orphan_action", { folder, action: "delete" }, { method: "POST" });
                  if (!r.ok) APP.showToast(r.error, "danger", true);
                  else APP.showToast(r.data.result.message, "ok");
                  await APP.refreshActiveView(true);
                },
              },
            ],
          });
        } else {
          const r = await APP.apiRequest("orphan_action", { folder, action: "add" }, { method: "POST" });
          if (!r.ok) APP.showToast((r.data && r.data.result && r.data.result.message) || r.error, "danger", true);
          else APP.showToast(r.data.result.message, "ok");
          await APP.refreshActiveView(true);
        }
      });
    });

    document.getElementById("st-clear-warnings").addEventListener("click", async () => {
      const r = await APP.apiRequest("warnings", { name: "clear" }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });

    document.getElementById("st-loglevel").addEventListener("change", async (ev) => {
      const r = await APP.apiRequest("set_loglevel", { level: ev.target.value }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast(`Runtime log level updated to ${ev.target.options[ev.target.selectedIndex].text}.`, "ok");
      await APP.refreshActiveView(true);
    });

    // Preference bindings
    const bindPref = (id, key, transform = (v) => v) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.addEventListener("change", () => {
        const val = el.type === "checkbox" ? el.checked : transform(el.value);
        window.NZB_PREFS.set({ [key]: val });
        APP.showToast("Interface preference saved locally.", "ok");
      });
    };
    bindPref("pref-refresh", "refreshSecs", Number);
    bindPref("pref-qpage", "queuePageSize", Number);
    bindPref("pref-hpage", "historyPageSize", Number);
    bindPref("pref-date", "dateFormat");
    bindPref("pref-speed", "speedUnit");
    bindPref("pref-size", "sizeUnit");
    bindPref("pref-density", "density");
    bindPref("pref-theme", "theme");
    bindPref("pref-lang", "lang");
    bindPref("pref-extra", "extraColumns");
    bindPref("pref-shortcuts", "shortcuts");
    bindPref("pref-confdel", "confirmDelete");

    document.getElementById("pref-save-global").addEventListener("click", async () => {
      const r = await APP.apiRequest("set_ui_prefs", { prefs: JSON.stringify(window.NZB_PREFS.get()) }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Saved UI preferences to server (admin_dir/ui_prefs.json).", "ok");
    });
    document.getElementById("pref-load-global").addEventListener("click", async () => {
      const r = await APP.apiRequest("get_ui_prefs", {});
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else if (r.data && r.data.prefs && Object.keys(r.data.prefs).length) {
        window.NZB_PREFS.set(r.data.prefs);
        APP.showToast("Loaded global server UI preferences.", "ok");
      } else {
        APP.showToast("No global server UI preferences saved yet.", "warn");
      }
    });
    document.getElementById("pref-reset").addEventListener("click", () => {
      window.NZB_PREFS.reset();
      APP.showToast("Reset local UI preferences to defaults.", "ok");
    });
  }

  window.NZB_VIEWS_STATUS = {
    renderStatus,
  };
})();
