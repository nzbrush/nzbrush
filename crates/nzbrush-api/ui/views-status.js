(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc, uiOptions, uiTable } = APP;

  function formatBench(bench) {
    return bench
      ? esc(I18N.t("Write {write} MiB/s · Read {read} MiB/s ({time})", { write: bench.write_mb_s, read: bench.read_mb_s, time: I18N.formatTimestamp(bench.measured_at) }))
      : I18N.t("notMeasured");
  }

  const testStates = {
    running: "Testing…", completed: "Completed", partial: "Partial sample",
    interrupted: "Test stopped", cancelled: "Test stopped", quota: "Quota reached", timeout: "Timeout",
    unavailable: "No usable articles. Check server availability and retention.",
  };

  function benchmarkResult(r, servers) {
    const show = (label, text) => `<div><div class="muted">${esc(I18N.t(label))}</div><strong class="mono">${esc(text)}</strong></div>`;
    const counts = I18N.t("Missing: {missing} · Failed: {failed}", { missing: r.articles_missing, failed: r.articles_failed });
    const providers = Object.entries(r.by_server_bytes || {}).map(([key, bytes]) => {
      const name = servers.find(s => s.servername === key)?.displayname || key;
      return `<div class="row-between"><span>${esc(name)}</span><span class="mono">${esc(I18N.formatBytes(bytes))}</span></div>`;
    }).join("");
    return `<strong>${esc(I18N.t(testStates[r.state] || "Unknown"))}</strong>
      <div class="grid-2">
        ${show("Average throughput", r.bytes_per_sec == null ? "—" : I18N.formatSpeed(r.bytes_per_sec))}
        ${show("Download", I18N.formatBytes(r.payload_bytes) + " / " + I18N.formatBytes(r.target_bytes))}
        ${show("First article", r.first_article_ms == null ? "—" : r.first_article_ms + " ms")}
        ${show("Duration", (r.elapsed_ms / 1000).toFixed(2) + " s")}
      </div>
      <div class="muted">${esc(counts)}</div>${providers}`;
  }

  async function openNntpBenchmark(triggerEl) {
    if (!getStatusWritePerm().canWriteConfig) return;
    const identity = APP.getIdentitySeq();
    const body = document.createElement("div");
    body.className = "stack";
    body.textContent = I18N.t("loading");
    let closed = false;
    let runId = "";
    let timer;
    const current = () => identity === APP.getIdentitySeq();
    const alive = () => current() && !closed && body.isConnected;
    const request = (name, value, params = {}) => APP.apiRequest("nntp_benchmark", { name, value, ...params }, { method: "POST" });
    const cancel = () => {
      clearTimeout(timer);
      if (runId && current()) void request("cancel", runId);
      runId = "";
    };
    const action = { id: "nntp-bench-submit", className: "primary", label: I18N.t("Test speed"), onClick: async () => true };
    APP.openModal({
      title: I18N.t("NNTP speed test"), bodyEl: body, triggerEl,
      actions: [{ label: I18N.t("Close"), className: "secondary" }, action],
      onClose: () => { closed = true; cancel(); },
    });
    const submit = document.getElementById(action.id);
    submit.disabled = true;
    const [status, history] = await Promise.all([
      APP.apiRequest("fullstatus"),
      APP.apiRequest("history", { status: "Completed", limit: 100 }),
    ]);
    if (!alive()) return;
    if (!status.ok || !history.ok) {
      body.textContent = status.error || history?.error || I18N.t("Sync failed");
      return;
    }
    const servers = APP.byServerPriority(status.data.status.servers || [], s => s.serverpriority, s => s.serveractive).filter(s => s.serveractive);
    const jobs = (history.data.history?.slots || []).filter(item => item.has_saved_nzb && item.status === "Completed");
    if (!jobs.length || !servers.length) {
      body.textContent = I18N.t(!servers.length ? "No servers configured." : "Choose a completed job with a saved NZB.");
      return;
    }
    body.innerHTML = `<p class="muted">${esc(I18N.t("Downloads real articles using your server settings. Counts towards quotas. No files are saved. Stops after 90 seconds or when a job starts."))}</p>
      ${APP.uiSelect({ id: "nntp-source", label: I18N.t("Job"), options: jobs.map(j => [j.nzo_id, I18N.jobText(j.name)]) })}
      ${APP.uiSelect({ id: "nntp-server", label: I18N.t("Server"), options: [["", I18N.t("All enabled servers")], ...servers.map(s => [s.servername, s.displayname || s.servername])] })}
      <div class="grid-2">
        ${APP.uiSelect({ id: "nntp-sample", label: I18N.t("Sample size"), options: [[100, "100 MiB"], [1024, "1 GiB"], [10240, "10 GiB"]] })}
        ${APP.uiSelect({ id: "nntp-connections", label: I18N.t("Connections"), options: [] })}
      </div>
      <div id="nntp-result" class="stack" role="status" aria-atomic="true"></div>`;
    const server = body.querySelector("#nntp-server");
    const connections = body.querySelector("#nntp-connections");
    const result = body.querySelector("#nntp-result");
    const syncConnections = () => {
      const limit = Number(servers.find(s => s.servername === server.value)?.servertotalconn) || 0;
      connections.disabled = !limit;
      const choices = [1, 2, 4, 8, 16, 32, 64, 128].filter(n => n < limit);
      connections.innerHTML = uiOptions([[0, I18N.t("Default") + (limit ? " (" + limit + ")" : "")], ...choices]);
    };
    server.addEventListener("change", syncConnections);
    syncConnections();
    submit.disabled = false;
    const busy = running => {
      body.querySelectorAll("select").forEach(el => { el.disabled = running || el === connections && !server.value; });
      submit.textContent = I18N.t(running ? "Stop test" : "Test speed");
      submit.className = running ? "secondary" : "primary";
    };
    const render = r => {
      if (r.stale || !current()) return;
      const report = r.data?.benchmark;
      if (!alive()) {
        if (report?.state === "running") void request("cancel", report.id);
        return;
      }
      if (!r.ok || !report) {
        const reason = { benchmark_busy: "The queue and other tests must be idle.", no_benchmark_sample: "Choose a completed job with a saved NZB.", benchmark_quota: "Quota reached" }[r.data?.code];
        result.textContent = reason ? I18N.t(reason) : r.error || I18N.t("Sync failed");
        cancel();
        busy(false);
        return;
      }
      result.innerHTML = benchmarkResult(report, servers);
      runId = report.state === "running" ? report.id : "";
      busy(!!runId);
      if (runId) timer = setTimeout(async () => {
        const id = runId;
        if (!alive()) return cancel();
        const r = await request("status", id);
        if (runId === id) render(r);
      }, 600);
    };
    action.onClick = async () => {
      if (runId) {
        clearTimeout(timer);
        const id = runId;
        runId = "";
        render(await request("cancel", id));
      } else {
        result.textContent = I18N.t("Testing…");
        const params = { server: server.value, size_mib: body.querySelector("#nntp-sample").value, connections: connections.value };
        busy(true);
        render(await request("start", body.querySelector("#nntp-source").value, params));
      }
      return true;
    };
  }

  let lastStatusShellKey = null;
  let lastTelemetryHtml = null;
  let lastQualityHtml = null;
  let lastDiagHtml = null;
  let lastSqliteHtml = null;
  let lastServersHtml = null;
  let lastOrphansHtml = null;
  let lastWarningsHtml = null;
  let lastLogsText = null;
  let sqliteMaintInFlight = false;

  function getStatusWritePerm() {
    const auth = APP.state.authInfo || APP.state.auth || {};
    const configLocked = Boolean(auth.config_lock || APP.state.config?.misc?.config_lock);
    const canWriteConfig = auth.can_write_config !== false && !configLocked;
    const reason = canWriteConfig
      ? ""
      : configLocked
        ? I18N.t("Configuration is locked")
        : I18N.t("External configuration modification is disabled");
    return { configLocked, canWriteConfig, reason };
  }

  function syncSqliteButtons() {
    const { canWriteConfig, reason } = getStatusWritePerm();
    const disabled = sqliteMaintInFlight || !canWriteConfig;
    const cpBtn = document.getElementById("st-sqlite-checkpoint");
    const vacBtn = document.getElementById("st-sqlite-vacuum");
    for (const btn of [cpBtn, vacBtn]) {
      if (!btn) continue;
      btn.disabled = disabled;
      if (reason) btn.title = reason;
      else btn.removeAttribute("title");
    }
    const noteEl = document.getElementById("st-sqlite-perm-note");
    if (noteEl) {
      noteEl.hidden = !reason;
      noteEl.textContent = reason;
    }
  }

  function buildPressureHtml(streams, queue) {
    if (!Array.isArray(streams) || !streams.length) return "";
    const names = new Map((queue?.slots || []).map((s) => [s.nzo_id, s.filename]));
    const signals = {
      disk: I18N.t("Waiting for disk writes"),
      memory: I18N.t("Waiting for decode memory"),
      admission: I18N.t("Waiting to open another file"),
      request_limit: I18N.t("Request window full"),
      byte_limit: I18N.t("In-flight byte limit"),
      awaiting_response: I18N.t("Waiting for NNTP responses"),
      tail: I18N.t("Waiting for final articles"),
      draining: I18N.t("Finishing in-flight work"),
      handles: I18N.t("Waiting for file handles"),
    };
    const headers = [I18N.t("Job"), I18N.t("Current signal"), I18N.t("In-flight requests"),
      I18N.t("Decode memory"), I18N.t("Disk write P95"), I18N.t("Since last response")];
    const rows = streams.map((r) => {
      const signal = Object.hasOwn(signals, r.signal) ? signals[r.signal] : I18N.t("No clear bottleneck");
      const evidence = r.samples > 1 && Object.hasOwn(signals, r.signal)
        ? I18N.t("{hits}/{total} samples in {secs} s", { hits: r.matching_samples, total: r.samples, secs: Math.ceil(r.observation_ms / 1000) })
        : "";
      const cells = [
        '<span class="job-title">' + esc(I18N.jobText(r.filename || names.get(r.nzo_id) || I18N.t("Job"))) + '</span>',
        esc(signal) + (evidence ? '<div class="muted">' + esc(evidence) + '</div>' : ""),
        esc(r.inflight + " / " + r.request_limit) + '<div class="muted">' + esc(I18N.t("Articles left: {n}", { n: r.remaining })) + '</div>',
        esc(I18N.formatBytes(r.decode_bytes) + " / " + I18N.formatBytes(r.decode_limit)),
        r.disk_p95_ms == null ? "—" : esc(r.disk_p95_ms + " ms"),
        r.response_gap_ms == null ? "—" : esc(r.response_gap_ms + " ms"),
      ];
      return '<tr>' + cells.map((cell, i) => `<td data-label="${esc(headers[i])}"${i === 0 ? ' class="col-job"' : ""}>${cell}</td>`).join("") + '</tr>';
    });
    return '<h3>' + esc(I18N.t("Download diagnostics")) + '</h3>' + uiTable({ headers, rows });
  }

  function decisionText(event) {
    const change = event.before + " → " + event.after;
    const parts = [
      I18N.formatTimestamp(event.at_ms / 1000),
      event.kind === "connections" ? I18N.t("Connections") + " " + change : I18N.t("Target depth: {n}", { n: change }),
    ];
    const reason = {
      shrink_probe: I18N.t("Testing fewer connections"),
      probe_loss: I18N.t("Throughput dropped"),
      throughput_drop: I18N.t("Throughput dropped"),
      budget_reset: I18N.t("Reset"),
      idle: I18N.t("Idle"),
      suspended: I18N.t("Adjustment paused"),
      unsaturated: I18N.t("Spare capacity"),
      bdp_ramp: "BDP ↑",
      rtt_ramp: "RTT ↑",
      ramp: I18N.t("Increasing depth"),
      plateau_hold: I18N.t("Throughput plateau"),
      plateau_probe: I18N.t("Testing a deeper pipeline"),
      congestion: I18N.t("Congestion"),
      error_backoff: I18N.t("Error"),
      config: I18N.t("Configuration"),
    }[event.reason];
    if (reason) parts.push(reason);
    if (event.rollback) parts.push(I18N.t("Rollback"));
    if (Number.isFinite(event.gain_pct)) {
      const n = event.gain_pct.toLocaleString(I18N.locale(), { signDisplay: "exceptZero", maximumFractionDigits: 1 }) + "%";
      parts.push(I18N.t("Throughput change: {n}", { n }));
    }
    return esc(parts.join(" · "));
  }

  function providerDecisions(sv) {
    const events = sv.adaptive_decisions;
    if (!Array.isArray(events) || !events.length) return "";
    // The API orders decisions oldest first, including ties in the same millisecond.
    const latest = decisionText(events[events.length - 1]);
    if (events.length === 1) return '<div class="muted">' + latest + '</div>';
    const earlier = events.slice(0, -1).reverse().map((event) => '<div class="muted">' + decisionText(event) + '</div>').join("");
    return '<details class="disclosure" data-decisions="' + esc(sv.servername) + '"><summary>' + latest + '</summary>' + earlier + '</details>';
  }

  function providerPipeline(sv) {
    const p = sv.pipeline;
    if (!p || !sv.serveractive) return "";
    const parts = [I18N.t("Target depth: {n}", { n: p.target_depth })];
    if (p.first_byte_ewma_us > 0 && sv.serveractiveconn > 0) {
      parts.push(I18N.t("First byte (EWMA): {ms} ms", { ms: Math.ceil(p.first_byte_ewma_us / 1000) }));
    }
    if (p.pipeline_blocked) parts.push(I18N.t("Pipelining rejected · Server suspended"));
    else if (p.pipeline_rejected) parts.push(I18N.t("Pipelining rejected · Sequential"));
    if (p.auth_locked) parts.push(I18N.t("Authentication blocked"));
    if (p.backoff_secs > 0) parts.push(I18N.t("Retry in {secs} s", { secs: p.backoff_secs }));
    return '<div class="muted">' + esc(parts.join(" · ")) + '</div>' + providerDecisions(sv);
  }

  function buildProviderQualityHtml(servers) {
    const enabledPrios = servers.filter((sv) => sv.serveractive).map((sv) => Number(sv.serverpriority || 0));
    const allPrios = servers.map((sv) => Number(sv.serverpriority || 0));
    const minPriority = enabledPrios.length ? Math.min(...enabledPrios) : (allPrios.length ? Math.min(...allPrios) : 0);
    const totalBytes = servers.reduce((acc, sv) => acc + Math.max(0, Number(sv.bytes_total || 0)), 0);
    const headers = [
      I18N.t("Server"),
      I18N.t("Completion"),
      I18N.t("430 Missing"),
      I18N.t("Other Errors"),
      I18N.t("Traffic Share"),
      I18N.t("First-byte RTT"),
    ];
    const otherErrorsTip = I18N.t("Non-430 protocol, transport, and decode errors");
    return uiTable({
      headers,
      emptyText: I18N.t("No servers configured."),
      rows: servers.map((sv) => {
        const isBackup = Boolean(sv.serveroptional) || Number(sv.serverpriority || 0) > minPriority;
        const roleLabel = I18N.t(isBackup ? "Backup" : "Primary");
        const tried = Number(sv.articles_tried || 0);
        const success = Number(sv.articles_success || 0);
        const missing = Number(sv.articles_missing || 0);
        const unclassified = Number(sv.articles_unclassified || 0);
        const otherErrs = sv.articles_other_errors != null
          ? Number(sv.articles_other_errors)
          : (sv.articles_transport_errors != null
            ? Number(sv.articles_transport_errors)
            : Math.max(0, Number(sv.articles_failed || 0) - missing - unclassified));
        const compPct = sv.completion_rate_pct != null
          ? Number(sv.completion_rate_pct)
          : (tried > 0 ? (success / tried) * 100 : null);
        const missingPct = sv.missing_rate_pct != null
          ? Number(sv.missing_rate_pct)
          : (tried > 0 ? (missing / tried) * 100 : null);
        const errPct = sv.error_rate_pct != null
          ? Number(sv.error_rate_pct)
          : (tried > 0 ? (otherErrs / tried) * 100 : null);
        const bytesTotal = Math.max(0, Number(sv.bytes_total || 0));
        const sharePct = sv.traffic_share_pct != null
          ? Number(sv.traffic_share_pct)
          : (totalBytes > 0 ? (bytesTotal / totalBytes) * 100 : null);
        const rttMs = sv.pipeline?.first_byte_rtt_ms != null
          ? Number(sv.pipeline.first_byte_rtt_ms)
          : (sv.pipeline?.first_byte_ewma_us > 0 ? Math.round((sv.pipeline.first_byte_ewma_us / 1000) * 10) / 10 : null);

        const compCell = compPct == null
          ? '<span class="muted">—</span>'
          : `<span class="pill ${compPct >= 99 ? "ok" : compPct >= 90 ? "warn" : "danger"}">${esc(compPct.toFixed(1))}%</span> <span class="muted mono">(${esc(success)}/${esc(tried)})</span>`;
        const missingCell = missingPct == null
          ? '<span class="muted">—</span>'
          : `${esc(missingPct.toFixed(1))}% <span class="muted">(${esc(missing)})</span>`;
        const legacyNote = unclassified > 0
          ? I18N.t("{count} legacy pre-upgrade failure(s) excluded from Other Errors", { count: unclassified })
          : "";
        const legacySuffix = unclassified > 0
          ? ` <span class="muted" data-hint-key="legacy:${esc(sv.servername)}" title="${esc(legacyNote)}">(${esc(I18N.t("+{count} legacy", { count: unclassified }))})</span>`
          : "";
        const errCell = (errPct == null
          ? '<span class="muted">—</span>'
          : `${esc(errPct.toFixed(1))}% <span class="muted">(${esc(otherErrs)})</span>`) + legacySuffix;
        const shareCell = sharePct == null
          ? `— <span class="muted">(${esc(I18N.formatBytes(bytesTotal))})</span>`
          : `${esc(sharePct.toFixed(1))}% <span class="muted">(${esc(I18N.formatBytes(bytesTotal))})</span>`;
        const rttCell = rttMs != null && rttMs > 0 ? esc(`${rttMs.toFixed(1)} ms`) : "—";

        return `<tr>
          <td data-label="${esc(headers[0])}" class="col-job"><span class="job-title">${esc(sv.displayname || sv.servername)}</span> <span class="pill${isBackup ? "" : " ok"}">${esc(roleLabel)}</span>${sv.serveractive ? "" : ` <span class="pill">${esc(I18N.t("Disabled"))}</span>`}</td>
          <td data-label="${esc(headers[1])}">${compCell}</td>
          <td data-label="${esc(headers[2])}" class="mono">${missingCell}</td>
          <td data-label="${esc(headers[3])}" class="mono${otherErrs > 0 ? " field-error" : ""}" data-hint-key="errors:${esc(sv.servername)}" title="${esc(otherErrorsTip)}">${errCell}</td>
          <td data-label="${esc(headers[4])}" class="mono">${shareCell}</td>
          <td data-label="${esc(headers[5])}" class="mono">${rttCell}</td>
        </tr>`;
      }),
    });
  }

  function buildTelemetryHtml(telemetry) {
    const samples = telemetry && Array.isArray(telemetry.samples) ? telemetry.samples : [];
    if (samples.length < 2) {
      return `<div class="muted">${esc(I18N.t("Collecting telemetry samples..."))}</div>`;
    }

    let maxDl = 0;
    let maxDisk = 0;
    for (const pt of samples) {
      const dl = Number(pt.interval_download_bps ?? pt.download_bps ?? 0);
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

    const monotonic = spanSecs > 0 && samples.every((s, i) => !i || s.ts >= samples[i - 1].ts);
    const xAt = (i) => padL + (monotonic ? (samples[i].ts - firstTs) / spanSecs : i / denom) * plotW;
    const yAt = (v) => (allZero ? baseY : baseY - (Math.max(0, Number(v || 0)) / peak) * plotH);

    const dlPts = [];
    const diskPts = [];
    for (let i = 0; i < samples.length; i++) {
      const x = xAt(i).toFixed(1);
      dlPts.push(`${x},${yAt(samples[i].interval_download_bps ?? samples[i].download_bps).toFixed(1)}`);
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
          headers: [I18N.t("Server"), I18N.t("Active Connections"), I18N.t("networkSpeed"), I18N.t("Availability"), I18N.t("Failure Rate")],
          emptyText: I18N.t("No servers configured."),
          rows: provRows.map((p) => {
            const availPct = p.tried > 0 ? ((Math.max(0, p.tried - p.failed) / p.tried) * 100) : 100;
            const failPct = p.tried > 0 ? ((p.failed / p.tried) * 100) : 0;
            const pill = availPct >= 99 ? "ok" : availPct >= 90 ? "warn" : "danger";
            return `<tr>
              <td data-label="${esc(I18N.t("Server"))}" class="col-job"><span class="job-title">${esc(p.name)}</span></td>
              <td data-label="${esc(I18N.t("Active Connections"))}" class="mono">${esc(p.active_conns)}</td>
              <td data-label="${esc(I18N.t("networkSpeed"))}" class="mono">${esc(I18N.formatSpeed(p.bps))}</td>
              <td data-label="${esc(I18N.t("Availability"))}"><span class="pill ${pill}">${esc(availPct.toFixed(1))}%</span></td>
              <td data-label="${esc(I18N.t("Failure Rate"))}" class="mono">${esc(failPct.toFixed(1))}% <span class="muted">(${esc(p.failed)}/${esc(p.tried)})</span></td>
            </tr>`;
          }),
        })
      : "";

    return `
      <div class="row-between telemetry-legend" style="flex-wrap:wrap;gap:0.5rem;">
        <div class="row telemetry-legend-items" style="flex-wrap:wrap;gap:0.65rem 1rem;">
          <span class="row telemetry-legend-item" style="gap:0.4rem;">
            <span style="display:inline-block;width:16px;height:3px;border-radius:2px;background:var(--accent);"></span>
            <strong>${esc(I18N.t("Download"))}:</strong>
            <span class="mono">${esc(I18N.formatSpeed(latest.interval_download_bps ?? latest.download_bps ?? 0))}</span>
            <span class="muted mono">(${esc(I18N.t("Peak"))} ${esc(I18N.formatSpeed(maxDl))})</span>
          </span>
          <span class="row telemetry-legend-item" style="gap:0.4rem;">
            <span style="display:inline-block;width:16px;height:0;border-top:2px dashed var(--warn);"></span>
            <strong>${esc(I18N.t("Disk Write"))}:</strong>
            <span class="mono">${esc(I18N.formatSpeed(latest.disk_write_bps || 0))}</span>
            <span class="muted mono">(${esc(I18N.t("Peak"))} ${esc(I18N.formatSpeed(maxDisk))})</span>
          </span>
        </div>
      </div>
      <div class="detail-box telemetry-chart-wrap" style="padding:0.5rem;">
        <svg viewBox="0 0 ${vbW} ${vbH}" role="img" aria-label="${esc(I18N.t("Throughput & Server Health (15m)"))}" style="width:100%;height:auto;max-height:220px;display:block;">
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

  // Keep the loaded series and interaction state scoped to this identity's DOM.
  function refreshVolumes(root, servers) {
    if (!root) return;
    if (!root.refreshTraffic) {
      const server = root.querySelector("#volume-server");
      const period = root.querySelector("#volume-period");
      const plot = root.querySelector(".volume-plot");
      if (!plot || !server || !period) return;
      const readout = root.querySelector("output");
      const older = root.querySelector("[data-older]");
      const newer = root.querySelector("[data-newer]");
      const summary = root.querySelector(".volume-summary");
      let data, page = 0, selected = null, last = 0, pending = false, optionsKey;
      let revision = 0;
      root.invalidateTraffic = () => {
        revision++;
        last = 0;
        data = null;
        selected = null;
        page = 0;
        plot.replaceChildren();
        plot.onpointerdown = plot.onpointermove = plot.onkeydown = null;
        plot.removeAttribute("aria-valuetext");
        summary.textContent = I18N.t("Loading...");
        readout.textContent = "";
        older.disabled = newer.disabled = true;
      };
      function draw() {
        if (!data) return;
        const row = data.series.find(r => r.name === server.value) || data.series[0];
        const unit = Number(period.value);
        const daily = unit === 3;
        const width = [1, 60, 3600, 86400][unit];
        const values = daily ? row.days : row.rings[unit];
        page = Math.min(page, Math.floor((values.length - 1) / 30));
        const end = values.length - page * 30;
        const start = daily ? Math.max(0, end - 30) : 0;
        const points = values.slice(start, end).map(v => daily ? v[0] : v);
        const first = daily ? row.first + start : Math.floor(data.local_second / width) - points.length + 1;
        const date = i => new Date((data.labels?.[unit]?.[i] ?? (first + i) * width) * 1000).toISOString().slice(daily ? 0 : 11, daily ? 10 : unit ? 16 : 19);
        older.hidden = newer.hidden = !daily;
        older.disabled = !start;
        newer.disabled = !page;
        const sum = points.reduce((a,b) => a+b, 0);
        summary.textContent = date(0) + " – " + date(points.length-1) + " · " + I18N.formatBytes(sum);
        const max = Math.max(1, ...points);
        plot.innerHTML = points.map(v => '<span style="height:' + (v ? Math.max(1,100*v/max) : 0) + '%"></span>').join("");
        plot.setAttribute("aria-valuemax", points.length - 1);
        function highlight(index) {
          const i = Math.max(0, Math.min(index, points.length-1));
          selected = i === points.length-1 ? null : first+i;
          const d = values[start+i];
          readout.textContent = date(i) + " · " + I18N.formatBytes(points[i]) + (daily
            ? " · " + I18N.t("Successful") + " " + d[1] + " · " + I18N.t("Failed") + " " + d[2] : "");
          plot.setAttribute("aria-valuenow", i);
          plot.setAttribute("aria-valuetext", readout.textContent);
          plot.querySelector(".picked")?.classList.remove("picked");
          plot.children[i].classList.add("picked");
        }
        plot.onpointerdown = plot.onpointermove = ev => {
          const left = plot.firstElementChild.getBoundingClientRect().left;
          const rect = {left, width:plot.lastElementChild.getBoundingClientRect().right-left};
          if (!rect.width) return;
          highlight(Math.floor((ev.clientX - rect.left) * points.length / rect.width));
        };
        plot.onkeydown = ev => {
          const i = Number(plot.getAttribute("aria-valuenow"));
          const next = {Home:0, End:points.length-1, ArrowLeft:i-1, ArrowRight:i+1, ArrowDown:i-1, ArrowUp:i+1}[ev.key];
          if (typeof next === "number") { ev.preventDefault(); highlight(next); }
        };
        highlight(selected == null || selected < first ? points.length-1 : selected-first);
      }
      server.onchange = period.onchange = () => {
        page = 0;
        selected = null;
        draw();
        root.refreshTraffic(APP.state.status?.servers || [], true);
      };
      older.onclick = () => { page++; selected = null; draw(); };
      newer.onclick = () => { page--; selected = null; draw(); };
      root.refreshTraffic = async (current, force = false) => {
        if (pending || (!force && Date.now()-last < (period.value === "0" ? 1000 : 10000))) return;
        const requested = revision;
        pending = true;
        last = Date.now();
        try {
          const result = await APP.apiRequest("server_stats", {series:1}, {channel:"provider-volumes"});
          if (!root.isConnected || result.stale || requested !== revision) return;
          if (!result.ok || !result.data?.series?.length) {
            summary.textContent = result.error || I18N.t("Connection Error");
            return;
          }
          data = result.data;
          const options = data.series.map(r => [r.name, r.name ? current.find(s => s.servername === r.name)?.displayname || r.name : I18N.t("All")]);
          const key = JSON.stringify(options);
          if (optionsKey !== key) {
            optionsKey = key;
            server.innerHTML = uiOptions(options, server.value);
          }
          draw();
        } finally {
          pending = false;
          if (requested !== revision && root.isConnected && !document.getElementById("panel-status")?.hidden) {
            root.refreshTraffic(APP.state.status?.servers || []);
          }
        }
      };
    }
    root.refreshTraffic(servers);
  }

  function renderNetworkDiagnostics() {
    const root = document.getElementById("st-network");
    if (!root) return;
    const m = APP.state.config?.misc;
    if (m?.selftest_host == null || m.selftest_path == null || m.ipv6_staging == null) {
      root.hidden = true;
      root.innerHTML = "";
      root.syncNetwork = null;
      return;
    }
    root.hidden = false;
    const identity = APP.getIdentitySeq();
    if (root.syncNetwork && root.networkIdentity === identity) {
      root.syncNetwork();
      return;
    }
    root.networkIdentity = identity;
    root.innerHTML = `
      <h2>${esc(I18N.t("Network diagnostics"))}</h2>
      <form id="st-network-form" class="stack">
        <div class="grid-2">
          ${APP.uiField({ id: "st-test-host", param: "selftest_host", trim: true, label: I18N.t("HTTPS test host"), value: m.selftest_host, example: "ip.example.org" })}
          ${APP.uiField({ id: "st-test-path", param: "selftest_path", trim: true, label: I18N.t("Speed test file path"), help: I18N.t("Public speed test file path (at least 64 KiB)"), value: m.selftest_path, example: "/test.bin" })}
        </div>
        ${APP.uiCheck({ id: "st-speed-enabled", param: "ipv6_staging", label: I18N.t("Allow direct speed tests (up to 16 MiB each for IPv4 and IPv6)"), checked: m.ipv6_staging })}
        <div class="muted" data-hint></div>
        <div class="row">
          <button type="submit">${esc(I18N.t("save"))}</button>
          <button type="button" class="secondary" data-check></button>
          <button type="button" class="secondary" data-speed></button>
        </div>
        <output aria-live="polite"></output>
      </form>`;
    const form = root.querySelector("form");
    const host = form.querySelector("#st-test-host");
    const path = form.querySelector("#st-test-path");
    const enabled = form.querySelector("#st-speed-enabled");
    const save = form.querySelector("[type=submit]");
    const check = form.querySelector("[data-check]");
    const speed = form.querySelector("[data-speed]");
    const output = form.querySelector("output");
    let pending = null;
    const current = () => form.isConnected && identity === APP.getIdentitySeq();
    let edited = false;
    const values = () => ({ selftest_host: host.value.trim().toLowerCase(), selftest_path: path.value.trim(), ipv6_staging: enabled.checked });
    root.syncNetwork = () => {
      const { canWriteConfig, reason } = getStatusWritePerm();
      const busy = !!pending || !canWriteConfig;
      const saved = APP.state.config.misc;
      if (!edited && !pending) {
        if (host.value !== saved.selftest_host) host.value = saved.selftest_host;
        if (path.value !== saved.selftest_path) path.value = saved.selftest_path;
        enabled.checked = saved.ipv6_staging;
      }
      const dirty = Object.entries(values()).some(([k,v]) => saved[k] !== v);
      for (const field of [host, path, enabled]) field.disabled = busy;
      save.disabled = busy || !dirty;
      check.disabled = busy || dirty || !saved.selftest_host;
      speed.disabled = check.disabled || !saved.ipv6_staging;
      check.textContent = I18N.t(pending === check ? "Testing…" : "Test Connection");
      speed.textContent = I18N.t(pending === speed ? "Testing…" : "Test speed");
      form.querySelector("[data-hint]").textContent = reason || I18N.t("Save changes before testing. Tests bypass proxies.");
    };
    root.syncNetwork();
    form.oninput = () => { edited = true; output.textContent = ""; root.syncNetwork(); };
    form.onsubmit = async e => {
      e.preventDefault();
      if (save.disabled || !getStatusWritePerm().canWriteConfig) return;
      const submitted = values();
      const value = JSON.stringify(APP.collectFormEntries(form));
      pending = save;
      output.textContent = "";
      root.syncNetwork();
      try {
        const r = await APP.apiRequest("set_config", { section: "misc", keyword: "batch", value }, { method: "POST" });
        if (r.stale || !current()) return;
        if (!r.ok) return APP.showToast(I18N.t("Could not save settings: {error}", { error: r.error }), "danger", true);
        Object.assign(APP.state.config.misc, submitted);
        edited = false;
        APP.showToast(I18N.t("Saved"), "ok");
      } finally {
        pending = null;
        if (current()) root.syncNetwork();
      }
    };
    for (const button of [check, speed]) button.onclick = async () => {
      if (button.disabled || !getStatusWritePerm().canWriteConfig) return;
      const bandwidth = button === speed;
      pending = button;
      output.textContent = "";
      root.syncNetwork();
      try {
        const r = await APP.apiRequest("network_selftest", { bandwidth: bandwidth ? "1" : "0" }, { method: "POST" });
        if (r.stale || !current()) return;
        const format = p => p ? [p.ip, bandwidth && (p.bytes_per_sec == null ? "—" : I18N.formatBytes(p.bytes_per_sec) + "/s"), "HTTP " + p.http, p.elapsed_ms + " ms"].filter(Boolean).join(" · ") : "—";
        output.textContent = r.ok ? "IPv4 " + format(r.data.ipv4) + " / IPv6 " + format(r.data.ipv6) : I18N.t("Failed");
      } finally {
        pending = null;
        if (current()) root.syncNetwork();
      }
    };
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

    const orphans = st.orphans || [];
    const logs = st.logs || { loglevel: Number(s.loglevel || 1), entries: [] };
    const warnings = s.warnings || [];
    const servers = APP.byServerPriority(s.servers || [], (sv) => sv.serverpriority, (sv) => sv.serveractive);
    const shellKey = I18N.renderKey();
    if (shellKey !== lastStatusShellKey || !document.getElementById("st-diag-tbody")) {
      lastStatusShellKey = shellKey;
      lastTelemetryHtml = null;
      lastQualityHtml = null;
      lastDiagHtml = null;
      lastSqliteHtml = null;
      lastServersHtml = null;
      lastOrphansHtml = null;
      lastWarningsHtml = null;
      lastLogsText = null;

      host.innerHTML = `
        <div class="card stack">
          <div class="row-between">
            <h2>${esc(I18N.t("Throughput & Server Health (15m)"))}</h2>
            <span class="muted mono" id="st-telemetry-meta"></span>
          </div>
          <div id="st-pressure-host" class="stack" hidden></div>
          <div id="st-telemetry-host" class="stack"></div>
        </div>

        <div class="card stack">
          <div class="row-between">
            <h2>${esc(I18N.t("Provider Quality & Completion"))}</h2>
          </div>
          <div id="st-quality-host"></div>
        </div>

        <div class="card stack" id="st-volumes">
          <div class="row-between">
            <h2>${esc(I18N.t("Provider traffic"))}</h2>
            <div class="volume-controls">
              <select id="volume-server" aria-label="${esc(I18N.t("Server"))}">${uiOptions([["", I18N.t("All")]])}</select>
              <select id="volume-period" aria-label="${esc(I18N.t("Provider traffic"))}">${uiOptions([[0,I18N.t("Seconds")],[1,I18N.t("Minutes")],[2,I18N.t("Hours")],[3,I18N.t("Days")]],3)}</select>
            </div>
          </div>
          <div class="row-between">
            <span class="volume-summary mono">${esc(I18N.t("Loading..."))}</span>
            <div class="volume-pager">
              <button type="button" class="secondary" data-older disabled>${esc(I18N.t("Prev"))}</button>
              <button type="button" class="secondary" data-newer disabled>${esc(I18N.t("Next"))}</button>
            </div>
          </div>
          <div class="volume-plot" tabindex="0" role="slider" aria-valuemin="0" aria-valuenow="0" aria-label="${esc(I18N.t("Provider traffic"))}"></div>
          <output class="mono"></output>
        </div>

        <section class="card stack" id="st-network" hidden></section>
        <div class="grid-2">
          <div class="card stack">
            <h2>${esc(I18N.t("Daemon & Runtime Diagnostics"))}</h2>
            <div class="table-wrap"><table class="kv-table"><tbody id="st-diag-tbody"></tbody></table></div>
            <div class="btn-grid">
              <button type="button" class="secondary" id="st-nntp-bench">${esc(I18N.t("NNTP speed test"))}</button>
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

        <div class="card stack" id="st-sqlite-card" hidden>
          <div class="row-between">
            <h2>${esc(I18N.t("SQLite State Database"))}</h2>
          </div>
          <p class="muted">${esc(I18N.t("Monitor state database size and WAL growth, or run manual maintenance. Compact (VACUUM) requires downloads and post-processing to be paused or idle."))}</p>
          <div class="table-wrap"><table class="kv-table"><tbody id="st-sqlite-tbody"></tbody></table></div>
          <div class="row" style="flex-wrap:wrap;">
            <button type="button" class="secondary" id="st-sqlite-checkpoint">${esc(I18N.t("Write WAL to database"))}</button>
            <button type="button" class="secondary caution" id="st-sqlite-vacuum">${esc(I18N.t("Reclaim space (VACUUM)"))}</button>
          </div>
          <div id="st-sqlite-perm-note" class="muted" hidden></div>
          <div id="st-sqlite-out" aria-live="polite"></div>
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
      `;

      const maintOut = document.getElementById("st-maint-out");
      const sqliteOut = document.getElementById("st-sqlite-out");
      const runSqliteMaintenance = async (action) => {
        if (sqliteMaintInFlight || !getStatusWritePerm().canWriteConfig) return;
        const startIdentity = APP.getIdentitySeq();
        sqliteMaintInFlight = true;
        syncSqliteButtons();
        try {
          const r = await APP.apiRequest("sqlite_maintenance", { action }, { method: "POST" });
          if (r.stale || r.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) return;
          if (r.ok) {
            const rep = r.data?.report || {};
            const after = r.data?.sqlite_storage || rep.after || {};
            const checkpointBusy = action === "checkpoint" && Boolean(rep.checkpoint_busy);
            const msg = action === "vacuum"
              ? I18N.t("Database compaction completed in {ms} ms (Main: {main}, WAL: {wal}).", {
                  ms: rep.duration_ms ?? 0,
                  main: I18N.formatBytes(after.main_bytes || 0),
                  wal: I18N.formatBytes(after.wal_bytes || 0),
                })
              : checkpointBusy
                ? I18N.t("WAL checkpoint could not finish because active reads are still open ({checkpointed}/{log} frames checkpointed, WAL: {wal}). Try again shortly.", {
                    checkpointed: rep.wal_checkpointed_frames ?? 0,
                    log: rep.wal_log_frames ?? 0,
                    wal: I18N.formatBytes(after.wal_bytes || 0),
                  })
                : I18N.t("WAL checkpoint completed in {ms} ms (Main: {main}, WAL: {wal}).", {
                    ms: rep.duration_ms ?? 0,
                    main: I18N.formatBytes(after.main_bytes || 0),
                    wal: I18N.formatBytes(after.wal_bytes || 0),
                  });
            const level = checkpointBusy ? "warn" : "ok";
            APP.showToast(msg, level, checkpointBusy);
            if (sqliteOut && sqliteOut.isConnected) {
              sqliteOut.innerHTML = `<div class="banner ${level}"><span>${esc(msg)}</span></div>`;
            }
            if (APP.state.status && r.data?.sqlite_storage) {
              APP.state.status.sqlite_storage = r.data.sqlite_storage;
            }
            await APP.refreshActiveView(true);
          } else {
            const errMsg = `${I18N.t("SQLite maintenance failed")}: ${r.error}`;
            APP.showToast(errMsg, "danger", true);
            if (sqliteOut && sqliteOut.isConnected) {
              sqliteOut.innerHTML = `<div class="banner danger"><span>${esc(errMsg)}</span></div>`;
            }
          }
        } finally {
          sqliteMaintInFlight = false;
          syncSqliteButtons();
        }
      };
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
        { selector: "#st-nntp-bench", onClick: btn => openNntpBenchmark(btn) },
        { selector: "#st-disconnect", mode: "disconnect", okMsg: I18N.t("Disconnected idle NNTP sockets.") },
        {
          selector: "#st-repair",
          onClick: async () => {
            const r = await APP.apiRequest("queue_repair", {}, { method: "POST" });
            maintOut.innerHTML = r.ok && r.data.report?.orphan_scan_failed
              ? `<div class="banner warn" role="status"><span>${esc(I18N.t("Queue repaired, but the download directory could not be scanned. Check its permissions and mount."))}</span></div>`
              : r.ok
              ? `<div class="banner ok"><span>${esc(I18N.t("Queue repair completed"))}: ${esc(JSON.stringify(r.data.report))}</span></div>`
              : `<div class="banner danger"><span>${esc(I18N.t("Queue repair failed"))}: ${esc(r.error)}</span></div>`;
            await APP.refreshActiveView(true);
          },
        },
        {
          selector: "#st-restart",
          onClick: (btn) =>
            APP.openModal({
              title: I18N.t("Restart Daemon"),
              bodyEl: I18N.t("Restart NZBrush now? Downloads will pause and progress will be saved. This page will reconnect automatically."),
              triggerEl: btn,
              actions: [
                { label: I18N.t("cancel"), className: "secondary" },
                {
                  label: I18N.t("Restart Now"),
                  className: "secondary caution",
                  onClick: (button, dialog) => APP.restartDaemon("", button, dialog),
                },
              ],
            }),
        },
        {
          selector: "#st-shutdown",
          onClick: (btn) =>
            APP.openModal({
              title: I18N.t("Shutdown Daemon"),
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
        {
          selector: "#st-sqlite-checkpoint",
          onClick: () => {
            if (!getStatusWritePerm().canWriteConfig) return;
            runSqliteMaintenance("checkpoint");
          },
        },
        {
          selector: "#st-sqlite-vacuum",
          onClick: (btn) => {
            if (!getStatusWritePerm().canWriteConfig) return;
            APP.openModal({
              title: I18N.t("Reclaim space (VACUUM)"),
              bodyEl: I18N.t("Compact (VACUUM) rewrites the SQLite state database to reclaim free space. Active downloads and post-processing must be paused or idle first. Continue?"),
              triggerEl: btn,
              actions: [
                { label: I18N.t("cancel"), className: "secondary" },
                {
                  label: I18N.t("Reclaim space (VACUUM)"),
                  className: "secondary caution",
                  onClick: () => runSqliteMaintenance("vacuum"),
                },
              ],
            });
          },
        },
        { selector: "#st-refresh-orphans", onClick: () => APP.refreshActiveView(true) },
        { selector: "#st-clear-warnings", mode: "warnings", params: { name: "clear" } },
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
    }

    const pressureHost = document.getElementById("st-pressure-host");
    if (pressureHost) {
      const html = buildPressureHtml(s.download_pressure, st.queue);
      pressureHost.hidden = !html;
      if (pressureHost.dataset.html !== html) {
        pressureHost.dataset.html = html;
        pressureHost.innerHTML = html;
      }
    }

    const testBtn = document.getElementById("st-nntp-bench");
    if (testBtn) {
      const perm = getStatusWritePerm();
      testBtn.disabled = !perm.canWriteConfig;
      testBtn.title = perm.reason;
    }
    refreshVolumes(document.getElementById("st-volumes"), servers);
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

    const commit = s.commit_id ? ` <span id="st-commit-hint" title="${esc(s.commit_id)}">(${esc(s.commit_id.slice(0, 7))})</span>` : "";
    const healthLabels = {
      no_enabled_server: I18N.t("Enable a server with at least one connection"),
      download_unknown: I18N.t("Temp Folder Free") + " · " + I18N.t("Unknown"),
      complete_unknown: I18N.t("Complete Folder Free") + " · " + I18N.t("Unknown"),
      download_low: I18N.t("Temp Folder Free") + " · " + I18N.t("Low disk space"),
      complete_low: I18N.t("Complete Folder Free") + " · " + I18N.t("Low disk space"),
    };
    const findings = (Array.isArray(s.system_health) ? s.system_health : [])
      .filter(code => Object.hasOwn(healthLabels, code))
      .map(code => '<div class="field-error">' + esc(healthLabels[code]) + '</div>').join("");
    const diagHtml = `
      ${findings ? '<tr><th>' + esc(I18N.t("System checks")) + '</th><td>' + findings + '</td></tr>' : ""}
      <tr><th>${esc(I18N.t("Version"))}</th><td class="mono">v${esc(s.version)}${commit} · ${esc(I18N.t("Uptime"))} ${esc(s.uptime)}</td></tr>
      <tr><th>${esc(I18N.t("Timezone"))}</th><td class="mono">${esc(s.timezone || "Local")}</td></tr>
      <tr><th>${esc(I18N.t("Active Config File"))}</th><td class="mono">${esc(s.configfn)} ${s.configfn_explicit ? `<span class="pill">${esc(I18N.t("CLI / explicit"))}</span>` : `<span class="pill">${esc(I18N.t("Default"))}</span>`}</td></tr>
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

    const sqliteCard = document.getElementById("st-sqlite-card");
    const sqliteTbody = document.getElementById("st-sqlite-tbody");
    const db = s.sqlite_storage;
    if (sqliteCard) sqliteCard.hidden = !db;
    if (db && sqliteTbody) {
      const freePct = (Number(db.freelist_ratio || 0) * 100).toFixed(1);
      const sqliteHtml = `
        <tr><th>${esc(I18N.t("Main DB Size"))}</th><td class="mono">${esc(I18N.formatBytes(db.main_bytes || 0))}</td></tr>
        <tr><th>${esc(I18N.t("WAL Size"))}</th><td class="mono">${esc(I18N.formatBytes(db.wal_bytes || 0))}</td></tr>
        <tr><th>${esc(I18N.t("Live Data"))}</th><td class="mono">${esc(I18N.formatBytes(db.live_bytes || 0))}</td></tr>
        <tr><th>${esc(I18N.t("Freelist"))}</th><td class="mono">${esc(I18N.formatBytes(db.freelist_bytes || 0))} <span class="muted">(${esc(freePct)}%)</span></td></tr>
      `;
      if (sqliteHtml !== lastSqliteHtml) {
        lastSqliteHtml = sqliteHtml;
        sqliteTbody.innerHTML = sqliteHtml;
      }
    }
    renderNetworkDiagnostics();
    syncSqliteButtons();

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
      headers: [I18N.t("Server"), I18N.t("State"), I18N.t("Active / Max"), I18N.t("networkSpeed"), I18N.t("Error")],
      emptyText: I18N.t("No servers configured."),
      rows: servers.map(
        (sv) => `<tr><td data-label="${esc(I18N.t("Server"))}" class="col-job"><span class="job-title">${esc(sv.displayname || sv.servername)}</span>${providerPipeline(sv)}</td><td data-label="${esc(I18N.t("State"))}"><span class="pill ${sv.serveractive ? "ok" : ""}">${esc(I18N.t(sv.serveractive ? "Enabled" : "Disabled"))}</span></td><td data-label="${esc(I18N.t("Active / Max"))}" class="mono">${sv.serveractiveconn} / ${sv.servertotalconn}</td><td data-label="${esc(I18N.t("networkSpeed"))}" class="mono">${esc(I18N.formatSpeed(sv.serverbps || 0))}</td><td data-label="${esc(I18N.t("Error"))}" class="field-error${sv.servererror ? "" : " cell-empty"}">${esc(sv.servererror || "")}</td></tr>`
      ),
    });
    const serversHost = document.getElementById("st-servers-host");
    if (serversHost && serversHtml !== lastServersHtml) {
      lastServersHtml = serversHtml;
      // Preserve disclosure state by server identity, even when priorities change.
      const panels = () => serversHost.querySelectorAll("details[data-decisions]");
      const expanded = new Set();
      let focused = null;
      for (const panel of panels()) {
        if (panel.open) expanded.add(panel.dataset.decisions);
        if (panel.firstElementChild === document.activeElement) focused = panel.dataset.decisions;
      }
      serversHost.innerHTML = serversHtml;
      for (const panel of panels()) {
        panel.open = expanded.has(panel.dataset.decisions);
        if (focused === panel.dataset.decisions) panel.firstElementChild.focus({ preventScroll: true });
      }
    }

    const qualityHtml = buildProviderQualityHtml(servers);
    const qualityHost = document.getElementById("st-quality-host");
    if (qualityHost && qualityHtml !== lastQualityHtml) {
      lastQualityHtml = qualityHtml;
      qualityHost.innerHTML = qualityHtml;
    }

    const orphansCountEl = document.getElementById("st-orphans-count");
    if (orphansCountEl) orphansCountEl.textContent = String(orphans.length);
    const orphansHtml = uiTable({
      headers: [I18N.t("Folder"), I18N.t("Files / Size"), "NZB", I18N.t("Actions")],
      emptyText: I18N.t("No orphan folders detected."),
      rows: orphans.map(
        (o) => `<tr><td data-label="${esc(I18N.t("Folder"))}" class="col-job mono">${esc(o.folder)}</td><td data-label="${esc(I18N.t("Files / Size"))}">${esc(I18N.t("{n} files", { n: o.file_count }))} · ${esc(I18N.formatBytes(o.size_bytes))}</td><td data-label="NZB">${o.has_nzb ? `<span class="pill ok">${esc(I18N.t("Yes"))}</span>` : `<span class="pill">${esc(I18N.t("No"))}</span>`}</td><td data-label="${esc(I18N.t("Actions"))}" class="col-actions"><div class="action-group">${o.has_nzb ? `<button type="button" class="primary sm" data-orphan-act="add" data-folder="${esc(o.folder)}">${esc(I18N.t("Re-queue"))}</button>` : ""}<button type="button" class="secondary danger sm" data-orphan-act="delete" data-folder="${esc(o.folder)}">${esc(I18N.t("delete"))}</button></div></td></tr>`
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
    if (outModeEl) outModeEl.textContent = logs.output_mode || "—";
    const levelSel = document.getElementById("st-loglevel");
    if (levelSel && document.activeElement !== levelSel) {
      levelSel.value = String(Number(logs.loglevel));
    }
    const logsText = (logs.entries || []).length
      ? logs.entries.map((e) => `${I18N.formatTimestamp(e.time)} [${e.level_name}] (${e.component}) ${I18N.jobText(e.message)}`).join("\n")
      : I18N.t("No log entries at this level. Select Debug for more detail.");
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
