(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const SHARED = window.NZB_VIEWS_SHARED;
  const { esc, uiField, uiCheck, openDeleteConfirmModal, createSelectionController } = APP;
  const { postAndRefresh, syncCatFilter, openCatFilterMenu, cssEsc, isPasswordFailure } = SHARED;

  let lastHistoryBodyHtml = null;
  let historyBatchRetrying = false;
  const selectedHistoryMeta = new Map();
  let lastComparisonHtml = "";
  let lastComparisonPair = "";
  const historyNzbRequests = new Set();

  const inlinePw = SHARED.createInlinePasswordController({
    scope: "h",
    tbodyId: "history-body",
    render: renderHistory,
    onClearError: () => {
      lastHistoryBodyHtml = null;
    },
    onSubmit: submitHistoryInlinePassword,
  });

  function historyItemNeedsPassword(item) {
    if (!item) return false;
    if (typeof item.needs_password === "boolean") return item.needs_password;
    return (
      String(item.status || "").toLowerCase() === "failed" &&
      Boolean(item.can_repostprocess || item.retry) &&
      isPasswordFailure(item.fail_message)
    );
  }

  async function submitHistoryInlinePassword(id, rawPw, reqIdentitySeq, { fail }) {
    const slots = (APP.state.history && APP.state.history.slots) || [];
    const item = slots.find((s) => s.nzo_id === id);
    const postprocOnly = Boolean(item && item.can_repostprocess);
    const params = { value: id, password: rawPw };
    if (postprocOnly) params.postproc_only = 1;
    const res = await APP.apiRequest("retry", params, { method: "POST" });
    if (res.stale || APP.getIdentitySeq() !== reqIdentitySeq || res.httpStatus === 401 || res.status === 401) return;
    if (!res.ok) {
      fail(res.error);
      return;
    }
    forgetHistoryItem(id);
    const targetName = item?.name || I18N.t("Job");
    APP.showToast(
      postprocOnly
        ? I18N.t("Re-running post-processing for “{name}”", { name: targetName })
        : I18N.t("Retrying “{name}”", { name: targetName }),
      "ok"
    );
    if (APP.getIdentitySeq() !== reqIdentitySeq) return;
    await APP.refreshActiveView(true);
  }

  function timelineButton(item) {
    return item.has_timeline ? `<button type="button" class="secondary sm" data-h-act="timeline" data-id="${esc(item.nzo_id)}">${esc(I18N.t("Download timeline"))}</button>` : "";
  }

  function sessionSpeed(tail) {
    return tail?.session_ms > 0 && tail.session_bytes != null
      ? tail.session_bytes * 1000 / tail.session_ms : null;
  }

  function historyTimings(item, isActive) {
    const duration = value => value == null ? "—" : I18N.formatDuration(value);
    const t = item.stage_timings || {};
    const download = t.download_secs || item.download_time;
    const measured = sessionSpeed(item.perf_telemetry?.tail);
    const average = measured ?? (item.status === "Completed" && download > 0 && item.bytes > 0
      ? item.bytes / download : null);
    const stages = [
      [I18N.t("Download"), download],
      [I18N.t("Verify"), t.verify_secs],
      [I18N.t("Repair"), t.repair_secs],
      [I18N.t("Unpack"), t.unpack_secs],
      [I18N.t("Publish"), t.move_secs],
      [I18N.t("Script"), t.script_secs],
    ].filter(([, secs]) => Number.isFinite(secs) && secs > 0);
    const fields = [
      [I18N.t("Average speed"), average == null ? "—" : I18N.formatSpeed(average)],
      [I18N.t("Post-processing"), duration(item.postproc_time)],
      [item.time_added_estimated ? I18N.t("Added (estimated):") : I18N.t("Added at"), item.time_added ? I18N.formatTimestamp(item.time_added) : "—"],
      [I18N.t("Completed:"), !isActive && item.completed ? I18N.formatTimestamp(item.completed) : "—"],
    ];
    // A single measurement needs no comparison bar. Show each duration only once.
    if (stages.length === 1) {
      fields.unshift([stages[0][0], duration(stages[0][1])]);
    } else if (!download) {
      fields.unshift([I18N.t("Download"), duration(download)]);
    }
    const overview = `<dl class="history-overview">${fields.map(([label, value]) =>
      `<div><dt>${esc(label.replace(/\s*[:：]$/, ""))}</dt><dd>${esc(value)}</dd></div>`).join("")}</dl>`;
    if (stages.length < 2) return overview;
    const longest = Math.max(...stages.map(([, secs]) => secs));
    return `${overview}<dl class="history-stages" aria-label="${esc(I18N.t("Stage Breakdown:"))}">
      ${stages.map(([label, secs]) => `<div>
        <dt>${esc(label)}</dt><dd>${esc(I18N.formatDuration(secs))}
          <svg aria-hidden="true" width="100%" height="4"><rect width="${100 * secs / longest}%" height="4"/></svg></dd>
      </div>`).join("")}
    </dl>`;
  }

  // Use the same measurements for one job and for cross-page comparisons.
  // Only keep non-sensitive fields needed by the selection bar.
  function historyPerformance(items) {
    const compare = items.length === 2;
    const ms = (n) => n >= 1000 ? (n / 1000).toFixed(3) + " s" : n + " ms";
    const rows = [];
    function metric(label, read, format = ms) {
      const values = items.map((item) => {
        const perf = item.perf_telemetry || {};
        return read(perf, perf.tail || {}, item);
      });
      if (values.every(v => v == null)) return;
      // Compare like units only within this row. Overlapping stages cannot be summed.
      const scale = compare && values.every(Number.isFinite) ? Math.max(...values) : 0;
      const cells = values.map(v => {
        const bar = scale > 0 ? `<svg class="perf-bar" aria-hidden="true" viewBox="0 0 100 3" preserveAspectRatio="none"><rect width="${(100 * v / scale).toFixed(2)}" height="3" fill="currentColor"/></svg>` : "";
        return `<dd>${v == null ? "—" : esc(format(v))}${bar}</dd>`;
      }).join("");
      rows.push(`<div><dt>${esc(label)}</dt>${cells}</div>`);
    }
    if (compare) {
      metric(I18N.t("Size"), (_, __, item) => item.bytes, n => I18N.formatBytes(n));
      metric(I18N.t("Download"), (_, __, item) => item.download_time, n => I18N.formatDuration(n));
    }
    metric(I18N.t("Average speed (last session)"), (_, t) => sessionSpeed(t), n => I18N.formatSpeed(n));
    metric(I18N.t("perfWall"), p => p.last_article_received_ms != null ? p.time_to_complete_wall_ms : null);
    metric(I18N.t("postProcessing"), p => p.postproc_total_ms);
    metric(I18N.t("perfPercent"), (_, t) => t.last_1pct_ms);
    metric(I18N.t("perfLast16"), (_, t) => t.last_16_articles_ms);
    for (const pct of [50, 95, 99]) {
      metric(I18N.t("perfLatency") + " P" + pct, (_, t) => t.article_latency_samples ? t["article_latency_p" + pct + "_ms"] : null);
    }
    metric(I18N.t("perfSlowest"), (_, t) => t.article_latency_samples ? t.slowest_article_ms : null);
    metric(I18N.t("perfHedges"), (_, t) => t.hedges_sent == null ? null : t.hedges_won + " / " + t.hedges_sent, String);
    metric(I18N.t("perfWire"), (_, t) => t.hedge_copy_wire_bytes, n => I18N.formatBytes(n));
    metric(I18N.t("perfFirstWin"), (_, t) => t.hedge_first_win_ms);
    metric(I18N.t("perfDisk"), p => p.disk_write_p95_ms);
    metric("SQLite · COMMIT", p => p.db_commit_ms);
    metric("Direct Unpack", p => p.direct_unpack_ms);
    metric(I18N.t("perfDrain"), p => p.direct_unpack_drain_ms);
    metric("PAR2 · " + I18N.t("Download"), p => p.supplemental_par2_download_ms);
    metric("PAR2 · " + I18N.t("Verify"), p => p.par2_verify_ms);
    metric(I18N.t("perfReread"), p => p.par2_reread_bytes, n => I18N.formatBytes(n));
    metric("PAR2 · " + I18N.t("Repair"), p => p.par2_repair_ms);
    metric(I18N.t("Unpack"), p => p.unpack_ms);
    metric(I18N.t("Publish"), p => p.publish_ms);
    metric(I18N.t("How files were saved"), p => p.publish_method, method => {
      switch (method) {
        case "direct_work_dir_rename":
        case "direct_unpack_dir_rename":
        case "staging_rename": return I18N.t("Directory rename");
        case "cross_fs_copy": return I18N.t("Cross-filesystem copy");
        case "hardlink": return I18N.t("Hard link");
        default: return String(method);
      }
    });
    metric(I18N.t("Script"), p => p.script_ms);
    if (!rows.length) return "";
    const head = compare ? `<div><dt>${esc(I18N.t("Job"))}</dt>${items.map(item =>
      `<dd><strong>${esc(I18N.jobText(item.name))}</strong><br>${esc(I18N.formatTimestamp(item.completed))}</dd>`).join("")}</div>` : "";
    return `<details class="history-perf${compare ? " paired" : ""}" data-history-section="perf:${esc(items[0].nzo_id)}">
      <summary>${esc(I18N.t(compare ? "perfCompare" : "perfTitle"))}</summary>
      <p class="muted">${esc(I18N.t("perfNote"))} ${esc(I18N.t("P95 means 95% of measured times were at or below this value. Data from hedged requests includes copies that finished first."))}</p>
      <dl>${head}${rows.join("")}</dl>
    </details>`;
  }

  function forgetHistoryItem(id) {
    APP.state.selectedHistoryIds.delete(id);
    selectedHistoryMeta.delete(id);
    inlinePw.deleteEntry(id);
    APP.state.expandedHistoryIds.delete(id);
    if (APP.state.selectedHistoryIds.size !== 2) updateComparison([]);
  }

  function updateComparison(items) {
    const el = document.getElementById("history-comparison");
    if (!el) return;
    // Keep legacy size/duration comparisons, but never compare a trace-only attempt.
    const comparable = items.length === 2 && items.every(item => item && (!item.has_timeline || item.perf_telemetry));
    const html = comparable ? historyPerformance(items) : "";
    el.hidden = !html;
    const pair = html ? JSON.stringify(items.map(item => item.nzo_id)) : "";
    if (html !== lastComparisonHtml || pair !== lastComparisonPair) {
      const wasOpen = pair === lastComparisonPair ? el.querySelector("details")?.open : true;
      lastComparisonHtml = html;
      lastComparisonPair = pair;
      el.innerHTML = html;
      const report = html && el.querySelector("details");
      if (report) report.open = wasOpen ?? true;
    }
  }

  function renderHistory() {
    const st = APP.state;
    const panel = document.getElementById("panel-history");
    if (!panel || panel.hidden) return;
    if (st.authStatus === "scoped_nzb_only") return;

    const h = st.history;
    const prefs = window.NZB_PREFS.get();
    const tbody = document.getElementById("history-body");
    const summaryEl = document.getElementById("history-summary");
    const pagerEl = document.getElementById("history-pager");
    const selBar = document.getElementById("history-selection-bar");

    // Sync view tab pills
    document.querySelectorAll("[data-h-view]").forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.hView === st.historyView ? "true" : "false");
    });

    syncCatFilter(
      document.getElementById("history-cat-filter"),
      st.cats,
      st.historyCat,
      () => {
        st.historyCat = "*";
        st.historyPage = 0;
        APP.refreshActiveView(true);
      },
      { showWhenAny: true }
    );

    if (!h) {
      updateComparison([]);
      const loadingHtml = `<tr><td colspan="7" class="muted">${esc(I18N.t("Loading history..."))}</td></tr>`;
      if (tbody && lastHistoryBodyHtml !== loadingHtml) {
        lastHistoryBodyHtml = loadingHtml;
        tbody.innerHTML = loadingHtml;
      }
      return;
    }

    const slots = h.slots || [];
    const filteredCount = Number(h.noofslots ?? slots.length);
    const totalCount = Number(h.noofslots_total ?? filteredCount);
    const pageSize = Math.max(1, Number(prefs.historyPageSize || 20));
    const totalPages = Math.max(1, Math.ceil(filteredCount / pageSize));
    if (st.historyPage >= totalPages) st.historyPage = Math.max(0, totalPages - 1);

    if (summaryEl) {
      const count = filteredCount !== totalCount
        ? I18N.t("filteredHistoryCount", { matched: filteredCount, total: totalCount })
        : slots.length < filteredCount
        ? I18N.t("historyPageCount", { shown: slots.length, total: filteredCount })
        : I18N.t("historyCount", { n: totalCount });
      summaryEl.textContent = totalCount > 0 ? count : "";
      summaryEl.title = I18N.t("Downloaded today: {day} · This week: {week} · Total: {total}", { day: h.day_size || "0 B", week: h.week_size || "0 B", total: h.total_size || "0 B" });
    }
    const retryAll = document.getElementById("btn-h-retry-all");
    if (retryAll) retryAll.hidden = !(st.historyView === "failed" && totalCount > 0);

    const slotById = new Map(slots.map((s) => [s.nzo_id, s]));
    inlinePw.prune(slotById, totalCount, historyItemNeedsPassword);
    for (const id of Array.from(selectedHistoryMeta.keys())) {
      if (!st.selectedHistoryIds.has(id)) selectedHistoryMeta.delete(id);
    }
    let retryableSelected = 0;
    for (const id of st.selectedHistoryIds) {
      const cur = slotById.get(id);
      if (cur) selectedHistoryMeta.set(id, {
        nzo_id: id, status: cur.status, archive: !!cur.archive, retry: !!cur.retry, name: cur.name, completed: cur.completed,
        bytes: cur.bytes, download_time: cur.download_time, perf_telemetry: cur.perf_telemetry, has_timeline: cur.has_timeline, can_mark_bad: cur.can_mark_bad,
      });
      const meta = cur || selectedHistoryMeta.get(id);
      if (meta && String(meta.status || "").toLowerCase() === "failed" && meta.retry) {
        retryableSelected++;
      }
    }

    updateComparison(st.selectedHistoryIds.size === 2
      ? Array.from(st.selectedHistoryIds, id => selectedHistoryMeta.get(id)) : []);
    if (selBar) {
      const n = st.selectedHistoryIds.size;
      selBar.hidden = n === 0;
      const cnt = document.getElementById("history-sel-count");
      if (cnt) cnt.textContent = I18N.t("{n} entries selected", { n });
      const retrySelBtn = document.getElementById("btn-h-batch-retry");
      if (retrySelBtn) retrySelBtn.disabled = retryableSelected === 0 || historyBatchRetrying;
    }

    if (tbody) {
      const ppPaused = !!(st.queue && st.queue.pp_paused);
      const nextHistoryHtml = !slots.length
        ? `<tr><td colspan="7" class="muted">${esc(totalCount > 0 ? I18N.t("No history entries match your filter.") : I18N.t("No history entries in this view."))}</td></tr>`
        : slots
            .map((item) => {
              const checked = st.selectedHistoryIds.has(item.nzo_id);
              const expanded = st.expandedHistoryIds.has(item.nzo_id);
              const isFailed = String(item.status || "").toLowerCase() === "failed";
              // Rows that are neither Completed nor Failed are jobs owned by post-processing:
              // `Queued` waits for a PP slot, the rest name the stage that is actually running.
              const isActive = !isFailed && item.status !== "Completed";
              const isWaitingPP = isActive && item.status === "Queued";
              const pillClass = isFailed ? "danger" : item.status === "Completed" ? "ok" : isWaitingPP && ppPaused ? "warn" : "info";
              const stageText = isWaitingPP ? I18N.stageLabel("WaitingPP") : I18N.stageLabel(item.status);
              let detailRow = "";
              if (expanded) {
                const stages = (item.stage_log || [])
                  .map(sl => `<li><strong>${esc(sl.name)}</strong><div>${(sl.actions || []).map(action => `<div>${esc(I18N.jobText(action))}</div>`).join("")}</div></li>`)
                  .join("");
                const slCache = st.scriptLogCache.get(item.nzo_id);
                let scriptHtml = `<div class="muted">${esc(I18N.t("Loading script log..."))}</div>`;
                if (slCache) {
                  if (slCache.error) {
                    scriptHtml = `<div class="banner danger"><span>${esc(I18N.t("Script log unavailable"))}: ${esc(slCache.error)}</span><button type="button" class="secondary sm" data-retry-scriptlog="${esc(item.nzo_id)}">${esc(I18N.t("retry"))}</button></div>`;
                  } else if (!slCache.entries || !slCache.entries.length) {
                    scriptHtml = `<div class="muted">${item.script && item.script !== "None" ? I18N.t("Script produced no output (empty log).") : I18N.t("No post-processing script ran for this job.")}</div>`;
                  } else {
                    const entriesText = slCache.entries
                      .map((e) => `[${e.stage}] ${e.script_name} (exit=${e.exit_code})\n${e.output || "(empty output)"}`)
                      .join("\n---\n");
                    scriptHtml = `
                      <details data-history-section="script:${esc(item.nzo_id)}">
                        <summary>${esc(I18N.t("Script Output"))} <span class="muted">${slCache.entries.map(e => `${esc(e.script_name)} exit=${esc(e.exit_code)}`).join(", ")}</span></summary>
                        <div class="history-tools">
                          <button type="button" class="secondary sm" data-copy-scriptlog="${esc(item.nzo_id)}">${esc(I18N.t("Copy Log"))}</button>
                        </div>
                        <pre class="log-box" data-scriptlog-pre="${esc(item.nzo_id)}">${esc(I18N.jobText(entriesText))}</pre>
                      </details>
                    `;
                  }
                }
                const diagnose = isFailed && !isActive
                  ? `<button type="button" class="secondary sm" data-h-act="inspect" data-id="${esc(item.nzo_id)}">${esc(inspectLabel(item))}</button>`
                  : "";
                const timeline = timelineButton(item);
                detailRow = `
                  <tr class="detail-row">
                    <td colspan="7">
                      <div class="detail-box stack">
                        ${isFailed && !item.fail_message ? `<div class="banner danger"><span><strong>${esc(I18N.t("Failure Reason:"))}</strong> ${esc(I18N.t("Unknown failure"))}</span></div>` : ""}
                        <div class="history-output">
                          <div><strong>${esc(I18N.t("Output Storage:"))}</strong>
                            <code class="mono" dir="auto">${esc(I18N.jobText(item.storage || item.path || "—", "…"))}</code>
                          </div>
                          ${diagnose ? `<div class="history-tools">${diagnose}</div>` : ""}
                        </div>
                        ${historyTimings(item, isActive)}
                        ${timeline ? `<div class="history-tools">${timeline}</div>` : ""}
                        <div class="history-reports">
                          ${item.perf_telemetry ? historyPerformance([item]) : ""}
                          ${stages ? `<details data-history-section="stages:${esc(item.nzo_id)}">
                            <summary>${esc(I18N.t("Stage Log:").replace(/\s*[:：]$/, ""))}</summary>
                            <ol class="history-stage-log">${stages}</ol>
                          </details>` : `<div class="muted">${esc(I18N.t("Stage Log:"))} ${esc(I18N.t("None recorded"))}</div>`}
                          ${scriptHtml}
                        </div>
                      </div>
                    </td>
                  </tr>
                `;
              }

              const name = esc(I18N.jobText(item.name));
              const menuKey = `h:${item.nzo_id}`;
              const retryBtn = isFailed && item.retry
                ? `<button type="button" class="secondary sm" data-h-act="retry" data-id="${esc(item.nzo_id)}">${esc(I18N.t("retry"))}</button>`
                : "";
              const needsPw = historyItemNeedsPassword(item);
              const inlinePwHtml = needsPw
                ? inlinePw.renderHtml(
                    item.nzo_id,
                    item.can_repostprocess ? I18N.t("Enter Password & Unpack") : I18N.t("Enter Password & Retry"),
                    item.can_repostprocess ? I18N.t("Run post-processing again") : I18N.t("Retry Now")
                  )
                : "";
              return `
                <tr data-h-id="${esc(item.nzo_id)}" class="${checked ? "selected-row" : ""}${expanded ? " expanded-row" : ""}">
                  <td data-label="${esc(I18N.t("Select"))}"><input type="checkbox" class="h-select" data-h-id="${esc(item.nzo_id)}" aria-label="${esc(I18N.t("Select"))} ${name}" ${checked ? "checked" : ""} /></td>
                  <td data-label="${esc(I18N.t("Job"))}">
                    <button type="button" class="plain job-toggle" data-h-act="toggle" data-id="${esc(item.nzo_id)}" aria-expanded="${expanded ? "true" : "false"}" title="${esc(expanded ? I18N.t("hideDetails") : I18N.t("showDetails"))}">
                      <svg class="icon disclosure" aria-hidden="true"><use href="#i-chevron"/></svg><span class="job-title">${name}</span>
                    </button>
                    ${isFailed && item.fail_message ? `<div class="field-error">${esc(I18N.jobText(item.fail_message))}</div>` : ""}
                    ${isActive && item.postproc_progress ? `<div class="pp-readout" data-pp-id="${esc(item.nzo_id)}"></div>` : ""}
                    ${inlinePwHtml}
                  </td>
                  <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${pillClass}">${esc(stageText)}</span>${item.archive ? ` <span class="pill">${esc(I18N.t("Archived"))}</span>` : ""}${isWaitingPP && ppPaused ? `<div class="muted">${esc(I18N.t("ppPausedReason"))}</div>` : ""}${isActive && item.action_line ? `<div class="muted">${esc(item.action_line)}</div>` : ""}</td>
                  <td class="col-size" data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(item.bytes))}</td>
                  <td data-label="${esc(I18N.t("Category"))}"${item.category && item.category !== "*" ? "" : ` class="cell-empty"`}>${item.category && item.category !== "*" ? esc(item.category) : `<span class="muted">—</span>`}</td>
                  <td data-label="${esc(I18N.t("Completion time"))}" class="col-hide-sm">${isActive ? `<span class="muted">—</span>` : esc(I18N.formatTimestamp(item.completed))}</td>
                  <td data-label="" class="col-actions">
                    <div class="row-actions">
                      ${retryBtn}
                      <button type="button" class="ghost icon-btn sm" data-h-act="menu" data-id="${esc(item.nzo_id)}" data-menu-key="${esc(menuKey)}" aria-haspopup="menu" aria-expanded="${APP.isMenuOpen(menuKey) ? "true" : "false"}" aria-label="${esc(I18N.t("More actions"))} ${name}" title="${esc(I18N.t("More actions"))}"><svg class="icon" aria-hidden="true"><use href="#i-more"/></svg></button>
                    </div>
                  </td>
                </tr>
                ${detailRow}
              `;
            })
            .join("");
      if (inlinePw.deferRenderIfComposing(tbody)) {
        // Defer DOM replacement until IME composition ends.
      } else if (nextHistoryHtml !== lastHistoryBodyHtml) {
        const savedPwSel = inlinePw.captureSelection(tbody);
        const savedScroll = new Map();
        tbody.querySelectorAll("pre[data-scriptlog-pre]").forEach((pre) => {
          savedScroll.set(pre.dataset.scriptlogPre, { top: pre.scrollTop, left: pre.scrollLeft });
        });
        const openReports = new Set(Array.from(tbody.querySelectorAll("details[data-history-section][open]"), el => el.dataset.historySection));
        lastHistoryBodyHtml = nextHistoryHtml;
        tbody.innerHTML = nextHistoryHtml;
        tbody.querySelectorAll("details[data-history-section]").forEach(el => {
          if (openReports.has(el.dataset.historySection)) el.open = true;
        });
        tbody.querySelectorAll("pre[data-scriptlog-pre]").forEach((pre) => {
          const pos = savedScroll.get(pre.dataset.scriptlogPre);
          if (pos) {
            pre.scrollTop = pos.top;
            pre.scrollLeft = pos.left;
          }
        });
        inlinePw.restoreSelection(tbody, savedPwSel);
      }
      // A progress tick must not replace a row, steal focus or close details.
      tbody.querySelectorAll("[data-pp-id]").forEach(el => {
        el.innerHTML = SHARED.postprocReadout(slotById.get(el.dataset.ppId)?.postproc_progress, "history-pp:" + el.dataset.ppId);
      });
    }

    if (pagerEl) {
      pagerEl.hidden = totalPages <= 1;
      if (pagerEl.hidden) pagerEl.replaceChildren();
      else APP.renderPagePager(pagerEl, "h", "historyPage", totalPages);
    }
  }

  async function loadScriptLog(nzoId) {
    const res = await APP.apiRequest("scriptlog", { name: nzoId });
    APP.state.scriptLogCache.set(
      nzoId,
      res.ok ? { entries: res.data.entries || [], text: res.data.scriptlog || "" } : { error: res.error || I18N.t("Failed to load script log") }
    );
    renderHistory();
  }

  function openRetryWithOptsModal(item, triggerEl) {
    const canRepostproc = !!item.can_repostprocess;
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p>${esc(I18N.t("Retry failed job"))} <strong>${esc(I18N.jobText(item.name))}</strong> ${esc(I18N.t("with an archive password and/or replacement NZB file."))}</p>
      ${canRepostproc ? uiCheck({ id: "retry-postproc-only", labelHtml: `<strong>${esc(I18N.t("Keep downloaded files and re-run post-processing only"))}</strong>` }) : ""}
      ${uiField({ id: "retry-pw-input", type: "password", autocomplete: "new-password", label: I18N.t("Archive Password (optional — leave blank to keep existing)"), placeholder: item.password ? I18N.t("Existing password set (leave blank to keep)") : I18N.t("Archive password") })}
      ${uiField({ id: "retry-nzb-file", type: "file", accept: ".nzb,.gz,.bz2,.zip,.rar", label: I18N.t("Replacement NZB File (optional)") })}
      <div id="retry-err" class="field-error" role="alert"></div>
    `;
    APP.openModal({
      title: I18N.t("retryWithOptions"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        {
          label: I18N.t("Retry Now"),
          className: "primary",
          id: "modal-confirm-retry",
          onClick: async () => {
            const rawPw = document.getElementById("retry-pw-input").value;
            const pw = rawPw.trim() ? rawPw : "";
            const postprocOnly = !!(canRepostproc && document.getElementById("retry-postproc-only")?.checked);
            const file = postprocOnly ? null : document.getElementById("retry-nzb-file")?.files?.[0];
            const reqIdentitySeq = APP.getIdentitySeq();
            let res;
            if (file) {
              const fd = new FormData();
              fd.append("value", item.nzo_id);
              if (pw) fd.append("password", pw);
              fd.append("nzbfile", file, file.name);
              res = await APP.apiRequest("retry", { value: item.nzo_id }, { method: "POST", body: fd });
            } else {
              const p = { value: item.nzo_id };
              if (pw) p.password = pw;
              if (postprocOnly) p.postproc_only = 1;
              res = await APP.apiRequest("retry", p, { method: "POST" });
            }
            if (APP.getIdentitySeq() !== reqIdentitySeq) return;
            if (!res.ok) {
              document.getElementById("retry-err").textContent = res.error || I18N.t("Retry failed");
              return true;
            }
            forgetHistoryItem(item.nzo_id);
            APP.showToast(
              postprocOnly
                ? I18N.t("Re-running post-processing for “{name}”", { name: item.name })
                : I18N.t("Retrying “{name}”", { name: item.name }),
              "ok"
            );
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
    if (canRepostproc) {
      const ppOnlyEl = document.getElementById("retry-postproc-only");
      const nzbFileEl = document.getElementById("retry-nzb-file");
      if (ppOnlyEl && nzbFileEl) {
        const syncFileState = () => {
          nzbFileEl.disabled = !!ppOnlyEl.checked;
          if (ppOnlyEl.checked) {
            nzbFileEl.value = "";
            if ("files" in nzbFileEl) {
              try {
                nzbFileEl.files = [];
              } catch {}
            }
          }
        };
        ppOnlyEl.addEventListener("change", syncFileState);
        syncFileState();
      }
    }
  }

  /* History Delete / Purge Confirmation Modal */
  function confirmHistoryDelete({ scopeLabel, valueParam, targetNames = [], targetPaths = [], showArchiveOption = false, triggerEl = null }) {
    const history = APP.state.history;
    // Waiting post-processing jobs appear in History but have no archive row.
    // Never turn a mixed selection into a permanent delete by default.
    const ids = valueParam.split(",");
    const visible = new Map((history?.slots || []).map(row => [row.nzo_id, row]));
    const eligible = ids.filter(id => {
      const row = visible.get(id) || selectedHistoryMeta.get(id);
      return !row || (!row.archive && ["Completed", "Failed"].includes(row.status));
    });
    const archivedView = APP.state.historyView === "archived";
    const offerArchive = !archivedView && history?.disable_archive === false && eligible.length > 0;
    const subset = eligible.length !== ids.length;
    let archiving = false;
    openDeleteConfirmModal({
      title: I18N.t("Confirm Delete"),
      headerHtml: `<p><strong>${esc(I18N.t("Scope:"))}</strong> ${esc(scopeLabel)}</p>`,
      names: targetNames,
      listMaxHeight: 120,
      paths: targetPaths,
      pathHeadingHtml: I18N.t("Affected storage path(s) if deleting files"),
      optionsHtml:
        (offerArchive ? uiCheck({id:"h-del-soft", checked:true, label:I18N.t("Archive entries and keep files") + (subset ? " (" + eligible.length + "/" + ids.length + ")" : "")}) : "") +
        uiCheck({ id: "h-del-files-chk", labelHtml: `<strong>${esc(I18N.t("Also permanently delete output files on disk"))}</strong> ${esc(I18N.t("Leave unchecked to keep completed files."))}` }) +
        (showArchiveOption && !archivedView
          ? uiCheck({ id: "h-del-archive-chk", labelHtml: `<strong>${esc(I18N.t("Include archived entries"))}</strong> (${esc(I18N.t("Leave unchecked to skip archived entries."))})` })
          : `<div class="muted">${esc(I18N.t(archivedView ? "Selected archived records will be permanently deleted." : "Archived entries are not affected unless explicitly targeted."))}</div>`),
      feedbackId: "h-del-feedback",
      cancelId: "modal-cancel-hdel",
      confirmId: "modal-confirm-hdel",
      confirmLabel: I18N.t("Confirm Cleanup"),
      triggerEl,
      mode: "history",
      buildParams: () => {
        archiving = !!document.getElementById("h-del-soft")?.checked;
        return {
          name: "delete",
          permanent: archiving ? "0" : "1",
          value: archiving ? eligible.join(",") : valueParam,
          del_files: !archiving && document.getElementById("h-del-files-chk").checked ? "1" : "0",
          archive: archivedView || (!archiving && document.getElementById("h-del-archive-chk")?.checked) ? "1" : "0",
          archived_only: archivedView ? "1" : "0",
        };
      },
      partialRecordLabel: I18N.t("history record removed, but files NOT deleted"),
      defaultErrMsg: I18N.t("History delete failed"),
      onSuccess: () => {
        if (valueParam !== "all" && valueParam !== "failed" && valueParam !== "completed") {
          for (const id of archiving ? eligible : ids) APP.state.selectedHistoryIds.delete(id);
        } else {
          APP.state.selectedHistoryIds.clear();
        }
      },
      okMsg: (delFiles) => archiving ? I18N.t("Archived") :
        delFiles === "1"
          ? I18N.t("History and files deleted ({scope}).", { scope: scopeLabel })
          : I18N.t("History removed. Output files kept ({scope}).", { scope: scopeLabel }),
    });
    const soft = document.getElementById("h-del-soft");
    if (soft) {
      const sync = () => {
        for (const id of ["h-del-files-chk", "h-del-archive-chk"]) {
          const option = document.getElementById(id);
          if (!option) continue;
          if (soft.checked) option.checked = false;
          option.disabled = soft.checked;
        }
      };
      soft.addEventListener("change", sync);
      sync();
    }
  }

  /* ==================== HISTORY ROW ACTIONS ==================== */
  async function retryAllFailed() {
    const reqIdentitySeq = APP.getIdentitySeq();
    const r = await APP.apiRequest("retry_all", {}, { method: "POST" });
    if (APP.getIdentitySeq() !== reqIdentitySeq) return;
    if (!r.ok) {
      if (r.httpStatus === 401 || r.status === 401) return;
      APP.showToast(r.error, "danger", true);
    } else {
      // retry_all returns new IDs only, so retire selected failed attempts.
      if (Array.isArray(r.data.status) && r.data.status.length) {
        for (const [id, meta] of selectedHistoryMeta) {
          if (meta.status === "Failed" && meta.retry) forgetHistoryItem(id);
        }
      }
      APP.showToast(I18N.t("Requeued {n} failed jobs.", { n: Array.isArray(r.data.status) ? r.data.status.length : 0 }), "ok");
    }
    if (APP.getIdentitySeq() !== reqIdentitySeq) return;
    await APP.refreshActiveView(true);
  }

  async function retrySelectedHistory() {
    if (historyBatchRetrying) return;
    const st = APP.state;
    const ids = Array.from(st.selectedHistoryIds);
    if (!ids.length) return;
    const slots = (st.history && st.history.slots) || [];
    const slotById = new Map(slots.map((s) => [s.nzo_id, s]));
    const retryable = [];
    let skipped = 0;
    for (const id of ids) {
      const item = slotById.get(id) || selectedHistoryMeta.get(id);
      const isFailed = item && String(item.status || "").toLowerCase() === "failed";
      if (isFailed && item.retry) {
        retryable.push(id);
      } else {
        skipped++;
      }
    }
    if (!retryable.length) return;

    const startIdentity = APP.getIdentitySeq();
    historyBatchRetrying = true;
    renderHistory();
    let retried = 0;
    let failed = 0;
    let stopped = false;
    try {
      for (const id of retryable) {
        if (APP.getIdentitySeq() !== startIdentity) {
          stopped = true;
          break;
        }
        const res = await APP.apiRequest("retry", { value: id }, { method: "POST" });
        if (res.stale || res.status === 401 || res.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) {
          stopped = true;
          break;
        }
        if (res.ok) {
          forgetHistoryItem(id);
          retried++;
        } else {
          failed++;
        }
      }
    } finally {
      historyBatchRetrying = false;
      if (APP.getIdentitySeq() === startIdentity) {
        renderHistory();
      }
    }
    if (stopped || APP.getIdentitySeq() !== startIdentity) return;
    if (failed === 0 && skipped === 0 && retried > 0) {
      APP.showToast(I18N.t("Retried {retried} failed job(s).", { retried }), "ok");
    } else if (retried > 0) {
      APP.showToast(
        I18N.t("Retried {retried} job(s); {skipped} skipped, {failed} failed.", { retried, skipped, failed }),
        failed > 0 ? "warn" : "ok",
        failed > 0
      );
    } else if (failed > 0) {
      APP.showToast(I18N.t("Failed to retry {failed} selected job(s).", { failed }), "danger", true);
    }
    if (APP.getIdentitySeq() !== startIdentity) return;
    await APP.refreshActiveView(true);
  }

  async function submitHistoryNzb(item, exportFile, identity) {
    const mode = exportFile ? "history_export_nzb" : "history_rerun";
    const key = `${identity}:${mode}:${item.nzo_id}`;
    if (APP.getIdentitySeq() !== identity || historyNzbRequests.has(key)) return;
    historyNzbRequests.add(key);
    try {
      const res = await APP.apiRequest(mode, { value: item.nzo_id }, { method: "POST", nzb: exportFile });
      if (res.stale || APP.getIdentitySeq() !== identity || res.httpStatus === 401) return;
      if (!res.ok || (exportFile && !res.blob)) {
        const message = res.data?.code === "pre_queue_rejected" ? I18N.t("The pre-queue script rejected this job.")
          : res.data?.code === "pre_queue_failed" ? I18N.t("The pre-queue script marked this job as failed. See History.")
          : res.httpStatus === 404 ? I18N.t("NZB unavailable")
          : res.httpStatus === 409 ? I18N.t("Already queued or history entry unavailable.")
          : res.error || I18N.t("NZB unavailable");
        APP.showToast(message, "danger", true);
        if (res.data?.code === "pre_queue_failed") await APP.refreshActiveView(true);
        return;
      }
      if (exportFile) {
        const link = document.createElement("a");
        const name = String(item.name || "download").replace(/\.nzb$/i, "").replace(/[\\/:*?"<>|\x00-\x1f]/g, "_").trim();
        link.download = (Array.from(name).slice(0, 60).join("") || "download") + ".nzb";
        link.href = URL.createObjectURL(res.blob);
        document.body.appendChild(link);
        try {
          link.click();
        } finally {
          link.remove();
          setTimeout(() => URL.revokeObjectURL(link.href), 30000);
        }
      } else {
        APP.showToast(I18N.t("Added “{name}” to the queue", { name: item.name }), "ok");
        await APP.refreshActiveView(true);
      }
    } finally {
      historyNzbRequests.delete(key);
    }
  }

  function recoveryAdvice(kind) {
    switch (kind) {
      case "disk": return I18N.t("Free disk space before retrying.");
      case "permission": return I18N.t("Check directory permissions.");
      case "auth": return I18N.t("Check credentials and quota.");
      case "network": return I18N.t("Test the connection before retrying.");
      case "password": return I18N.t("Archive password");
      case "script": return I18N.t("Check the script log and published files.");
      case "missing": return I18N.t("Check backup servers and PAR2 availability.");
      case "archive":
      case "verify": return I18N.t("Check archive volumes and PAR2 files.");
      default: return I18N.t("Unknown failure");
    }
  }

  async function showTimeline(item, trigger) {
    const seq = APP.getIdentitySeq();
    if (trigger?.disabled) return;
    if (trigger) trigger.disabled = true;
    let r;
    try {
      r = await APP.apiRequest("history_inspect", { value: item.nzo_id, timeline: 1 });
    } finally {
      if (trigger) trigger.disabled = false;
    }
    if (seq !== APP.getIdentitySeq()) return;
    if (!r.ok) return APP.showToast(r.error, "danger", true);
    const points = (r.data.timeline || []).filter(p => p.ms > 0);
    if (!points.length) return APP.showToast(I18N.t("None recorded"), "warn");
    const labels = new Map([
      ["disk", I18N.t("Waiting for disk writes")],
      ["memory", I18N.t("Waiting for decode memory")],
      ["admission", I18N.t("Waiting to open another file")],
      ["handles", I18N.t("Waiting for file handles")],
      ["awaiting_response", I18N.t("Waiting for NNTP responses")],
      ["tail", I18N.t("Waiting for final articles")],
      ["decode", I18N.t("Decode workers busy")],
      ["retry", I18N.t("Waiting for provider retries")],
    ]);
    const seconds = ms => (ms / 1000).toLocaleString(I18N.locale(), { maximumFractionDigits: 2 }) + " s";
    const speed = p => p.bytes * 1000 / p.ms;
    const peak = Math.max(1, ...points.map(speed));
    const total = points.reduce((t, p) => t + p.ms, 0);
    const cause = r.data.pressure;
    const hint = cause && labels.has(cause.signal)
      ? I18N.t("Likely bottleneck") + " · " + labels.get(cause.signal) + " · " + seconds(cause.ms)
      : I18N.t("No sustained bottleneck detected");
    let elapsed = 0;
    const bars = points.map(p => {
      p.start = elapsed;
      elapsed += p.ms;
      const height = Math.max(1, 98 * speed(p) / peak);
      return '<rect x="' + (p.start / total * 1000) + '" y="' + (100 - height) + '" width="' +
        (1000 * p.ms / total) + '" height="' + height + '" class="' + (p.signal ? 'pressure' : '') + '"/>';
    }).join("");
    const body = document.createElement("div");
    body.className = "history-perf download-trace";
    const label = I18N.t("Download timeline");
    body.innerHTML = `<strong>${esc(I18N.jobText(item.name))}</strong>
      <p>${esc(hint)}</p>
      <div class="trace-axis"><span>${esc(I18N.t("Speed"))}</span><span>${esc(I18N.formatSpeed(peak))}</span></div>
      <svg viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true">${bars}<line y1="0" y2="100"/></svg>
      <input type="range" min="0" max="${points.length - 1}" value="0" aria-label="${esc(label)}">
      <div class="trace-axis muted"><span>0 s</span><span>${esc(seconds(total))}</span></div>
      <dl aria-live="polite"></dl><p class="muted">${esc(I18N.t("Average speed and sampled peaks per interval, last session only."))}</p>`;
    const chart = body.querySelector("svg");
    const marker = body.querySelector("line");
    const slider = body.querySelector("input");
    function select(i) {
      const p = points[i];
      const time = seconds(p.start) + " – " + seconds(p.start + p.ms);
      slider.value = String(i);
      slider.setAttribute("aria-valuetext", time);
      const x = Math.min(999, Math.max(1, 1000 * (p.start + p.ms / 2) / total));
      marker.setAttribute("x1", x);
      marker.setAttribute("x2", x);
      const rows = [
        [time, I18N.formatSpeed(speed(p))],
        [I18N.t("Current signal"), labels.get(p.signal) || "—"],
        [I18N.t("Connections"), p.connections],
        [I18N.t("In-flight requests"), p.inflight],
        [I18N.t("Disk queue"), I18N.formatBytes(p.queued)],
        [I18N.t("Decode memory"), I18N.formatBytes(p.memory)],
      ];
      body.querySelector("dl").innerHTML = rows.map(([k,v]) =>
        `<div><dt>${esc(k)}</dt><dd>${esc(String(v))}</dd></div>`).join("");
    }
    chart.addEventListener("click", ev => {
      const rect = chart.getBoundingClientRect();
      const at = total * (ev.clientX - rect.left) / rect.width;
      select(points.findLastIndex(p => p.start <= Math.max(0, at)));
    });
    slider.addEventListener("input", () => select(Number(slider.value)));
    const candidates = points.map((p,i) => i).filter(i => !cause || points[i].signal === cause.signal);
    select(candidates.reduce((min,i) => speed(points[i]) < speed(points[min]) ? i : min, candidates[0] ?? 0));
    APP.openModal({ title: label, bodyEl: body, triggerEl: trigger, actions: [{ label: I18N.t("close") }] });
  }

  function inspectLabel(item) {
    return String(item.status).toLowerCase() === "failed" ? I18N.t("Diagnose failure") : I18N.t("Downloaded files");
  }

  async function inspectHistory(item, trigger) {
    const seq = APP.getIdentitySeq();
    const id = item.nzo_id;
    const read = (start) => APP.apiRequest("history_inspect", { value: id, start });
    const r = await read(0);
    if (seq !== APP.getIdentitySeq()) return;
    if (!r.ok) return APP.showToast(r.error, "danger", true);
    const d = r.data.diagnosis;
    const body = document.createElement("div");
    body.className = "history-inspect";
    const actions = [{ label: I18N.t("cancel"), className: "secondary" }];
    if (d) {
      const plan = {
        postproc: I18N.t("Keep downloaded files and re-run post-processing only"),
        verify: I18N.t("Verify and repair local files"),
        resume: I18N.t("Resume and fetch missing articles"),
        restart: I18N.t("Download again"),
      }[d.plan];
      const password = d.kind === "password" && plan;
      body.innerHTML = `<p>${esc(I18N.jobText(item.fail_message || ""))}</p>
        <strong>${esc(recoveryAdvice(d.kind))}</strong>
        ${d.total ? `<p>${esc(I18N.t("Verified articles"))} · ${d.verified} / ${d.total}</p>` : ""}
        ${password ? uiField({ id: "recovery-password", type: "password", autocomplete: "new-password", label: I18N.t("Archive password") }) : ""}
        ${plan ? `<p>${esc(plan)}</p>` : ""}
        <div role="alert" class="field-error"></div>`;
      if (plan) actions.push({
        label: d.plan === "restart" ? plan : I18N.t("Retry Now"), className: "primary",
        onClick: async () => {
          if (seq !== APP.getIdentitySeq()) return;
          const p = { value: id, retry_plan: d.plan };
          if (password) {
            const input = body.querySelector("#recovery-password");
            if (!input.value) { input.focus(); return true; }
            p.password = input.value;
          }
          const res = await APP.apiRequest("retry", p, { method: "POST" });
          if (seq !== APP.getIdentitySeq()) return;
          if (!res.ok) {
            body.querySelector("[role=alert]").textContent = res.error || I18N.t("Retry failed");
            return true;
          }
          forgetHistoryItem(id);
          APP.showToast(I18N.t("Retrying “{name}”", { name: item.name }), "ok");
          await APP.refreshActiveView(true);
        },
      });
    }
    function addPath(parent, path) {
      const row = document.createElement("div");
      row.className = "output-path";
      const text = document.createElement("code");
      text.textContent = I18N.jobText(path, "…");
      const copy = document.createElement("button");
      copy.className = "secondary sm";
      copy.type = "button";
      copy.textContent = I18N.t("Copy path");
      copy.onclick = async () => {
        try {
          await navigator.clipboard.writeText(path);
          copy.textContent = "✓";
        } catch {
          // The visible path can abbreviate a generated working directory.
          const display = text.textContent;
          try {
            text.textContent = path;
            window.getSelection()?.selectAllChildren(text);
            document.execCommand("copy");
          } finally {
            text.textContent = display;
          }
        }
      };
      row.append(text, copy);
      parent.append(row);
    }
    if (r.data.files.length || !d) {
      if (item.path || item.storage) addPath(body, item.path || item.storage);
      if (!r.data.files.length && item.path && item.storage && item.path !== item.storage) {
        addPath(body, item.storage);
      }
      const list = document.createElement("div");
      body.append(list);
      function show(data, start) {
        list.textContent = d ? I18N.t("Downloaded files") : "";
        if (!data.files.length) list.textContent += (d ? " · " : "") + I18N.t("None recorded");
        for (const path of data.files) addPath(list, path);
        function page(label, offset) {
          const button = document.createElement("button");
          button.type = "button";
          button.textContent = label;
          button.onclick = async () => {
            list.querySelectorAll("button").forEach(b => { b.disabled = true; });
            const res = await read(offset);
            if (seq !== APP.getIdentitySeq() || !list.isConnected) return;
            list.querySelectorAll("button").forEach(b => { b.disabled = false; });
            if (!res.ok) return APP.showToast(res.error, "danger", true);
            show(res.data, offset);
            list.scrollIntoView({ block: "start" });
          };
          list.append(button);
        }
        if (start) page(I18N.t("Prev"), start - 100);
        if (data.more) page(I18N.t("Next"), start + 100);
      }
      show(r.data, 0);
    }
    const name = document.createElement("strong");
    name.textContent = I18N.jobText(item.name);
    body.prepend(name);
    APP.openModal({ title: inspectLabel(item), bodyEl: body, triggerEl: trigger, actions });
  }


  async function runHistoryAction(act, id, trigger) {
    const slots = (APP.state.history && APP.state.history.slots) || [];
    const item = slots.find((s) => s.nzo_id === id);
    if (act === "timeline" && item) return showTimeline(item, trigger);
    if (act === "inspect" && item) return inspectHistory(item, trigger);
    if (act === "mark-bad" && item?.can_mark_bad) {
      const identity = APP.getIdentitySeq();
      APP.openModal({
        title: I18N.t("Reject version"),
        bodyEl: I18N.t("Reject this version and allow the next candidate? Existing files will be kept."),
        triggerEl: trigger,
        actions: [
          { label: I18N.t("cancel"), className: "secondary" },
          { label: I18N.t("Reject version"), className: "primary", onClick: async () => {
            if (identity !== APP.getIdentitySeq()) return;
            const r = await APP.apiRequest("mark_bad", { value: id }, { method: "POST" });
            if (identity !== APP.getIdentitySeq()) return;
            if (!r.ok) APP.showToast(r.error, "danger", true);
            await APP.refreshActiveView(true);
          } },
        ],
      });
    } else if (act === "rerun" || act === "export-nzb") {
      if (!item?.has_saved_nzb) return;
      const identity = APP.getIdentitySeq();
      if (act === "export-nzb") return submitHistoryNzb(item, true, identity);
      APP.openModal({
        title: I18N.t("Download again"),
        bodyEl: I18N.t("Download “{name}” again as a new job? The original history entry will be kept.", { name: item.name }),
        triggerEl: trigger,
        actions: [
          { label: I18N.t("cancel"), className: "secondary" },
          { label: I18N.t("Download again"), className: "primary", onClick: () => submitHistoryNzb(item, false, identity) },
        ],
      });
    } else if (act === "toggle") {
      if (APP.state.expandedHistoryIds.has(id)) {
        APP.state.expandedHistoryIds.delete(id);
        renderHistory();
      } else {
        APP.state.expandedHistoryIds.add(id);
        const cached = APP.state.scriptLogCache.get(id);
        if (cached && cached.error) {
          APP.state.scriptLogCache.delete(id);
        }
        renderHistory();
        if (!APP.state.scriptLogCache.has(id)) {
          await loadScriptLog(id);
        }
      }
      const again = document.querySelector(`button.job-toggle[data-id="${cssEsc(id)}"]`);
      if (again && trigger && trigger.classList.contains("job-toggle")) again.focus();
    } else if (act === "retry") {
      const reqIdentitySeq = APP.getIdentitySeq();
      const r = await APP.apiRequest("retry", { value: id }, { method: "POST" });
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      if (!r.ok) {
        if (r.httpStatus === 401 || r.status === 401) return;
        APP.showToast(r.error, "danger", true);
      } else {
        forgetHistoryItem(id);
        APP.showToast(I18N.t("Retrying “{name}”", { name: item?.name || I18N.t("Job") }), "ok");
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    } else if (act === "repostprocess") {
      const reqIdentitySeq = APP.getIdentitySeq();
      const r = await APP.apiRequest("retry", { value: id, postproc_only: 1 }, { method: "POST" });
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      if (!r.ok) {
        if (r.httpStatus === 401 || r.status === 401) return;
        APP.showToast(r.error, "danger", true);
      } else {
        forgetHistoryItem(id);
        APP.showToast(
          I18N.t("Re-running post-processing for “{name}”", {
            name: item?.name || I18N.t("Job"),
          }),
          "ok"
        );
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    } else if (act === "cancel-pp") {
      await postAndRefresh("cancel_pp", { value: id }, I18N.t("abortPostProcSent"));
    } else if (act === "inline-pw") {
      inlinePw.open(id);
    } else if (act === "retry-opts" && item) {
      openRetryWithOptsModal(item, trigger);
    } else if (act === "archive" || act === "unarchive") {
      const seq = APP.getIdentitySeq();
      const result = await APP.apiRequest("history", { name: act, value: id }, { method: "POST" });
      if (result.stale || APP.getIdentitySeq() !== seq) return;
      if (result.ok) forgetHistoryItem(id);
      else APP.showToast(result.error, "danger", true);
      await APP.refreshActiveView(true);
    } else if (act === "delete") {
      confirmHistoryDelete({
        scopeLabel: I18N.t("Single history entry"),
        valueParam: id,
        targetNames: [item?.name || I18N.t("Job")],
        targetPaths: [item ? item.storage || item.path : ""],
        showArchiveOption: false,
        triggerEl: trigger,
      });
    }
  }

  function openHistoryRowMenu(trigger, id) {
    const slots = (APP.state.history && APP.state.history.slots) || [];
    const item = slots.find((s) => s.nzo_id === id);
    if (!item) return;
    const run = (act) => (t) => runHistoryAction(act, id, t);
    const isFailed = String(item.status || "").toLowerCase() === "failed";
    const isActive = !isFailed && item.status !== "Completed";
    const expanded = APP.state.expandedHistoryIds.has(id);
    const needsPw = historyItemNeedsPassword(item);
    APP.openMenu(trigger, [
      needsPw && {
        label: item.can_repostprocess ? I18N.t("Enter Password & Unpack") : I18N.t("Enter Password & Retry"),
        onSelect: run("inline-pw"),
      },
      needsPw && { sep: true },
      !isActive && { label: inspectLabel(item), onSelect: run("inspect") },
      { label: expanded ? I18N.t("hideDetails") : I18N.t("showDetails"), onSelect: run("toggle") },
      !isActive && item.can_mark_bad && { label: I18N.t("Reject version"), onSelect: run("mark-bad") },
      !isActive && { label: I18N.t("Download again"), disabled: !item.has_saved_nzb, onSelect: run("rerun") },
      !isActive && { label: I18N.t("Export NZB"), disabled: !item.has_saved_nzb, hint: item.has_saved_nzb ? "" : I18N.t("NZB unavailable"), onSelect: run("export-nzb") },
      isFailed && item.can_repostprocess && { label: I18N.t("Run post-processing again"), onSelect: run("repostprocess") },
      isFailed && { label: `${I18N.t("retryWithOptions")}…`, onSelect: run("retry-opts") },
      !isActive && (item.archive
        ? { label: I18N.t("unarchive"), onSelect: run("unarchive") }
        : { label: I18N.t("archive"), onSelect: run("archive") }),
      { sep: true },
      isActive && item.loaded
        ? { label: I18N.t("abortPostProc"), hint: "", tone: "danger", onSelect: run("cancel-pp") }
        : { label: `${I18N.t("delete")}…`, tone: "danger", onSelect: run("delete") },
    ], { label: item.name });
  }

  function bindHistoryControls() {
    document.querySelectorAll("[data-h-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        APP.state.historyView = btn.dataset.hView;
        APP.state.historyPage = 0;
        APP.refreshActiveView(true);
      });
    });
    APP.bindSearchInput("history-search-input", "historySearch", "historyPage");
    document.getElementById("history-search-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !ev.target.value) ev.target.blur();
    });
    document.getElementById("history-cat-filter").addEventListener("click", (ev) => {
      openCatFilterMenu(ev.currentTarget, APP.state.historyCat, (cat) => {
        if (cat === APP.state.historyCat) return;
        APP.state.historyCat = cat;
        APP.state.historyPage = 0;
        APP.refreshActiveView(true);
      });
    });
    const hSel = createSelectionController({
      selectAllId: "history-select-all-page",
      clearBtnId: "btn-h-clear-sel",
      rowSelector: "input.h-select",
      idDataKey: "hId",
      getSlots: () => (APP.state.history && APP.state.history.slots) || [],
      selectedSet: APP.state.selectedHistoryIds,
      anchorKey: "lastHistoryAnchorId",
      rerender: renderHistory,
    });
    document.getElementById("btn-h-retry-all").addEventListener("click", retryAllFailed);
    // Bulk history deletion is rare and destructive, so it sits behind one "Clean up" menu.
    document.getElementById("btn-h-bulk").addEventListener("click", (ev) => {
      const view = APP.state.historyView;
      const slots = (APP.state.history && APP.state.history.slots) || [];
      APP.openMenu(ev.currentTarget, [
        view !== "failed" && { label: I18N.t("retryAllFailed"), onSelect: retryAllFailed },
        view !== "failed" && { sep: true },
        {
          label: `${I18N.t("deletePageEntries", { n: slots.length })}…`,
          tone: "danger",
          disabled: !slots.length,
          onSelect: (t) => {
            // Freeze exact visible filtered page IDs at confirmation time!
            const ids = slots.map((x) => x.nzo_id);
            confirmHistoryDelete({
              scopeLabel: I18N.t("Current page ({n} entries)", { n: ids.length }),
              valueParam: ids.join(","),
              targetNames: slots.map((x) => x.name),
              targetPaths: slots.map((x) => x.storage || x.path),
              showArchiveOption: false,
              triggerEl: t,
            });
          },
        },
        {
          label: `${I18N.t("deleteAllFailed")}…`,
          tone: "danger",
          onSelect: (t) => confirmHistoryDelete({ scopeLabel: I18N.t("All failed history entries"), valueParam: "failed", showArchiveOption: true, triggerEl: t }),
        },
        {
          label: `${I18N.t("deleteAllCompleted")}…`,
          tone: "danger",
          onSelect: (t) => confirmHistoryDelete({ scopeLabel: I18N.t("All completed history entries"), valueParam: "completed", showArchiveOption: true, triggerEl: t }),
        },
      ]);
    });
    document.getElementById("btn-h-batch-delete").addEventListener("click", (ev) => {
      const ids = Array.from(APP.state.selectedHistoryIds);
      if (!ids.length) return;
      const slots = (APP.state.history && APP.state.history.slots) || [];
      confirmHistoryDelete({
        scopeLabel: I18N.t("{n} entries selected", { n: ids.length }),
        valueParam: ids.join(","),
        targetNames: ids.map((id) => { const s = slots.find((x) => x.nzo_id === id); return s?.name || I18N.t("Job"); }),
        targetPaths: ids.map((id) => { const s = slots.find((x) => x.nzo_id === id); return s ? s.storage || s.path : ""; }),
        showArchiveOption: false,
        triggerEl: ev.currentTarget,
      });
    });
    const btnHBatchRetry = document.getElementById("btn-h-batch-retry");
    if (btnHBatchRetry) {
      btnHBatchRetry.addEventListener("click", retrySelectedHistory);
    }
    document.getElementById("btn-h-batch-archive").addEventListener("click", async () => {
      const ids = Array.from(APP.state.selectedHistoryIds);
      if (!ids.length) return;
      const reqIdentitySeq = APP.getIdentitySeq();
      const r = await APP.apiRequest("history", { name: "archive", value: ids.join(",") }, { method: "POST" });
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      if (!r.ok) {
        if (r.httpStatus === 401 || r.status === 401) return;
        APP.showToast(r.error, "danger", true);
      } else {
        APP.state.selectedHistoryIds.clear();
        selectedHistoryMeta.clear();
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    });
    const hBody = document.getElementById("history-body");
    inlinePw.bindEvents(hBody);
    hBody.addEventListener("click", async (ev) => {
      if (hSel.handleRowClick(ev)) return;
      const pwBtn = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("button[data-pw-act]") : null;
      if (pwBtn) {
        const pwAct = pwBtn.dataset.pwAct;
        const pwId = pwBtn.dataset.id;
        if (pwAct === "submit") await inlinePw.submit(pwId);
        else if (pwAct === "cancel") inlinePw.close(pwId);
        return;
      }
      const copyBtn = ev.target.closest("button[data-copy-scriptlog]");
      if (copyBtn) {
        const pre = document.querySelector(`pre[data-scriptlog-pre="${cssEsc(copyBtn.dataset.copyScriptlog)}"]`);
        if (pre && navigator.clipboard) {
          await navigator.clipboard.writeText(pre.textContent || "");
          APP.showToast(I18N.t("Script log copied to clipboard."), "ok");
        }
        return;
      }

      const retryLogBtn = ev.target.closest("button[data-retry-scriptlog]");
      if (retryLogBtn) {
        const logId = retryLogBtn.dataset.retryScriptlog;
        APP.state.scriptLogCache.delete(logId);
        renderHistory();
        await loadScriptLog(logId);
        return;
      }

      const btn = ev.target.closest("button[data-h-act]");
      if (!btn) return;
      const act = btn.dataset.hAct;
      const id = btn.dataset.id;
      if (act === "menu") openHistoryRowMenu(btn, id);
      else await runHistoryAction(act, id, btn);
    });
  }

  SHARED.registerReset(() => {
    lastHistoryBodyHtml = null;
    historyBatchRetrying = false;
    inlinePw.reset();
    updateComparison([]);
    selectedHistoryMeta.clear();
    if (APP.state && APP.state.selectedHistoryIds) APP.state.selectedHistoryIds.clear();
    const catFilter = document.getElementById("history-cat-filter");
    if (catFilter && catFilter.dataset) delete catFilter.dataset.sig;
  });

  window.addEventListener("DOMContentLoaded", bindHistoryControls);
  SHARED.registerView({ renderHistory });
})();
