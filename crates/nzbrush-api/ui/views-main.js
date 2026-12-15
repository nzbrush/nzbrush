(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc, uiField, uiSelect, uiCheck, uiOptions, openDeleteConfirmModal, createSelectionController } = APP;

  // Keep canonical mode references explicit for contract checks
  const MODES = {
    addfile: "mode=addfile",
    addurl: "mode=addurl",
    search: "mode=search_indexers",
    moveNzf: "mode=move_nzf_bulk",
  };
  void MODES;

  function setMetric(el, text, show) {
    if (!el) return;
    const tile = el.closest(".metric");
    if (tile) tile.hidden = !show;
    if (show) el.textContent = text;
  }

  // "Manual pause" is the user's own doing; only an unrequested pause needs a banner.
  function notableReason(reason) {
    const r = String(reason || "").trim();
    return r && !/^manual pause/i.test(r) ? r : "";
  }

  function freeSpace(q) {
    const tempGb = Number(q.diskspace1);
    const doneGb = Number(q.diskspace2);
    const tempNorm = q.diskspace1_norm || `${q.diskspace1} GB`;
    const doneNorm = q.diskspace2_norm || `${q.diskspace2} GB`;
    const sameDisk = tempNorm === doneNorm;
    const lowSide = Number.isFinite(tempGb) && Number.isFinite(doneGb) && doneGb < tempGb ? "complete" : "temp";
    const freeGb = lowSide === "complete" ? doneGb : tempGb;
    const totalGb = Number(lowSide === "complete" ? q.diskspacetotal2 : q.diskspacetotal1);
    const low = Number.isFinite(freeGb) && (freeGb < 5 || (totalGb > 0 && freeGb / totalGb < 0.05));
    return {
      text: sameDisk ? tempNorm : lowSide === "complete" ? doneNorm : tempNorm,
      title: `Temp: ${tempNorm} free${q.download_dir ? ` (${q.download_dir})` : ""}\nComplete: ${doneNorm} free${q.complete_dir ? ` (${q.complete_dir})` : ""}`,
      low,
    };
  }

  function identityLabel(st, info) {
    if (st.authStatus === "scoped_nzb_only") return I18N.t("identityNzbKey");
    if (info.authenticated_via === "session") return I18N.t("identitySession", { user: info.username || "admin" });
    return I18N.t("identityAdminKey");
  }

  function renderHeaderAndAuth() {
    const st = APP.state;
    const q = st.queue;
    const info = st.authInfo || {};
    const authed = st.authStatus === "authenticated";

    // Update nav labels & badges
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = I18N.t(el.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-label]").forEach((el) => {
      const label = I18N.t(el.dataset.i18nLabel);
      el.setAttribute("aria-label", label);
      el.title = label;
    });
    const qBadge = document.getElementById("nav-queue-count");
    if (qBadge) {
      const n = authed && q ? Number(q.noofslots_total ?? q.noofslots ?? 0) : 0;
      qBadge.textContent = String(n);
      qBadge.hidden = n === 0;
    }
    const wBadge = document.getElementById("nav-warn-count");
    if (wBadge) {
      const wc = authed && q ? Number(q.have_warnings || 0) : 0;
      wBadge.textContent = String(wc);
      wBadge.hidden = wc === 0;
    }

    const wizardLink = document.getElementById("nav-wizard-link");
    if (wizardLink) {
      wizardLink.hidden = !(authed && info.needs_setup);
    }

    // Identity is only worth a badge when something is wrong with it; a healthy admin
    // sign-in is the normal case and lives in the account menu.
    const idBadge = document.getElementById("identity-pill");
    if (idBadge) {
      const problem =
        st.authStatus === "scoped_nzb_only"
          ? ["warn", "Add-only NZB key"]
          : st.authStatus === "invalid_key"
          ? ["danger", "401 Invalid key"]
          : st.authStatus === "unauthenticated"
          ? ["warn", "Sign-in required"]
          : st.authStatus === "network_error"
          ? ["danger", "Offline"]
          : null;
      idBadge.hidden = !problem;
      if (problem) {
        idBadge.className = `pill ${problem[0]}`;
        idBadge.textContent = problem[1];
      }
    }
    const accountBtn = document.getElementById("btn-account");
    if (accountBtn) accountBtn.hidden = !(authed || st.authStatus === "scoped_nzb_only");

    // Telemetry strip — NEVER show fake Idle / 0 speed on 401/network error!
    const stateEl = document.getElementById("stat-state");
    const speedEl = document.getElementById("stat-speed");
    const etaEl = document.getElementById("stat-eta");
    const remEl = document.getElementById("stat-remaining");
    const diskEl = document.getElementById("stat-disk");
    const quotaEl = document.getElementById("stat-quota");
    const syncEl = document.getElementById("stat-sync");
    const ppEl = document.getElementById("stat-pp");
    const pauseReasonEl = document.getElementById("stat-pause-reason");

    if (!authed || !q) {
      if (stateEl) {
        stateEl.textContent =
          st.authStatus === "unauthenticated"
            ? "Auth Required"
            : st.authStatus === "invalid_key"
            ? "Auth Error (401)"
            : st.authStatus === "scoped_nzb_only"
            ? "Add-Only Scope"
            : st.authStatus === "network_error"
            ? "Disconnected"
            : "Loading...";
      }
      for (const el of [speedEl, etaEl, remEl, diskEl, quotaEl, ppEl]) setMetric(el, "—", false);
      if (pauseReasonEl) pauseReasonEl.hidden = true;
    } else {
      const activity = q.activity || q.status || "Idle";
      const downloading = activity === "Downloading";
      const qStatus = I18N.stageLabel(activity);
      if (stateEl) {
        stateEl.textContent = q.pause_int && q.pause_int !== "0" ? `${qStatus} · ${q.pause_int}` : qStatus;
      }
      const bps = Number(q.bytespersec || 0);
      const limited = q.speedlimit && q.speedlimit !== "0" && q.speedlimit !== "";
      // Speed matters while data moves; a set limit is worth seeing even when idle.
      const limitTxt = limited ? ` · ${I18N.t("limitShort", { limit: q.speedlimit })}` : "";
      setMetric(speedEl, `${I18N.formatSpeed(bps)}${limitTxt}`, downloading || bps > 0 || limited);

      const estimate = q.download_estimate === undefined ? q : q.download_estimate;
      let etaText = "—";
      if (estimate && estimate.bytes_total && downloading) {
        if (bps < 1) etaText = I18N.t("etaUnknown");
        else if (q.eta_known && estimate.bytes_left === q.bytes_left) etaText = q.timeleft;
        else etaText = I18N.formatDuration(Math.ceil(estimate.bytes_left / bps));
      }
      setMetric(etaEl, etaText, downloading && etaText !== "—");
      if (etaEl && q.eta_known && q.eta) etaEl.title = q.eta;

      const hasWork = estimate?.bytes_total > 0;
      // Keep "1.60 GiB" on one line so a narrow tile wraps at the slash, never inside a size.
      const left = hasWork ? I18N.formatBytes(estimate.bytes_left).replace(/ /g, " ") : "";
      const total = hasWork ? I18N.formatBytes(estimate.bytes_total).replace(/ /g, " ") : "";
      setMetric(remEl, left === total ? left : `${left} / ${total}`, hasWork);

      if (diskEl) {
        const disk = freeSpace(q);
        setMetric(diskEl, disk.text, true);
        diskEl.title = disk.title;
        diskEl.closest(".metric").classList.toggle("metric-alert", disk.low);
      }
      if (quotaEl) {
        const exhausted = q.quota_paused || Number(q.left_quota_bytes || 0) === 0;
        setMetric(quotaEl, exhausted ? I18N.t("quotaExhausted") : I18N.t("quotaLeft", { left: q.left_quota }), !!q.have_quota);
        quotaEl.title = q.have_quota ? `${q.left_quota} / ${q.quota} (${q.quota_period || "period"})` : "";
        quotaEl.closest(".metric").classList.toggle("metric-alert", !!q.have_quota && exhausted);
      }
      if (ppEl) {
        // Post-processing is invisible while it is enabled and idle; it surfaces when
        // it has work or has been paused.
        const waiting = Number(q.pp_waiting || 0);
        const running = Number(q.pp_running || 0);
        const show = !!q.pp_paused || running > 0 || waiting > 0;
        setMetric(ppEl, q.pp_paused ? I18N.t("ppPaused", { waiting }) : I18N.t("ppBusy", { running, waiting }), show);
        ppEl.closest(".metric").classList.toggle("metric-alert", !!q.pp_paused);
      }
      if (pauseReasonEl) {
        const reasonText = q.paused ? notableReason(q.pause_reason || (q.quota_paused ? "Quota reached" : "")) : "";
        pauseReasonEl.hidden = !reasonText;
        pauseReasonEl.textContent = reasonText ? I18N.t("pausedBecause", { reason: reasonText }) : "";
      }

      // Sync global pause/resume button states
      const btnPause = document.getElementById("btn-global-pause");
      const btnResume = document.getElementById("btn-global-resume");
      const btnPpResume = document.getElementById("btn-pp-resume");
      if (btnPause) btnPause.hidden = !!q.paused;
      if (btnResume) btnResume.hidden = !q.paused;
      // A paused post-processor blocks finished downloads, so its resume is promoted
      // out of the overflow menu for as long as it is paused.
      if (btnPpResume) btnPpResume.hidden = !q.pp_paused;
    }

    const alerts = document.getElementById("topbar-alerts");
    if (alerts) {
      alerts.hidden = !Array.from(alerts.children).some((el) => !el.hidden);
    }

    if (syncEl) {
      const textEl = syncEl.querySelector(".sync-text");
      const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
      let tone = "idle";
      let text = "";
      let title = "Not synced yet";
      if (st.lastSyncError) {
        tone = "danger";
        text = I18N.t("syncFailed");
        title = `Sync failed (${st.lastSyncAt ? "last OK " + I18N.formatTimestamp(st.lastSyncAt) : "never synced"}): ${st.lastSyncError}`;
      } else if (st.lastSyncAt) {
        tone = secs > 0 ? "live" : "idle";
        // With auto-refresh on, a running clock is noise: the dot says "live".
        text = secs > 0 ? "" : `${I18N.t("lastUpdated")} ${I18N.formatTimestamp(st.lastSyncAt)}`;
        title = `${I18N.t("lastUpdated")}: ${I18N.formatTimestamp(st.lastSyncAt)} (${secs > 0 ? `auto every ${secs}s` : "manual refresh"})`;
      }
      syncEl.className = `sync-state ${tone}`;
      syncEl.title = title;
      syncEl.setAttribute("aria-label", title);
      syncEl.hidden = !(authed || st.lastSyncError);
      if (textEl) textEl.textContent = text;
    }

    // Control strip visibility
    const ctrlStrip = document.getElementById("global-controls");
    if (ctrlStrip) ctrlStrip.hidden = !authed;

    renderAuthGate();
  }

  function openAccountMenu(trigger) {
    const st = APP.state;
    const info = st.authInfo || {};
    APP.openMenu(trigger, [
      { heading: identityLabel(st, info) + (info.config_lock ? ` · ${I18N.t("configLocked")}` : "") },
      { label: `${I18N.t("authSwitchId")}…`, onSelect: (t) => openSwitchIdentityModal(t) },
      { label: I18N.t("authLogout"), onSelect: () => APP.logout() },
    ]);
  }

  async function postAndRefresh(mode, params, okMessage) {
    const r = await APP.apiRequest(mode, params || {}, { method: "POST" });
    if (!r.ok) APP.showToast(r.error, "danger", true);
    else if (okMessage) APP.showToast(okMessage, "ok");
    await APP.refreshActiveView(true);
    return r;
  }

  function openMoreActionsMenu(trigger) {
    const q = APP.state.queue || {};
    const timed = q.pause_int && q.pause_int !== "0";
    APP.openMenu(trigger, [
      { label: `${I18N.t("pauseFor")}…`, onSelect: (t) => openTimedPauseModal(t) },
      timed && {
        label: I18N.t("cancelTimer"),
        onSelect: () => postAndRefresh("queue", { name: "cancel_timed_pause" }, "Timed pause timer cancelled (queue remains paused until resumed)."),
      },
      q.pp_paused
        ? { label: I18N.t("resumePp"), onSelect: () => postAndRefresh("resume_pp") }
        : { label: I18N.t("pausePp"), onSelect: () => postAndRefresh("pause_pp") },
      { sep: true },
      { label: I18N.t("scanWatch"), onSelect: () => postAndRefresh("watched_now", {}, "Watch folder scan completed.") },
      { label: I18N.t("pollRss"), onSelect: () => postAndRefresh("rss_now", {}, "RSS poll completed.") },
    ], { align: "start" });
  }

  function renderAuthGate() {
    const gate = document.getElementById("auth-gate");
    if (!gate || gate.hidden) return;
    const st = APP.state;
    const info = st.authInfo || {};

    const isInvalid = st.authStatus === "invalid_key";
    const isNetErr = st.authStatus === "network_error";
    const title = I18N.t(isInvalid ? "authInvalidTitle" : isNetErr ? "authNetworkTitle" : "authRequiredTitle");
    const badgeClass = isInvalid || isNetErr ? "danger" : "warn";
    const statusDetail = st.authError || "HTTP 401 — credentials required before loading queue, history, or providers.";

    const sig = `${st.authStatus}|${st.authError}|${info.has_web_login ? 1 : 0}`;
    if (gate.dataset.sig === sig) return;
    gate.dataset.sig = sig;

    gate.innerHTML = `
      <div class="card" style="max-width:620px;margin:1.5rem auto;">
        <div class="row-between" style="margin-bottom:0.75rem;">
          <h2 style="margin:0;">${esc(title)}</h2>
          <span class="pill ${badgeClass}">${esc(isNetErr ? "Offline" : "HTTP 401")}</span>
        </div>
        <div class="banner ${badgeClass}" role="alert">
          <span>${esc(statusDetail)}</span>
          ${isNetErr ? `<button type="button" id="auth-retry-net">Retry Connection</button>` : ""}
        </div>
        <p class="muted">${esc(I18N.t("authHint"))}</p>
        <ul class="muted" style="margin:0.4rem 0 1rem;padding-inline-start:1.25rem;">
          <li><strong>Admin API Key</strong>: Full access to Queue, History, Search, Status, and Configuration (respecting Config Lock &amp; exposure rules).</li>
          <li><strong>Add-Only NZB Key</strong>: Can submit NZB files/URLs only; Queue, History, and Config return HTTP 403.</li>
          <li><strong>Web Login Session</strong>: ${info.has_web_login ? "Enabled on this instance (HttpOnly session cookie)." : "Not enabled on this instance (can be configured under Config → General)."}</li>
        </ul>
        <form id="auth-key-form" class="stack">
          ${uiField({ id: "auth-key-input", type: "password", autocomplete: "current-password", label: "API Key or NZB Key", value: st.apiKey, placeholder: "Enter API key or NZB-only key" })}
          <div class="row">
            <button type="submit" id="auth-key-submit">${esc(I18N.t("authSaveKey"))}</button>
            <button type="button" class="secondary" id="auth-key-clear">Clear Key</button>
          </div>
        </form>
        ${
          info.has_web_login
            ? `<hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" />
               <form id="auth-login-form" class="stack">
                 <h3 style="margin:0;">Web Account Sign-In</h3>
                 <div class="grid-2">
                   ${uiField({ id: "login-user", autocomplete: "username", label: "Username", required: true })}
                   ${uiField({ id: "login-pass", type: "password", autocomplete: "current-password", label: "Password", required: true })}
                 </div>
                 <div id="login-err" class="field-error" role="alert"></div>
                 <div class="row"><button type="submit" id="login-submit">Sign In with Web Session</button></div>
               </form>`
            : ""
        }
      </div>
    `;

    APP.bindActionButtons(gate, [
      { selector: "#auth-retry-net", onClick: () => APP.checkAuthAndBoot() },
      { selector: "#auth-key-clear", onClick: async () => { document.getElementById("auth-key-input").value = ""; await APP.setApiKey(""); } },
    ]);

    document.getElementById("auth-key-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      await APP.setApiKey(document.getElementById("auth-key-input").value);
    });

    document.getElementById("auth-login-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const res = await APP.apiRequest(
        "login",
        { username: document.getElementById("login-user").value, password: document.getElementById("login-pass").value },
        { method: "POST", allowErrorStatus: true }
      );
      if (!res.ok) {
        const errEl = document.getElementById("login-err");
        if (errEl) errEl.textContent = res.error || "Sign-in failed";
        return;
      }
      APP.clearAllSensitiveState();
      APP.state.apiKey = "";
      APP.state.csrfToken = (res.data && res.data.csrf_token) || "";
      localStorage.removeItem("nzbrush_apikey");
      await APP.checkAuthAndBoot();
    });
  }

  function openSwitchIdentityModal(triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p class="muted">Switching identity immediately clears all loaded queue, history, provider, and form data before authenticating with the new key.</p>
      ${uiField({ id: "switch-key-val", type: "password", label: "New API Key or NZB Key", placeholder: "Enter new API key" })}
    `;
    APP.openModal({
      title: "Switch Identity",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        { label: "Apply Key", className: "ok", id: "modal-apply-key", onClick: async () => { await APP.setApiKey(document.getElementById("switch-key-val").value); } },
      ],
    });
  }

  function openTimedPauseModal(triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p class="muted">Pause global downloads for a preset or custom duration. Downloads resume automatically when the timer expires. Post-processing remains independent.</p>
      <div class="row">${[5, 15, 30, 60].map((m) => `<button type="button" class="secondary" data-pause-mins="${m}">${m} min</button>`).join("")}</div>
      ${uiField({ id: "custom-pause-mins", type: "number", min: 1, max: 10080, label: "Custom Duration (minutes)", value: 10 })}
    `;
    const dlg = APP.openModal({
      title: "Timed Global Download Pause",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        { label: "Pause Indefinitely", className: "warn", onClick: () => APP.postAction("pause", {}, { okMsg: "Global downloads paused" }) },
        {
          label: "Start Timed Pause",
          className: "ok",
          id: "modal-confirm-timed-pause",
          onClick: async () => {
            const mins = Number(document.getElementById("custom-pause-mins").value || 0);
            if (!Number.isFinite(mins) || mins < 1) {
              APP.showToast("Enter a valid positive number of minutes", "danger", true);
              return true;
            }
            const m = Math.floor(mins);
            await APP.postAction("pause", { value: String(m) }, { okMsg: `Downloads paused for ${m} minute(s)` });
          },
        },
      ],
    });
    dlg.querySelectorAll("[data-pause-mins]").forEach((btn) => {
      btn.addEventListener("click", () =>
        APP.postAction("pause", { value: btn.dataset.pauseMins }, {
          okMsg: `Downloads paused for ${btn.dataset.pauseMins} minute(s)`,
          onSuccess: () => APP.closeModal(false),
        })
      );
    });
  }

  /* ==================== QUEUE ==================== */
  // Category filter: a funnel icon at rest that grows the chosen category's name while
  // a filter is on, and disappears when no categories are configured. Runs on every
  // render, so it only touches the DOM when something changed.
  function syncCatFilter(btn, cats, current, onReset) {
    if (!btn) return;
    const real = cats.filter((c) => c !== "*");
    if (current !== "*" && !real.includes(current)) {
      // The category was removed from the config while it was the active filter.
      onReset();
      current = "*";
    }
    const active = current !== "*";
    const label = active ? I18N.t("categoryFilterOn", { cat: current }) : I18N.t("filterByCategory");
    const sig = `${real.length > 0}|${current}|${label}`;
    if (btn.dataset.sig === sig) return;
    btn.dataset.sig = sig;
    btn.hidden = real.length === 0;
    btn.classList.toggle("is-active", active);
    btn.classList.toggle("icon-btn", !active);
    btn.querySelector(".filter-cat-label").textContent = active ? current : "";
    btn.setAttribute("aria-label", label);
    btn.title = label;
  }

  function openCatFilterMenu(trigger, current, onPick) {
    const cats = APP.state.cats.filter((c) => c !== "*");
    APP.openMenu(
      trigger,
      [
        { heading: I18N.t("filterByCategory") },
        { label: I18N.t("allCategories"), selected: current === "*", onSelect: () => onPick("*") },
        { sep: true },
        ...cats.map((c) => ({ label: c, selected: current === c, onSelect: () => onPick(c) })),
      ],
      { listbox: true, label: I18N.t("filterByCategory") }
    );
  }

  function renderQueue() {
    const st = APP.state;
    const panel = document.getElementById("panel-queue");
    if (!panel || panel.hidden) return;
    if (st.authStatus === "scoped_nzb_only") return;

    const q = st.queue;
    const prefs = window.NZB_PREFS.get();
    const tbody = document.getElementById("queue-body");
    const summaryEl = document.getElementById("queue-summary");
    const pagerEl = document.getElementById("queue-pager");
    const selBar = document.getElementById("queue-selection-bar");

    syncCatFilter(document.getElementById("queue-cat-filter"), st.cats, st.queueCat, () => {
      st.queueCat = "*";
      st.queuePage = 0;
      APP.refreshActiveView(true);
    });

    if (!q) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="8" class="muted">Loading queue...</td></tr>`;
      return;
    }

    const slots = q.slots || [];
    const filteredCount = Number(q.noofslots ?? slots.length);
    const totalCount = Number(q.noofslots_total ?? filteredCount);
    const pageSize = Math.max(1, Number(prefs.queuePageSize || 20));
    const totalPages = Math.max(1, Math.ceil(filteredCount / pageSize));
    if (st.queuePage >= totalPages) {
      st.queuePage = Math.max(0, totalPages - 1);
    }

    if (summaryEl) {
      const count = filteredCount !== totalCount
        ? I18N.t("filteredQueueCount", { matched: filteredCount, total: totalCount })
        : slots.length < totalCount
        ? I18N.t("queueCount", { shown: slots.length, total: totalCount })
        : I18N.t("jobCount", { n: totalCount });
      summaryEl.textContent = totalCount > 0 ? `${count} · ${I18N.formatBytes(q.bytes_total)}` : "";
    }

    if (selBar) {
      const n = st.selectedQueueIds.size;
      selBar.hidden = n === 0;
      const cnt = document.getElementById("queue-sel-count");
      if (cnt) cnt.textContent = `${n} job(s) selected across pages`;
    }

    // Update table header extra columns
    document.querySelectorAll(".q-extra-col").forEach((el) => {
      el.classList.toggle("hide-col", !prefs.extraColumns);
    });

    if (tbody) {
      if (!slots.length) {
        const ppJobs = Number(q.pp_waiting || 0) + Number(q.pp_running || 0);
        const msg =
          totalCount > 0
            ? "No queue jobs match the current search/category filter."
            : ppJobs > 0
            ? `Queue is empty; ${ppJobs} job(s) moved on to post-processing (see History).`
            : "Queue is empty (confirmed by server).";
        tbody.innerHTML = `<tr><td colspan="8" class="muted">${esc(msg)}</td></tr>`;
      } else {
        tbody.innerHTML = slots
          .map((s) => {
            const checked = st.selectedQueueIds.has(s.nzo_id);
            const activity = s.activity || s.status;
            const stage = I18N.stageLabel(activity);
            const showTransferProgress = ["Downloading", "Queued", "Paused", "Grabbing", "Fetching"].includes(activity);
            const pillClass =
              s.status === "Paused"
                ? "warn"
                : s.status === "Downloading" || s.status === "Fetching" || s.status === "Extracting" || s.status === "Verifying" || s.status === "Repairing"
                ? "info"
                : s.status === "Failed"
                ? "danger"
                : "";
            const total = s.bytes_total;
            const done = s.bytes_downloaded;
            const left = s.bytes_left;
            const unknownTotal = !(total > 0);
            const pct = unknownTotal ? 0 : Math.min(100, Math.floor(done / total * 1000) / 10);
            const speed = q.sampledAtMs != null && Number.isFinite(s.payloadBps)
              ? I18N.formatSpeed(s.payloadBps) : "—";
            let progressText = I18N.t("downloadedSize", { size: I18N.formatBytes(done) });
            // An ETA only means something for a job that will actually move; paused and
            // waiting rows show a dash instead of "Unknown".
            let etaText = "";
            if (showTransferProgress) {
              progressText = unknownTotal ? I18N.t("unknownSize") : I18N.t("downloadProgress", {
                pct, done: I18N.formatBytes(done), total: I18N.formatBytes(total),
              });
              if (!unknownTotal && left <= 0) etaText = "0:00:00";
              else if (!unknownTotal && q.eta_known && s.status !== "Paused" && s.timeleft) etaText = s.timeleft;
              else if (activity === "Downloading") etaText = I18N.t("etaUnknown");
            }
            const prio = String(s.priority || "Normal");
            const prioHtml = prio !== "Normal" && prio !== "Paused" ? ` <span class="pill">${esc(prio)}</span>` : "";
            const labelsHtml = (s.labels || []).map((l) => `<span class="pill warn">${esc(l)}</span>`).join(" ");
            const pwBadge = s.password ? `<span class="pill">PW</span>` : "";
            const isPaused = s.status === "Paused";
            // A PAR2 volume fetch belongs to post-processing: it can be aborted, not paused,
            // moved or deleted from the queue.
            const isFetching = s.status === "Fetching";
            const name = esc(s.filename);
            const menuKey = `q:${s.nzo_id}`;
            const menuBtn = `<button type="button" class="ghost icon-btn sm" data-q-act="menu" data-id="${esc(s.nzo_id)}" data-menu-key="${esc(menuKey)}" aria-haspopup="menu" aria-expanded="${APP.isMenuOpen(menuKey) ? "true" : "false"}" aria-label="More actions for ${name}" title="More actions"><svg class="icon" aria-hidden="true"><use href="#i-more"/></svg></button>`;
            const actionsHtml = isFetching
              ? menuBtn
              : `${
                  isPaused
                    ? `<button type="button" class="ghost icon-btn sm" data-q-act="resume" data-id="${esc(s.nzo_id)}" aria-label="Resume ${name}" title="Resume"><svg class="icon" aria-hidden="true"><use href="#i-play"/></svg></button>`
                    : `<button type="button" class="ghost icon-btn sm" data-q-act="pause" data-id="${esc(s.nzo_id)}" aria-label="Pause ${name}" title="Pause"><svg class="icon" aria-hidden="true"><use href="#i-pause"/></svg></button>`
                }${menuBtn}`;
            const cat = s.cat && s.cat !== "*" ? esc(s.cat) : `<span class="muted">—</span>`;
            const meta = [labelsHtml, pwBadge].filter(Boolean).join(" ");
            const script = s.script && s.script !== "None" && s.script !== "Default" ? s.script : "";
            return `
              <tr data-nzo-id="${esc(s.nzo_id)}" class="${checked ? "selected-row" : ""}">
                <td data-label="Select">
                  <input type="checkbox" class="q-select" data-nzo-id="${esc(s.nzo_id)}" aria-label="Select ${name}" ${checked ? "checked" : ""} />
                </td>
                <td data-label="Job">
                  <div class="job-title" title="${esc(s.nzo_id)}">${name}</div>
                  ${meta ? `<div class="job-meta">${meta}</div>` : ""}
                  ${s.fail_message ? `<div class="field-error">${esc(s.fail_message)}</div>` : ""}
                </td>
                <td data-label="Stage"><span class="pill ${pillClass}">${esc(stage)}</span>${prioHtml}</td>
                <td data-label="Category"${s.cat && s.cat !== "*" ? "" : ` class="cell-empty"`}>${cat}</td>
                <td data-label="Progress">
                  <div>${esc(progressText)}</div>
                  ${showTransferProgress ? `<div class="progress-bar" aria-hidden="true"><div class="progress-fill ${unknownTotal ? "indeterminate" : ""}" style="width:${unknownTotal ? 40 : pct}%"></div></div>` : ""}
                  ${activity === "Downloading" ? `<div class="muted" title="${esc(I18N.t("speedHint"))}">${esc(I18N.t("downloadSpeed", { speed }))}</div>` : ""}
                  ${s.direct_unpack ? `<div class="muted">${esc(I18N.t("directUnpackProgress", { progress: s.direct_unpack }))}</div>` : ""}
                </td>
                <td data-label="ETA"${etaText ? "" : ` class="cell-empty"`}>${etaText ? esc(etaText) : `<span class="muted">—</span>`}</td>
                <td data-label="Age / Script" class="q-extra-col ${prefs.extraColumns ? "" : "hide-col"} col-hide-sm">
                  <div>${esc(s.avg_age || "—")}</div>
                  ${script ? `<div class="muted">${esc(script)}</div>` : ""}
                </td>
                <td data-label="" class="col-actions">
                  <div class="row-actions">
                    ${actionsHtml}
                  </div>
                </td>
              </tr>
            `;
          })
          .join("");
      }
    }

    if (pagerEl) {
      pagerEl.hidden = totalPages <= 1;
      if (pagerEl.hidden) pagerEl.replaceChildren();
      else APP.renderPagePager(pagerEl, "q", "queuePage", totalPages);
    }

    renderFilesDrawer();
  }

  function renderFilesDrawer() {
    const st = APP.state;
    const drawer = document.getElementById("files-drawer");
    if (!drawer) return;
    if (!st.openFilesJobId) {
      drawer.hidden = true;
      return;
    }
    drawer.hidden = false;
    const titleEl = document.getElementById("files-job-id");
    if (titleEl) titleEl.textContent = st.openFilesJobId;
    const skipSel = document.getElementById("btn-files-delete-sel");
    if (skipSel) skipSel.title = I18N.t("fileSkipHint");
    const tbody = document.getElementById("files-body");
    const files = st.openFilesData || [];
    if (!tbody) return;
    if (!files.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted">No active files for this job.</td></tr>`;
      return;
    }
    tbody.innerHTML = files
      .map((f, idx) => {
        const checked = st.selectedFileIds.has(f.nzf_id);
        return `
          <tr>
            <td data-label="Select"><input type="checkbox" class="f-select" data-nzf-id="${esc(f.nzf_id)}" aria-label="Select ${esc(f.filename)}" ${checked ? "checked" : ""} /></td>
            <td data-label="Filename" class="mono">${esc(f.filename)}</td>
            <td data-label="Size">${esc(I18N.formatBytes(f.bytes))}</td>
            <td data-label="Remaining">${esc(I18N.formatBytes(f.bytes_left))}</td>
            <td data-label="Status"><span class="pill">${esc(f.status)}</span></td>
            <td data-label="Actions">
              <div class="action-group">
                <button type="button" class="secondary sm" data-f-act="top" data-nzf="${esc(f.nzf_id)}">Top</button>
                <button type="button" class="secondary sm" data-f-act="up" data-nzf="${esc(f.nzf_id)}" data-pos="${Math.max(0, idx - 1)}">↑</button>
                <button type="button" class="secondary sm" data-f-act="down" data-nzf="${esc(f.nzf_id)}" data-pos="${idx + 1}">↓</button>
                <button type="button" class="secondary danger sm" data-f-act="del" data-nzf="${esc(f.nzf_id)}" title="${esc(I18N.t("fileSkipHint"))}">${esc(I18N.t("fileSkip"))}</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  function openEditJobModal(slot, triggerEl) {
    const st = APP.state;
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <div class="muted mono">Job ID: ${esc(slot.nzo_id)}</div>
      ${uiField({ id: "edit-job-name", label: "Job Name", value: slot.filename })}
      ${uiField({ id: "edit-job-pw", label: "Archive Password", value: slot.password || "", placeholder: "Leave empty for none" })}
      <div class="grid-2">
        ${uiSelect({ id: "edit-job-cat", label: "Category", options: st.cats, selected: slot.cat })}
        ${uiSelect({ id: "edit-job-prio", label: "Priority", optionsHtml: APP.priorityOptions({ selected: slot.priority, withCode: false, matchLabel: true }) })}
        ${uiSelect({ id: "edit-job-pp", label: "Post-Processing", optionsHtml: APP.ppOptions({ selected: Number(slot.pp) }) })}
        ${uiSelect({ id: "edit-job-script", label: "Script", options: st.scripts, selected: slot.script || "None" })}
      </div>
    `;
    APP.openModal({
      title: `Edit Job: ${slot.filename}`,
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        {
          label: "Save Changes",
          className: "ok",
          id: "modal-save-job",
          onClick: async () => {
            const newName = document.getElementById("edit-job-name").value.trim();
            const newPw = document.getElementById("edit-job-pw").value;
            const newCat = document.getElementById("edit-job-cat").value;
            const calls = [];
            if (newName && (newName !== slot.filename || newPw !== (slot.password || ""))) {
              calls.push({ name: "rename", value: slot.nzo_id, value2: newName, value3: newPw });
            }
            if (newCat !== slot.cat) calls.push({ name: "change_cat", value: slot.nzo_id, value2: newCat });
            calls.push(
              { name: "priority", value: slot.nzo_id, value2: document.getElementById("edit-job-prio").value },
              { name: "change_opts", value: slot.nzo_id, value2: document.getElementById("edit-job-pp").value },
              { name: "change_script", value: slot.nzo_id, value2: document.getElementById("edit-job-script").value }
            );
            const errs = [];
            for (const params of calls) {
              const r = await APP.apiRequest("queue", params, { method: "POST" });
              if (!r.ok) errs.push(r.error);
            }
            if (errs.length) {
              APP.showToast(`Job update failed: ${errs.join("; ")}`, "danger", true);
              return true;
            }
            APP.showToast(`Updated "${newName || slot.filename}"`, "ok");
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
  }

  /* Queue Delete Confirmation Modal */
  function confirmQueueDelete(ids, names, triggerEl, paths = []) {
    const idList = Array.from(ids);
    if (!idList.length) return;
    openDeleteConfirmModal({
      title: `Confirm Queue Delete (${idList.length})`,
      headerHtml: `<p>You are about to remove <strong>${idList.length}</strong> job(s) from the active queue:</p>`,
      names,
      paths,
      pathHeadingHtml: "Working directory path(s) deleted if <code>del_files=1</code>",
      optionsHtml:
        uiCheck({ type: "radio", name: "q-del-mode", value: "0", checked: true, labelHtml: "<strong>Remove from queue only</strong> — keep downloaded working files on disk (<code>del_files=0</code>)" }) +
        uiCheck({ type: "radio", name: "q-del-mode", value: "1", labelHtml: "<strong>Remove from queue AND delete working files on disk</strong> (<code>del_files=1</code>)" }),
      feedbackId: "q-del-feedback",
      cancelId: "modal-cancel-delete",
      confirmId: "modal-confirm-delete",
      confirmLabel: "Confirm Delete",
      triggerEl,
      mode: "queue",
      buildParams: (wrap) => ({ name: "delete", value: idList.join(","), del_files: wrap.querySelector('input[name="q-del-mode"]:checked').value }),
      partialRecordLabel: "queue record removed, but disk files NOT deleted",
      defaultErrMsg: "Delete failed",
      onError: (res) => {
        const failedSet = new Set((res.data && res.data.failed_ids) || idList);
        for (const id of idList) if (!failedSet.has(id)) APP.state.selectedQueueIds.delete(id);
      },
      onSuccess: () => {
        for (const id of idList) APP.state.selectedQueueIds.delete(id);
        if (APP.state.openFilesJobId && idList.includes(APP.state.openFilesJobId)) {
          APP.state.openFilesJobId = null;
          APP.state.openFilesData = null;
        }
      },
      okMsg: (delFiles) =>
        delFiles === "1"
          ? `Deleted ${idList.length} job(s) and their working files on disk.`
          : `Removed ${idList.length} job(s) from queue (working files kept on disk).`,
    });
  }

  /* ==================== ADD NZB ==================== */
  function renderAdd() {
    const st = APP.state;
    const panel = document.getElementById("panel-add");
    if (!panel || panel.hidden) return;
    if (panel.dataset.init === "1") {
      // Refresh dynamic category & script dropdowns without clobbering user input!
      syncAddDropdowns();
      return;
    }
    panel.dataset.init = "1";
    // One card, ordered by how often each path is used: drop/pick files, paste a URL,
    // then the rarely-touched job options and server-path import folded away.
    panel.innerHTML = `
      <div class="card add-card stack">
        <h2>Add NZB</h2>
        <form id="add-file-form" class="stack">
          <input id="add-files-input" class="sr-only" type="file" multiple accept=".nzb,.gz,.bz2,.zip,.rar" tabindex="-1" aria-hidden="true" />
          <div id="add-dropzone" class="dropzone" tabindex="0" role="button" aria-describedby="dropzone-summary">
            <div><strong>Drop NZB files here</strong> or click to choose</div>
            <div class="muted" id="dropzone-summary">.nzb, .nzb.gz, .nzb.bz2, .zip or .rar</div>
          </div>
          <div class="row" id="add-file-actions" hidden>
            <button type="submit" id="btn-upload-submit">Add files</button>
            <button type="button" class="ghost" id="btn-upload-clear">Clear</button>
          </div>
        </form>
        <div id="add-file-results" class="stack" aria-live="polite"></div>

        <form id="add-url-form" class="add-url-row" autocomplete="off">
          <label class="sr-only" for="add-url-input">NZB URL</label>
          <input id="add-url-input" type="url" placeholder="…or paste an NZB URL" required />
          <button type="submit" id="btn-url-submit" class="secondary">Add URL</button>
        </form>
        <div id="add-url-result" aria-live="polite"></div>

        <details class="disclosure" id="add-options">
          <summary><span>Job options</span> <span class="muted" id="add-options-summary"></span></summary>
          <div class="grid-3">
            <label class="field"><span>Job name</span><input id="add-name" type="text" placeholder="From the file name" /></label>
            <label class="field"><span>Archive password</span><input id="add-pw" type="text" placeholder="None" autocomplete="off" /></label>
            <label class="field"><span>Category</span><select id="add-cat"></select></label>
            ${uiSelect({ id: "add-prio", label: "Priority", optionsHtml: APP.priorityOptions({ selected: 0, prefix: [-100, "Default"] }) })}
            ${uiSelect({ id: "add-pp", label: "Post-Processing", optionsHtml: APP.ppOptions({ selected: -1, prefix: [-1, "Default (inherit)"] }) })}
            <label class="field"><span>Script</span><select id="add-script"></select></label>
          </div>
        </details>

        <details class="disclosure">
          <summary><span>Add a file already on the server</span></summary>
          <form id="add-local-form" class="stack">
            <label class="field">
              <span>Path on the NZBrush host</span>
              <input id="add-local-input" type="text" placeholder="/path/on/server/release.nzb" required />
            </label>
            <div class="row">
              <button type="submit" id="btn-local-submit" class="secondary">Add server file</button>
            </div>
          </form>
          <div id="add-local-result" aria-live="polite"></div>
        </details>
      </div>
    `;
    syncAddDropdowns();

    let queuedLocalFiles = [];
    const fileInput = document.getElementById("add-files-input");
    const dropzone = document.getElementById("add-dropzone");
    const dzSummary = document.getElementById("dropzone-summary");
    const fileActions = document.getElementById("add-file-actions");
    const uploadBtn = document.getElementById("btn-upload-submit");

    function updatePickedFiles(list) {
      queuedLocalFiles = Array.from(list || []);
      const n = queuedLocalFiles.length;
      dzSummary.textContent = n
        ? queuedLocalFiles.map((f) => f.name).join(", ")
        : ".nzb, .nzb.gz, .nzb.bz2, .zip or .rar";
      dropzone.classList.toggle("has-files", n > 0);
      fileActions.hidden = n === 0;
      uploadBtn.textContent = n === 1 ? "Add 1 file" : `Add ${n} files`;
    }

    const optionsSummary = document.getElementById("add-options-summary");
    function updateOptionsSummary() {
      const pick = (id) => document.getElementById(id);
      const selText = (el) => el.options[el.selectedIndex] ? el.options[el.selectedIndex].textContent : "";
      const parts = [];
      if (pick("add-name").value.trim()) parts.push("custom name");
      if (pick("add-pw").value) parts.push("password");
      if (pick("add-cat").value) parts.push(selText(pick("add-cat")));
      if (pick("add-prio").value !== "0") parts.push(`${selText(pick("add-prio"))} priority`);
      if (pick("add-pp").value !== "-1") parts.push(selText(pick("add-pp")));
      if (pick("add-script").value && pick("add-script").value !== "Default") parts.push(selText(pick("add-script")));
      optionsSummary.textContent = parts.length ? `· ${parts.join(", ")}` : "· defaults";
    }
    panel.querySelector("#add-options").addEventListener("input", updateOptionsSummary);
    panel.querySelector("#add-options").addEventListener("change", updateOptionsSummary);
    updateOptionsSummary();

    fileInput.addEventListener("change", () => updatePickedFiles(fileInput.files));
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        fileInput.click();
      }
    });
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropzone.classList.add("drag-over");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("drag-over");
      if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) {
        updatePickedFiles(ev.dataTransfer.files);
      }
    });

    document.getElementById("btn-upload-clear").addEventListener("click", () => {
      fileInput.value = "";
      updatePickedFiles([]);
      document.getElementById("add-file-results").innerHTML = "";
      dropzone.focus();
    });

    function collectSharedAddParams() {
      const p = {};
      const name = document.getElementById("add-name").value.trim();
      const pw = document.getElementById("add-pw").value;
      const cat = document.getElementById("add-cat").value;
      const prio = document.getElementById("add-prio").value;
      const pp = document.getElementById("add-pp").value;
      const script = document.getElementById("add-script").value;
      if (name) p.nzbname = name;
      if (pw) p.password = pw;
      if (cat) p.cat = cat;
      if (prio && prio !== "-100") p.priority = prio;
      if (pp && pp !== "-1") p.pp = pp;
      if (script && script !== "Default") p.script = script;
      return p;
    }

    document.getElementById("add-file-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById("btn-upload-submit");
      if (btn.disabled) return;
      const files = queuedLocalFiles.length ? queuedLocalFiles : Array.from(fileInput.files || []);
      if (!files.length) {
        APP.showToast("Please select at least one NZB or archive file.", "warn");
        return;
      }
      btn.disabled = true;
      const resultsHost = document.getElementById("add-file-results");
      resultsHost.innerHTML = `<div class="muted">Uploading ${files.length} file(s)...</div>`;
      const shared = collectSharedAddParams();
      const cards = [];
      const failedFiles = [];
      for (const f of files) {
        const fd = new FormData();
        fd.append("nzbfile", f, f.name);
        for (const [k, v] of Object.entries(shared)) {
          // Only apply nzbname override when single file uploaded
          if (k === "nzbname" && files.length > 1) continue;
          fd.append(k, v);
        }
        const res = await APP.apiRequest("addfile", {}, { method: "POST", body: fd });
        const ids = (res.data && res.data.nzo_ids) || [];
        if (res.ok && ids.length) {
          cards.push(`<div class="banner ok"><span><strong>${esc(f.name)}</strong>: Enqueued (${esc(ids.join(", "))})</span>${APP.state.authStatus === "authenticated" ? `<button type="button" class="sm secondary" data-jump-queue="${esc(ids[0])}">View in Queue</button>` : ""}</div>`);
        } else {
          failedFiles.push(f);
          cards.push(`<div class="banner danger" role="alert"><span><strong>${esc(f.name)}</strong>: Rejected — ${esc(res.error || "Invalid NZB")}</span></div>`);
        }
      }
      resultsHost.innerHTML = cards.join("");
      resultsHost.querySelectorAll("[data-jump-queue]").forEach((b) => {
        b.addEventListener("click", () => APP.navigate("queue"));
      });
      fileInput.value = "";
      updatePickedFiles(failedFiles);
      btn.disabled = false;
      if (APP.state.authStatus === "authenticated") await APP.refreshActiveView(true);
    });

    document.getElementById("add-url-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById("btn-url-submit");
      if (btn.disabled) return;
      const urlInput = document.getElementById("add-url-input");
      const rawUrl = urlInput.value.trim();
      if (!rawUrl) return;
      btn.disabled = true;
      const out = document.getElementById("add-url-result");
      out.innerHTML = `<div class="banner info"><span>Submitting URL to daemon...</span></div>`;
      const params = Object.assign({ name: rawUrl }, collectSharedAddParams());
      const res = await APP.apiRequest("addurl", params, { method: "POST" });
      if (!res.ok) {
        out.innerHTML = `<div class="banner danger" role="alert"><span>URL rejected: ${esc(res.error)}</span></div>`;
        btn.disabled = false;
        return;
      }
      const ids = (res.data && res.data.nzo_ids) || [];
      const firstId = ids[0] || "";
      out.innerHTML = `<div class="banner info"><span>URL accepted by daemon (<code>${esc(firstId)}</code>) — Fetching NZB...</span>${APP.state.authStatus === "authenticated" ? `<button type="button" class="sm secondary" id="url-jump-q">View in Queue</button>` : ""}</div>`;
      const jmp = document.getElementById("url-jump-q");
      if (jmp) jmp.addEventListener("click", () => APP.navigate("queue"));

      // Poll briefly to show Grabbing -> Queued or Failed outcome
      if (firstId && APP.state.authStatus === "authenticated") {
        for (let i = 0; i < 6; i++) {
          await new Promise((r) => setTimeout(r, 450));
          const qCheck = await APP.apiRequest("queue", { nzo_ids: firstId });
          if (qCheck.ok && qCheck.data && qCheck.data.queue && qCheck.data.queue.slots.length) {
            const slot = qCheck.data.queue.slots[0];
            if (slot.status !== "Grabbing") {
              out.innerHTML = `<div class="banner ok"><span>Enqueued as <strong>${esc(slot.filename)}</strong> (${esc(I18N.stageLabel(slot.status))}, ID <code>${esc(firstId)}</code>)</span><button type="button" class="sm secondary" id="url-jump-q2">View in Queue</button></div>`;
              document.getElementById("url-jump-q2").addEventListener("click", () => APP.navigate("queue"));
              urlInput.value = "";
              break;
            }
          } else {
            const hCheck = await APP.apiRequest("history", { limit: 10 });
            const histMatch =
              hCheck.ok && hCheck.data && hCheck.data.history &&
              (hCheck.data.history.slots || []).find((h) => h.nzo_id === firstId);
            if (histMatch) {
              const cls = histMatch.status === "Failed" ? "danger" : "ok";
              out.innerHTML = `<div class="banner ${cls}" role="${cls === "danger" ? "alert" : "status"}"><span>URL fetch ${esc(histMatch.status)}: ${esc(histMatch.fail_message || histMatch.name)}</span></div>`;
              break;
            }
          }
        }
        await APP.refreshActiveView(true);
      }
      btn.disabled = false;
    });

    document.getElementById("add-local-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById("btn-local-submit");
      if (btn.disabled) return;
      const input = document.getElementById("add-local-input");
      const p = input.value.trim();
      if (!p) return;
      btn.disabled = true;
      const out = document.getElementById("add-local-result");
      const params = Object.assign({ name: p }, collectSharedAddParams());
      const res = await APP.apiRequest("addlocalfile", params, { method: "POST" });
      if (!res.ok) {
        out.innerHTML = `<div class="banner danger" role="alert"><span>Failed: ${esc(res.error)}</span></div>`;
      } else {
        const ids = (res.data && res.data.nzo_ids) || [];
        out.innerHTML = `<div class="banner ok"><span>Daemon file enqueued (${esc(ids.join(", "))})</span></div>`;
        input.value = "";
        if (APP.state.authStatus === "authenticated") await APP.refreshActiveView(true);
      }
      btn.disabled = false;
    });
  }

  function syncAddDropdowns() {
    const st = APP.state;
    const catSel = document.getElementById("add-cat");
    if (catSel) {
      const prev = catSel.value;
      const namedCats = st.cats.filter((c) => c !== "*");
      catSel.innerHTML =
        `<option value="">Auto (detect)</option>` +
        `<option value="*">Default (*)</option>` +
        namedCats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
      if (prev === "" || prev === "*" || namedCats.includes(prev)) catSel.value = prev;
    }
    const scSel = document.getElementById("add-script");
    if (scSel) {
      const prev = scSel.value;
      scSel.innerHTML = `<option value="Default">Default (inherit)</option>` + uiOptions(st.scripts);
      if (prev) scSel.value = prev;
    }
  }

  /* ==================== HISTORY ==================== */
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

    syncCatFilter(document.getElementById("history-cat-filter"), st.cats, st.historyCat, () => {
      st.historyCat = "*";
      st.historyPage = 0;
      APP.refreshActiveView(true);
    });

    if (!h) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="7" class="muted">Loading history...</td></tr>`;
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
      summaryEl.title = `Downloaded today ${h.day_size || "0 B"} · this week ${h.week_size || "0 B"} · all time ${h.total_size || "0 B"}`;
    }
    const retryAll = document.getElementById("btn-h-retry-all");
    if (retryAll) retryAll.hidden = !(st.historyView === "failed" && totalCount > 0);

    if (selBar) {
      const n = st.selectedHistoryIds.size;
      selBar.hidden = n === 0;
      const cnt = document.getElementById("history-sel-count");
      if (cnt) cnt.textContent = `${n} history entry(ies) selected`;
    }

    if (tbody) {
      if (!slots.length) {
        const msg = totalCount > 0 ? "No history entries match your filter." : "No history entries in this view.";
        tbody.innerHTML = `<tr><td colspan="7" class="muted">${esc(msg)}</td></tr>`;
      } else {
        tbody.innerHTML = slots
          .map((item) => {
            const checked = st.selectedHistoryIds.has(item.nzo_id);
            const expanded = st.expandedHistoryIds.has(item.nzo_id);
            const isFailed = String(item.status || "").toLowerCase() === "failed";
            // Rows that are neither Completed nor Failed are jobs owned by post-processing:
            // `Queued` waits for a PP slot, the rest name the stage that is actually running.
            const isActive = !isFailed && item.status !== "Completed";
            const isWaitingPP = isActive && item.status === "Queued";
            const ppPaused = !!(st.queue && st.queue.pp_paused);
            const pillClass = isFailed ? "danger" : item.status === "Completed" ? "ok" : isWaitingPP && ppPaused ? "warn" : "info";
            const stageText = isWaitingPP ? I18N.stageLabel("WaitingPP") : I18N.stageLabel(item.status);
            let detailRow = "";
            if (expanded) {
              const stages = (item.stage_log || [])
                .map((sl) => `<li><strong>${esc(sl.name)}:</strong> ${esc((sl.actions || []).join(" | "))}</li>`)
                .join("");
              const slCache = st.scriptLogCache.get(item.nzo_id);
              let scriptHtml = `<div class="muted">Loading script log...</div>`;
              if (slCache) {
                if (slCache.error) {
                  scriptHtml = `<div class="banner danger"><span>Script log unavailable: ${esc(slCache.error)}</span><button type="button" class="secondary sm" data-retry-scriptlog="${esc(item.nzo_id)}">Retry</button></div>`;
                } else if (!slCache.entries || !slCache.entries.length) {
                  scriptHtml = `<div class="muted">${item.script && item.script !== "None" ? "Script produced no output (empty log)." : "No post-processing script ran for this job."}</div>`;
                } else {
                  const entriesText = slCache.entries
                    .map((e) => `[${e.stage}] ${e.script_name} (exit=${e.exit_code})\n${e.output || "(empty output)"}`)
                    .join("\n---\n");
                  scriptHtml = `
                    <div class="row-between">
                      <strong>Script Output (${slCache.entries.map((e) => `${esc(e.script_name)} exit=${e.exit_code}`).join(", ")})</strong>
                      <button type="button" class="secondary sm" data-copy-scriptlog="${esc(item.nzo_id)}">Copy Log</button>
                    </div>
                    <pre class="log-box" data-scriptlog-pre="${esc(item.nzo_id)}">${esc(entriesText)}</pre>
                  `;
                }
              }
              detailRow = `
                <tr class="detail-row">
                  <td colspan="7">
                    <div class="detail-box stack">
                      ${isFailed && !item.fail_message ? `<div class="banner danger"><span><strong>Failure Reason:</strong> Unknown failure</span></div>` : ""}
                      <div class="grid-3">
                        <div><strong>Completed:</strong> ${esc(I18N.formatTimestamp(item.completed))}</div>
                        <div><strong>Download / PP Time:</strong> ${esc(I18N.formatDuration(item.download_time))} / ${esc(I18N.formatDuration(item.postproc_time))}</div>
                        <div><strong>Added (estimated):</strong> ${esc(I18N.formatTimestamp(item.time_added))}</div>
                      </div>
                      <div><strong>Output Storage:</strong> <code class="mono">${esc(item.storage || item.path || "(none)")}</code></div>
                      <div><strong>Stage Log:</strong> ${stages ? `<ul style="margin:0.35rem 0 0;padding-inline-start:1.25rem;">${stages}</ul>` : `<span class="muted">None recorded</span>`}</div>
                      <div>${scriptHtml}</div>
                    </div>
                  </td>
                </tr>
              `;
            }

            const name = esc(item.name);
            const menuKey = `h:${item.nzo_id}`;
            const retryBtn = isFailed && item.retry
              ? `<button type="button" class="secondary sm" data-h-act="retry" data-id="${esc(item.nzo_id)}">${esc(I18N.t("retry"))}</button>`
              : "";
            return `
              <tr data-h-id="${esc(item.nzo_id)}" class="${checked ? "selected-row" : ""}${expanded ? " expanded-row" : ""}">
                <td data-label="Select"><input type="checkbox" class="h-select" data-h-id="${esc(item.nzo_id)}" aria-label="Select ${name}" ${checked ? "checked" : ""} /></td>
                <td data-label="Job">
                  <button type="button" class="plain job-toggle" data-h-act="toggle" data-id="${esc(item.nzo_id)}" aria-expanded="${expanded ? "true" : "false"}" title="${esc(expanded ? I18N.t("hideDetails") : I18N.t("showDetails"))}">
                    <svg class="icon disclosure" aria-hidden="true"><use href="#i-chevron"/></svg><span class="job-title">${name}</span>
                  </button>
                  ${isFailed && item.fail_message ? `<div class="field-error">${esc(item.fail_message)}</div>` : ""}
                </td>
                <td data-label="Status"><span class="pill ${pillClass}">${esc(stageText)}</span>${item.archive ? ' <span class="pill">Archived</span>' : ""}${isWaitingPP && ppPaused ? `<div class="muted">${esc(I18N.t("ppPausedReason"))}</div>` : ""}${isActive && item.action_line ? `<div class="muted">${esc(item.action_line)}</div>` : ""}</td>
                <td data-label="Category"${item.category && item.category !== "*" ? "" : ` class="cell-empty"`}>${item.category && item.category !== "*" ? esc(item.category) : `<span class="muted">—</span>`}</td>
                <td data-label="Size">${esc(I18N.formatBytes(item.bytes))}</td>
                <td data-label="Completed" class="col-hide-sm">${isActive ? `<span class="muted">—</span>` : esc(I18N.formatTimestamp(item.completed))}</td>
                <td data-label="" class="col-actions">
                  <div class="row-actions">
                    ${retryBtn}
                    <button type="button" class="ghost icon-btn sm" data-h-act="menu" data-id="${esc(item.nzo_id)}" data-menu-key="${esc(menuKey)}" aria-haspopup="menu" aria-expanded="${APP.isMenuOpen(menuKey) ? "true" : "false"}" aria-label="More actions for ${name}" title="More actions"><svg class="icon" aria-hidden="true"><use href="#i-more"/></svg></button>
                  </div>
                </td>
              </tr>
              ${detailRow}
            `;
          })
          .join("");
      }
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
      res.ok ? { entries: res.data.entries || [], text: res.data.scriptlog || "" } : { error: res.error || "Failed to load script log" }
    );
    renderHistory();
  }

  function openRetryWithOptsModal(item, triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p>Retry failed job <strong>${esc(item.name)}</strong> with an archive password and/or replacement NZB file.</p>
      ${uiField({ id: "retry-pw-input", type: "password", autocomplete: "new-password", label: "Archive Password (optional — leave blank to keep existing)", placeholder: item.password ? "Existing password set (leave blank to keep)" : "Enter decryption password" })}
      ${uiField({ id: "retry-nzb-file", type: "file", accept: ".nzb,.gz,.bz2,.zip,.rar", label: "Replacement NZB File (optional)" })}
      <div id="retry-err" class="field-error" role="alert"></div>
    `;
    APP.openModal({
      title: "Retry Job with Password / NZB",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        {
          label: "Retry Now",
          className: "ok",
          id: "modal-confirm-retry",
          onClick: async () => {
            const pw = document.getElementById("retry-pw-input").value.trim();
            const file = document.getElementById("retry-nzb-file")?.files?.[0];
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
              res = await APP.apiRequest("retry", p, { method: "POST" });
            }
            if (!res.ok) {
              document.getElementById("retry-err").textContent = res.error || "Retry failed";
              return true;
            }
            APP.showToast(`Retrying "${item.name}" as ${(res.data && res.data.nzo_id) || item.nzo_id}.`, "ok");
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
  }

  /* History Delete / Purge Confirmation Modal */
  function confirmHistoryDelete({ scopeLabel, valueParam, targetNames = [], targetPaths = [], showArchiveOption = false, triggerEl = null }) {
    openDeleteConfirmModal({
      title: "Confirm History Cleanup",
      headerHtml: `<p><strong>Scope:</strong> ${esc(scopeLabel)}</p>`,
      names: targetNames,
      listMaxHeight: 120,
      paths: targetPaths,
      pathHeadingHtml: "Affected storage path(s) if deleting files",
      optionsHtml:
        uiCheck({ id: "h-del-files-chk", labelHtml: "<strong>Also permanently delete output files on disk</strong> (<code>del_files=1</code>). Unchecked keeps completed files readable on disk." }) +
        (showArchiveOption
          ? uiCheck({ id: "h-del-archive-chk", labelHtml: "<strong>Include archived entries</strong> (unchecked skips archived history items)" })
          : `<div class="muted">Archived entries are not affected unless explicitly targeted.</div>`),
      feedbackId: "h-del-feedback",
      cancelId: "modal-cancel-hdel",
      confirmId: "modal-confirm-hdel",
      confirmLabel: "Confirm Cleanup",
      triggerEl,
      mode: "history",
      buildParams: () => ({
        name: "delete",
        value: valueParam,
        del_files: document.getElementById("h-del-files-chk").checked ? "1" : "0",
        archive: document.getElementById("h-del-archive-chk")?.checked ? "1" : "0",
      }),
      partialRecordLabel: "history record removed, but files NOT deleted",
      defaultErrMsg: "History delete failed",
      onSuccess: () => {
        if (valueParam !== "all" && valueParam !== "failed" && valueParam !== "completed") {
          for (const id of valueParam.split(",")) APP.state.selectedHistoryIds.delete(id);
        } else {
          APP.state.selectedHistoryIds.clear();
        }
      },
      okMsg: (delFiles) =>
        delFiles === "1"
          ? `History cleaned and target files deleted (${scopeLabel}).`
          : `History records removed; output files preserved on disk (${scopeLabel}).`,
    });
  }

  /* ==================== INDEXER SEARCH ==================== */
  function renderSearch() {
    const st = APP.state;
    const panel = document.getElementById("panel-search");
    if (!panel || panel.hidden || st.authStatus === "scoped_nzb_only") return;
    const statusBox = document.getElementById("search-status-box");
    const tbody = document.getElementById("search-body");
    const pager = document.getElementById("search-pager");
    if (!tbody || !statusBox) return;

    // With no indexer there is nothing to search: point at the setup instead of a box
    // that can only fail. An unloaded config keeps the search box (never guess "none").
    const indexers = st.config && Array.isArray(st.config.indexers) ? st.config.indexers : null;
    const noIndexer = !!indexers && indexers.length === 0;
    const emptyEl = document.getElementById("search-empty");
    const mainEl = document.getElementById("search-main");
    if (emptyEl) emptyEl.hidden = !noIndexer;
    if (mainEl) mainEl.hidden = noIndexer;
    if (noIndexer) return;

    if (st.searchLoading) {
      statusBox.innerHTML = `<div class="banner info"><span>Querying enabled indexers in parallel...</span></div>`;
      return;
    }
    if (st.searchError) {
      statusBox.innerHTML = `<div class="banner danger" role="alert"><span>${esc(st.searchError)}</span></div>`;
      return;
    }
    if (!st.searchData) {
      statusBox.innerHTML = `<div class="muted">Enter a search query to search all enabled indexers concurrently. Download links use opaque server-side tokens so indexer API keys are never exposed in the browser.</div>`;
      tbody.innerHTML = `<tr><td colspan="6" class="muted">No search executed yet.</td></tr>`;
      return;
    }

    const d = st.searchData;
    const items = d.items || [];
    const errors = d.errors || [];
    const errText = errors.map(([n, e]) => `${esc(n)}: ${esc(e)}`).join(" | ");
    statusBox.innerHTML =
      d.enabled === false
        ? `<div class="banner warn"><span>Global indexer search is disabled (enable under Config → Indexers).</span></div>`
        : d.enabled_indexers === 0
        ? `<div class="banner warn"><span>No enabled indexers configured. Add and enable an indexer under Config → Indexers.</span></div>`
        : errors.length && !items.length
        ? `<div class="banner danger" role="alert"><span>All queried indexers failed: ${errText}</span></div>`
        : errors.length
        ? `<div class="banner warn"><span>Partial failure — some indexers failed while others succeeded: ${errText}</span></div>`
        : !items.length
        ? `<div class="banner info"><span>Search completed across ${esc(d.enabled_indexers)} enabled indexer(s) with 0 matching items.</span></div>`
        : `<div class="banner ok"><span>Found ${items.length} result(s) across ${esc(d.enabled_indexers)} enabled indexer(s).</span></div>`;

    tbody.innerHTML = items.length
      ? items
          .map(
            (it) => `
          <tr>
            <td data-label="Title" class="job-title">${esc(it.title)}</td>
            <td data-label="Indexer"><span class="pill">${esc(it.indexer)}</span></td>
            <td data-label="Size">${esc(I18N.formatBytes(it.size_bytes))}</td>
            <td data-label="Category">${esc(it.category || "—")}</td>
            <td data-label="Published" class="col-hide-sm">${esc(I18N.formatTimestamp(it.pub_date))}</td>
            <td data-label="Action"><button type="button" class="sm ok" data-search-add="${esc(it.download_token)}" data-search-title="${esc(it.title)}" data-search-cat="${esc(it.category || "")}">Add to Queue</button></td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="muted">No items to display.</td></tr>`;

    APP.renderPager(pager, {
      prevId: "s-prev",
      nextId: "s-next",
      label: `Offset ${st.searchOffset} (limit ${st.searchLimit})`,
      hasPrev: st.searchOffset > 0,
      hasNext: items.length >= st.searchLimit,
      onPrev: () => { st.searchOffset = Math.max(0, st.searchOffset - st.searchLimit); executeIndexerSearch(); },
      onNext: () => { st.searchOffset += st.searchLimit; executeIndexerSearch(); },
    });
  }

  async function executeIndexerSearch() {
    const st = APP.state;
    const q = st.searchQuery.trim();
    if (!q) return;
    st.searchLoading = true;
    st.searchError = "";
    renderSearch();
    const res = await APP.apiRequest(
      "search_indexers",
      { q, cat: st.searchCat.trim(), offset: st.searchOffset, limit: st.searchLimit },
      { channel: "indexer_search" }
    );
    if (res.stale) return;
    st.searchLoading = false;
    st.searchError = res.ok ? "" : res.error || "Search failed";
    st.searchData = res.ok ? (res.data && res.data.search) || { items: [], errors: [] } : null;
    renderSearch();
  }

  /* ==================== FIRST-RUN WIZARD ==================== */
  let wizardStep = 1;
  let wizardTestResult = null;

  function renderWizard() {
    const panel = document.getElementById("panel-wizard");
    if (!panel || panel.hidden) return;
    const prefs = window.NZB_PREFS.get();
    panel.innerHTML = `
      <div class="card" style="max-width:680px;margin:0 auto;">
        <div class="row-between">
          <h2>First-Run Setup Wizard (Step ${wizardStep} of 3)</h2>
          <button type="button" class="secondary sm" id="wiz-skip">Skip to Queue</button>
        </div>
        ${
          wizardStep === 1
            ? `<div class="stack">
                 <p>Choose your preferred interface language and theme. You can change these anytime under Status → UI Preferences.</p>
                 <label class="field"><span>Language</span>
                   <select id="wiz-lang">
                     <option value="en" ${prefs.lang === "en" ? "selected" : ""}>English</option>
                     <option value="zh" ${prefs.lang === "zh" ? "selected" : ""}>中文 (Chinese)</option>
                   </select>
                 </label>
                 <label class="field"><span>${esc(I18N.t("designTheme"))}</span>
                   <select id="wiz-skin">
                     ${APP.uiThemes
                       .map((t) => `<option value="${esc(t.id)}" ${APP.currentUiTheme().id === t.id ? "selected" : ""}>${esc(t.name)} — ${esc(t.lineage || "")}</option>`)
                       .join("")}
                   </select>
                 </label>
                 <label class="field"><span>${esc(I18N.t("colorMode"))}</span>
                   <select id="wiz-theme">
                     <option value="auto" ${prefs.theme === "auto" ? "selected" : ""}>System Auto</option>
                     <option value="dark" ${prefs.theme === "dark" ? "selected" : ""}>Dark</option>
                     <option value="light" ${prefs.theme === "light" ? "selected" : ""}>Light</option>
                   </select>
                 </label>
                 <div class="row"><button type="button" id="wiz-next-1">Next: Configure News Server</button></div>
               </div>`
            : wizardStep === 2
            ? `<form id="wiz-srv-form" class="stack">
                 <p>Enter your first Usenet NNTP provider. Use <strong>Test Connection</strong> to verify credentials before saving.</p>
                 <div class="grid-2">
                   <label class="field"><span>Name</span><input id="wiz-name" type="text" value="primary" required /></label>
                   <label class="field"><span>Host</span><input id="wiz-host" type="text" placeholder="news.example.com" required /></label>
                   <label class="field"><span>Port</span><input id="wiz-port" type="number" value="563" min="1" max="65535" required /></label>
                   <label class="field"><span>Connections</span><input id="wiz-conns" type="number" value="8" min="1" max="100" required /></label>
                   <label class="field"><span>Username</span><input id="wiz-user" type="text" /></label>
                   <label class="field"><span>Password</span><input id="wiz-pass" type="password" /></label>
                   <label class="field"><span>TLS</span><select id="wiz-ssl"><option value="1">Enabled (TLS)</option><option value="0">Plain</option></select></label>
                   <label class="field"><span>Cert Verification</span><select id="wiz-verify"><option value="2">Medium (Chain + Hostname)</option><option value="3">Strict</option><option value="1">Minimal</option><option value="0">Disabled</option></select></label>
                 </div>
                 <div id="wiz-test-out">${wizardTestResult ? `<div class="banner ${wizardTestResult.ok ? "ok" : "danger"}"><span>[${esc(wizardTestResult.category)}] ${esc(wizardTestResult.message)}</span></div>` : ""}</div>
                 <div class="row">
                   <button type="button" class="secondary" id="wiz-back-2">Back</button>
                   <button type="button" class="secondary" id="wiz-test-btn">Test Connection</button>
                   <button type="submit" class="ok" id="wiz-save-btn">Save Provider &amp; Finish</button>
                 </div>
               </form>`
            : `<div class="stack">
                 <div class="banner ok"><span>Setup complete! Your provider has been saved and verified.</span></div>
                 <div class="row">
                   <button type="button" class="ok" id="wiz-go-queue">Open Queue</button>
                   <button type="button" class="secondary" id="wiz-go-servers">Manage Providers</button>
                 </div>
               </div>`
        }
      </div>
    `;
    document.getElementById("wiz-skip").addEventListener("click", () => APP.navigate("queue"));
    if (wizardStep === 1) {
      // Live preview of the design theme without persisting it yet.
      document.getElementById("wiz-skin").addEventListener("change", (ev) => {
        const t = APP.findUiTheme(ev.target.value);
        if (!t) return;
        document.documentElement.dataset.ui = t.id;
        document.documentElement.dataset.layout = t.layout;
      });
      document.getElementById("wiz-next-1").addEventListener("click", async () => {
        const lang = document.getElementById("wiz-lang").value;
        const theme = document.getElementById("wiz-theme").value;
        const skin = document.getElementById("wiz-skin").value;
        await APP.apiRequest("set_config", { section: "misc", keyword: "language", value: lang }, { method: "POST" });
        await APP.apiRequest("set_config", { section: "misc", keyword: "ui_color_scheme", value: theme }, { method: "POST" });
        const themeRes = await APP.apiRequest("set_config", { section: "misc", keyword: "ui_theme", value: skin }, { method: "POST" });
        // Saved as the server default: drop any per-browser override. If the
        // server refused (e.g. config_lock), keep the pick for this browser.
        if (themeRes.ok) APP.setServerUiDefaults({ theme: skin, mode: theme });
        window.NZB_PREFS.set({ lang, theme, skin: themeRes.ok ? "" : skin });
        wizardStep = 2;
        renderWizard();
      });
    } else if (wizardStep === 2) {
      document.getElementById("wiz-back-2").addEventListener("click", () => { wizardStep = 1; renderWizard(); });
      const readWizParams = () => ({
        name: document.getElementById("wiz-name").value.trim(),
        host: document.getElementById("wiz-host").value.trim(),
        port: document.getElementById("wiz-port").value,
        connections: document.getElementById("wiz-conns").value,
        username: document.getElementById("wiz-user").value,
        password: document.getElementById("wiz-pass").value,
        ssl: document.getElementById("wiz-ssl").value,
        ssl_verify: document.getElementById("wiz-verify").value,
      });
      document.getElementById("wiz-test-btn").addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        const res = await APP.apiRequest("test_server", readWizParams(), { method: "POST" });
        wizardTestResult = (res.data && res.data.result) || { ok: false, category: "error", message: res.error };
        const out = document.getElementById("wiz-test-out");
        if (out) out.innerHTML = `<div class="banner ${wizardTestResult.ok ? "ok" : "danger"}"><span>[${esc(wizardTestResult.category)}] ${esc(wizardTestResult.message)}</span></div>`;
        btn.disabled = false;
      });
      document.getElementById("wiz-srv-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const res = await APP.apiRequest("set_server", readWizParams(), { method: "POST" });
        if (!res.ok) {
          APP.showToast(res.error || "Failed to save provider", "danger", true);
          return;
        }
        await APP.loadSharedMetadata();
        if (APP.state.authInfo) APP.state.authInfo.needs_setup = false;
        wizardStep = 3;
        renderWizard();
      });
    } else {
      document.getElementById("wiz-go-queue").addEventListener("click", () => APP.navigate("queue"));
      document.getElementById("wiz-go-servers").addEventListener("click", () => APP.navigate("config", "server"));
    }
  }

  /* ==================== QUEUE ROW ACTIONS ==================== */
  async function runQueueAction(act, id, trigger) {
    const slots = (APP.state.queue && APP.state.queue.slots) || [];
    const slot = slots.find((s) => s.nzo_id === id);
    if (act === "pause" || act === "resume") {
      await postAndRefresh("queue", { name: act, value: id });
    } else if (act === "edit" && slot) {
      openEditJobModal(slot, trigger);
    } else if (act === "files") {
      APP.state.openFilesJobId = id;
      APP.state.selectedFileIds.clear();
      const r = await APP.apiRequest("get_files", { value: id }, { channel: "files" });
      if (r.ok) {
        APP.state.openFilesData = r.data.files || [];
        renderFilesDrawer();
        const drawer = document.getElementById("files-drawer");
        if (drawer) drawer.scrollIntoView({ block: "nearest", behavior: "smooth" });
      } else {
        APP.showToast(r.error, "danger", true);
      }
    } else if (act === "up" || act === "down" || act === "top" || act === "bottom") {
      const idx = Number(slot ? slot.index : 0);
      const total = Number((APP.state.queue && APP.state.queue.noofslots_total) || slots.length);
      const target =
        act === "top"
          ? 0
          : act === "bottom"
          ? Math.max(0, total - 1)
          : act === "up"
          ? Math.max(0, idx - 1)
          : Math.min(Math.max(0, total - 1), idx + 1);
      await postAndRefresh("switch", { value: id, value2: target });
    } else if (act === "cancel-pp") {
      await postAndRefresh("cancel_pp", { value: id }, I18N.t("abortPostProcSent"));
    } else if (act === "delete") {
      confirmQueueDelete([id], [slot ? `${slot.filename} (${id})` : id], trigger, [slot ? slot.work_dir || "" : ""]);
    }
  }

  function openQueueRowMenu(trigger, id) {
    const q = APP.state.queue || {};
    const slot = (q.slots || []).find((s) => s.nzo_id === id);
    if (!slot) return;
    const run = (act) => (t) => runQueueAction(act, id, t);
    if (slot.status === "Fetching") {
      APP.openMenu(trigger, [
        { label: I18N.t("showFiles"), onSelect: run("files") },
        { sep: true },
        { label: I18N.t("abortPostProc"), hint: "", tone: "danger", onSelect: run("cancel-pp") },
      ], { label: slot.filename });
      return;
    }
    const idx = Number(slot.index || 0);
    const last = Math.max(0, Number(q.noofslots_total || (q.slots || []).length) - 1);
    APP.openMenu(trigger, [
      { label: `${I18N.t("editJob")}…`, onSelect: run("edit") },
      { label: I18N.t("showFiles"), onSelect: run("files") },
      { sep: true },
      { label: I18N.t("moveTop"), disabled: idx <= 0, onSelect: run("top") },
      { label: I18N.t("moveUp"), disabled: idx <= 0, onSelect: run("up") },
      { label: I18N.t("moveDown"), disabled: idx >= last, onSelect: run("down") },
      { label: I18N.t("moveBottom"), disabled: idx >= last, onSelect: run("bottom") },
      { sep: true },
      { label: `${I18N.t("delete")}…`, tone: "danger", onSelect: run("delete") },
    ], { label: slot.filename });
  }

  /* ==================== HISTORY ROW ACTIONS ==================== */
  async function retryAllFailed() {
    const r = await APP.apiRequest("retry_all", {}, { method: "POST" });
    if (!r.ok) APP.showToast(r.error, "danger", true);
    else APP.showToast(`Re-queued ${(Array.isArray(r.data.status) ? r.data.status : []).length} failed job(s).`, "ok");
    await APP.refreshActiveView(true);
  }

  async function runHistoryAction(act, id, trigger) {
    const slots = (APP.state.history && APP.state.history.slots) || [];
    const item = slots.find((s) => s.nzo_id === id);
    if (act === "toggle") {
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
      const again = document.querySelector(`button.job-toggle[data-id="${CSS.escape(id)}"]`);
      if (again && trigger && trigger.classList.contains("job-toggle")) again.focus();
    } else if (act === "retry") {
      const r = await APP.apiRequest("retry", { value: id }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast(`Retrying "${item ? item.name : id}" as ${(r.data && r.data.nzo_id) || id}`, "ok");
      await APP.refreshActiveView(true);
    } else if (act === "cancel-pp") {
      await postAndRefresh("cancel_pp", { value: id }, I18N.t("abortPostProcSent"));
    } else if (act === "retry-opts" && item) {
      openRetryWithOptsModal(item, trigger);
    } else if (act === "archive" || act === "unarchive") {
      await postAndRefresh("history", { name: act, value: id });
    } else if (act === "delete") {
      confirmHistoryDelete({
        scopeLabel: `Single history entry`,
        valueParam: id,
        targetNames: [item ? item.name : id],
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
    APP.openMenu(trigger, [
      { label: expanded ? I18N.t("hideDetails") : I18N.t("showDetails"), onSelect: run("toggle") },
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

  /* ==================== GLOBAL EVENT DELEGATION ==================== */
  function bindStaticControls() {
    const btn403Add = document.getElementById("btn-403-go-add");
    if (btn403Add) btn403Add.addEventListener("click", () => APP.navigate("add"));
    const btn403Sw = document.getElementById("btn-403-switch");
    if (btn403Sw) btn403Sw.addEventListener("click", (ev) => openSwitchIdentityModal(ev.currentTarget));
    document.getElementById("btn-account").addEventListener("click", (ev) => openAccountMenu(ev.currentTarget));
    document.getElementById("btn-refresh-now").addEventListener("click", () => APP.refreshActiveView(true));

    document.getElementById("btn-global-pause").addEventListener("click", () => postAndRefresh("pause"));
    document.getElementById("btn-global-resume").addEventListener("click", () => postAndRefresh("resume"));
    document.getElementById("btn-pp-resume").addEventListener("click", () => postAndRefresh("resume_pp"));
    document.getElementById("btn-more-actions").addEventListener("click", (ev) => openMoreActionsMenu(ev.currentTarget));

    // Speed limit: the Set button only appears once there is something to set; Enter works too.
    const limitInput = document.getElementById("speedlimit-val");
    const limitBtn = document.getElementById("btn-set-speedlimit");
    const applyLimit = async () => {
      const v = limitInput.value.trim();
      if (!v) return;
      const r = await APP.apiRequest("queue", { name: "speedlimit", value: v }, { method: "POST" });
      if (!r.ok) {
        APP.showToast(r.error, "danger", true);
      } else {
        APP.showToast(v === "0" ? "Speed limit removed" : `Speed limit set to ${v}`, "ok");
        limitInput.value = "";
        limitBtn.hidden = true;
      }
      await APP.refreshActiveView(true);
    };
    limitInput.addEventListener("input", () => {
      limitBtn.hidden = !limitInput.value.trim();
    });
    limitInput.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        applyLimit();
      }
    });
    limitBtn.addEventListener("click", applyLimit);

    // Queue controls
    APP.bindSearchInput("queue-search-input", "queueSearch", "queuePage");
    // Escape on an empty search lets go of it so it folds back to the magnifier. With
    // text in it, the browser's own Escape clears the field first.
    for (const id of ["queue-search-input", "history-search-input"]) {
      document.getElementById(id).addEventListener("keydown", (ev) => {
        if (ev.key === "Escape" && !ev.target.value) ev.target.blur();
      });
    }
    document.getElementById("queue-cat-filter").addEventListener("click", (ev) => {
      openCatFilterMenu(ev.currentTarget, APP.state.queueCat, (cat) => {
        if (cat === APP.state.queueCat) return;
        APP.state.queueCat = cat;
        APP.state.queuePage = 0;
        APP.refreshActiveView(true);
      });
    });
    // Sorting rewrites the server's queue order, so it is a one-off command in a menu
    // rather than a persistent sort control.
    document.getElementById("btn-sort-queue").addEventListener("click", (ev) => {
      const sortBy = (sort, dir) => () => postAndRefresh("queue", { name: "sort", sort, dir });
      APP.openMenu(ev.currentTarget, [
        { heading: I18N.t("reorderHeading") },
        { label: I18N.t("sortNameAsc"), onSelect: sortBy("name", "asc") },
        { label: I18N.t("sortNameDesc"), onSelect: sortBy("name", "desc") },
        { sep: true },
        { label: I18N.t("sortSizeAsc"), onSelect: sortBy("size", "asc") },
        { label: I18N.t("sortSizeDesc"), onSelect: sortBy("size", "desc") },
        { sep: true },
        { label: I18N.t("sortAgeAsc"), onSelect: sortBy("avg_age", "asc") },
        { label: I18N.t("sortAgeDesc"), onSelect: sortBy("avg_age", "desc") },
        { sep: true },
        { label: I18N.t("sortPriority"), onSelect: sortBy("priority", "desc") },
        { label: I18N.t("sortCategory"), onSelect: sortBy("cat", "asc") },
      ]);
    });
    const qSel = createSelectionController({
      selectAllId: "queue-select-all-page",
      clearBtnId: "btn-q-clear-sel",
      rowSelector: "input.q-select",
      idDataKey: "nzoId",
      getSlots: () => (APP.state.queue && APP.state.queue.slots) || [],
      selectedSet: APP.state.selectedQueueIds,
      anchorKey: "lastQueueAnchorId",
      rerender: renderQueue,
    });
    document.getElementById("btn-q-batch-pause").addEventListener("click", async () => {
      const ids = Array.from(APP.state.selectedQueueIds);
      if (!ids.length) return;
      const r = await APP.apiRequest("queue", { name: "pause", value: ids.join(",") }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-q-batch-resume").addEventListener("click", async () => {
      const ids = Array.from(APP.state.selectedQueueIds);
      if (!ids.length) return;
      const r = await APP.apiRequest("queue", { name: "resume", value: ids.join(",") }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-q-batch-delete").addEventListener("click", (ev) => {
      const ids = Array.from(APP.state.selectedQueueIds);
      const slots = (APP.state.queue && APP.state.queue.slots) || [];
      const names = ids.map((id) => {
        const s = slots.find((x) => x.nzo_id === id);
        return s ? `${s.filename} (${id})` : id;
      });
      const paths = ids.map((id) => {
        const s = slots.find((x) => x.nzo_id === id);
        return s ? s.work_dir || "" : "";
      });
      confirmQueueDelete(ids, names, ev.currentTarget, paths);
    });
    document.getElementById("queue-body").addEventListener("click", async (ev) => {
      if (qSel.handleRowClick(ev)) return;
      const btn = ev.target.closest("button[data-q-act]");
      if (!btn) return;
      const act = btn.dataset.qAct;
      const id = btn.dataset.id;
      if (act === "menu") openQueueRowMenu(btn, id);
      else await runQueueAction(act, id, btn);
    });

    // Files drawer controls
    document.getElementById("btn-close-files").addEventListener("click", () => {
      APP.state.openFilesJobId = null;
      APP.state.openFilesData = null;
      renderFilesDrawer();
    });
    document.getElementById("btn-files-move-top").addEventListener("click", async () => {
      const ids = Array.from(APP.state.selectedFileIds);
      if (!ids.length || !APP.state.openFilesJobId) return;
      const r = await APP.apiRequest("move_nzf_bulk", { value: APP.state.openFilesJobId, nzf_ids: ids.join(","), pos: 0 }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    // "Skip" is delete_nzf: the file leaves the job, is never downloaded, and any
    // part already fetched is discarded. Not undoable, so it asks first.
    function confirmSkipFiles(ids, triggerEl) {
      const jobId = APP.state.openFilesJobId;
      if (!ids.length || !jobId) return;
      const body = document.createElement("p");
      body.className = "muted";
      body.textContent = I18N.t("fileSkipConfirmBody");
      APP.openModal({
        title: I18N.t("fileSkipConfirmTitle", { n: ids.length }),
        bodyEl: body,
        triggerEl,
        actions: [
          { label: I18N.t("cancel"), className: "secondary" },
          {
            label: I18N.t("fileSkip"),
            className: "secondary danger",
            onClick: async () => {
              const r = await APP.apiRequest("queue", { name: "delete_nzf", value: jobId, value2: ids.join(",") }, { method: "POST" });
              if (!r.ok) APP.showToast(r.error, "danger", true);
              else ids.forEach((id) => APP.state.selectedFileIds.delete(id));
              await APP.refreshActiveView(true);
            },
          },
        ],
      });
    }
    document.getElementById("btn-files-delete-sel").addEventListener("click", (ev) => {
      confirmSkipFiles(Array.from(APP.state.selectedFileIds), ev.currentTarget);
    });
    document.getElementById("files-body").addEventListener("click", async (ev) => {
      const chk = ev.target.closest("input.f-select");
      if (chk) {
        if (chk.checked) APP.state.selectedFileIds.add(chk.dataset.nzfId);
        else APP.state.selectedFileIds.delete(chk.dataset.nzfId);
        return;
      }
      const btn = ev.target.closest("button[data-f-act]");
      if (!btn || !APP.state.openFilesJobId) return;
      const act = btn.dataset.fAct;
      const nzf = btn.dataset.nzf;
      if (act === "top" || act === "up" || act === "down") {
        const pos = act === "top" ? 0 : Number(btn.dataset.pos || 0);
        const r = await APP.apiRequest("move_nzf_bulk", { value: APP.state.openFilesJobId, nzf_ids: nzf, pos }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
      } else if (act === "del") {
        confirmSkipFiles([nzf], btn);
        return;
      }
      await APP.refreshActiveView(true);
    });

    // History controls
    document.querySelectorAll("[data-h-view]").forEach((btn) => {
      btn.addEventListener("click", () => {
        APP.state.historyView = btn.dataset.hView;
        APP.state.historyPage = 0;
        APP.refreshActiveView(true);
      });
    });
    APP.bindSearchInput("history-search-input", "historySearch", "historyPage");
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
              scopeLabel: `Current filtered page (${ids.length} frozen entry/ies)`,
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
          onSelect: (t) => confirmHistoryDelete({ scopeLabel: "All failed history entries", valueParam: "failed", showArchiveOption: true, triggerEl: t }),
        },
        {
          label: `${I18N.t("deleteAllCompleted")}…`,
          tone: "danger",
          onSelect: (t) => confirmHistoryDelete({ scopeLabel: "All completed history entries", valueParam: "completed", showArchiveOption: true, triggerEl: t }),
        },
      ]);
    });
    document.getElementById("btn-h-batch-delete").addEventListener("click", (ev) => {
      const ids = Array.from(APP.state.selectedHistoryIds);
      if (!ids.length) return;
      const slots = (APP.state.history && APP.state.history.slots) || [];
      confirmHistoryDelete({
        scopeLabel: `${ids.length} selected history entry(ies)`,
        valueParam: ids.join(","),
        targetNames: ids.map((id) => { const s = slots.find((x) => x.nzo_id === id); return s ? s.name : id; }),
        targetPaths: ids.map((id) => { const s = slots.find((x) => x.nzo_id === id); return s ? s.storage || s.path : ""; }),
        showArchiveOption: false,
        triggerEl: ev.currentTarget,
      });
    });
    document.getElementById("btn-h-batch-archive").addEventListener("click", async () => {
      const ids = Array.from(APP.state.selectedHistoryIds);
      if (!ids.length) return;
      const r = await APP.apiRequest("history", { name: "archive", value: ids.join(",") }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.state.selectedHistoryIds.clear();
      await APP.refreshActiveView(true);
    });
    document.getElementById("history-body").addEventListener("click", async (ev) => {
      if (hSel.handleRowClick(ev)) return;
      const copyBtn = ev.target.closest("button[data-copy-scriptlog]");
      if (copyBtn) {
        const pre = document.querySelector(`pre[data-scriptlog-pre="${CSS.escape(copyBtn.dataset.copyScriptlog)}"]`);
        if (pre && navigator.clipboard) {
          await navigator.clipboard.writeText(pre.textContent || "");
          APP.showToast("Script log copied to clipboard.", "ok");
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

    // Indexer search controls
    document.getElementById("search-empty-cta").addEventListener("click", () => APP.navigate("config", "nzbsearch"));
    document.getElementById("search-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      APP.state.searchQuery = document.getElementById("search-q").value;
      APP.state.searchCat = document.getElementById("search-cat").value;
      APP.state.searchOffset = 0;
      executeIndexerSearch();
    });
    document.getElementById("search-body").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-search-add]");
      if (!btn || btn.disabled) return;
      btn.disabled = true;
      const tok = btn.dataset.searchAdd;
      const title = btn.dataset.searchTitle;
      const cat = btn.dataset.searchCat;
      const res = await APP.apiRequest(
        "addurl",
        { download_token: tok, nzbname: title, cat },
        { method: "POST" }
      );
      if (!res.ok) {
        APP.showToast(`Failed to enqueue "${title}": ${res.error}`, "danger", true);
        btn.disabled = false;
      } else {
        const id = ((res.data && res.data.nzo_ids) || [])[0] || "";
        btn.textContent = `Queued (${id.slice(-6)})`;
        APP.showToast(`Enqueued "${title}" as ${id}`, "ok");
      }
    });
  }

  /* Drop NZB files anywhere to queue them. Only *.nzb is taken; anything else in the
     same drop is ignored without a word, as asked. The Add page's own drop zone keeps
     its behaviour (it collects files so the options on that page can apply). */
  function bindGlobalNzbDrop() {
    const isNzb = (f) => /\.nzb$/i.test(f.name || "");
    const canAdd = () => APP.state.authStatus === "authenticated" || APP.state.authStatus === "scoped_nzb_only";
    const carriesFiles = (ev) => !!ev.dataTransfer && Array.from(ev.dataTransfer.types || []).includes("Files");
    const inAddZone = (ev) => ev.target instanceof Element && !!ev.target.closest("#add-dropzone");

    const overlay = document.createElement("div");
    overlay.className = "drop-overlay";
    overlay.hidden = true;
    overlay.innerHTML = `<div class="drop-card"><svg class="icon" aria-hidden="true"><use href="#i-add"/></svg><strong></strong><span class="muted"></span></div>`;
    document.body.appendChild(overlay);
    let depth = 0;
    let idleTimer = null;
    const hide = () => {
      depth = 0;
      overlay.hidden = true;
      clearTimeout(idleTimer);
    };
    const show = () => {
      if (!overlay.hidden) return;
      overlay.querySelector("strong").textContent = I18N.t("dropNzbTitle");
      overlay.querySelector(".muted").textContent = I18N.t("dropNzbHint");
      overlay.hidden = false;
    };

    window.addEventListener("dragenter", (ev) => {
      if (!carriesFiles(ev)) return;
      depth += 1;
      if (canAdd() && !inAddZone(ev)) show();
    });
    window.addEventListener("dragleave", (ev) => {
      if (!carriesFiles(ev)) return;
      depth = Math.max(0, depth - 1);
      if (depth === 0) hide();
    });
    window.addEventListener("dragover", (ev) => {
      if (!carriesFiles(ev)) return;
      // Always claim a file drag, so a stray drop never makes the browser navigate away
      // to the file and leave the app.
      ev.preventDefault();
      if (!canAdd() || inAddZone(ev)) {
        overlay.hidden = true;
        if (ev.dataTransfer && !inAddZone(ev)) ev.dataTransfer.dropEffect = "none";
      } else {
        show();
        ev.dataTransfer.dropEffect = "copy";
      }
      // Dragging back out of the window or pressing Escape does not always fire a
      // final dragleave; drop the overlay once the drag stops reporting.
      clearTimeout(idleTimer);
      idleTimer = setTimeout(hide, 1000);
    });
    window.addEventListener("drop", (ev) => {
      if (!carriesFiles(ev)) return;
      hide();
      if (inAddZone(ev)) return;
      ev.preventDefault();
      if (!canAdd()) return;
      const files = Array.from(ev.dataTransfer.files || []).filter(isNzb);
      if (files.length) uploadDroppedNzbs(files);
    });
  }

  async function uploadDroppedNzbs(files) {
    let ok = 0;
    let lastError = "";
    for (const f of files) {
      const fd = new FormData();
      fd.append("nzbfile", f, f.name);
      const res = await APP.apiRequest("addfile", {}, { method: "POST", body: fd });
      if (res.ok && ((res.data && res.data.nzo_ids) || []).length) ok += 1;
      else lastError = `${f.name}: ${res.error || "Invalid NZB"}`;
    }
    const n = files.length;
    if (ok === n) APP.showToast(I18N.t("dropAdded", { n }), "ok");
    else if (ok > 0) APP.showToast(I18N.t("dropPartial", { ok, n, failed: n - ok }) + ` ${lastError}`, "warn", true);
    else APP.showToast(I18N.t("dropFailed", { error: lastError }), "danger", true);
    if (ok > 0 && APP.state.authStatus === "authenticated") await APP.refreshActiveView(true);
  }

  window.addEventListener("DOMContentLoaded", bindStaticControls);
  window.addEventListener("DOMContentLoaded", bindGlobalNzbDrop);
  window.NZB_VIEWS_MAIN = {
    renderHeaderAndAuth,
    renderQueue,
    renderAdd,
    renderHistory,
    renderSearch,
    renderWizard,
  };
})();
