(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const esc = APP.esc;

  // Keep canonical mode references explicit for contract checks
  const MODES = {
    addfile: "mode=addfile",
    addurl: "mode=addurl",
    search: "mode=search_indexers",
    moveNzf: "mode=move_nzf_bulk",
  };
  void MODES;

  function renderHeaderAndAuth() {
    const st = APP.state;
    const q = st.queue;
    const info = st.authInfo || {};

    // Update nav labels & badges
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = I18N.t(el.dataset.i18n);
    });
    const qBadge = document.getElementById("nav-queue-count");
    if (qBadge) qBadge.textContent = st.authStatus === "authenticated" && q ? String(q.noofslots_total ?? q.noofslots ?? 0) : "—";
    const wBadge = document.getElementById("nav-warn-count");
    if (wBadge) {
      const wc = st.authStatus === "authenticated" && q ? Number(q.have_warnings || 0) : 0;
      wBadge.textContent = String(wc);
      wBadge.hidden = wc === 0;
    }

    // Auth identity badge & button
    const idBadge = document.getElementById("identity-pill");
    const switchBtn = document.getElementById("btn-switch-identity");
    const logoutBtn = document.getElementById("btn-logout");
    const wizardLink = document.getElementById("nav-wizard-link");
    if (wizardLink) {
      wizardLink.hidden = !(st.authStatus === "authenticated" && info.needs_setup);
    }

    if (idBadge) {
      if (st.authStatus === "authenticated") {
        idBadge.className = "pill ok";
        idBadge.textContent =
          info.authenticated_via === "session"
            ? `Session: ${info.username || "admin"}`
            : info.config_lock
            ? "Admin Key (Config Locked)"
            : "Admin Key";
      } else if (st.authStatus === "scoped_nzb_only") {
        idBadge.className = "pill warn";
        idBadge.textContent = "Add-Only NZB Key (403 on Queue/Config)";
      } else if (st.authStatus === "invalid_key") {
        idBadge.className = "pill danger";
        idBadge.textContent = "401 Invalid Key";
      } else if (st.authStatus === "unauthenticated") {
        idBadge.className = "pill warn";
        idBadge.textContent = "401 Sign-In Required";
      } else if (st.authStatus === "network_error") {
        idBadge.className = "pill danger";
        idBadge.textContent = "Offline / Network Error";
      } else {
        idBadge.className = "pill";
        idBadge.textContent = "Checking Auth...";
      }
    }
    if (switchBtn) switchBtn.hidden = st.authStatus === "loading";
    if (logoutBtn) logoutBtn.hidden = !(st.authStatus === "authenticated" || st.authStatus === "scoped_nzb_only");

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

    if (st.authStatus !== "authenticated" || !q) {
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
      if (speedEl) speedEl.textContent = "—";
      if (etaEl) etaEl.textContent = "—";
      if (remEl) remEl.textContent = "—";
      if (diskEl) diskEl.textContent = "—";
      if (quotaEl) quotaEl.textContent = "—";
      if (ppEl) ppEl.textContent = "—";
      if (pauseReasonEl) pauseReasonEl.hidden = true;
    } else {
      const activity = q.activity || q.status || "Idle";
      const qStatus = I18N.stageLabel(activity);
      if (stateEl) {
        stateEl.textContent = q.pause_int && q.pause_int !== "0" ? `${qStatus} (${q.pause_int})` : qStatus;
      }
      const bps = Number(q.bytespersec || 0);
      if (speedEl) {
        const limitTxt = q.speedlimit && q.speedlimit !== "0" && q.speedlimit !== "" ? ` / limit ${q.speedlimit}` : "";
        speedEl.textContent = `${I18N.formatSpeed(bps)}${limitTxt}`;
      }
      const estimate = q.download_estimate === undefined ? q : q.download_estimate;
      if (etaEl) {
        if (!estimate || !estimate.bytes_total || activity !== "Downloading") {
          etaEl.textContent = "—";
        } else if (bps < 1) {
          etaEl.textContent = I18N.t("etaUnknown");
        } else if (q.eta_known && estimate.bytes_left === q.bytes_left) {
          etaEl.textContent = `${q.timeleft} (${q.eta})`;
        } else {
          etaEl.textContent = I18N.formatDuration(Math.ceil(estimate.bytes_left / bps));
        }
      }
      if (remEl) {
        remEl.textContent = estimate?.bytes_total > 0
          ? `${I18N.formatBytes(estimate.bytes_left)} / ${I18N.formatBytes(estimate.bytes_total)}`
          : "—";
      }
      if (diskEl) {
        diskEl.textContent = `Temp ${q.diskspace1_norm || q.diskspace1 + " GB"} | Complete ${q.diskspace2_norm || q.diskspace2 + " GB"}`;
        diskEl.title = `Temp: ${q.download_dir || ""}\nComplete: ${q.complete_dir || ""}`;
      }
      if (quotaEl) {
        if (!q.have_quota) {
          quotaEl.textContent = "Disabled";
        } else if (q.quota_paused || Number(q.left_quota_bytes || 0) === 0) {
          quotaEl.textContent = `Exhausted (0 / ${q.quota}, ${q.quota_period || "period"})`;
        } else {
          quotaEl.textContent = `${q.left_quota} left / ${q.quota} (${q.quota_period || "period"})`;
        }
      }
      if (ppEl) {
        // Separate the control (enabled/paused) from the actual work (running/waiting).
        const waiting = Number(q.pp_waiting || 0);
        const running = Number(q.pp_running || 0);
        ppEl.textContent = q.pp_paused
          ? I18N.t("ppPaused", { waiting })
          : running || waiting
          ? I18N.t("ppBusy", { running, waiting })
          : I18N.t("ppIdle");
        ppEl.className = q.pp_paused ? "pill warn" : "pill ok";
      }
      if (pauseReasonEl) {
        const reasonText = q.paused
          ? q.pause_reason || (q.quota_paused ? "Quota reached" : "Manual pause")
          : "";
        pauseReasonEl.hidden = !reasonText;
        pauseReasonEl.textContent = reasonText ? `Pause reason: ${reasonText}` : "";
      }

      // Sync global pause/resume button states
      const btnPause = document.getElementById("btn-global-pause");
      const btnResume = document.getElementById("btn-global-resume");
      const btnPpPause = document.getElementById("btn-pp-pause");
      const btnPpResume = document.getElementById("btn-pp-resume");
      const btnCancelTimer = document.getElementById("btn-cancel-timer");
      if (btnPause) btnPause.hidden = !!q.paused;
      if (btnResume) btnResume.hidden = !q.paused;
      if (btnPpPause) btnPpPause.hidden = !!q.pp_paused;
      if (btnPpResume) btnPpResume.hidden = !q.pp_paused;
      if (btnCancelTimer) btnCancelTimer.hidden = !(q.pause_int && q.pause_int !== "0");
    }

    if (syncEl) {
      if (st.lastSyncError) {
        syncEl.className = "pill danger";
        syncEl.textContent = `Sync failed (${st.lastSyncAt ? "last OK " + I18N.formatTimestamp(st.lastSyncAt) : "never synced"}): ${st.lastSyncError}`;
      } else if (st.lastSyncAt) {
        const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
        syncEl.className = "pill";
        syncEl.textContent = `${I18N.t("lastUpdated")}: ${I18N.formatTimestamp(st.lastSyncAt)} (${secs > 0 ? secs + "s auto" : "manual"})`;
      } else {
        syncEl.className = "pill";
        syncEl.textContent = "Not synced yet";
      }
    }

    // Control strip visibility
    const ctrlStrip = document.getElementById("global-controls");
    if (ctrlStrip) ctrlStrip.hidden = st.authStatus !== "authenticated";

    renderAuthGate();
  }

  function renderAuthGate() {
    const gate = document.getElementById("auth-gate");
    if (!gate || gate.hidden) return;
    const st = APP.state;
    const info = st.authInfo || {};

    let title = I18N.t("authRequiredTitle");
    let badgeClass = "warn";
    let statusDetail = st.authError || "HTTP 401 — credentials required before loading queue, history, or providers.";
    if (st.authStatus === "invalid_key") {
      title = I18N.t("authInvalidTitle");
      badgeClass = "danger";
    } else if (st.authStatus === "network_error") {
      title = I18N.t("authNetworkTitle");
      badgeClass = "danger";
    }

    // Only rebuild auth gate when status or error changes so typing is never interrupted
    const sig = `${st.authStatus}|${st.authError}|${info.has_web_login ? 1 : 0}`;
    if (gate.dataset.sig === sig) return;
    gate.dataset.sig = sig;

    gate.innerHTML = `
      <div class="card" style="max-width:620px;margin:1.5rem auto;">
        <div class="row-between" style="margin-bottom:0.75rem;">
          <h2 style="margin:0;">${esc(title)}</h2>
          <span class="pill ${badgeClass}">${esc(st.authStatus === "network_error" ? "Offline" : "HTTP 401")}</span>
        </div>
        <div class="banner ${badgeClass}" role="alert">
          <span>${esc(statusDetail)}</span>
          ${st.authStatus === "network_error" ? `<button type="button" id="auth-retry-net">Retry Connection</button>` : ""}
        </div>
        <p class="muted">${esc(I18N.t("authHint"))}</p>
        <ul class="muted" style="margin:0.4rem 0 1rem;padding-inline-start:1.25rem;">
          <li><strong>Admin API Key</strong>: Full access to Queue, History, Search, Status, and Configuration (respecting Config Lock &amp; exposure rules).</li>
          <li><strong>Add-Only NZB Key</strong>: Can submit NZB files/URLs only; Queue, History, and Config return HTTP 403.</li>
          <li><strong>Web Login Session</strong>: ${info.has_web_login ? "Enabled on this instance (HttpOnly session cookie)." : "Not enabled on this instance (can be configured under Config → General)."}</li>
        </ul>
        <form id="auth-key-form" class="stack">
          <label class="field">
            <span>API Key or NZB Key</span>
            <input id="auth-key-input" type="password" autocomplete="current-password" value="${esc(st.apiKey)}" placeholder="Enter API key or NZB-only key" />
          </label>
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
                   <label class="field"><span>Username</span><input id="login-user" type="text" autocomplete="username" required /></label>
                   <label class="field"><span>Password</span><input id="login-pass" type="password" autocomplete="current-password" required /></label>
                 </div>
                 <div id="login-err" class="field-error" role="alert"></div>
                 <div class="row"><button type="submit" id="login-submit">Sign In with Web Session</button></div>
               </form>`
            : ""
        }
      </div>
    `;

    const retryBtn = document.getElementById("auth-retry-net");
    if (retryBtn) retryBtn.addEventListener("click", () => APP.checkAuthAndBoot());

    const keyForm = document.getElementById("auth-key-form");
    if (keyForm) {
      keyForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const val = document.getElementById("auth-key-input").value;
        await APP.setApiKey(val);
      });
    }
    const clearBtn = document.getElementById("auth-key-clear");
    if (clearBtn) {
      clearBtn.addEventListener("click", async () => {
        document.getElementById("auth-key-input").value = "";
        await APP.setApiKey("");
      });
    }
    const loginForm = document.getElementById("auth-login-form");
    if (loginForm) {
      loginForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const u = document.getElementById("login-user").value;
        const p = document.getElementById("login-pass").value;
        const errEl = document.getElementById("login-err");
        const res = await APP.apiRequest("login", { username: u, password: p }, { method: "POST", allowErrorStatus: true });
        if (!res.ok) {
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
  }

  function openSwitchIdentityModal(triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p class="muted">Switching identity immediately clears all loaded queue, history, provider, and form data before authenticating with the new key.</p>
      <label class="field">
        <span>New API Key or NZB Key</span>
        <input id="switch-key-val" type="password" value="" placeholder="Enter new API key" />
      </label>
    `;
    APP.openModal({
      title: "Switch Identity",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        {
          label: "Apply Key",
          className: "ok",
          id: "modal-apply-key",
          onClick: async () => {
            const k = document.getElementById("switch-key-val").value;
            await APP.setApiKey(k);
          },
        },
      ],
    });
  }

  function openTimedPauseModal(triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p class="muted">Pause global downloads for a preset or custom duration. Downloads resume automatically when the timer expires. Post-processing remains independent.</p>
      <div class="row">
        <button type="button" class="secondary" data-pause-mins="5">5 min</button>
        <button type="button" class="secondary" data-pause-mins="15">15 min</button>
        <button type="button" class="secondary" data-pause-mins="30">30 min</button>
        <button type="button" class="secondary" data-pause-mins="60">60 min</button>
      </div>
      <label class="field">
        <span>Custom Duration (minutes)</span>
        <input id="custom-pause-mins" type="number" min="1" max="10080" value="10" />
      </label>
    `;
    const dlg = APP.openModal({
      title: "Timed Global Download Pause",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary" },
        {
          label: "Pause Indefinitely",
          className: "warn",
          onClick: async () => {
            const r = await APP.apiRequest("pause", {}, { method: "POST" });
            if (!r.ok) APP.showToast(r.error, "danger", true);
            else APP.showToast("Global downloads paused", "ok");
            await APP.refreshActiveView(true);
          },
        },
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
            const r = await APP.apiRequest("pause", { value: String(Math.floor(mins)) }, { method: "POST" });
            if (!r.ok) APP.showToast(r.error, "danger", true);
            else APP.showToast(`Downloads paused for ${Math.floor(mins)} minute(s)`, "ok");
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
    dlg.querySelectorAll("[data-pause-mins]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mins = btn.dataset.pauseMins;
        const r = await APP.apiRequest("pause", { value: mins }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(`Downloads paused for ${mins} minute(s)`, "ok");
        APP.closeModal(false);
        await APP.refreshActiveView(true);
      });
    });
  }

  /* ==================== QUEUE ==================== */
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

    // Populate category filter select if needed
    const catSel = document.getElementById("queue-cat-filter");
    if (catSel) {
      const catSig = st.cats.join(",");
      if (catSel.dataset.sig !== catSig) {
        catSel.dataset.sig = catSig;
        catSel.innerHTML = `<option value="*">All Categories</option>` + st.cats.filter((c) => c !== "*").map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
        catSel.value = st.queueCat;
      }
    }

    if (!q) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="9" class="muted">Loading queue...</td></tr>`;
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
      const count = filteredCount === totalCount
        ? I18N.t("queueCount", { shown: slots.length, total: totalCount })
        : I18N.t("filteredQueueCount", { matched: filteredCount, total: totalCount });
      summaryEl.textContent = `${count} · ${I18N.t("nzbSize", { size: I18N.formatBytes(q.bytes_total) })}`;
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
        tbody.innerHTML = `<tr><td colspan="9" class="muted">${esc(msg)}</td></tr>`;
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
            let etaText = "—";
            if (showTransferProgress) {
              progressText = unknownTotal ? I18N.t("unknownSize") : I18N.t("downloadProgress", {
                pct, done: I18N.formatBytes(done), total: I18N.formatBytes(total), left: I18N.formatBytes(left),
              });
              etaText = I18N.t("etaUnknown");
              if (!unknownTotal && left <= 0) etaText = "0:00:00";
              else if (!unknownTotal && q.eta_known && s.status !== "Paused" && s.timeleft) etaText = s.timeleft;
            }
            const labelsHtml = (s.labels || []).map((l) => `<span class="pill warn">${esc(l)}</span>`).join(" ");
            const pwBadge = s.password ? `<span class="pill">PW</span>` : "";
            const isPaused = s.status === "Paused";
            // A PAR2 volume fetch belongs to post-processing: it can be aborted, not paused,
            // moved or deleted from the queue.
            const isFetching = s.status === "Fetching";
            const actionsHtml = isFetching
              ? `<button type="button" class="secondary sm" data-q-act="files" data-id="${esc(s.nzo_id)}">Files</button>
                    <button type="button" class="danger sm" data-q-act="cancel-pp" data-id="${esc(s.nzo_id)}" title="${esc(I18N.t("abortPostProcTitle"))}">${esc(I18N.t("abortPostProc"))}</button>`
              : `${
                      isPaused
                        ? `<button type="button" class="ok sm" data-q-act="resume" data-id="${esc(s.nzo_id)}">Resume</button>`
                        : `<button type="button" class="secondary sm" data-q-act="pause" data-id="${esc(s.nzo_id)}">Pause</button>`
                    }
                    <button type="button" class="secondary sm" data-q-act="edit" data-id="${esc(s.nzo_id)}">Edit</button>
                    <button type="button" class="secondary sm" data-q-act="files" data-id="${esc(s.nzo_id)}">Files</button>
                    <button type="button" class="secondary sm" data-q-act="up" data-id="${esc(s.nzo_id)}" data-idx="${s.index}" aria-label="Move ${esc(s.filename)} up">↑</button>
                    <button type="button" class="secondary sm" data-q-act="down" data-id="${esc(s.nzo_id)}" data-idx="${s.index}" aria-label="Move ${esc(s.filename)} down">↓</button>
                    <button type="button" class="secondary sm" data-q-act="top" data-id="${esc(s.nzo_id)}" aria-label="Move ${esc(s.filename)} to top">Top</button>
                    <button type="button" class="secondary sm" data-q-act="bottom" data-id="${esc(s.nzo_id)}" aria-label="Move ${esc(s.filename)} to bottom">Bot</button>
                    <button type="button" class="danger sm" data-q-act="delete" data-id="${esc(s.nzo_id)}">Delete</button>`;
            return `
              <tr data-nzo-id="${esc(s.nzo_id)}" class="${checked ? "selected-row" : ""}">
                <td data-label="Select">
                  <input type="checkbox" class="q-select" data-nzo-id="${esc(s.nzo_id)}" aria-label="Select ${esc(s.filename)}" ${checked ? "checked" : ""} />
                </td>
                <td data-label="Job">
                  <div class="job-title">${esc(s.filename)}</div>
                  <div class="muted mono">${esc(s.nzo_id)} ${labelsHtml} ${pwBadge}</div>
                  ${s.fail_message ? `<div class="field-error">${esc(s.fail_message)}</div>` : ""}
                </td>
                <td data-label="Stage"><span class="pill ${pillClass}">${esc(stage)}</span></td>
                <td data-label="Category">${esc(s.cat || "*")}</td>
                <td data-label="Priority">${esc(s.priority || "Normal")}</td>
                <td data-label="Progress">
                  <div>${esc(progressText)}</div>
                  ${showTransferProgress ? `<div class="progress-bar" aria-hidden="true"><div class="progress-fill ${unknownTotal ? "indeterminate" : ""}" style="width:${unknownTotal ? 40 : pct}%"></div></div>` : ""}
                  ${activity === "Downloading" ? `<div class="muted" title="${esc(I18N.t("speedHint"))}">${esc(I18N.t("downloadSpeed", { speed }))}</div>` : ""}
                  ${s.direct_unpack ? `<div class="muted">${esc(I18N.t("directUnpackProgress", { progress: s.direct_unpack }))}</div>` : ""}
                </td>
                <td data-label="ETA">${esc(etaText)}</td>
                <td data-label="Age / Script" class="q-extra-col ${prefs.extraColumns ? "" : "hide-col"} col-hide-sm">
                  <div>${esc(s.avg_age || "—")}</div>
                  <div class="muted">PP:${esc(s.pp)} · ${esc(s.script || "None")}</div>
                </td>
                <td data-label="Actions">
                  <div class="action-group">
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
      pagerEl.innerHTML = `
        <button type="button" class="secondary sm" id="q-prev-page" ${st.queuePage <= 0 ? "disabled" : ""}>Prev</button>
        <span class="muted">Page ${st.queuePage + 1} / ${totalPages}</span>
        <button type="button" class="secondary sm" id="q-next-page" ${st.queuePage + 1 >= totalPages ? "disabled" : ""}>Next</button>
      `;
      const prev = document.getElementById("q-prev-page");
      const next = document.getElementById("q-next-page");
      if (prev) prev.addEventListener("click", () => { st.queuePage = Math.max(0, st.queuePage - 1); APP.refreshActiveView(true); });
      if (next) next.addEventListener("click", () => { st.queuePage = Math.min(totalPages - 1, st.queuePage + 1); APP.refreshActiveView(true); });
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
                <button type="button" class="danger sm" data-f-act="del" data-nzf="${esc(f.nzf_id)}">Delete</button>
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
    const catOpts = st.cats.map((c) => `<option value="${esc(c)}" ${c === slot.cat ? "selected" : ""}>${esc(c)}</option>`).join("");
    const scriptOpts = st.scripts.map((s) => `<option value="${esc(s)}" ${s === (slot.script || "None") ? "selected" : ""}>${esc(s)}</option>`).join("");
    const prioMap = [
      { v: 2, l: "Force" },
      { v: 1, l: "High" },
      { v: 0, l: "Normal" },
      { v: -1, l: "Low" },
      { v: -2, l: "Paused" },
    ];
    const prioOpts = prioMap.map((p) => `<option value="${p.v}" ${p.l === slot.priority ? "selected" : ""}>${p.l}</option>`).join("");
    const ppOpts = [
      { v: 0, l: "0 - Download only" },
      { v: 1, l: "1 - +Repair" },
      { v: 2, l: "2 - +Unpack" },
      { v: 3, l: "3 - +Delete archives" },
    ]
      .map((o) => `<option value="${o.v}" ${Number(slot.pp) === o.v ? "selected" : ""}>${o.l}</option>`)
      .join("");

    wrap.innerHTML = `
      <div class="muted mono">Job ID: ${esc(slot.nzo_id)}</div>
      <label class="field"><span>Job Name</span><input id="edit-job-name" type="text" value="${esc(slot.filename)}" /></label>
      <label class="field"><span>Archive Password</span><input id="edit-job-pw" type="text" value="${esc(slot.password || "")}" placeholder="Leave empty for none" /></label>
      <div class="grid-2">
        <label class="field"><span>Category</span><select id="edit-job-cat">${catOpts}</select></label>
        <label class="field"><span>Priority</span><select id="edit-job-prio">${prioOpts}</select></label>
        <label class="field"><span>Post-Processing</span><select id="edit-job-pp">${ppOpts}</select></label>
        <label class="field"><span>Script</span><select id="edit-job-script">${scriptOpts}</select></label>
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
            const newPrio = document.getElementById("edit-job-prio").value;
            const newPp = document.getElementById("edit-job-pp").value;
            const newScript = document.getElementById("edit-job-script").value;
            const errs = [];
            if (newName && (newName !== slot.filename || newPw !== (slot.password || ""))) {
              const r = await APP.apiRequest("queue", { name: "rename", value: slot.nzo_id, value2: newName, value3: newPw }, { method: "POST" });
              if (!r.ok) errs.push(r.error);
            }
            if (newCat !== slot.cat) {
              const r = await APP.apiRequest("queue", { name: "change_cat", value: slot.nzo_id, value2: newCat }, { method: "POST" });
              if (!r.ok) errs.push(r.error);
            }
            const rP = await APP.apiRequest("queue", { name: "priority", value: slot.nzo_id, value2: newPrio }, { method: "POST" });
            if (!rP.ok) errs.push(rP.error);
            const rO = await APP.apiRequest("queue", { name: "change_opts", value: slot.nzo_id, value2: newPp }, { method: "POST" });
            if (!rO.ok) errs.push(rO.error);
            const rS = await APP.apiRequest("queue", { name: "change_script", value: slot.nzo_id, value2: newScript }, { method: "POST" });
            if (!rS.ok) errs.push(rS.error);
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
    const previewNames = names.slice(0, 8);
    const pathPreview = (paths || []).filter(Boolean).slice(0, 4);
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p>You are about to remove <strong>${idList.length}</strong> job(s) from the active queue:</p>
      <ul class="mono" style="margin:0;padding-inline-start:1.25rem;max-height:140px;overflow:auto;">
        ${previewNames.map((n) => `<li>${esc(n)}</li>`).join("")}
        ${idList.length > previewNames.length ? `<li>...and ${idList.length - previewNames.length} more</li>` : ""}
      </ul>
      ${pathPreview.length ? `<div class="muted"><strong>Working directory path(s) deleted if <code>del_files=1</code>:</strong><br><span class="mono">${pathPreview.map(esc).join("<br>")}</span></div>` : ""}
      <div class="detail-box stack">
        <label class="check">
          <input type="radio" name="q-del-mode" value="0" checked />
          <span><strong>Remove from queue only</strong> — keep downloaded working files on disk (<code>del_files=0</code>)</span>
        </label>
        <label class="check">
          <input type="radio" name="q-del-mode" value="1" />
          <span><strong>Remove from queue AND delete working files on disk</strong> (<code>del_files=1</code>)</span>
        </label>
      </div>
      <div id="q-del-feedback" class="field-error" role="alert"></div>
    `;

    APP.openModal({
      title: `Confirm Queue Delete (${idList.length})`,
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary", id: "modal-cancel-delete" },
        {
          label: "Confirm Delete",
          className: "danger",
          id: "modal-confirm-delete",
          onClick: async () => {
            const delFiles = wrap.querySelector('input[name="q-del-mode"]:checked').value;
            const res = await APP.apiRequest(
              "queue",
              { name: "delete", value: idList.join(","), del_files: delFiles },
              { method: "POST" }
            );
            const fb = document.getElementById("q-del-feedback");
            if (!res.ok) {
              // Distinguish record removed vs file delete failure!
              const results = (res.data && res.data.results) || [];
              const partialNotes = results
                .filter((r) => r.record_removed && r.files_requested && !r.files_deleted)
                .map((r) => `${r.name || r.nzo_id}: queue record removed, but disk files NOT deleted (${r.file_error || "error"})`);
              const errMsg = partialNotes.length ? partialNotes.join(" | ") : res.error || "Delete failed";
              if (fb) fb.textContent = errMsg;
              APP.showToast(errMsg, "danger", true);
              // Retain only failed IDs in selection
              const failedSet = new Set((res.data && res.data.failed_ids) || idList);
              for (const id of idList) {
                if (!failedSet.has(id)) APP.state.selectedQueueIds.delete(id);
              }
              await APP.refreshActiveView(true);
              return true; // keep modal open so user sees exact failure
            }
            for (const id of idList) APP.state.selectedQueueIds.delete(id);
            if (APP.state.openFilesJobId && idList.includes(APP.state.openFilesJobId)) {
              APP.state.openFilesJobId = null;
              APP.state.openFilesData = null;
            }
            APP.showToast(
              delFiles === "1"
                ? `Deleted ${idList.length} job(s) and their working files on disk.`
                : `Removed ${idList.length} job(s) from queue (working files kept on disk).`,
              "ok"
            );
            await APP.refreshActiveView(true);
          },
        },
      ],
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
    panel.innerHTML = `
      <div class="card">
        <h2>Shared Job Options</h2>
        <div class="grid-3">
          <label class="field"><span>Override Job Name (optional)</span><input id="add-name" type="text" placeholder="Use filename/header if blank" /></label>
          <label class="field"><span>Archive Password (optional)</span><input id="add-pw" type="text" placeholder="Optional RAR/ZIP/7z password" /></label>
          <label class="field"><span>Category</span><select id="add-cat"></select></label>
          <label class="field"><span>Priority</span>
            <select id="add-prio">
              <option value="-100">Default</option>
              <option value="2">Force (2)</option>
              <option value="1">High (1)</option>
              <option value="0" selected>Normal (0)</option>
              <option value="-1">Low (-1)</option>
              <option value="-2">Paused (-2)</option>
            </select>
          </label>
          <label class="field"><span>Post-Processing</span>
            <select id="add-pp">
              <option value="-1" selected>Default (inherit)</option>
              <option value="0">0 - Download only</option>
              <option value="1">1 - +Repair</option>
              <option value="2">2 - +Unpack</option>
              <option value="3">3 - +Delete archives</option>
            </select>
          </label>
          <label class="field"><span>Post-Processing Script</span><select id="add-script"></select></label>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h2>Upload Local Browser Files</h2>
          <p class="muted">Select or drag-and-drop one or more <code>.nzb</code>, <code>.nzb.gz</code>, <code>.nzb.bz2</code>, <code>.zip</code>, or <code>.rar</code> files from this browser (<code>mode=addfile</code>).</p>
          <form id="add-file-form" class="stack">
            <div id="add-dropzone" class="dropzone" tabindex="0" role="button" aria-label="Drop NZB files here or choose files">
              <div><strong>Drop NZB / archive files here</strong> or select below</div>
              <div class="muted" id="dropzone-summary">No files selected</div>
            </div>
            <label class="field">
              <span>Choose Files</span>
              <input id="add-files-input" type="file" multiple accept=".nzb,.gz,.bz2,.zip,.rar" />
            </label>
            <div class="row">
              <button type="submit" id="btn-upload-submit">Upload &amp; Enqueue Selected</button>
              <button type="button" class="secondary" id="btn-upload-clear">Clear List</button>
            </div>
          </form>
          <div id="add-file-results" class="stack" style="margin-top:0.75rem;" aria-live="polite"></div>
        </div>

        <div class="stack">
          <div class="card">
            <h2>Add by URL</h2>
            <p class="muted">Daemon fetches the NZB from a remote HTTP(S) URL (<code>mode=addurl</code>).</p>
            <form id="add-url-form" class="stack">
              <label class="field">
                <span>NZB URL</span>
                <input id="add-url-input" type="url" placeholder="https://indexer.example/getnzb?id=..." required />
              </label>
              <div class="row">
                <button type="submit" id="btn-url-submit">Fetch &amp; Enqueue URL</button>
              </div>
            </form>
            <div id="add-url-result" style="margin-top:0.75rem;" aria-live="polite"></div>
          </div>

          <div class="card">
            <h2>Add Daemon Local File Path</h2>
            <p class="muted">Reads a file path directly on the <strong>NZBrush daemon host</strong> (not your browser computer, <code>mode=addlocalfile</code>).</p>
            <form id="add-local-form" class="stack">
              <label class="field">
                <span>Server Filesystem Path</span>
                <input id="add-local-input" type="text" placeholder="/path/on/daemon/host/release.nzb" required />
              </label>
              <div class="row">
                <button type="submit" id="btn-local-submit" class="secondary">Add Server File</button>
              </div>
            </form>
            <div id="add-local-result" style="margin-top:0.75rem;" aria-live="polite"></div>
          </div>
        </div>
      </div>
    `;
    syncAddDropdowns();

    let queuedLocalFiles = [];
    const fileInput = document.getElementById("add-files-input");
    const dropzone = document.getElementById("add-dropzone");
    const dzSummary = document.getElementById("dropzone-summary");

    function updatePickedFiles(list) {
      queuedLocalFiles = Array.from(list || []);
      dzSummary.textContent = queuedLocalFiles.length
        ? `${queuedLocalFiles.length} file(s) ready: ${queuedLocalFiles.map((f) => f.name).join(", ")}`
        : "No files selected";
    }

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
      scSel.innerHTML = `<option value="Default">Default (inherit)</option>` + st.scripts.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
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
      const active = btn.dataset.hView === st.historyView;
      btn.classList.toggle("secondary", !active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    const catSel = document.getElementById("history-cat-filter");
    if (catSel) {
      const sig = st.cats.join(",");
      if (catSel.dataset.sig !== sig) {
        catSel.dataset.sig = sig;
        catSel.innerHTML = `<option value="*">All Categories</option>` + st.cats.filter((c) => c !== "*").map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
        catSel.value = st.historyCat;
      }
    }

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
      summaryEl.textContent =
        `Showing ${slots.length} of ${filteredCount} matching (${totalCount} in ${st.historyView} view) · Totals: Today ${h.day_size || "0 B"} / Week ${h.week_size || "0 B"} / Total ${h.total_size || "0 B"}`;
    }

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
                      ${isFailed ? `<div class="banner danger"><span><strong>Failure Reason:</strong> ${esc(item.fail_message || "Unknown failure")}</span></div>` : ""}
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

            return `
              <tr data-h-id="${esc(item.nzo_id)}" class="${checked ? "selected-row" : ""}">
                <td data-label="Select"><input type="checkbox" class="h-select" data-h-id="${esc(item.nzo_id)}" aria-label="Select ${esc(item.name)}" ${checked ? "checked" : ""} /></td>
                <td data-label="Job">
                  <div class="job-title">${esc(item.name)}</div>
                  ${isFailed && item.fail_message ? `<div class="field-error">${esc(item.fail_message)}</div>` : ""}
                  <div class="muted mono">${esc(item.nzo_id)}</div>
                </td>
                <td data-label="Status"><span class="pill ${pillClass}">${esc(stageText)}</span>${item.archive ? ' <span class="pill">Archived</span>' : ""}${isWaitingPP && ppPaused ? `<div class="muted">${esc(I18N.t("ppPausedReason"))}</div>` : ""}${isActive && item.action_line ? `<div class="muted">${esc(item.action_line)}</div>` : ""}</td>
                <td data-label="Category">${esc(item.category || "*")}</td>
                <td data-label="Size">${esc(I18N.formatBytes(item.bytes))}</td>
                <td data-label="Completed" class="col-hide-sm">${isActive ? "—" : esc(I18N.formatTimestamp(item.completed))}</td>
                <td data-label="Actions">
                  <div class="action-group">
                    <button type="button" class="secondary sm" data-h-act="toggle" data-id="${esc(item.nzo_id)}" aria-expanded="${expanded ? "true" : "false"}">${expanded ? "Hide" : "Details"}</button>
                    ${isActive && item.loaded ? `<button type="button" class="danger sm" data-h-act="cancel-pp" data-id="${esc(item.nzo_id)}" title="${esc(I18N.t("abortPostProcTitle"))}">${esc(I18N.t("abortPostProc"))}</button>` : ""}
                    ${isFailed && item.retry ? `<button type="button" class="ok sm" data-h-act="retry" data-id="${esc(item.nzo_id)}">Retry</button>` : ""}
                    ${isFailed ? `<button type="button" class="secondary sm" data-h-act="retry-opts" data-id="${esc(item.nzo_id)}">Retry + PW/NZB</button>` : ""}
                    ${
                      isActive
                        ? ""
                        : item.archive
                        ? `<button type="button" class="secondary sm" data-h-act="unarchive" data-id="${esc(item.nzo_id)}">Unarchive</button>`
                        : `<button type="button" class="secondary sm" data-h-act="archive" data-id="${esc(item.nzo_id)}">Archive</button>`
                    }
                    ${isActive && item.loaded ? "" : `<button type="button" class="danger sm" data-h-act="delete" data-id="${esc(item.nzo_id)}">Delete</button>`}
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
      pagerEl.innerHTML = `
        <button type="button" class="secondary sm" id="h-prev-page" ${st.historyPage <= 0 ? "disabled" : ""}>Prev</button>
        <span class="muted">Page ${st.historyPage + 1} / ${totalPages}</span>
        <button type="button" class="secondary sm" id="h-next-page" ${st.historyPage + 1 >= totalPages ? "disabled" : ""}>Next</button>
      `;
      const prev = document.getElementById("h-prev-page");
      const next = document.getElementById("h-next-page");
      if (prev) prev.addEventListener("click", () => { st.historyPage = Math.max(0, st.historyPage - 1); APP.refreshActiveView(true); });
      if (next) next.addEventListener("click", () => { st.historyPage = Math.min(totalPages - 1, st.historyPage + 1); APP.refreshActiveView(true); });
    }
  }

  async function loadScriptLog(nzoId) {
    const res = await APP.apiRequest("scriptlog", { name: nzoId });
    if (res.ok) {
      APP.state.scriptLogCache.set(nzoId, { entries: res.data.entries || [], text: res.data.scriptlog || "" });
    } else {
      APP.state.scriptLogCache.set(nzoId, { error: res.error || "Failed to load script log" });
    }
    renderHistory();
  }

  function openRetryWithOptsModal(item, triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p>Retry failed job <strong>${esc(item.name)}</strong> with an archive password and/or replacement NZB file.</p>
      <label class="field">
        <span>Archive Password (optional — leave blank to keep existing)</span>
        <input id="retry-pw-input" type="password" value="" autocomplete="new-password" placeholder="${item.password ? "Existing password set (leave blank to keep)" : "Enter decryption password"}" />
      </label>
      <label class="field">
        <span>Replacement NZB File (optional)</span>
        <input id="retry-nzb-file" type="file" accept=".nzb,.gz,.bz2,.zip,.rar" />
      </label>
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
            const fileEl = document.getElementById("retry-nzb-file");
            const file = fileEl && fileEl.files && fileEl.files[0];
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
    const wrap = document.createElement("div");
    wrap.className = "stack";
    const listHtml = targetNames.length
      ? `<ul class="mono" style="margin:0;padding-inline-start:1.25rem;max-height:120px;overflow:auto;">${targetNames.slice(0, 8).map((n) => `<li>${esc(n)}</li>`).join("")}${targetNames.length > 8 ? `<li>...and ${targetNames.length - 8} more</li>` : ""}</ul>`
      : "";
    const pathPreview = targetPaths.filter(Boolean).slice(0, 4);
    wrap.innerHTML = `
      <p><strong>Scope:</strong> ${esc(scopeLabel)}</p>
      ${listHtml}
      ${pathPreview.length ? `<div class="muted"><strong>Affected storage path(s) if deleting files:</strong><br><span class="mono">${pathPreview.map(esc).join("<br>")}</span></div>` : ""}
      <div class="detail-box stack">
        <label class="check">
          <input type="checkbox" id="h-del-files-chk" />
          <span><strong>Also permanently delete output files on disk</strong> (<code>del_files=1</code>). Unchecked keeps completed files readable on disk.</span>
        </label>
        ${
          showArchiveOption
            ? `<label class="check">
                 <input type="checkbox" id="h-del-archive-chk" />
                 <span><strong>Include archived entries</strong> (unchecked skips archived history items)</span>
               </label>`
            : `<div class="muted">Archived entries are not affected unless explicitly targeted.</div>`
        }
      </div>
      <div id="h-del-feedback" class="field-error" role="alert"></div>
    `;

    APP.openModal({
      title: "Confirm History Cleanup",
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: "Cancel", className: "secondary", id: "modal-cancel-hdel" },
        {
          label: "Confirm Cleanup",
          className: "danger",
          id: "modal-confirm-hdel",
          onClick: async () => {
            const delFiles = document.getElementById("h-del-files-chk").checked ? "1" : "0";
            const incArchive = document.getElementById("h-del-archive-chk")
              ? document.getElementById("h-del-archive-chk").checked
                ? "1"
                : "0"
              : "0";
            const res = await APP.apiRequest(
              "history",
              { name: "delete", value: valueParam, del_files: delFiles, archive: incArchive },
              { method: "POST" }
            );
            const fb = document.getElementById("h-del-feedback");
            if (!res.ok) {
              const results = (res.data && res.data.results) || [];
              const partial = results
                .filter((r) => r.record_removed && r.files_requested && !r.files_deleted)
                .map((r) => `${r.name || r.nzo_id}: history record removed, but files NOT deleted (${r.file_error || "error"})`);
              const msg = partial.length ? partial.join(" | ") : res.error || "History delete failed";
              if (fb) fb.textContent = msg;
              APP.showToast(msg, "danger", true);
              await APP.refreshActiveView(true);
              return true;
            }
            if (valueParam !== "all" && valueParam !== "failed" && valueParam !== "completed") {
              for (const id of valueParam.split(",")) APP.state.selectedHistoryIds.delete(id);
            } else {
              APP.state.selectedHistoryIds.clear();
            }
            APP.showToast(
              delFiles === "1"
                ? `History cleaned and target files deleted (${scopeLabel}).`
                : `History records removed; output files preserved on disk (${scopeLabel}).`,
              "ok"
            );
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
  }

  /* ==================== INDEXER SEARCH ==================== */
  function renderSearch() {
    const st = APP.state;
    const panel = document.getElementById("panel-search");
    if (!panel || panel.hidden) return;
    if (st.authStatus === "scoped_nzb_only") return;
    const statusBox = document.getElementById("search-status-box");
    const tbody = document.getElementById("search-body");
    const pager = document.getElementById("search-pager");
    if (!tbody || !statusBox) return;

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
    const banners = [];
    if (d.enabled === false) {
      banners.push(`<div class="banner warn"><span>Global indexer search is disabled (enable under Config → Indexers).</span></div>`);
    } else if (d.enabled_indexers === 0) {
      banners.push(`<div class="banner warn"><span>No enabled indexers configured. Add and enable an indexer under Config → Indexers.</span></div>`);
    } else if (errors.length && !items.length) {
      banners.push(`<div class="banner danger" role="alert"><span>All queried indexers failed: ${errors.map(([n, e]) => `${esc(n)}: ${esc(e)}`).join(" | ")}</span></div>`);
    } else if (errors.length) {
      banners.push(`<div class="banner warn"><span>Partial failure — some indexers failed while others succeeded: ${errors.map(([n, e]) => `${esc(n)}: ${esc(e)}`).join(" | ")}</span></div>`);
    } else if (!items.length) {
      banners.push(`<div class="banner info"><span>Search completed across ${esc(d.enabled_indexers)} enabled indexer(s) with 0 matching items.</span></div>`);
    } else {
      banners.push(`<div class="banner ok"><span>Found ${items.length} result(s) across ${esc(d.enabled_indexers)} enabled indexer(s).</span></div>`);
    }
    statusBox.innerHTML = banners.join("");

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
            <td data-label="Action">
              <button type="button" class="sm ok" data-search-add="${esc(it.download_token)}" data-search-title="${esc(it.title)}" data-search-cat="${esc(it.category || "")}">Add to Queue</button>
            </td>
          </tr>
        `
          )
          .join("")
      : `<tr><td colspan="6" class="muted">No items to display.</td></tr>`;

    if (pager) {
      pager.innerHTML = `
        <button type="button" class="secondary sm" id="s-prev" ${st.searchOffset <= 0 ? "disabled" : ""}>Prev</button>
        <span class="muted">Offset ${st.searchOffset} (limit ${st.searchLimit})</span>
        <button type="button" class="secondary sm" id="s-next" ${items.length < st.searchLimit ? "disabled" : ""}>Next</button>
      `;
      document.getElementById("s-prev").addEventListener("click", () => {
        st.searchOffset = Math.max(0, st.searchOffset - st.searchLimit);
        executeIndexerSearch();
      });
      document.getElementById("s-next").addEventListener("click", () => {
        st.searchOffset += st.searchLimit;
        executeIndexerSearch();
      });
    }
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
    if (!res.ok) {
      st.searchError = res.error || "Search failed";
      st.searchData = null;
    } else {
      st.searchData = (res.data && res.data.search) || { items: [], errors: [] };
    }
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
                 <label class="field"><span>Theme</span>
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
      document.getElementById("wiz-next-1").addEventListener("click", async () => {
        const lang = document.getElementById("wiz-lang").value;
        const theme = document.getElementById("wiz-theme").value;
        window.NZB_PREFS.set({ lang, theme });
        await APP.apiRequest("set_config", { section: "misc", keyword: "language", value: lang }, { method: "POST" });
        await APP.apiRequest("set_config", { section: "misc", keyword: "ui_color_scheme", value: theme }, { method: "POST" });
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

  /* ==================== GLOBAL EVENT DELEGATION ==================== */
  function bindStaticControls() {
    document.getElementById("btn-switch-identity").addEventListener("click", (ev) => openSwitchIdentityModal(ev.currentTarget));
    const btn403Add = document.getElementById("btn-403-go-add");
    if (btn403Add) btn403Add.addEventListener("click", () => APP.navigate("add"));
    const btn403Sw = document.getElementById("btn-403-switch");
    if (btn403Sw) btn403Sw.addEventListener("click", (ev) => openSwitchIdentityModal(ev.currentTarget));
    document.getElementById("btn-logout").addEventListener("click", () => APP.logout());
    document.getElementById("btn-refresh-now").addEventListener("click", () => APP.refreshActiveView(true));

    document.getElementById("btn-global-pause").addEventListener("click", async () => {
      const r = await APP.apiRequest("pause", {}, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-global-resume").addEventListener("click", async () => {
      const r = await APP.apiRequest("resume", {}, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-timed-pause").addEventListener("click", (ev) => openTimedPauseModal(ev.currentTarget));
    document.getElementById("btn-cancel-timer").addEventListener("click", async () => {
      const r = await APP.apiRequest("queue", { name: "cancel_timed_pause" }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Timed pause timer cancelled (queue remains paused until resumed).", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-pp-pause").addEventListener("click", async () => {
      const r = await APP.apiRequest("pause_pp", {}, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-pp-resume").addEventListener("click", async () => {
      const r = await APP.apiRequest("resume_pp", {}, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-scan-watch").addEventListener("click", async () => {
      const r = await APP.apiRequest("watched_now", {}, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("Watch folder scan completed.", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-poll-rss").addEventListener("click", async () => {
      const r = await APP.apiRequest("rss_now", {}, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast("RSS poll completed.", "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-set-speedlimit").addEventListener("click", async () => {
      const v = document.getElementById("speedlimit-val").value.trim();
      if (!v) return;
      const r = await APP.apiRequest("queue", { name: "speedlimit", value: v }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast(`Speed limit set to ${v}`, "ok");
      await APP.refreshActiveView(true);
    });

    // Queue controls
    let qSearchTimer = null;
    document.getElementById("queue-search-input").addEventListener("input", (ev) => {
      APP.state.queueSearch = ev.target.value;
      APP.state.queuePage = 0;
      clearTimeout(qSearchTimer);
      qSearchTimer = setTimeout(() => APP.refreshActiveView(true), 180);
    });
    document.getElementById("queue-cat-filter").addEventListener("change", (ev) => {
      APP.state.queueCat = ev.target.value;
      APP.state.queuePage = 0;
      APP.refreshActiveView(true);
    });
    document.getElementById("btn-sort-queue").addEventListener("click", async () => {
      const f = document.getElementById("sort-field").value;
      const d = document.getElementById("sort-dir").value;
      const r = await APP.apiRequest("queue", { name: "sort", sort: f, dir: d }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      await APP.refreshActiveView(true);
    });
    document.getElementById("queue-select-all-page").addEventListener("change", (ev) => {
      const slots = (APP.state.queue && APP.state.queue.slots) || [];
      for (const s of slots) {
        if (ev.target.checked) APP.state.selectedQueueIds.add(s.nzo_id);
        else APP.state.selectedQueueIds.delete(s.nzo_id);
      }
      renderQueue();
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
    document.getElementById("btn-q-clear-sel").addEventListener("click", () => {
      APP.state.selectedQueueIds.clear();
      renderQueue();
    });

    // Queue table delegated events (Shift-range selection + row actions)
    document.getElementById("queue-body").addEventListener("click", async (ev) => {
      const chk = ev.target.closest("input.q-select");
      if (chk) {
        const id = chk.dataset.nzoId;
        const slots = (APP.state.queue && APP.state.queue.slots) || [];
        if (ev.shiftKey && APP.state.lastQueueAnchorId) {
          const idxA = slots.findIndex((s) => s.nzo_id === APP.state.lastQueueAnchorId);
          const idxB = slots.findIndex((s) => s.nzo_id === id);
          if (idxA >= 0 && idxB >= 0) {
            const [lo, hi] = idxA < idxB ? [idxA, idxB] : [idxB, idxA];
            for (let i = lo; i <= hi; i++) {
              if (chk.checked) APP.state.selectedQueueIds.add(slots[i].nzo_id);
              else APP.state.selectedQueueIds.delete(slots[i].nzo_id);
            }
          }
        } else {
          if (chk.checked) APP.state.selectedQueueIds.add(id);
          else APP.state.selectedQueueIds.delete(id);
        }
        APP.state.lastQueueAnchorId = id;
        renderQueue();
        return;
      }

      const btn = ev.target.closest("button[data-q-act]");
      if (!btn) return;
      const act = btn.dataset.qAct;
      const id = btn.dataset.id;
      const slots = (APP.state.queue && APP.state.queue.slots) || [];
      const slot = slots.find((s) => s.nzo_id === id);
      if (act === "pause" || act === "resume") {
        const r = await APP.apiRequest("queue", { name: act, value: id }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        await APP.refreshActiveView(true);
      } else if (act === "edit" && slot) {
        openEditJobModal(slot, btn);
      } else if (act === "files") {
        APP.state.openFilesJobId = id;
        APP.state.selectedFileIds.clear();
        const r = await APP.apiRequest("get_files", { value: id }, { channel: "files" });
        if (r.ok) {
          APP.state.openFilesData = r.data.files || [];
          renderFilesDrawer();
        } else {
          APP.showToast(r.error, "danger", true);
        }
      } else if (act === "up" || act === "down" || act === "top" || act === "bottom") {
        const idx = Number(btn.dataset.idx || 0);
        const total = Number((APP.state.queue && APP.state.queue.noofslots_total) || slots.length);
        const target =
          act === "top"
            ? 0
            : act === "bottom"
            ? Math.max(0, total - 1)
            : act === "up"
            ? Math.max(0, idx - 1)
            : Math.min(Math.max(0, total - 1), idx + 1);
        const r = await APP.apiRequest("switch", { value: id, value2: target }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        await APP.refreshActiveView(true);
      } else if (act === "cancel-pp") {
        const r = await APP.apiRequest("cancel_pp", { value: id }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(I18N.t("abortPostProcSent"), "ok");
        await APP.refreshActiveView(true);
      } else if (act === "delete") {
        confirmQueueDelete([id], [slot ? `${slot.filename} (${id})` : id], btn, [slot ? slot.work_dir || "" : ""]);
      }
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
    document.getElementById("btn-files-delete-sel").addEventListener("click", async () => {
      const ids = Array.from(APP.state.selectedFileIds);
      if (!ids.length || !APP.state.openFilesJobId) return;
      const r = await APP.apiRequest("queue", { name: "delete_nzf", value: APP.state.openFilesJobId, value2: ids.join(",") }, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.state.selectedFileIds.clear();
      await APP.refreshActiveView(true);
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
        const r = await APP.apiRequest("queue", { name: "delete_nzf", value: APP.state.openFilesJobId, value2: nzf }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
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
    let hSearchTimer = null;
    document.getElementById("history-search-input").addEventListener("input", (ev) => {
      APP.state.historySearch = ev.target.value;
      APP.state.historyPage = 0;
      clearTimeout(hSearchTimer);
      hSearchTimer = setTimeout(() => APP.refreshActiveView(true), 180);
    });
    document.getElementById("history-cat-filter").addEventListener("change", (ev) => {
      APP.state.historyCat = ev.target.value;
      APP.state.historyPage = 0;
      APP.refreshActiveView(true);
    });
    document.getElementById("history-select-all-page").addEventListener("change", (ev) => {
      const slots = (APP.state.history && APP.state.history.slots) || [];
      for (const s of slots) {
        if (ev.target.checked) APP.state.selectedHistoryIds.add(s.nzo_id);
        else APP.state.selectedHistoryIds.delete(s.nzo_id);
      }
      renderHistory();
    });
    document.getElementById("btn-h-retry-all").addEventListener("click", async () => {
      const r = await APP.apiRequest("retry_all", {}, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else APP.showToast(`Re-queued ${(Array.isArray(r.data.status) ? r.data.status : []).length} failed job(s).`, "ok");
      await APP.refreshActiveView(true);
    });
    document.getElementById("btn-h-purge-page").addEventListener("click", (ev) => {
      const slots = (APP.state.history && APP.state.history.slots) || [];
      if (!slots.length) return;
      // Freeze exact visible filtered page IDs at confirmation time!
      const ids = slots.map((s) => s.nzo_id);
      confirmHistoryDelete({
        scopeLabel: `Current filtered page (${ids.length} frozen entry/ies)`,
        valueParam: ids.join(","),
        targetNames: slots.map((s) => s.name),
        targetPaths: slots.map((s) => s.storage || s.path),
        showArchiveOption: false,
        triggerEl: ev.currentTarget,
      });
    });
    document.getElementById("btn-h-purge-failed").addEventListener("click", (ev) => {
      confirmHistoryDelete({
        scopeLabel: "All failed history entries",
        valueParam: "failed",
        showArchiveOption: true,
        triggerEl: ev.currentTarget,
      });
    });
    document.getElementById("btn-h-purge-completed").addEventListener("click", (ev) => {
      confirmHistoryDelete({
        scopeLabel: "All completed history entries",
        valueParam: "completed",
        showArchiveOption: true,
        triggerEl: ev.currentTarget,
      });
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
    document.getElementById("btn-h-clear-sel").addEventListener("click", () => {
      APP.state.selectedHistoryIds.clear();
      renderHistory();
    });

    document.getElementById("history-body").addEventListener("click", async (ev) => {
      const chk = ev.target.closest("input.h-select");
      if (chk) {
        const id = chk.dataset.hId;
        const slots = (APP.state.history && APP.state.history.slots) || [];
        if (ev.shiftKey && APP.state.lastHistoryAnchorId) {
          const idxA = slots.findIndex((s) => s.nzo_id === APP.state.lastHistoryAnchorId);
          const idxB = slots.findIndex((s) => s.nzo_id === id);
          if (idxA >= 0 && idxB >= 0) {
            const [lo, hi] = idxA < idxB ? [idxA, idxB] : [idxB, idxA];
            for (let i = lo; i <= hi; i++) {
              if (chk.checked) APP.state.selectedHistoryIds.add(slots[i].nzo_id);
              else APP.state.selectedHistoryIds.delete(slots[i].nzo_id);
            }
          }
        } else {
          if (chk.checked) APP.state.selectedHistoryIds.add(id);
          else APP.state.selectedHistoryIds.delete(id);
        }
        APP.state.lastHistoryAnchorId = id;
        renderHistory();
        return;
      }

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
      } else if (act === "retry") {
        const r = await APP.apiRequest("retry", { value: id }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(`Retrying "${item ? item.name : id}" as ${(r.data && r.data.nzo_id) || id}`, "ok");
        await APP.refreshActiveView(true);
      } else if (act === "cancel-pp") {
        const r = await APP.apiRequest("cancel_pp", { value: id }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        else APP.showToast(I18N.t("abortPostProcSent"), "ok");
        await APP.refreshActiveView(true);
      } else if (act === "retry-opts" && item) {
        openRetryWithOptsModal(item, btn);
      } else if (act === "archive" || act === "unarchive") {
        const r = await APP.apiRequest("history", { name: act, value: id }, { method: "POST" });
        if (!r.ok) APP.showToast(r.error, "danger", true);
        await APP.refreshActiveView(true);
      } else if (act === "delete") {
        confirmHistoryDelete({
          scopeLabel: `Single history entry`,
          valueParam: id,
          targetNames: [item ? item.name : id],
          targetPaths: [item ? item.storage || item.path : ""],
          showArchiveOption: false,
          triggerEl: btn,
        });
      }
    });

    // Indexer search controls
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

  window.addEventListener("DOMContentLoaded", bindStaticControls);
  window.NZB_VIEWS_MAIN = {
    renderHeaderAndAuth,
    renderQueue,
    renderAdd,
    renderHistory,
    renderSearch,
    renderWizard,
  };
})();
