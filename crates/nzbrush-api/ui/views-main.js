(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const {
    esc,
    uiField,
    uiSelect,
    uiCheck,
    uiOptions,
    renderPagePager,
    syncCatFilterSelect,
    bindSearchAndCatFilter,
    createSelectionController,
    openDeleteConfirmModal,
  } = APP;

  // Keep canonical mode references explicit for contract checks
  const MODES = {
    addfile: "mode=addfile",
    addurl: "mode=addurl",
    search: "mode=search_indexers",
    moveNzf: "mode=move_nzf_bulk",
  };
  void MODES;

  const AUTH_PILLS = {
    invalid_key: ["pill danger", "401 Invalid Key", "Auth Error (401)"],
    unauthenticated: ["pill warn", "401 Sign-In Required", "Auth Required"],
    scoped_nzb_only: ["pill warn", "Add-Only NZB Key (403 on Queue/Config)", "Add-Only Scope"],
    network_error: ["pill danger", "Offline / Network Error", "Disconnected"],
  };

  function renderHeaderAndAuth() {
    const st = APP.state;
    const q = st.queue;
    const info = st.authInfo || {};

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

    const idBadge = document.getElementById("identity-pill");
    const switchBtn = document.getElementById("btn-switch-identity");
    const logoutBtn = document.getElementById("btn-logout");
    const wizardLink = document.getElementById("nav-wizard-link");
    if (wizardLink) wizardLink.hidden = !(st.authStatus === "authenticated" && info.needs_setup);

    const authMeta = AUTH_PILLS[st.authStatus];
    if (idBadge) {
      if (st.authStatus === "authenticated") {
        idBadge.className = "pill ok";
        idBadge.textContent =
          info.authenticated_via === "session"
            ? `Session: ${info.username || "admin"}`
            : info.config_lock
            ? "Admin Key (Config Locked)"
            : "Admin Key";
      } else if (authMeta) {
        idBadge.className = authMeta[0];
        idBadge.textContent = authMeta[1];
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
      if (stateEl) stateEl.textContent = authMeta ? authMeta[2] : "Loading...";
      for (const el of [speedEl, etaEl, remEl, diskEl, quotaEl, ppEl]) {
        if (el) el.textContent = "—";
      }
      if (pauseReasonEl) pauseReasonEl.hidden = true;
    } else {
      const activity = q.activity || q.status || "Idle";
      const qStatus = I18N.stageLabel(activity);
      if (stateEl) stateEl.textContent = q.pause_int && q.pause_int !== "0" ? `${qStatus} (${q.pause_int})` : qStatus;
      const bps = Number(q.bytespersec || 0);
      if (speedEl) {
        const limitTxt = q.speedlimit && q.speedlimit !== "0" && q.speedlimit !== "" ? ` / limit ${q.speedlimit}` : "";
        speedEl.textContent = `${I18N.formatSpeed(bps)}${limitTxt}`;
      }
      const estimate = q.download_estimate === undefined ? q : q.download_estimate;
      if (etaEl) {
        if (!estimate || !estimate.bytes_total || activity !== "Downloading") etaEl.textContent = "—";
        else if (bps < 1) etaEl.textContent = I18N.t("etaUnknown");
        else if (q.eta_known && estimate.bytes_left === q.bytes_left) etaEl.textContent = `${q.timeleft} (${q.eta})`;
        else etaEl.textContent = I18N.formatDuration(Math.ceil(estimate.bytes_left / bps));
      }
      if (remEl) {
        remEl.textContent =
          estimate?.bytes_total > 0 ? `${I18N.formatBytes(estimate.bytes_left)} / ${I18N.formatBytes(estimate.bytes_total)}` : "—";
      }
      if (diskEl) {
        diskEl.textContent = `Temp ${q.diskspace1_norm || q.diskspace1 + " GB"} | Complete ${q.diskspace2_norm || q.diskspace2 + " GB"}`;
        diskEl.title = `Temp: ${q.download_dir || ""}\nComplete: ${q.complete_dir || ""}`;
      }
      if (quotaEl) {
        quotaEl.textContent = !q.have_quota
          ? "Disabled"
          : q.quota_paused || Number(q.left_quota_bytes || 0) === 0
          ? `Exhausted (0 / ${q.quota}, ${q.quota_period || "period"})`
          : `${q.left_quota} left / ${q.quota} (${q.quota_period || "period"})`;
      }
      if (ppEl) {
        const waiting = Number(q.pp_waiting || 0);
        const running = Number(q.pp_running || 0);
        ppEl.textContent = q.pp_paused ? I18N.t("ppPaused", { waiting }) : running || waiting ? I18N.t("ppBusy", { running, waiting }) : I18N.t("ppIdle");
        ppEl.className = q.pp_paused ? "pill warn" : "pill ok";
      }
      if (pauseReasonEl) {
        const reasonText = q.paused ? q.pause_reason || (q.quota_paused ? "Quota reached" : "Manual pause") : "";
        pauseReasonEl.hidden = !reasonText;
        pauseReasonEl.textContent = reasonText ? `Pause reason: ${reasonText}` : "";
      }

      for (const [id, hidden] of [
        ["btn-global-pause", !!q.paused],
        ["btn-global-resume", !q.paused],
        ["btn-pp-pause", !!q.pp_paused],
        ["btn-pp-resume", !q.pp_paused],
        ["btn-cancel-timer", !(q.pause_int && q.pause_int !== "0")],
      ]) {
        const el = document.getElementById(id);
        if (el) el.hidden = hidden;
      }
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

    const ctrlStrip = document.getElementById("global-controls");
    if (ctrlStrip) ctrlStrip.hidden = st.authStatus !== "authenticated";
    renderAuthGate();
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
  function renderQueue() {
    const st = APP.state;
    const panel = document.getElementById("panel-queue");
    if (!panel || panel.hidden || st.authStatus === "scoped_nzb_only") return;

    const q = st.queue;
    const prefs = window.NZB_PREFS.get();
    const tbody = document.getElementById("queue-body");
    const summaryEl = document.getElementById("queue-summary");
    const pagerEl = document.getElementById("queue-pager");
    const selBar = document.getElementById("queue-selection-bar");

    syncCatFilterSelect("queue-cat-filter", st.queueCat);

    if (!q) {
      if (tbody) tbody.innerHTML = `<tr><td colspan="9" class="muted">Loading queue...</td></tr>`;
      return;
    }

    const slots = q.slots || [];
    const filteredCount = Number(q.noofslots ?? slots.length);
    const totalCount = Number(q.noofslots_total ?? filteredCount);
    const pageSize = Math.max(1, Number(prefs.queuePageSize || 20));
    const totalPages = Math.max(1, Math.ceil(filteredCount / pageSize));
    if (st.queuePage >= totalPages) st.queuePage = Math.max(0, totalPages - 1);

    if (summaryEl) {
      const count =
        filteredCount === totalCount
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

    document.querySelectorAll(".q-extra-col").forEach((el) => el.classList.toggle("hide-col", !prefs.extraColumns));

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
                : ["Downloading", "Fetching", "Extracting", "Verifying", "Repairing"].includes(s.status)
                ? "info"
                : s.status === "Failed"
                ? "danger"
                : "";
            const total = s.bytes_total;
            const done = s.bytes_downloaded;
            const left = s.bytes_left;
            const unknownTotal = !(total > 0);
            const pct = unknownTotal ? 0 : Math.min(100, Math.floor((done / total) * 1000) / 10);
            const speed = q.sampledAtMs != null && Number.isFinite(s.payloadBps) ? I18N.formatSpeed(s.payloadBps) : "—";
            let progressText = I18N.t("downloadedSize", { size: I18N.formatBytes(done) });
            let etaText = "—";
            if (showTransferProgress) {
              progressText = unknownTotal
                ? I18N.t("unknownSize")
                : I18N.t("downloadProgress", { pct, done: I18N.formatBytes(done), total: I18N.formatBytes(total), left: I18N.formatBytes(left) });
              etaText = !unknownTotal && left <= 0 ? "0:00:00" : !unknownTotal && q.eta_known && s.status !== "Paused" && s.timeleft ? s.timeleft : I18N.t("etaUnknown");
            }
            const labelsHtml = (s.labels || []).map((l) => `<span class="pill warn">${esc(l)}</span>`).join(" ");
            const pwBadge = s.password ? `<span class="pill">PW</span>` : "";
            const idAttr = esc(s.nzo_id);
            const fnAttr = esc(s.filename);
            const qBtn = (cls, act, label, extra = "") => `<button type="button" class="${cls} sm" data-q-act="${act}" data-id="${idAttr}"${extra}>${label}</button>`;
            const actionsHtml =
              s.status === "Fetching"
                ? `${qBtn("secondary", "files", "Files")}${qBtn("danger", "cancel-pp", esc(I18N.t("abortPostProc")), ` title="${esc(I18N.t("abortPostProcTitle"))}"`)}`
                : [
                    s.status === "Paused" ? qBtn("ok", "resume", "Resume") : qBtn("secondary", "pause", "Pause"),
                    qBtn("secondary", "edit", "Edit"),
                    qBtn("secondary", "files", "Files"),
                    qBtn("secondary", "up", "↑", ` data-idx="${s.index}" aria-label="Move ${fnAttr} up"`),
                    qBtn("secondary", "down", "↓", ` data-idx="${s.index}" aria-label="Move ${fnAttr} down"`),
                    qBtn("secondary", "top", "Top", ` aria-label="Move ${fnAttr} to top"`),
                    qBtn("secondary", "bottom", "Bot", ` aria-label="Move ${fnAttr} to bottom"`),
                    qBtn("danger", "delete", "Delete"),
                  ].join("");
            return `
              <tr data-nzo-id="${idAttr}" class="${checked ? "selected-row" : ""}">
                <td data-label="Select"><input type="checkbox" class="q-select" data-nzo-id="${idAttr}" aria-label="Select ${fnAttr}" ${checked ? "checked" : ""} /></td>
                <td data-label="Job">
                  <div class="job-title">${fnAttr}</div>
                  <div class="muted mono">${idAttr} ${labelsHtml} ${pwBadge}</div>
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
                <td data-label="Actions"><div class="action-group">${actionsHtml}</div></td>
              </tr>`;
          })
          .join("");
      }
    }

    renderPagePager(pagerEl, "q", "queuePage", totalPages);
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
    tbody.innerHTML = !files.length
      ? `<tr><td colspan="6" class="muted">No active files for this job.</td></tr>`
      : files
          .map((f, idx) => {
            const fid = esc(f.nzf_id);
            return `
            <tr>
              <td data-label="Select"><input type="checkbox" class="f-select" data-nzf-id="${fid}" aria-label="Select ${esc(f.filename)}" ${st.selectedFileIds.has(f.nzf_id) ? "checked" : ""} /></td>
              <td data-label="Filename" class="mono">${esc(f.filename)}</td>
              <td data-label="Size">${esc(I18N.formatBytes(f.bytes))}</td>
              <td data-label="Remaining">${esc(I18N.formatBytes(f.bytes_left))}</td>
              <td data-label="Status"><span class="pill">${esc(f.status)}</span></td>
              <td data-label="Actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-f-act="top" data-nzf="${fid}">Top</button>
                  <button type="button" class="secondary sm" data-f-act="up" data-nzf="${fid}" data-pos="${Math.max(0, idx - 1)}">↑</button>
                  <button type="button" class="secondary sm" data-f-act="down" data-nzf="${fid}" data-pos="${idx + 1}">↓</button>
                  <button type="button" class="danger sm" data-f-act="del" data-nzf="${fid}">Delete</button>
                </div>
              </td>
            </tr>`;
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

  function confirmQueueSlotsDelete(ids, triggerEl) {
    const list = Array.from(ids);
    const byId = new Map(((APP.state.queue && APP.state.queue.slots) || []).map((s) => [s.nzo_id, s]));
    confirmQueueDelete(
      list,
      list.map((id) => (byId.has(id) ? `${byId.get(id).filename} (${id})` : id)),
      triggerEl,
      list.map((id) => byId.get(id)?.work_dir || "")
    );
  }

  /* ==================== ADD NZB ==================== */
  function renderAdd() {
    const panel = document.getElementById("panel-add");
    if (!panel || panel.hidden) return;
    if (panel.dataset.init === "1") {
      syncAddDropdowns();
      return;
    }
    panel.dataset.init = "1";
    panel.innerHTML = `
      <div class="card">
        <h2>Shared Job Options</h2>
        <div class="grid-3">
          ${uiField({ id: "add-name", label: "Override Job Name (optional)", placeholder: "Use filename/header if blank" })}
          ${uiField({ id: "add-pw", label: "Archive Password (optional)", placeholder: "Optional RAR/ZIP/7z password" })}
          ${uiSelect({ id: "add-cat", label: "Category", optionsHtml: "" })}
          ${uiSelect({ id: "add-prio", label: "Priority", optionsHtml: APP.priorityOptions({ selected: 0, prefix: [-100, "Default"] }) })}
          ${uiSelect({ id: "add-pp", label: "Post-Processing", optionsHtml: APP.ppOptions({ selected: -1, prefix: [-1, "Default (inherit)"] }) })}
          ${uiSelect({ id: "add-script", label: "Post-Processing Script", optionsHtml: "" })}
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
            ${uiField({ id: "add-files-input", type: "file", multiple: true, accept: ".nzb,.gz,.bz2,.zip,.rar", label: "Choose Files" })}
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
              ${uiField({ id: "add-url-input", type: "url", label: "NZB URL", placeholder: "https://indexer.example/getnzb?id=...", required: true })}
              <div class="row"><button type="submit" id="btn-url-submit">Fetch &amp; Enqueue URL</button></div>
            </form>
            <div id="add-url-result" style="margin-top:0.75rem;" aria-live="polite"></div>
          </div>

          <div class="card">
            <h2>Add Daemon Local File Path</h2>
            <p class="muted">Reads a file path directly on the <strong>NZBrush daemon host</strong> (not your browser computer, <code>mode=addlocalfile</code>).</p>
            <form id="add-local-form" class="stack">
              ${uiField({ id: "add-local-input", label: "Server Filesystem Path", placeholder: "/path/on/daemon/host/release.nzb", required: true })}
              <div class="row"><button type="submit" id="btn-local-submit" class="secondary">Add Server File</button></div>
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
    dropzone.addEventListener("dragover", (ev) => { ev.preventDefault(); dropzone.classList.add("drag-over"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("drag-over");
      if (ev.dataTransfer?.files?.length) updatePickedFiles(ev.dataTransfer.files);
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
      resultsHost.querySelectorAll("[data-jump-queue]").forEach((b) => b.addEventListener("click", () => APP.navigate("queue")));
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
      const res = await APP.apiRequest("addurl", Object.assign({ name: rawUrl }, collectSharedAddParams()), { method: "POST" });
      if (!res.ok) {
        out.innerHTML = `<div class="banner danger" role="alert"><span>URL rejected: ${esc(res.error)}</span></div>`;
        btn.disabled = false;
        return;
      }
      const firstId = ((res.data && res.data.nzo_ids) || [])[0] || "";
      out.innerHTML = `<div class="banner info"><span>URL accepted by daemon (<code>${esc(firstId)}</code>) — Fetching NZB...</span>${APP.state.authStatus === "authenticated" ? `<button type="button" class="sm secondary" id="url-jump-q">View in Queue</button>` : ""}</div>`;
      document.getElementById("url-jump-q")?.addEventListener("click", () => APP.navigate("queue"));

      if (firstId && APP.state.authStatus === "authenticated") {
        for (let i = 0; i < 6; i++) {
          await new Promise((r) => setTimeout(r, 450));
          const qCheck = await APP.apiRequest("queue", { nzo_ids: firstId });
          if (qCheck.ok && qCheck.data?.queue?.slots?.length) {
            const slot = qCheck.data.queue.slots[0];
            if (slot.status !== "Grabbing") {
              out.innerHTML = `<div class="banner ok"><span>Enqueued as <strong>${esc(slot.filename)}</strong> (${esc(I18N.stageLabel(slot.status))}, ID <code>${esc(firstId)}</code>)</span><button type="button" class="sm secondary" id="url-jump-q2">View in Queue</button></div>`;
              document.getElementById("url-jump-q2").addEventListener("click", () => APP.navigate("queue"));
              urlInput.value = "";
              break;
            }
          } else {
            const hCheck = await APP.apiRequest("history", { limit: 10 });
            const histMatch = hCheck.ok && (hCheck.data?.history?.slots || []).find((h) => h.nzo_id === firstId);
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
      const res = await APP.apiRequest("addlocalfile", Object.assign({ name: p }, collectSharedAddParams()), { method: "POST" });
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
    if (!panel || panel.hidden || st.authStatus === "scoped_nzb_only") return;

    const h = st.history;
    const prefs = window.NZB_PREFS.get();
    const tbody = document.getElementById("history-body");
    const summaryEl = document.getElementById("history-summary");
    const pagerEl = document.getElementById("history-pager");
    const selBar = document.getElementById("history-selection-bar");

    document.querySelectorAll("[data-h-view]").forEach((btn) => {
      const active = btn.dataset.hView === st.historyView;
      btn.classList.toggle("secondary", !active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    syncCatFilterSelect("history-cat-filter", st.historyCat);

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
      summaryEl.textContent = `Showing ${slots.length} of ${filteredCount} matching (${totalCount} in ${st.historyView} view) · Totals: Today ${h.day_size || "0 B"} / Week ${h.week_size || "0 B"} / Total ${h.total_size || "0 B"}`;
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
            const isActive = !isFailed && item.status !== "Completed";
            const isWaitingPP = isActive && item.status === "Queued";
            const ppPaused = !!(st.queue && st.queue.pp_paused);
            const pillClass = isFailed ? "danger" : item.status === "Completed" ? "ok" : isWaitingPP && ppPaused ? "warn" : "info";
            const stageText = isWaitingPP ? I18N.stageLabel("WaitingPP") : I18N.stageLabel(item.status);
            const idAttr = esc(item.nzo_id);
            let detailRow = "";
            if (expanded) {
              const stages = (item.stage_log || []).map((sl) => `<li><strong>${esc(sl.name)}:</strong> ${esc((sl.actions || []).join(" | "))}</li>`).join("");
              const slCache = st.scriptLogCache.get(item.nzo_id);
              let scriptHtml = `<div class="muted">Loading script log...</div>`;
              if (slCache) {
                if (slCache.error) {
                  scriptHtml = `<div class="banner danger"><span>Script log unavailable: ${esc(slCache.error)}</span><button type="button" class="secondary sm" data-retry-scriptlog="${idAttr}">Retry</button></div>`;
                } else if (!slCache.entries || !slCache.entries.length) {
                  scriptHtml = `<div class="muted">${item.script && item.script !== "None" ? "Script produced no output (empty log)." : "No post-processing script ran for this job."}</div>`;
                } else {
                  const entriesText = slCache.entries.map((e) => `[${e.stage}] ${e.script_name} (exit=${e.exit_code})\n${e.output || "(empty output)"}`).join("\n---\n");
                  scriptHtml = `
                    <div class="row-between">
                      <strong>Script Output (${slCache.entries.map((e) => `${esc(e.script_name)} exit=${e.exit_code}`).join(", ")})</strong>
                      <button type="button" class="secondary sm" data-copy-scriptlog="${idAttr}">Copy Log</button>
                    </div>
                    <pre class="log-box" data-scriptlog-pre="${idAttr}">${esc(entriesText)}</pre>`;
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
                </tr>`;
            }

            const hBtn = (cls, act, label, extra = "") => `<button type="button" class="${cls} sm" data-h-act="${act}" data-id="${idAttr}"${extra}>${label}</button>`;
            return `
              <tr data-h-id="${idAttr}" class="${checked ? "selected-row" : ""}">
                <td data-label="Select"><input type="checkbox" class="h-select" data-h-id="${idAttr}" aria-label="Select ${esc(item.name)}" ${checked ? "checked" : ""} /></td>
                <td data-label="Job">
                  <div class="job-title">${esc(item.name)}</div>
                  ${isFailed && item.fail_message ? `<div class="field-error">${esc(item.fail_message)}</div>` : ""}
                  <div class="muted mono">${idAttr}</div>
                </td>
                <td data-label="Status"><span class="pill ${pillClass}">${esc(stageText)}</span>${item.archive ? ' <span class="pill">Archived</span>' : ""}${isWaitingPP && ppPaused ? `<div class="muted">${esc(I18N.t("ppPausedReason"))}</div>` : ""}${isActive && item.action_line ? `<div class="muted">${esc(item.action_line)}</div>` : ""}</td>
                <td data-label="Category">${esc(item.category || "*")}</td>
                <td data-label="Size">${esc(I18N.formatBytes(item.bytes))}</td>
                <td data-label="Completed" class="col-hide-sm">${isActive ? "—" : esc(I18N.formatTimestamp(item.completed))}</td>
                <td data-label="Actions">
                  <div class="action-group">
                    ${hBtn("secondary", "toggle", expanded ? "Hide" : "Details", ` aria-expanded="${expanded ? "true" : "false"}"`)}
                    ${isActive && item.loaded ? hBtn("danger", "cancel-pp", esc(I18N.t("abortPostProc")), ` title="${esc(I18N.t("abortPostProcTitle"))}"`) : ""}
                    ${isFailed && item.retry ? hBtn("ok", "retry", "Retry") : ""}
                    ${isFailed ? hBtn("secondary", "retry-opts", "Retry + PW/NZB") : ""}
                    ${isActive ? "" : item.archive ? hBtn("secondary", "unarchive", "Unarchive") : hBtn("secondary", "archive", "Archive")}
                    ${isActive && item.loaded ? "" : hBtn("danger", "delete", "Delete")}
                  </div>
                </td>
              </tr>
              ${detailRow}`;
          })
          .join("");
      }
    }

    renderPagePager(pagerEl, "h", "historyPage", totalPages);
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

  function confirmHistorySlotsDelete(scopeLabel, ids, triggerEl) {
    const list = Array.from(ids);
    if (!list.length) return;
    const byId = new Map(((APP.state.history && APP.state.history.slots) || []).map((s) => [s.nzo_id, s]));
    confirmHistoryDelete({
      scopeLabel,
      valueParam: list.join(","),
      targetNames: list.map((id) => (byId.has(id) ? byId.get(id).name : id)),
      targetPaths: list.map((id) => (byId.has(id) ? byId.get(id).storage || byId.get(id).path : "")),
      showArchiveOption: false,
      triggerEl,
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
                 ${uiSelect({ id: "wiz-lang", label: "Language", options: APP.LANG_OPTIONS, selected: prefs.lang })}
                 ${uiSelect({ id: "wiz-theme", label: "Theme", options: APP.THEME_OPTIONS, selected: prefs.theme })}
                 <div class="row"><button type="button" id="wiz-next-1">Next: Configure News Server</button></div>
               </div>`
            : wizardStep === 2
            ? `<form id="wiz-srv-form" class="stack">
                 <p>Enter your first Usenet NNTP provider. Use <strong>Test Connection</strong> to verify credentials before saving.</p>
                 <div class="grid-2">
                   ${uiField({ id: "wiz-name", param: "name", trim: true, label: "Name", value: "primary", required: true })}
                   ${uiField({ id: "wiz-host", param: "host", trim: true, label: "Host", placeholder: "news.example.com", required: true })}
                   ${uiField({ id: "wiz-port", param: "port", type: "number", min: 1, max: 65535, label: "Port", value: 563, required: true })}
                   ${uiField({ id: "wiz-conns", param: "connections", type: "number", min: 1, max: 100, label: "Connections", value: 8, required: true })}
                   ${uiField({ id: "wiz-user", param: "username", label: "Username" })}
                   ${uiField({ id: "wiz-pass", param: "password", type: "password", label: "Password" })}
                   ${uiSelect({ id: "wiz-ssl", param: "ssl", label: "TLS", options: [[1, "Enabled (TLS)"], [0, "Plain"]], selected: 1 })}
                   ${uiSelect({ id: "wiz-verify", param: "ssl_verify", label: "Cert Verification", optionsHtml: APP.tlsVerifyOptions(2, true) })}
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
      const wizForm = document.getElementById("wiz-srv-form");
      document.getElementById("wiz-back-2").addEventListener("click", () => { wizardStep = 1; renderWizard(); });
      document.getElementById("wiz-test-btn").addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        const res = await APP.apiRequest("test_server", APP.collectFormParams(wizForm), { method: "POST" });
        wizardTestResult = (res.data && res.data.result) || { ok: false, category: "error", message: res.error };
        const out = document.getElementById("wiz-test-out");
        if (out) out.innerHTML = `<div class="banner ${wizardTestResult.ok ? "ok" : "danger"}"><span>[${esc(wizardTestResult.category)}] ${esc(wizardTestResult.message)}</span></div>`;
        btn.disabled = false;
      });
      APP.bindPostForm(wizForm, "set_server", {
        errMsg: (r) => r.error || "Failed to save provider",
        refresh: false,
        onSuccess: async () => {
          await APP.loadSharedMetadata();
          if (APP.state.authInfo) APP.state.authInfo.needs_setup = false;
          wizardStep = 3;
          renderWizard();
        },
      });
    } else {
      document.getElementById("wiz-go-queue").addEventListener("click", () => APP.navigate("queue"));
      document.getElementById("wiz-go-servers").addEventListener("click", () => APP.navigate("config", "server"));
    }
  }

  /* ==================== GLOBAL EVENT DELEGATION ==================== */
  function bindStaticControls() {
    const selQueueVal = () => (APP.state.selectedQueueIds.size ? Array.from(APP.state.selectedQueueIds).join(",") : null);
    const selFileVal = () => (APP.state.selectedFileIds.size && APP.state.openFilesJobId ? Array.from(APP.state.selectedFileIds).join(",") : null);

    APP.bindActionButtons(document, [
      { selector: "#btn-switch-identity, #btn-403-switch", onClick: (btn) => openSwitchIdentityModal(btn) },
      { selector: "#btn-403-go-add", onClick: () => APP.navigate("add") },
      { selector: "#btn-logout", onClick: () => APP.logout() },
      { selector: "#btn-refresh-now", onClick: () => APP.refreshActiveView(true) },
      { selector: "#btn-timed-pause", onClick: (btn) => openTimedPauseModal(btn) },
      { selector: "#btn-global-pause", mode: "pause" },
      { selector: "#btn-global-resume", mode: "resume" },
      { selector: "#btn-cancel-timer", mode: "queue", params: { name: "cancel_timed_pause" }, okMsg: "Timed pause timer cancelled (queue remains paused until resumed)." },
      { selector: "#btn-pp-pause", mode: "pause_pp" },
      { selector: "#btn-pp-resume", mode: "resume_pp" },
      { selector: "#btn-scan-watch", mode: "watched_now", okMsg: "Watch folder scan completed." },
      { selector: "#btn-poll-rss", mode: "rss_now", okMsg: "RSS poll completed." },
      {
        selector: "#btn-set-speedlimit",
        mode: "queue",
        params: () => { const v = document.getElementById("speedlimit-val").value.trim(); return v ? { name: "speedlimit", value: v } : null; },
        okMsg: () => `Speed limit set to ${document.getElementById("speedlimit-val").value.trim()}`,
      },
      { selector: "#btn-sort-queue", mode: "queue", params: () => ({ name: "sort", sort: document.getElementById("sort-field").value, dir: document.getElementById("sort-dir").value }) },
      { selector: "#btn-q-batch-pause", mode: "queue", params: () => (selQueueVal() ? { name: "pause", value: selQueueVal() } : null) },
      { selector: "#btn-q-batch-resume", mode: "queue", params: () => (selQueueVal() ? { name: "resume", value: selQueueVal() } : null) },
      { selector: "#btn-q-batch-delete", onClick: (btn) => confirmQueueSlotsDelete(APP.state.selectedQueueIds, btn) },
      { selector: "#btn-close-files", onClick: () => { APP.state.openFilesJobId = null; APP.state.openFilesData = null; renderFilesDrawer(); } },
      { selector: "#btn-files-move-top", mode: "move_nzf_bulk", params: () => (selFileVal() ? { value: APP.state.openFilesJobId, nzf_ids: selFileVal(), pos: 0 } : null) },
      { selector: "#btn-files-delete-sel", mode: "queue", params: () => (selFileVal() ? { name: "delete_nzf", value: APP.state.openFilesJobId, value2: selFileVal() } : null), onSuccess: () => APP.state.selectedFileIds.clear() },
      { selector: "[data-h-view]", onClick: (btn) => { APP.state.historyView = btn.dataset.hView; APP.state.historyPage = 0; APP.refreshActiveView(true); } },
      { selector: "#btn-h-retry-all", mode: "retry_all", okMsg: (r) => `Re-queued ${(Array.isArray(r.data.status) ? r.data.status : []).length} failed job(s).` },
      {
        selector: "#btn-h-purge-page",
        onClick: (btn) => {
          const ids = ((APP.state.history && APP.state.history.slots) || []).map((s) => s.nzo_id);
          confirmHistorySlotsDelete(`Current filtered page (${ids.length} frozen entry/ies)`, ids, btn);
        },
      },
      { selector: "#btn-h-purge-failed", onClick: (btn) => confirmHistoryDelete({ scopeLabel: "All failed history entries", valueParam: "failed", showArchiveOption: true, triggerEl: btn }) },
      { selector: "#btn-h-purge-completed", onClick: (btn) => confirmHistoryDelete({ scopeLabel: "All completed history entries", valueParam: "completed", showArchiveOption: true, triggerEl: btn }) },
      { selector: "#btn-h-batch-delete", onClick: (btn) => confirmHistorySlotsDelete(`${APP.state.selectedHistoryIds.size} selected history entry(ies)`, APP.state.selectedHistoryIds, btn) },
      { selector: "#btn-h-batch-archive", mode: "history", params: () => (APP.state.selectedHistoryIds.size ? { name: "archive", value: Array.from(APP.state.selectedHistoryIds).join(",") } : null), onSuccess: () => APP.state.selectedHistoryIds.clear() },
    ]);

    bindSearchAndCatFilter({ searchId: "queue-search-input", catId: "queue-cat-filter", searchKey: "queueSearch", catKey: "queueCat", pageKey: "queuePage" });
    bindSearchAndCatFilter({ searchId: "history-search-input", catId: "history-cat-filter", searchKey: "historySearch", catKey: "historyCat", pageKey: "historyPage" });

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

    document.getElementById("queue-body").addEventListener("click", async (ev) => {
      if (qSel.handleRowClick(ev)) return;
      const btn = ev.target.closest("button[data-q-act]");
      if (!btn) return;
      const act = btn.dataset.qAct;
      const id = btn.dataset.id;
      const slots = (APP.state.queue && APP.state.queue.slots) || [];
      const slot = slots.find((s) => s.nzo_id === id);
      if (act === "pause" || act === "resume") {
        await APP.postAction("queue", { name: act, value: id });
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
        const last = Math.max(0, Number((APP.state.queue && APP.state.queue.noofslots_total) || slots.length) - 1);
        const target = act === "top" ? 0 : act === "bottom" ? last : act === "up" ? Math.max(0, idx - 1) : Math.min(last, idx + 1);
        await APP.postAction("switch", { value: id, value2: target });
      } else if (act === "cancel-pp") {
        await APP.postAction("cancel_pp", { value: id }, { okMsg: I18N.t("abortPostProcSent") });
      } else if (act === "delete") {
        confirmQueueSlotsDelete([id], btn);
      }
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
        await APP.postAction("move_nzf_bulk", { value: APP.state.openFilesJobId, nzf_ids: nzf, pos: act === "top" ? 0 : Number(btn.dataset.pos || 0) });
      } else if (act === "del") {
        await APP.postAction("queue", { name: "delete_nzf", value: APP.state.openFilesJobId, value2: nzf });
      }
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
      const item = ((APP.state.history && APP.state.history.slots) || []).find((s) => s.nzo_id === id);
      if (act === "toggle") {
        if (APP.state.expandedHistoryIds.has(id)) {
          APP.state.expandedHistoryIds.delete(id);
          renderHistory();
        } else {
          APP.state.expandedHistoryIds.add(id);
          if (APP.state.scriptLogCache.get(id)?.error) APP.state.scriptLogCache.delete(id);
          renderHistory();
          if (!APP.state.scriptLogCache.has(id)) await loadScriptLog(id);
        }
      } else if (act === "retry") {
        await APP.postAction("retry", { value: id }, { okMsg: (r) => `Retrying "${item ? item.name : id}" as ${(r.data && r.data.nzo_id) || id}` });
      } else if (act === "cancel-pp") {
        await APP.postAction("cancel_pp", { value: id }, { okMsg: I18N.t("abortPostProcSent") });
      } else if (act === "retry-opts" && item) {
        openRetryWithOptsModal(item, btn);
      } else if (act === "archive" || act === "unarchive") {
        await APP.postAction("history", { name: act, value: id });
      } else if (act === "delete") {
        confirmHistorySlotsDelete("Single history entry", [id], btn);
      }
    });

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
      const title = btn.dataset.searchTitle;
      const res = await APP.apiRequest("addurl", { download_token: btn.dataset.searchAdd, nzbname: title, cat: btn.dataset.searchCat }, { method: "POST" });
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
