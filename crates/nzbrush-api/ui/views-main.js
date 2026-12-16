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
    migratePreview: "mode=migrate_preview",
    migrateApply: "mode=migrate_apply",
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
      title: `${I18N.t("Temporary folder")}: ${tempNorm}${q.download_dir ? ` (${q.download_dir})` : ""}\n${I18N.t("Completed folder")}: ${doneNorm}${q.complete_dir ? ` (${q.complete_dir})` : ""}`,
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
          ? ["warn", I18N.t("identityNzbKey")]
          : st.authStatus === "invalid_key"
          ? ["danger", I18N.t("401 Invalid key")]
          : st.authStatus === "unauthenticated"
          ? ["warn", I18N.t("Sign-in required")]
          : st.authStatus === "network_error"
          ? ["danger", I18N.t("Offline")]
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
            ? I18N.t("Auth Required")
            : st.authStatus === "invalid_key"
            ? I18N.t("Auth Error (401)")
            : st.authStatus === "scoped_nzb_only"
            ? I18N.t("Add-Only Scope")
            : st.authStatus === "network_error"
            ? I18N.t("Disconnected")
            : I18N.t("loading");
      }
      if (etaEl) etaEl.title = "";
      for (const el of [speedEl, etaEl, remEl, diskEl, quotaEl, ppEl]) setMetric(el, "—", false);
      if (pauseReasonEl) pauseReasonEl.hidden = true;
    } else {
      const activity = q.activity || q.status || "Idle";
      const downloading = activity === "Downloading" && !q.paused && !q.quota_paused;
      const qStatus = I18N.stageLabel(activity);
      if (stateEl) {
        stateEl.textContent = q.pause_int && q.pause_int !== "0" ? `${qStatus} · ${q.pause_int}` : qStatus;
      }
      const bps = downloading ? (q.rate ? q.rate.bps ?? 0 : Number(q.bytespersec || 0)) : 0;
      const etaBps = q.rate ? q.rate.etaBps : bps;
      const limited = q.speedlimit && q.speedlimit !== "0" && q.speedlimit !== "";
      // Speed matters while data moves; a set limit is worth seeing even when idle.
      const limitTxt = limited ? ` · ${I18N.t("limitShort", { limit: q.speedlimit })}` : "";
      const speedText = downloading && q.rate && q.rate.bps == null ? "—" : I18N.formatSpeed(bps);
      setMetric(speedEl, `${speedText}${limitTxt}`, downloading || bps > 0 || limited);

      const estimate = q.download_estimate === undefined ? q : q.download_estimate;
      let etaText = "—";
      if (estimate && estimate.bytes_total && downloading && etaBps != null) {
        if (etaBps < 1) etaText = I18N.t("etaUnknown");
        else if (!q.rate && q.eta_known && estimate.bytes_left === q.bytes_left) etaText = q.timeleft;
        else etaText = I18N.formatDuration(Math.ceil(estimate.bytes_left / etaBps));
      }
      setMetric(etaEl, etaText, downloading && !!estimate?.bytes_total);
      if (etaEl) etaEl.title = downloading && estimate && etaBps >= 1
        ? I18N.formatTimestamp(Math.floor(Date.now() / 1000) + Math.ceil(estimate.bytes_left / etaBps)) : "";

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
        const reasonText = q.paused ? notableReason(q.pause_reason || (q.quota_paused ? I18N.t("Quota reached") : "")) : "";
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
      let title = I18N.t("Not synced yet");
      if (st.lastSyncError) {
        tone = "danger";
        text = I18N.t("syncFailed");
        title = `${I18N.t("syncFailed")} (${st.lastSyncAt ? I18N.t("lastUpdated") + " " + I18N.formatTimestamp(st.lastSyncAt) : I18N.t("never synced")}): ${st.lastSyncError}`;
      } else if (st.lastSyncAt) {
        tone = secs > 0 ? "live" : "idle";
        // With auto-refresh on, a running clock is noise: the dot says "live".
        text = secs > 0 ? "" : `${I18N.t("lastUpdated")} ${I18N.formatTimestamp(st.lastSyncAt)}`;
        title = `${I18N.t("lastUpdated")}: ${I18N.formatTimestamp(st.lastSyncAt)} (${secs > 0 ? I18N.t("Refresh every {n} seconds", { n: secs }) : I18N.t("manual refresh")})`;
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
        onSelect: () => postAndRefresh("queue", { name: "cancel_timed_pause" }, I18N.t("Timed pause timer cancelled (queue remains paused until resumed).")),
      },
      q.pp_paused
        ? { label: I18N.t("resumePp"), onSelect: () => postAndRefresh("resume_pp") }
        : { label: I18N.t("pausePp"), onSelect: () => postAndRefresh("pause_pp") },
      { sep: true },
      { label: I18N.t("scanWatch"), onSelect: () => postAndRefresh("watched_now", {}, I18N.t("Watch folder scan completed.")) },
      { label: I18N.t("pollRss"), onSelect: () => postAndRefresh("rss_now", {}, I18N.t("RSS poll completed.")) },
    ], { align: "start" });
  }

  function renderAuthGate() {
    const gate = document.getElementById("auth-gate");
    if (!gate || gate.hidden) return;
    const st = APP.state;
    const info = st.authInfo || {};

    const isInvalid = st.authStatus === "invalid_key";
    const isNetErr = st.authStatus === "network_error";
    const noCreds = info.credentials_configured === false;
    const title = noCreds
      ? I18N.t("Local Initialization Required")
      : I18N.t(isInvalid ? "authInvalidTitle" : isNetErr ? "authNetworkTitle" : "authRequiredTitle");
    const badgeClass = noCreds || isInvalid || isNetErr ? "danger" : "warn";
    const statusDetail = st.authError || I18N.t("HTTP 401 — credentials required before loading queue, history, or providers.");

    const sig = `${I18N.getLang()}|${st.authStatus}|${st.authError}|${info.has_web_login ? 1 : 0}|${noCreds ? 0 : 1}`;
    if (gate.dataset.sig === sig) return;
    gate.dataset.sig = sig;

    gate.innerHTML = `
      <div class="card" style="max-width:620px;margin:1.5rem auto;">
        <div class="row-between" style="margin-bottom:0.75rem;">
          <h2 style="margin:0;">${esc(title)}</h2>
          <span class="pill ${badgeClass}">${esc(isNetErr ? I18N.t("Offline") : I18N.t("HTTP 401"))}</span>
        </div>
        <div class="banner ${badgeClass}" role="alert">
          <span>${esc(statusDetail)}</span>
          ${isNetErr || noCreds ? `<button type="button" id="auth-retry-net">${esc(I18N.t("Retry Connection"))}</button>` : ""}
        </div>
        ${
          noCreds
            ? `<p class="muted">${esc(I18N.t("Credentials must be configured locally on the host before this Web UI can be unlocked. Once configured, reload or retry below."))}</p>`
            : `<p class="muted">${esc(I18N.t("authHint"))}</p>
        <ul class="muted" style="margin:0.4rem 0 1rem;padding-inline-start:1.25rem;">
          <li><strong>${esc(I18N.t("Admin API Key"))}</strong>${esc(I18N.t(": Full access to Queue, History, Search, Status, and Configuration (respecting Config Lock & exposure rules)."))}</li>
          <li><strong>${esc(I18N.t("Add-Only NZB Key"))}</strong>${esc(I18N.t(": Can submit NZB files/URLs only; Queue, History, and Config return HTTP 403."))}</li>
          <li><strong>${esc(I18N.t("Web Login Session"))}</strong>: ${info.has_web_login ? I18N.t("Enabled on this instance (HttpOnly session cookie).") : I18N.t("Not enabled on this instance (can be configured under Config → General).")}</li>
        </ul>
        <form id="auth-key-form" class="stack">
          ${uiField({ id: "auth-key-input", type: "password", autocomplete: "current-password", label: I18N.t("API Key or NZB Key"), value: st.apiKey, placeholder: I18N.t("Enter API key or NZB-only key") })}
          <div class="row">
            <button type="submit" id="auth-key-submit">${esc(I18N.t("authSaveKey"))}</button>
            <button type="button" class="secondary" id="auth-key-clear">${esc(I18N.t("Clear Key"))}</button>
          </div>
        </form>
        ${
          info.has_web_login
            ? `<hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" />
               <form id="auth-login-form" class="stack">
                 <h3 style="margin:0;">${esc(I18N.t("Web Account Sign-In"))}</h3>
                 <div class="grid-2">
                   ${uiField({ id: "login-user", autocomplete: "username", label: I18N.t("Username"), required: true })}
                   ${uiField({ id: "login-pass", type: "password", autocomplete: "current-password", label: I18N.t("Password"), required: true })}
                 </div>
                 <div id="login-err" class="field-error" role="alert"></div>
                 <div class="row"><button type="submit" id="login-submit">${esc(I18N.t("Sign In with Web Session"))}</button></div>
               </form>`
            : ""
        }`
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
        if (errEl) errEl.textContent = res.error || I18N.t("Sign-in failed");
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
      <p class="muted">${esc(I18N.t("Switching identity immediately clears all loaded queue, history, provider, and form data before authenticating with the new key."))}</p>
      ${uiField({ id: "switch-key-val", type: "password", label: I18N.t("New API Key or NZB Key"), placeholder: I18N.t("Enter new API key") })}
    `;
    APP.openModal({
      title: I18N.t("authSwitchId"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        { label: I18N.t("Apply Key"), className: "ok", id: "modal-apply-key", onClick: async () => { await APP.setApiKey(document.getElementById("switch-key-val").value); } },
      ],
    });
  }

  function openTimedPauseModal(triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p class="muted">${esc(I18N.t("Pause global downloads for a preset or custom duration. Downloads resume automatically when the timer expires. Post-processing remains independent."))}</p>
      <div class="row">${[5, 15, 30, 60].map((m) => `<button type="button" class="secondary" data-pause-mins="${m}">${esc(I18N.t("{n} min", { n: m }))}</button>`).join("")}</div>
      ${uiField({ id: "custom-pause-mins", type: "number", min: 1, max: 10080, label: I18N.t("Custom Duration (minutes)"), value: 10 })}
    `;
    const dlg = APP.openModal({
      title: I18N.t("Timed Global Download Pause"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        { label: I18N.t("Pause Indefinitely"), className: "warn", onClick: () => APP.postAction("pause", {}, { okMsg: I18N.t("Global downloads paused") }) },
        {
          label: I18N.t("Start Timed Pause"),
          className: "ok",
          id: "modal-confirm-timed-pause",
          onClick: async () => {
            const mins = Number(document.getElementById("custom-pause-mins").value || 0);
            if (!Number.isFinite(mins) || mins < 1) {
              APP.showToast(I18N.t("Enter a valid positive number of minutes"), "danger", true);
              return true;
            }
            const m = Math.floor(mins);
            await APP.postAction("pause", { value: String(m) }, { okMsg: I18N.t("Downloads paused for {n} minutes", { n: m }) });
          },
        },
      ],
    });
    dlg.querySelectorAll("[data-pause-mins]").forEach((btn) => {
      btn.addEventListener("click", () =>
        APP.postAction("pause", { value: btn.dataset.pauseMins }, {
          okMsg: I18N.t("Downloads paused for {n} minutes", { n: btn.dataset.pauseMins }),
          onSuccess: () => APP.closeModal(false),
        })
      );
    });
  }

  /* ==================== QUEUE ==================== */
  // Category filter: a funnel icon at rest that grows the chosen category's name while
  // a filter is on, and disappears when no categories are configured. Runs on every
  // render, so it only touches the DOM when something changed.
  function syncCatFilter(btn, cats, current, onReset, opts = {}) {
    if (!btn) return;
    const allCats = Array.isArray(cats) ? cats : [];
    const real = allCats.filter((c) => c !== "*");
    if (current !== "*" && !real.includes(current)) {
      // The category was removed from the config while it was the active filter.
      onReset();
      current = "*";
    }
    const visible = opts.showWhenAny ? allCats.length > 0 : real.length > 0;
    const active = current !== "*";
    const label = active ? I18N.t("categoryFilterOn", { cat: current }) : I18N.t("filterByCategory");
    const sig = `${visible}|${current}|${label}`;
    if (btn.dataset.sig === sig) return;
    btn.dataset.sig = sig;
    btn.hidden = !visible;
    btn.classList.toggle("is-active", active);
    btn.classList.toggle("icon-btn", !active);
    btn.querySelector(".filter-cat-label").textContent = active ? current : "";
    btn.setAttribute("aria-label", label);
    btn.title = label;
  }

  function openCatFilterMenu(trigger, current, onPick) {
    const cats = (APP.state.cats || []).filter((c) => c !== "*");
    APP.openMenu(
      trigger,
      [
        { heading: I18N.t("filterByCategory") },
        { label: I18N.t("allCategories"), selected: current === "*", onSelect: () => onPick("*") },
        ...(cats.length
          ? [{ sep: true }, ...cats.map((c) => ({ label: c, selected: current === c, onSelect: () => onPick(c) }))]
          : []),
      ],
      { listbox: true, label: I18N.t("filterByCategory") }
    );
  }

  let lastQueueBodyHtml = null;
  let lastFilesBodyHtml = null;
  let lastHistoryBodyHtml = null;
  let lastWizardRenderKey = null;
  let historyBatchRetrying = false;
  const selectedHistoryMeta = new Map();
  const selectedQueueMeta = new Map();
  let activeQueueDrag = null;
  let pendingQueueRenderAfterDrag = false;
  const inlinePwEditors = new Map();
  let inlinePwComposing = false;
  let inlinePwComposingScope = "";
  let pendingQueueRenderAfterCompose = false;
  let pendingHistoryRenderAfterCompose = false;

  function cssEsc(val) {
    const s = String(val ?? "");
    return typeof CSS !== "undefined" && typeof CSS.escape === "function"
      ? CSS.escape(s)
      : s.replace(/["\\]/g, "\\$&");
  }

  function canSlotMoveUp(slot, totalCount, fallbackIdx = -1) {
    if (!slot || slot.status === "Fetching") return false;
    if (typeof slot.can_move_up === "boolean") return slot.can_move_up;
    void totalCount;
    const idx = slot.index != null ? Number(slot.index) : fallbackIdx >= 0 ? fallbackIdx : 0;
    return idx > 0;
  }

  function canSlotMoveDown(slot, totalCount, fallbackIdx = -1) {
    if (!slot || slot.status === "Fetching") return false;
    if (typeof slot.can_move_down === "boolean") return slot.can_move_down;
    const idx = slot.index != null ? Number(slot.index) : fallbackIdx >= 0 ? fallbackIdx : 0;
    return idx < Math.max(0, Number(totalCount || 0) - 1);
  }

  function isPasswordFailure(msg) {
    return /archive requires a password|tried password sources:/i.test(String(msg || ""));
  }

  function queueSlotNeedsPassword(slot) {
    if (!slot) return false;
    if (typeof slot.needs_password === "boolean") return slot.needs_password;
    return slot.status === "Paused" && isPasswordFailure(slot.fail_message);
  }

  function historyItemNeedsPassword(item) {
    if (!item) return false;
    if (typeof item.needs_password === "boolean") return item.needs_password;
    return (
      String(item.status || "").toLowerCase() === "failed" &&
      Boolean(item.can_repostprocess || item.retry) &&
      isPasswordFailure(item.fail_message)
    );
  }

  function renderInlinePasswordHtml(scope, id, openLabel, submitLabel) {
    const pwKey = `${scope}:${id}`;
    const actAttr = scope === "q" ? "data-q-act" : "data-h-act";
    const ed = inlinePwEditors.get(pwKey);
    if (!ed) {
      return `<div class="inline-pw-bar"><button type="button" class="secondary sm inline-pw-open" ${actAttr}="inline-pw" data-id="${esc(id)}">${esc(openLabel)}</button></div>`;
    }
    return `<div class="inline-pw-form" data-pw-scope="${esc(scope)}" data-id="${esc(id)}"><div class="inline-pw-row"><input type="password" class="inline-pw-input sm" data-pw-input="${esc(pwKey)}" autocomplete="new-password" aria-label="${esc(I18N.t("Archive password"))}" placeholder="${esc(I18N.t("Enter decryption password"))}" value="${esc(ed.draft)}" ${ed.busy ? "disabled" : ""} /><button type="button" class="ok sm" data-pw-act="submit" data-pw-scope="${esc(scope)}" data-id="${esc(id)}" ${ed.busy ? "disabled" : ""}>${esc(submitLabel)}</button><button type="button" class="secondary sm" data-pw-act="cancel" data-pw-scope="${esc(scope)}" data-id="${esc(id)}" ${ed.busy ? "disabled" : ""}>${esc(I18N.t("cancel"))}</button></div>${ed.error ? `<div class="field-error" role="alert">${esc(ed.error)}</div>` : ""}</div>`;
  }

  function captureActiveDragHandle(tbody) {
    const ae = document.activeElement;
    if (!ae || !ae.dataset || !ae.dataset.dragId) return null;
    if (tbody && typeof tbody.contains === "function" && !tbody.contains(ae)) return null;
    return String(ae.dataset.dragId);
  }

  function focusQueueDragHandle(tbody, id) {
    if (!id) return;
    const scoped =
      tbody && typeof tbody.querySelector === "function"
        ? tbody.querySelector(`.q-drag-handle[data-drag-id="${cssEsc(id)}"]`)
        : null;
    const el =
      (scoped && scoped.dataset && scoped.dataset.dragId === id ? scoped : null) ||
      document.querySelector(`.q-drag-handle[data-drag-id="${cssEsc(id)}"]`);
    if (!el || el.disabled || typeof el.focus !== "function") return;
    try {
      el.focus({ preventScroll: true });
    } catch {
      try {
        el.focus();
      } catch {}
    }
  }

  function captureActivePwSelection(scopePrefix, tbody) {
    const ae = document.activeElement;
    if (!ae || !ae.dataset || !ae.dataset.pwInput) return null;
    const pwKey = String(ae.dataset.pwInput);
    if (!pwKey.startsWith(scopePrefix)) return null;
    if (tbody && typeof tbody.contains === "function" && !tbody.contains(ae)) return null;
    let start = null;
    let end = null;
    try {
      start = ae.selectionStart;
      end = ae.selectionEnd;
    } catch {}
    return { pwKey, start, end };
  }

  function restoreActivePwSelection(tbody, saved) {
    if (!saved || !tbody || typeof tbody.querySelector !== "function") return;
    const el = tbody.querySelector(`input[data-pw-input="${cssEsc(saved.pwKey)}"]`);
    if (!el || !el.dataset || el.dataset.pwInput !== saved.pwKey) return;
    try {
      el.focus({ preventScroll: true });
    } catch {
      try {
        el.focus();
      } catch {}
    }
    if (typeof saved.start === "number" && typeof saved.end === "number" && typeof el.setSelectionRange === "function") {
      try {
        el.setSelectionRange(saved.start, saved.end);
      } catch {}
    }
  }

  function isActivePwComposingInTbody(scope, tbody) {
    if (!inlinePwComposing) return false;
    if (inlinePwComposingScope === scope) return true;
    return captureActivePwSelection(`${scope}:`, tbody) !== null;
  }

  function focusInlinePasswordInput(pwKey) {
    const tbody = document.getElementById(pwKey.startsWith("q:") ? "queue-body" : "history-body");
    const scoped =
      tbody && typeof tbody.querySelector === "function"
        ? tbody.querySelector(`input[data-pw-input="${cssEsc(pwKey)}"]`)
        : null;
    const inp =
      (scoped && scoped.dataset && scoped.dataset.pwInput === pwKey ? scoped : null) ||
      document.querySelector(`input[data-pw-input="${cssEsc(pwKey)}"]`);
    if (inp && typeof inp.focus === "function") {
      try {
        inp.focus({ preventScroll: true });
      } catch {
        try {
          inp.focus();
        } catch {}
      }
    }
  }

  function localizeQueueMoveError(raw) {
    const s = typeof raw === "string" ? raw.trim() : "";
    if (!s) return "";
    if (/priority tier/i.test(s)) {
      return I18N.t("Cannot reorder across different priority tiers; change priority first.");
    }
    return I18N.message(s);
  }

  function pruneInlinePwEditors(scopePrefix, slotMap, totalCount, needsFn) {
    for (const [pwKey, ed] of Array.from(inlinePwEditors.entries())) {
      if (!pwKey.startsWith(scopePrefix) || ed.busy) continue;
      const entry = slotMap.get(pwKey.slice(scopePrefix.length));
      if (totalCount === 0 || (entry && !needsFn(entry)) || (!entry && !ed.draft)) {
        inlinePwEditors.delete(pwKey);
      }
    }
    while (inlinePwEditors.size > 32) {
      const victim = Array.from(inlinePwEditors.entries()).find(([, v]) => !v.busy);
      if (!victim) break;
      inlinePwEditors.delete(victim[0]);
    }
  }

  function openInlinePassword(scope, id) {
    const pwKey = `${scope}:${id}`;
    if (!inlinePwEditors.has(pwKey)) {
      inlinePwEditors.set(pwKey, { draft: "", busy: false, error: "" });
    }
    if (scope === "q") renderQueue();
    else renderHistory();
    focusInlinePasswordInput(pwKey);
  }

  function closeInlinePassword(scope, id) {
    const pwKey = `${scope}:${id}`;
    const ed = inlinePwEditors.get(pwKey);
    if (ed && ed.busy) return;
    inlinePwEditors.delete(pwKey);
    if (inlinePwComposing && inlinePwComposingScope === scope) {
      inlinePwComposing = false;
      inlinePwComposingScope = "";
    }
    if (scope === "q") renderQueue();
    else renderHistory();
    const tbody = document.getElementById(scope === "q" ? "queue-body" : "history-body");
    const openBtn =
      (tbody &&
        typeof tbody.querySelector === "function" &&
        tbody.querySelector(`.inline-pw-open[data-id="${cssEsc(id)}"]`)) ||
      document.querySelector(`.inline-pw-open[data-id="${cssEsc(id)}"]`);
    if (openBtn && openBtn.dataset && openBtn.dataset.id === id && typeof openBtn.focus === "function") {
      try {
        openBtn.focus({ preventScroll: true });
      } catch {
        try {
          openBtn.focus();
        } catch {}
      }
    }
  }

  async function submitInlinePassword(scope, id) {
    const pwKey = `${scope}:${id}`;
    const ed = inlinePwEditors.get(pwKey);
    if (!ed || ed.busy) return;

    const tbody = document.getElementById(scope === "q" ? "queue-body" : "history-body");
    const domInput =
      tbody && typeof tbody.querySelector === "function"
        ? tbody.querySelector(`input[data-pw-input="${cssEsc(pwKey)}"]`)
        : null;
    if (domInput && domInput.dataset && domInput.dataset.pwInput === pwKey && typeof domInput.value === "string") {
      ed.draft = domInput.value;
    }

    const rawPw = String(ed.draft ?? "");
    if (!rawPw.trim()) {
      ed.error = I18N.t("Please enter an archive password.");
      if (scope === "q") renderQueue();
      else renderHistory();
      focusInlinePasswordInput(pwKey);
      return;
    }

    const reqIdentitySeq = APP.getIdentitySeq();
    ed.busy = true;
    ed.error = "";
    if (scope === "q") renderQueue();
    else renderHistory();

    if (scope === "q") {
      const slots = (APP.state.queue && APP.state.queue.slots) || [];
      const slot = slots.find((s) => s.nzo_id === id);
      const res = await APP.apiRequest("retry", { value: id, password: rawPw }, { method: "POST" });
      if (res.stale || APP.getIdentitySeq() !== reqIdentitySeq || res.httpStatus === 401 || res.status === 401) return;
      if (!res.ok) {
        const cur = inlinePwEditors.get(pwKey);
        if (cur) {
          cur.busy = false;
          cur.error = res.error || I18N.t("Retry failed");
        }
        renderQueue();
        focusInlinePasswordInput(pwKey);
        return;
      }
      inlinePwEditors.delete(pwKey);
      APP.showToast(
        I18N.t("Password saved; resuming “{name}”", { name: slot ? slot.filename : id }),
        "ok"
      );
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    } else {
      const slots = (APP.state.history && APP.state.history.slots) || [];
      const item = slots.find((s) => s.nzo_id === id);
      const postprocOnly = Boolean(item && item.can_repostprocess);
      const params = { value: id, password: rawPw };
      if (postprocOnly) params.postproc_only = 1;
      const res = await APP.apiRequest("retry", params, { method: "POST" });
      if (res.stale || APP.getIdentitySeq() !== reqIdentitySeq || res.httpStatus === 401 || res.status === 401) return;
      if (!res.ok) {
        const cur = inlinePwEditors.get(pwKey);
        if (cur) {
          cur.busy = false;
          cur.error = res.error || I18N.t("Retry failed");
        }
        renderHistory();
        focusInlinePasswordInput(pwKey);
        return;
      }
      forgetHistoryItem(id);
      const targetName = item ? item.name : id;
      const targetId = (res.data && res.data.nzo_id) || id;
      APP.showToast(
        postprocOnly
          ? I18N.t("Re-running post-processing for “{name}” (ID: {id})", { name: targetName, id: targetId })
          : I18N.t("Retrying “{name}” (ID: {id})", { name: targetName, id: targetId }),
        "ok"
      );
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    }
  }

  function clearQueueDropIndicators(tbody) {
    if (!tbody || typeof tbody.querySelectorAll !== "function") return;
    tbody.querySelectorAll(".q-drop-before, .q-drop-after, .q-drop-invalid").forEach((el) => {
      el.classList.remove("q-drop-before", "q-drop-after", "q-drop-invalid");
    });
  }

  function finishQueueDrag(tbody, flushDeferred = true) {
    if (tbody && typeof tbody.querySelectorAll === "function") {
      tbody.querySelectorAll(".q-dragging, .q-drop-before, .q-drop-after, .q-drop-invalid").forEach((el) => {
        el.classList.remove("q-dragging", "q-drop-before", "q-drop-after", "q-drop-invalid");
      });
    }
    activeQueueDrag = null;
    if (flushDeferred && pendingQueueRenderAfterDrag) {
      pendingQueueRenderAfterDrag = false;
      renderQueue();
    }
  }

  function bindInlinePasswordEvents(tbody, scope) {
    if (!tbody) return;
    const findPwInput = (ev) =>
      (ev.target && typeof ev.target.closest === "function" && ev.target.closest(".inline-pw-input")) ||
      (ev.target && ev.target.dataset && ev.target.dataset.pwInput ? ev.target : null);

    tbody.addEventListener("compositionstart", (ev) => {
      if (!findPwInput(ev)) return;
      inlinePwComposing = true;
      inlinePwComposingScope = scope;
    });
    tbody.addEventListener("compositionend", (ev) => {
      const inp = findPwInput(ev);
      if (inp && inp.dataset && inp.dataset.pwInput) {
        const ed = inlinePwEditors.get(inp.dataset.pwInput);
        if (ed && typeof inp.value === "string") ed.draft = inp.value;
      }
      if (!inlinePwComposing) return;
      inlinePwComposing = false;
      inlinePwComposingScope = "";
      if (scope === "q" && pendingQueueRenderAfterCompose) {
        pendingQueueRenderAfterCompose = false;
        renderQueue();
      } else if (scope === "h" && pendingHistoryRenderAfterCompose) {
        pendingHistoryRenderAfterCompose = false;
        renderHistory();
      }
    });
    tbody.addEventListener("focusout", (ev) => {
      if (!findPwInput(ev) || !inlinePwComposing || inlinePwComposingScope !== scope) return;
      inlinePwComposing = false;
      inlinePwComposingScope = "";
      if (scope === "q" && pendingQueueRenderAfterCompose) {
        pendingQueueRenderAfterCompose = false;
        renderQueue();
      } else if (scope === "h" && pendingHistoryRenderAfterCompose) {
        pendingHistoryRenderAfterCompose = false;
        renderHistory();
      }
    });
    tbody.addEventListener("input", (ev) => {
      const inp = findPwInput(ev);
      if (!inp || !inp.dataset || !inp.dataset.pwInput) return;
      const pwKey = inp.dataset.pwInput;
      const ed = inlinePwEditors.get(pwKey);
      if (!ed) return;
      ed.draft = String(inp.value ?? "");
      if (ed.error) {
        ed.error = "";
        const form = typeof inp.closest === "function" ? inp.closest(".inline-pw-form") : null;
        const errEl = form && typeof form.querySelector === "function" ? form.querySelector('.field-error[role="alert"]') : null;
        if (errEl && typeof errEl.remove === "function") errEl.remove();
        if (scope === "q") lastQueueBodyHtml = null;
        else lastHistoryBodyHtml = null;
      }
    });
    tbody.addEventListener("keydown", (ev) => {
      const inp = findPwInput(ev);
      if (!inp || !inp.dataset || !inp.dataset.pwInput) return;
      if (ev.isComposing || inlinePwComposing) return;
      const id = inp.dataset.pwInput.slice(2);
      if (ev.key === "Enter") {
        ev.preventDefault();
        submitInlinePassword(scope, id);
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
        closeInlinePassword(scope, id);
      }
    });
  }

  function syncQueueBatchControls(cats) {
    const catSel = document.getElementById("q-batch-cat");
    if (catSel) {
      const catList = Array.isArray(cats) && cats.length ? cats : ["*"];
      const lang = I18N.getLang();
      const sig = `${lang}|${catList.join("\0")}`;
      if (catSel.dataset.sig !== sig) {
        const prev = catSel.value;
        const selected = catList.includes(prev) ? prev : catList[0];
        catSel.dataset.sig = sig;
        catSel.innerHTML = uiOptions(
          catList.map((c) => [c, c === "*" ? I18N.t("Default (*)") : c]),
          selected
        );
        catSel.value = selected;
      }
    }
    const prioSel = document.getElementById("q-batch-prio");
    if (prioSel) {
      const lang = I18N.getLang();
      if (prioSel.dataset.sig !== lang) {
        const prev = prioSel.value !== "" && prioSel.value != null ? String(prioSel.value) : "0";
        prioSel.dataset.sig = lang;
        prioSel.innerHTML = APP.priorityOptions({ selected: prev, withCode: false });
        prioSel.value = prev;
      }
    }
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
      const loadingHtml = `<tr><td colspan="8" class="muted">${esc(I18N.t("Loading queue..."))}</td></tr>`;
      if (tbody && lastQueueBodyHtml !== loadingHtml) {
        lastQueueBodyHtml = loadingHtml;
        tbody.innerHTML = loadingHtml;
      }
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

    const qSlotById = new Map(slots.map((s) => [s.nzo_id, s]));
    for (const id of Array.from(selectedQueueMeta.keys())) {
      if (!st.selectedQueueIds.has(id)) selectedQueueMeta.delete(id);
    }
    slots.forEach((s, idx) => {
      if (st.selectedQueueIds.has(s.nzo_id)) {
        selectedQueueMeta.set(s.nzo_id, {
          priority: String(s.priority || "Normal"),
          status: s.status,
          index: Number(s.index ?? idx),
        });
      }
    });
    pruneInlinePwEditors("q:", qSlotById, totalCount, queueSlotNeedsPassword);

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
      if (cnt) cnt.textContent = I18N.t("{n} jobs selected", { n });
      syncQueueBatchControls(st.cats);
    }

    // Update table header extra columns
    document.querySelectorAll(".q-extra-col").forEach((el) => {
      el.classList.toggle("hide-col", !prefs.extraColumns);
    });

    if (tbody) {
      const nextQueueHtml = !slots.length
        ? (() => {
            const ppJobs = Number(q.pp_waiting || 0) + Number(q.pp_running || 0);
            const msg =
              totalCount > 0
                ? I18N.t("No queue jobs match the current search/category filter.")
                : ppJobs > 0
                ? I18N.t("Queue empty. Post-processing {n} jobs (see History).", { n: ppJobs })
                : I18N.t("Queue is empty.");
            return `<tr><td colspan="8" class="muted">${esc(msg)}</td></tr>`;
          })()
        : slots
            .map((s, rowIdx) => {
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
              const speed = q.sampledAtMs != null && Number.isFinite(s.rate?.bps)
                ? I18N.formatSpeed(s.rate?.bps) : "—";
              let progressText = I18N.t("downloadedSize", { size: I18N.formatBytes(done) });
              // An ETA only means something for a job that will actually move; paused and
              // waiting rows show a dash instead of "Unknown".
              let etaText = "";
              if (showTransferProgress) {
                progressText = unknownTotal ? I18N.t("unknownSize") : I18N.t("downloadProgress", {
                  pct, done: I18N.formatBytes(done), total: I18N.formatBytes(total),
                });
                if (!unknownTotal && left <= 0) etaText = "0:00:00";
                else if (!unknownTotal && s.rate?.etaBps >= 1) etaText = I18N.formatDuration(Math.ceil(left / s.rate.etaBps));
                else if (!unknownTotal && !s.rate && !q.paused && !q.quota_paused && q.eta_known && s.status !== "Paused" && s.timeleft) etaText = s.timeleft;
                else if (activity === "Downloading" && (!s.rate || s.rate.etaBps != null)) etaText = I18N.t("etaUnknown");
              }
              const prio = String(s.priority || "Normal");
              const prioHtml = prio !== "Normal" && prio !== "Paused" ? ` <span class="pill">${esc(I18N.priority(prio))}</span>` : "";
              const labelsHtml = (s.labels || []).map((l) => `<span class="pill warn">${esc(l)}</span>`).join(" ");
              const pwBadge = s.password ? `<span class="pill">PW</span>` : "";
              const isPaused = s.status === "Paused";
              // A PAR2 volume fetch belongs to post-processing: it can be aborted, not paused,
              // moved or deleted from the queue.
              const isFetching = s.status === "Fetching";
              const name = esc(s.filename);
              const menuKey = `q:${s.nzo_id}`;
              const menuBtn = `<button type="button" class="ghost icon-btn sm" data-q-act="menu" data-id="${esc(s.nzo_id)}" data-menu-key="${esc(menuKey)}" aria-haspopup="menu" aria-expanded="${APP.isMenuOpen(menuKey) ? "true" : "false"}" aria-label="${esc(I18N.t("More actions"))} ${name}" title="${esc(I18N.t("More actions"))}"><svg class="icon" aria-hidden="true"><use href="#i-more"/></svg></button>`;
              const actionsHtml = isFetching
                ? menuBtn
                : `${
                    isPaused
                      ? `<button type="button" class="ghost icon-btn sm" data-q-act="resume" data-id="${esc(s.nzo_id)}" aria-label="${esc(I18N.t("resumeDownloads"))} ${name}" title="${esc(I18N.t("resumeDownloads"))}"><svg class="icon" aria-hidden="true"><use href="#i-play"/></svg></button>`
                      : `<button type="button" class="ghost icon-btn sm" data-q-act="pause" data-id="${esc(s.nzo_id)}" aria-label="${esc(I18N.t("pauseDownloads"))} ${name}" title="${esc(I18N.t("pauseDownloads"))}"><svg class="icon" aria-hidden="true"><use href="#i-pause"/></svg></button>`
                  }${menuBtn}`;
              const cat = s.cat && s.cat !== "*" ? esc(s.cat) : `<span class="muted">—</span>`;
              const meta = [labelsHtml, pwBadge].filter(Boolean).join(" ");
              const script = s.script && s.script !== "None" && s.script !== "Default" ? s.script : "";
              const canUp = canSlotMoveUp(s, totalCount, rowIdx);
              const canDown = canSlotMoveDown(s, totalCount, rowIdx);
              const canReorderRow = !isFetching && (canUp || canDown);
              const needsPw = queueSlotNeedsPassword(s);
              const inlinePwHtml = needsPw
                ? renderInlinePasswordHtml("q", s.nzo_id, I18N.t("Enter Password & Resume"), I18N.t("resumeDownloads"))
                : "";
              const dragTitle = esc(I18N.t("Drag to reorder (or use Arrow keys)"));
              return `
                <tr data-nzo-id="${esc(s.nzo_id)}" data-prio="${esc(prio)}" data-movable="${!isFetching ? "1" : "0"}" class="${checked ? "selected-row" : ""}">
                  <td data-label="${esc(I18N.t("Select"))}">
                    <button type="button" class="plain q-drag-handle" data-drag-id="${esc(s.nzo_id)}" draggable="${canReorderRow ? "true" : "false"}" ${canReorderRow ? "" : "disabled"} aria-label="${dragTitle} ${name}" title="${dragTitle}"><svg class="icon" aria-hidden="true"><use href="#i-grip"/></svg></button>
                    <input type="checkbox" class="q-select" data-nzo-id="${esc(s.nzo_id)}" aria-label="${esc(I18N.t("Select"))} ${name}" ${checked ? "checked" : ""} />
                  </td>
                  <td data-label="${esc(I18N.t("Job"))}">
                    <div class="job-title" title="${esc(s.nzo_id)}">${name}</div>
                    ${meta ? `<div class="job-meta">${meta}</div>` : ""}
                    ${s.fail_message ? `<div class="field-error">${esc(s.fail_message)}</div>` : ""}
                    ${inlinePwHtml}
                  </td>
                  <td data-label="${esc(I18N.t("Stage"))}"><span class="pill ${pillClass}">${esc(stage)}</span>${prioHtml}</td>
                  <td data-label="${esc(I18N.t("Category"))}"${s.cat && s.cat !== "*" ? "" : ` class="cell-empty"`}>${cat}</td>
                  <td data-label="${esc(I18N.t("Progress"))}">
                    <div>${esc(progressText)}</div>
                    ${showTransferProgress ? `<div class="progress-bar" aria-hidden="true"><div class="progress-fill ${unknownTotal ? "indeterminate" : ""}" style="width:${unknownTotal ? 40 : pct}%"></div></div>` : ""}
                    ${activity === "Downloading" ? `<div class="muted" title="${esc(I18N.t("speedHint"))}">${esc(I18N.t("downloadSpeed", { speed }))}</div>` : ""}
                    ${s.direct_unpack ? `<div class="muted">${esc(I18N.t("directUnpackProgress", { progress: s.direct_unpack }))}</div>` : ""}
                  </td>
                  <td data-label="${esc(I18N.t("downloadEta"))}"${etaText ? "" : ` class="cell-empty"`}>${etaText ? esc(etaText) : `<span class="muted">—</span>`}</td>
                  <td data-label="${esc(I18N.t("Age / Script"))}" class="q-extra-col ${prefs.extraColumns ? "" : "hide-col"} col-hide-sm">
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
      if (activeQueueDrag) {
        pendingQueueRenderAfterDrag = true;
      } else if (isActivePwComposingInTbody("q", tbody)) {
        pendingQueueRenderAfterCompose = true;
      } else if (nextQueueHtml !== lastQueueBodyHtml) {
        const savedPwSel = captureActivePwSelection("q:", tbody);
        const savedDragId = savedPwSel ? null : captureActiveDragHandle(tbody);
        lastQueueBodyHtml = nextQueueHtml;
        tbody.innerHTML = nextQueueHtml;
        restoreActivePwSelection(tbody, savedPwSel);
        if (savedDragId) focusQueueDragHandle(tbody, savedDragId);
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
    const nextFilesHtml = !files.length
      ? `<tr><td colspan="6" class="muted">${esc(I18N.t("No active files for this job."))}</td></tr>`
      : files
          .map((f, idx) => {
            const checked = st.selectedFileIds.has(f.nzf_id);
            return `
              <tr>
                <td data-label="${esc(I18N.t("Select"))}"><input type="checkbox" class="f-select" data-nzf-id="${esc(f.nzf_id)}" aria-label="${esc(I18N.t("Select"))} ${esc(f.filename)}" ${checked ? "checked" : ""} /></td>
                <td data-label="${esc(I18N.t("Filename"))}" class="mono">${esc(f.filename)}</td>
                <td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(f.bytes))}</td>
                <td data-label="${esc(I18N.t("transferRemaining"))}">${esc(I18N.formatBytes(f.bytes_left))}</td>
                <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill">${esc(f.status)}</span></td>
                <td data-label="${esc(I18N.t("Actions"))}">
                  <div class="action-group">
                    <button type="button" class="secondary sm" data-f-act="top" data-nzf="${esc(f.nzf_id)}">${esc(I18N.t("Top"))}</button>
                    <button type="button" class="secondary sm" data-f-act="up" data-nzf="${esc(f.nzf_id)}" data-pos="${Math.max(0, idx - 1)}">↑</button>
                    <button type="button" class="secondary sm" data-f-act="down" data-nzf="${esc(f.nzf_id)}" data-pos="${idx + 1}">↓</button>
                    <button type="button" class="secondary danger sm" data-f-act="del" data-nzf="${esc(f.nzf_id)}" title="${esc(I18N.t("fileSkipHint"))}">${esc(I18N.t("fileSkip"))}</button>
                  </div>
                </td>
              </tr>
            `;
          })
          .join("");
    if (nextFilesHtml !== lastFilesBodyHtml) {
      lastFilesBodyHtml = nextFilesHtml;
      tbody.innerHTML = nextFilesHtml;
    }
  }

  function openEditJobModal(slot, triggerEl) {
    const st = APP.state;
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <div class="muted mono">${esc(I18N.t("Job ID"))}: ${esc(slot.nzo_id)}</div>
      ${uiField({ id: "edit-job-name", label: I18N.t("Job Name"), value: slot.filename })}
      ${uiField({ id: "edit-job-pw", label: I18N.t("Archive Password"), value: slot.password || "", placeholder: I18N.t("Leave empty for none") })}
      <div class="grid-2">
        ${uiSelect({ id: "edit-job-cat", label: I18N.t("Category"), options: st.cats, selected: slot.cat })}
        ${uiSelect({ id: "edit-job-prio", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: slot.priority, withCode: false, matchLabel: true }) })}
        ${uiSelect({ id: "edit-job-pp", label: I18N.t("statusPostProcessing"), optionsHtml: APP.ppOptions({ selected: Number(slot.pp) }) })}
        ${uiSelect({ id: "edit-job-script", label: I18N.t("Script"), options: I18N.scriptOptions(st.scripts), selected: slot.script || "None" })}
      </div>
    `;
    APP.openModal({
      title: I18N.t("Edit job: {name}", { name: slot.filename }),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        {
          label: I18N.t("Save Changes"),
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
              APP.showToast(I18N.t("Job update failed: {error}", { error: errs.join("; ") }), "danger", true);
              return true;
            }
            APP.showToast(I18N.t("Updated {name}", { name: newName || slot.filename }), "ok");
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
      title: I18N.t("Confirm deletion ({n})", { n: idList.length }),
      headerHtml: `<p>${esc(I18N.t("Remove {n} jobs from the active queue?", { n: idList.length }))}</p>`,
      names,
      paths,
      pathHeadingHtml: `${esc(I18N.t("Working folders deleted if selected"))} (<code>del_files=1</code>)`,
      optionsHtml:
        uiCheck({ type: "radio", name: "q-del-mode", value: "0", checked: true, labelHtml: `<strong>${esc(I18N.t("Remove from queue only"))}</strong> ${esc(I18N.t("— keep downloaded working files on disk ("))}<code>del_files=0</code>)` }) +
        uiCheck({ type: "radio", name: "q-del-mode", value: "1", labelHtml: `<strong>${esc(I18N.t("Remove from queue AND delete working files on disk"))}</strong> (<code>del_files=1</code>)` }),
      feedbackId: "q-del-feedback",
      cancelId: "modal-cancel-delete",
      confirmId: "modal-confirm-delete",
      confirmLabel: I18N.t("Confirm Delete"),
      triggerEl,
      mode: "queue",
      buildParams: (wrap) => ({ name: "delete", value: idList.join(","), del_files: wrap.querySelector('input[name="q-del-mode"]:checked').value }),
      partialRecordLabel: I18N.t("queue record removed, but disk files NOT deleted"),
      defaultErrMsg: I18N.t("Delete failed"),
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
          ? I18N.t("Deleted {n} jobs and their working files.", { n: idList.length })
          : I18N.t("Removed {n} jobs. Working files kept.", { n: idList.length }),
    });
  }

  /* ==================== ADD NZB ==================== */
  const pickedFiles = new WeakMap();

  function renderAdd() {
    const st = APP.state;
    const panel = document.getElementById("panel-add");
    if (!panel || panel.hidden) return;
    if (panel.dataset.init === I18N.getLang()) {
      // Refresh dynamic category & script dropdowns without clobbering user input!
      syncAddDropdowns();
      return;
    }
    // A language change rebuilds the labels. Preserve the pending draft, including dropped files.
    const draft = Array.from(panel.querySelectorAll("input:not([type=file]), select"), (el) => [el.id, el.value]);
    const files = pickedFiles.get(panel.querySelector("#add-files-input"));
    const expanded = Array.from(panel.querySelectorAll("details"), (el) => el.open);
    panel.dataset.init = I18N.getLang();
    // One card, ordered by how often each path is used: drop/pick files, paste a URL,
    // then the rarely-touched job options and server-path import folded away.
    panel.innerHTML = `
      <div class="card add-card stack">
        <h2>${esc(I18N.t("navAdd"))}</h2>
        <form id="add-file-form" class="stack">
          <input id="add-files-input" class="sr-only" type="file" multiple accept=".nzb,.gz,.bz2,.zip,.rar" tabindex="-1" aria-hidden="true" />
          <div id="add-dropzone" class="dropzone" tabindex="0" role="button" aria-describedby="dropzone-summary">
            <div><strong>${esc(I18N.t("Drop NZB files here"))}</strong> ${esc(I18N.t("or click to choose"))}</div>
            <div class="muted" id="dropzone-summary">${esc(I18N.t(".nzb, .nzb.gz, .nzb.bz2, .zip or .rar"))}</div>
          </div>
          <div class="row" id="add-file-actions" hidden>
            <button type="submit" id="btn-upload-submit">${esc(I18N.t("Add files"))}</button>
            <button type="button" class="ghost" id="btn-upload-clear">${esc(I18N.t("Clear"))}</button>
          </div>
        </form>
        <div id="add-file-results" class="stack" aria-live="polite"></div>

        <form id="add-url-form" class="add-url-row" autocomplete="off">
          <label class="sr-only" for="add-url-input">${esc(I18N.t("NZB URL"))}</label>
          <input id="add-url-input" type="url" placeholder="${esc(I18N.t("…or paste an NZB URL"))}" required />
          <button type="submit" id="btn-url-submit" class="secondary">${esc(I18N.t("Add URL"))}</button>
        </form>
        <div id="add-url-result" aria-live="polite"></div>

        <details class="disclosure" id="add-options">
          <summary><span>${esc(I18N.t("Job options"))}</span> <span class="muted" id="add-options-summary"></span></summary>
          <div class="grid-3">
            <label class="field"><span>${esc(I18N.t("Job name"))}</span><input id="add-name" type="text" placeholder="${esc(I18N.t("From the file name"))}" /></label>
            <label class="field"><span>${esc(I18N.t("Archive password"))}</span><input id="add-pw" type="text" placeholder="${esc(I18N.t("Optional"))}" autocomplete="off" /></label>
            <label class="field"><span>${esc(I18N.t("Category"))}</span><select id="add-cat"></select></label>
            ${uiSelect({ id: "add-prio", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: 0, prefix: [-100, I18N.t("Default")] }) })}
            ${uiSelect({ id: "add-pp", label: I18N.t("statusPostProcessing"), optionsHtml: APP.ppOptions({ selected: -1, prefix: [-1, I18N.t("Default (inherit)")] }) })}
            <label class="field"><span>${esc(I18N.t("Script"))}</span><select id="add-script"></select></label>
          </div>
        </details>

        <details class="disclosure">
          <summary><span>${esc(I18N.t("Add a file already on the server"))}</span></summary>
          <form id="add-local-form" class="stack">
            <label class="field">
              <span>${esc(I18N.t("Path on the NZBrush host"))}</span>
              <input id="add-local-input" type="text" placeholder="/path/on/server/release.nzb" required />
            </label>
            <div class="row">
              <button type="submit" id="btn-local-submit" class="secondary">${esc(I18N.t("Add server file"))}</button>
            </div>
          </form>
          <div id="add-local-result" aria-live="polite"></div>
        </details>
      </div>
    `;
    syncAddDropdowns();

    for (const [id, value] of draft) {
      const el = document.getElementById(id);
      if (el) el.value = value;
    }
    panel.querySelectorAll("details").forEach((el, i) => { el.open = !!expanded[i]; });
    let queuedLocalFiles = [];
    const fileInput = document.getElementById("add-files-input");
    const dropzone = document.getElementById("add-dropzone");
    const dzSummary = document.getElementById("dropzone-summary");
    const fileActions = document.getElementById("add-file-actions");
    const uploadBtn = document.getElementById("btn-upload-submit");

    function updatePickedFiles(list) {
      queuedLocalFiles = Array.from(list || []);
      pickedFiles.set(fileInput, queuedLocalFiles);
      const n = queuedLocalFiles.length;
      dzSummary.textContent = n
        ? queuedLocalFiles.map((f) => f.name).join(", ")
        : ".nzb, .nzb.gz, .nzb.bz2, .zip or .rar";
      dropzone.classList.toggle("has-files", n > 0);
      fileActions.hidden = n === 0;
      uploadBtn.textContent = n === 1 ? I18N.t("Add 1 file") : I18N.t("Add {n} files", { n });
    }

    if (files?.length) updatePickedFiles(files);

    const optionsSummary = document.getElementById("add-options-summary");
    function updateOptionsSummary() {
      const pick = (id) => document.getElementById(id);
      const selText = (el) => el.options[el.selectedIndex] ? el.options[el.selectedIndex].textContent : "";
      const parts = [];
      if (pick("add-name").value.trim()) parts.push(I18N.t("Job name"));
      if (pick("add-pw").value) parts.push(I18N.t("Password"));
      if (pick("add-cat").value) parts.push(selText(pick("add-cat")));
      if (pick("add-prio").value !== "0") parts.push(`${I18N.t("Priority")}: ${selText(pick("add-prio"))}`);
      if (pick("add-pp").value !== "-1") parts.push(selText(pick("add-pp")));
      if (pick("add-script").value && pick("add-script").value !== "Default") parts.push(selText(pick("add-script")));
      optionsSummary.textContent = parts.length ? `· ${parts.join(", ")}` : `· ${I18N.t("Default")}`;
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
        APP.showToast(I18N.t("Please select at least one NZB or archive file."), "warn");
        return;
      }
      btn.disabled = true;
      const resultsHost = document.getElementById("add-file-results");
      resultsHost.innerHTML = `<div class="muted">${esc(I18N.t("Uploading {n} files…", { n: files.length }))}</div>`;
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
          cards.push(`<div class="banner ok"><span><strong>${esc(f.name)}</strong>: ${esc(I18N.stageLabel("Queued"))} (${esc(ids.join(", "))})</span>${APP.state.authStatus === "authenticated" ? `<button type="button" class="sm secondary" data-jump-queue="${esc(ids[0])}">${esc(I18N.t("View in Queue"))}</button>` : ""}</div>`);
        } else {
          failedFiles.push(f);
          cards.push(`<div class="banner danger" role="alert"><span><strong>${esc(f.name)}</strong>: ${esc(I18N.t("Rejected"))} — ${esc(res.error || I18N.t("Invalid NZB"))}</span></div>`);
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
      out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Submitting URL to daemon..."))}</span></div>`;
      const params = Object.assign({ name: rawUrl }, collectSharedAddParams());
      const res = await APP.apiRequest("addurl", params, { method: "POST" });
      if (!res.ok) {
        out.innerHTML = `<div class="banner danger" role="alert"><span>${esc(I18N.t("URL rejected"))}: ${esc(res.error)}</span></div>`;
        btn.disabled = false;
        return;
      }
      const ids = (res.data && res.data.nzo_ids) || [];
      const firstId = ids[0] || "";
      out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("URL accepted by daemon ("))}<code>${esc(firstId)}</code>${esc(I18N.t(") — Fetching NZB..."))}</span>${APP.state.authStatus === "authenticated" ? `<button type="button" class="sm secondary" id="url-jump-q">${esc(I18N.t("View in Queue"))}</button>` : ""}</div>`;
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
              out.innerHTML = `<div class="banner ok"><span>${esc(I18N.t("Enqueued as"))} <strong>${esc(slot.filename)}</strong> (${esc(I18N.stageLabel(slot.status))}, ID <code>${esc(firstId)}</code>)</span><button type="button" class="sm secondary" id="url-jump-q2">${esc(I18N.t("View in Queue"))}</button></div>`;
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
              out.innerHTML = `<div class="banner ${cls}" role="${cls === "danger" ? "alert" : "status"}"><span>${esc(I18N.t("URL fetch"))} ${esc(I18N.stageLabel(histMatch.status))}: ${esc(histMatch.fail_message || histMatch.name)}</span></div>`;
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
        out.innerHTML = `<div class="banner danger" role="alert"><span>${esc(I18N.t("Failed"))}: ${esc(res.error)}</span></div>`;
      } else {
        const ids = (res.data && res.data.nzo_ids) || [];
        out.innerHTML = `<div class="banner ok"><span>${esc(I18N.t("Daemon file enqueued"))} (${esc(ids.join(", "))})</span></div>`;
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
      const nextHtml =
        `<option value="">${esc(I18N.t("Auto (detect)"))}</option>` +
        `<option value="*">${esc(I18N.t("Default (*)"))}</option>` +
        namedCats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
      if (catSel.dataset.optSig !== nextHtml) {
        catSel.dataset.optSig = nextHtml;
        catSel.innerHTML = nextHtml;
        if (prev === "" || prev === "*" || namedCats.includes(prev)) catSel.value = prev;
      }
    }
    const scSel = document.getElementById("add-script");
    if (scSel) {
      const prev = scSel.value;
      const nextHtml = `<option value="Default">${esc(I18N.t("Default (inherit)"))}</option>` + uiOptions(I18N.scriptOptions(st.scripts));
      if (scSel.dataset.optSig !== nextHtml) {
        scSel.dataset.optSig = nextHtml;
        scSel.innerHTML = nextHtml;
        if (prev) scSel.value = prev;
      }
    }
  }

  /* ==================== HISTORY ==================== */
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
    metric(I18N.t("Average speed (last session)"), (_, t) =>
      t.session_ms > 0 && t.session_bytes != null ? t.session_bytes * 1000 / t.session_ms : null,
      n => I18N.formatSpeed(n));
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
    metric(I18N.t("Publish method"), p => p.publish_method, method => {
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
    const head = compare ? `<div><dt>${esc(I18N.t("Completed"))}</dt>${items.map(item =>
      `<dd><strong>${esc(item.name)}</strong><br>${esc(I18N.formatTimestamp(item.completed))}</dd>`).join("")}</div>` : "";
    return `<details class="history-perf${compare ? " paired" : ""}" data-perf="${esc(items[0].nzo_id)}">
      <summary>${esc(I18N.t(compare ? "perfCompare" : "perfTitle"))}</summary>
      <p class="muted">${esc(I18N.t("perfNote"))}</p>
      <dl>${head}${rows.join("")}</dl>
    </details>`;
  }

  function forgetHistoryItem(id) {
    APP.state.selectedHistoryIds.delete(id);
    selectedHistoryMeta.delete(id);
    inlinePwEditors.delete(`h:${id}`);
    APP.state.expandedHistoryIds.delete(id);
    if (APP.state.selectedHistoryIds.size !== 2) updateComparison([]);
  }

  let lastComparisonHtml = "";
  let lastComparisonPair = "";
  function updateComparison(items) {
    const el = document.getElementById("history-comparison");
    if (!el) return;
    const html = items.length === 2 && items.every(Boolean) ? historyPerformance(items) : "";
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
    pruneInlinePwEditors("h:", slotById, totalCount, historyItemNeedsPassword);
    for (const id of Array.from(selectedHistoryMeta.keys())) {
      if (!st.selectedHistoryIds.has(id)) selectedHistoryMeta.delete(id);
    }
    let retryableSelected = 0;
    for (const id of st.selectedHistoryIds) {
      const cur = slotById.get(id);
      if (cur) selectedHistoryMeta.set(id, {
        nzo_id: id, status: cur.status, retry: !!cur.retry, name: cur.name, completed: cur.completed,
        bytes: cur.bytes, download_time: cur.download_time, perf_telemetry: cur.perf_telemetry,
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
                  .map((sl) => `<li><strong>${esc(sl.name)}:</strong> ${esc((sl.actions || []).join(" | "))}</li>`)
                  .join("");
                let stageTimingsHtml = "";
                if (item.stage_timings && typeof item.stage_timings === "object") {
                  const stg = item.stage_timings;
                  const parts = [];
                  if (Number(stg.download_secs) > 0 || Number(item.download_time) > 0) {
                    parts.push(`${I18N.t("Download")} ${I18N.formatDuration(stg.download_secs || 0)}`);
                  }
                  if (Number(stg.verify_secs) > 0) parts.push(`${I18N.t("Verify")} ${I18N.formatDuration(stg.verify_secs)}`);
                  if (Number(stg.repair_secs) > 0) parts.push(`${I18N.t("Repair")} ${I18N.formatDuration(stg.repair_secs)}`);
                  if (Number(stg.unpack_secs) > 0) parts.push(`${I18N.t("Unpack")} ${I18N.formatDuration(stg.unpack_secs)}`);
                  if (Number(stg.move_secs) > 0) parts.push(`${I18N.t("Publish")} ${I18N.formatDuration(stg.move_secs)}`);
                  if (Number(stg.script_secs) > 0) parts.push(`${I18N.t("Script")} ${I18N.formatDuration(stg.script_secs)}`);
                  if (!parts.length) {
                    parts.push(`${I18N.t("Download")} ${I18N.formatDuration(stg.download_secs || 0)}`);
                  }
                  stageTimingsHtml = `<div><strong>${esc(I18N.t("Stage Breakdown:"))}</strong> <span class="mono">${esc(parts.join(" · "))}</span></div>`;
                }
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
                      <div class="row-between">
                        <strong>${esc(I18N.t("Script Output"))} (${slCache.entries.map((e) => `${esc(e.script_name)} exit=${e.exit_code}`).join(", ")})</strong>
                        <button type="button" class="secondary sm" data-copy-scriptlog="${esc(item.nzo_id)}">${esc(I18N.t("Copy Log"))}</button>
                      </div>
                      <pre class="log-box" data-scriptlog-pre="${esc(item.nzo_id)}">${esc(entriesText)}</pre>
                    `;
                  }
                }
                detailRow = `
                  <tr class="detail-row">
                    <td colspan="7">
                      <div class="detail-box stack">
                        ${isFailed && !item.fail_message ? `<div class="banner danger"><span><strong>${esc(I18N.t("Failure Reason:"))}</strong> ${esc(I18N.t("Unknown failure"))}</span></div>` : ""}
                        <div class="grid-3">
                          <div><strong>${esc(I18N.t("Completed:"))}</strong> ${esc(I18N.formatTimestamp(item.completed))}</div>
                          <div><strong>${esc(I18N.t("Download / PP Time:"))}</strong> ${esc(I18N.formatDuration(item.download_time))} / ${esc(I18N.formatDuration(item.postproc_time))}</div>
                          <div><strong>${esc(I18N.t("Added (estimated):"))}</strong> ${esc(I18N.formatTimestamp(item.time_added))}</div>
                        </div>
                        ${stageTimingsHtml}
                        ${item.perf_telemetry ? historyPerformance([item]) : ""}
                        <div><strong>${esc(I18N.t("Output Storage:"))}</strong> <code class="mono">${esc(item.storage || item.path || "(none)")}</code></div>
                        <div><strong>${esc(I18N.t("Stage Log:"))}</strong> ${stages ? `<ul style="margin:0.35rem 0 0;padding-inline-start:1.25rem;">${stages}</ul>` : `<span class="muted">${esc(I18N.t("None recorded"))}</span>`}</div>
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
              const needsPw = historyItemNeedsPassword(item);
              const inlinePwHtml = needsPw
                ? renderInlinePasswordHtml(
                    "h",
                    item.nzo_id,
                    item.can_repostprocess ? I18N.t("Enter Password & Unpack") : I18N.t("Enter Password & Retry"),
                    item.can_repostprocess ? I18N.t("Re-run Post-Processing") : I18N.t("Retry Now")
                  )
                : "";
              return `
                <tr data-h-id="${esc(item.nzo_id)}" class="${checked ? "selected-row" : ""}${expanded ? " expanded-row" : ""}">
                  <td data-label="${esc(I18N.t("Select"))}"><input type="checkbox" class="h-select" data-h-id="${esc(item.nzo_id)}" aria-label="${esc(I18N.t("Select"))} ${name}" ${checked ? "checked" : ""} /></td>
                  <td data-label="${esc(I18N.t("Job"))}">
                    <button type="button" class="plain job-toggle" data-h-act="toggle" data-id="${esc(item.nzo_id)}" aria-expanded="${expanded ? "true" : "false"}" title="${esc(expanded ? I18N.t("hideDetails") : I18N.t("showDetails"))}">
                      <svg class="icon disclosure" aria-hidden="true"><use href="#i-chevron"/></svg><span class="job-title">${name}</span>
                    </button>
                    ${isFailed && item.fail_message ? `<div class="field-error">${esc(item.fail_message)}</div>` : ""}
                    ${inlinePwHtml}
                  </td>
                  <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${pillClass}">${esc(stageText)}</span>${item.archive ? ` <span class="pill">${esc(I18N.t("Archived"))}</span>` : ""}${isWaitingPP && ppPaused ? `<div class="muted">${esc(I18N.t("ppPausedReason"))}</div>` : ""}${isActive && item.action_line ? `<div class="muted">${esc(item.action_line)}</div>` : ""}</td>
                  <td data-label="${esc(I18N.t("Category"))}"${item.category && item.category !== "*" ? "" : ` class="cell-empty"`}>${item.category && item.category !== "*" ? esc(item.category) : `<span class="muted">—</span>`}</td>
                  <td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(item.bytes))}</td>
                  <td data-label="${esc(I18N.t("Completed"))}" class="col-hide-sm">${isActive ? `<span class="muted">—</span>` : esc(I18N.formatTimestamp(item.completed))}</td>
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
      if (isActivePwComposingInTbody("h", tbody)) {
        pendingHistoryRenderAfterCompose = true;
      } else if (nextHistoryHtml !== lastHistoryBodyHtml) {
        const savedPwSel = captureActivePwSelection("h:", tbody);
        const savedScroll = new Map();
        tbody.querySelectorAll("pre[data-scriptlog-pre]").forEach((pre) => {
          savedScroll.set(pre.dataset.scriptlogPre, { top: pre.scrollTop, left: pre.scrollLeft });
        });
        const openReports = new Set(Array.from(tbody.querySelectorAll("details[data-perf][open]"), el => el.dataset.perf));
        lastHistoryBodyHtml = nextHistoryHtml;
        tbody.innerHTML = nextHistoryHtml;
        tbody.querySelectorAll("details[data-perf]").forEach(el => {
          if (openReports.has(el.dataset.perf)) el.open = true;
        });
        tbody.querySelectorAll("pre[data-scriptlog-pre]").forEach((pre) => {
          const pos = savedScroll.get(pre.dataset.scriptlogPre);
          if (pos) {
            pre.scrollTop = pos.top;
            pre.scrollLeft = pos.left;
          }
        });
        restoreActivePwSelection(tbody, savedPwSel);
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
      res.ok ? { entries: res.data.entries || [], text: res.data.scriptlog || "" } : { error: res.error || I18N.t("Failed to load script log") }
    );
    renderHistory();
  }

  function openRetryWithOptsModal(item, triggerEl) {
    const canRepostproc = !!item.can_repostprocess;
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p>${esc(I18N.t("Retry failed job"))} <strong>${esc(item.name)}</strong> ${esc(I18N.t("with an archive password and/or replacement NZB file."))}</p>
      ${canRepostproc ? uiCheck({ id: "retry-postproc-only", labelHtml: `<strong>${esc(I18N.t("Keep downloaded files and re-run post-processing only"))}</strong>` }) : ""}
      ${uiField({ id: "retry-pw-input", type: "password", autocomplete: "new-password", label: I18N.t("Archive Password (optional — leave blank to keep existing)"), placeholder: item.password ? I18N.t("Existing password set (leave blank to keep)") : I18N.t("Enter decryption password") })}
      ${uiField({ id: "retry-nzb-file", type: "file", accept: ".nzb,.gz,.bz2,.zip,.rar", label: I18N.t("Replacement NZB File (optional)") })}
      <div id="retry-err" class="field-error" role="alert"></div>
    `;
    APP.openModal({
      title: I18N.t("Retry Job with Password / NZB"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        {
          label: I18N.t("Retry Now"),
          className: "ok",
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
                ? I18N.t("Re-running post-processing for “{name}” (ID: {id})", { name: item.name, id: (res.data && res.data.nzo_id) || item.nzo_id })
                : I18N.t("Retrying “{name}” (ID: {id})", { name: item.name, id: (res.data && res.data.nzo_id) || item.nzo_id }),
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
    openDeleteConfirmModal({
      title: I18N.t("Confirm History Cleanup"),
      headerHtml: `<p><strong>${esc(I18N.t("Scope:"))}</strong> ${esc(scopeLabel)}</p>`,
      names: targetNames,
      listMaxHeight: 120,
      paths: targetPaths,
      pathHeadingHtml: I18N.t("Affected storage path(s) if deleting files"),
      optionsHtml:
        uiCheck({ id: "h-del-files-chk", labelHtml: `<strong>${esc(I18N.t("Also permanently delete output files on disk"))}</strong> (<code>del_files=1</code>). ${esc(I18N.t("Leave unchecked to keep completed files."))}` }) +
        (showArchiveOption
          ? uiCheck({ id: "h-del-archive-chk", labelHtml: `<strong>${esc(I18N.t("Include archived entries"))}</strong> (${esc(I18N.t("Leave unchecked to skip archived entries."))})` })
          : `<div class="muted">${esc(I18N.t("Archived entries are not affected unless explicitly targeted."))}</div>`),
      feedbackId: "h-del-feedback",
      cancelId: "modal-cancel-hdel",
      confirmId: "modal-confirm-hdel",
      confirmLabel: I18N.t("Confirm Cleanup"),
      triggerEl,
      mode: "history",
      buildParams: () => ({
        name: "delete",
        value: valueParam,
        del_files: document.getElementById("h-del-files-chk").checked ? "1" : "0",
        archive: document.getElementById("h-del-archive-chk")?.checked ? "1" : "0",
      }),
      partialRecordLabel: I18N.t("history record removed, but files NOT deleted"),
      defaultErrMsg: I18N.t("History delete failed"),
      onSuccess: () => {
        if (valueParam !== "all" && valueParam !== "failed" && valueParam !== "completed") {
          for (const id of valueParam.split(",")) APP.state.selectedHistoryIds.delete(id);
        } else {
          APP.state.selectedHistoryIds.clear();
        }
      },
      okMsg: (delFiles) =>
        delFiles === "1"
          ? I18N.t("History and files deleted ({scope}).", { scope: scopeLabel })
          : I18N.t("History removed. Output files kept ({scope}).", { scope: scopeLabel }),
    });
  }

  /* ==================== INDEXER SEARCH ==================== */
  let lastSearchRender = null;
  let lastSearchDataRef = null;
  let lastSearchCapsRef = null;
  let lastSearchCapsLang = "";
  let searchSort = "default";
  let searchIndexerFilter = "";
  let searchMinSize = 0;
  let searchBatchAdding = false;
  const selectedSearchTokens = new Set();
  const queuedSearchTokens = new Map();

  function hasActiveStructuredId(st) {
    if (st.searchType === "tvsearch") {
      return Boolean(
        String(st.searchTvdbId || "").trim() ||
        String(st.searchImdbId || "").trim() ||
        String(st.searchTmdbId || "").trim()
      );
    }
    if (st.searchType === "movie") {
      return Boolean(
        String(st.searchImdbId || "").trim() ||
        String(st.searchTmdbId || "").trim()
      );
    }
    return false;
  }

  function hasRunnableSearch(st) {
    return Boolean(String(st.searchQuery || "").trim() || hasActiveStructuredId(st));
  }

  function syncSearchFormControls(st, lang) {
    const mode = st.searchType || "search";
    const typeEl = document.getElementById("search-type");
    if (typeEl && typeEl.value !== mode) typeEl.value = mode;

    const structuredRow = document.getElementById("search-structured-row");
    const isTv = mode === "tvsearch";
    const isMovie = mode === "movie";
    if (structuredRow) structuredRow.hidden = !(isTv || isMovie);

    const seasonEl = document.getElementById("search-season");
    const epEl = document.getElementById("search-ep");
    const tvdbEl = document.getElementById("search-tvdbid");
    const imdbEl = document.getElementById("search-imdbid");
    const tmdbEl = document.getElementById("search-tmdbid");
    if (seasonEl) seasonEl.hidden = !isTv;
    if (epEl) epEl.hidden = !isTv;
    if (tvdbEl) tvdbEl.hidden = !isTv;
    if (imdbEl) imdbEl.hidden = !(isTv || isMovie);
    if (tmdbEl) tmdbEl.hidden = !(isTv || isMovie);

    const qEl = document.getElementById("search-q");
    if (qEl) {
      qEl.required = !hasActiveStructuredId(st);
    }

    const catEl = document.getElementById("search-cat");
    if (catEl && (st.searchCaps !== lastSearchCapsRef || lang !== lastSearchCapsLang)) {
      lastSearchCapsRef = st.searchCaps;
      lastSearchCapsLang = lang;
      const cats = (st.searchCaps && Array.isArray(st.searchCaps.categories) && st.searchCaps.categories) || [];
      const curCat = String(st.searchCat || "");
      const opts = [`<option value="">${esc(I18N.t("All categories"))}</option>`];
      let hasCur = curCat === "";
      for (const c of cats) {
        if (!c || !c.id || !c.name) continue;
        const id = String(c.id);
        if (id === curCat) hasCur = true;
        const prefix = c.parent_id ? "\u00A0\u00A0" : "";
        opts.push(`<option value="${esc(id)}">${esc(`${prefix}${id} — ${c.name}`)}</option>`);
      }
      if (!hasCur && curCat) {
        opts.push(`<option value="${esc(curCat)}">${esc(curCat)}</option>`);
      }
      catEl.innerHTML = opts.join("");
      catEl.value = curCat;
    } else if (catEl && catEl.value !== String(st.searchCat || "")) {
      catEl.value = String(st.searchCat || "");
    }
  }

  async function loadIndexerCaps(opts = {}) {
    const st = APP.state;
    if (st.searchCapsLoading && !opts.refresh) return;
    const startIdentity = APP.getIdentitySeq();
    st.searchCapsLoading = true;
    const params = opts && opts.refresh ? { refresh: "1" } : {};
    const res = await APP.apiRequest("indexer_caps", params, { channel: "indexer_caps" });
    if (APP.getIdentitySeq() !== startIdentity) return;
    st.searchCapsLoading = false;
    if (res.stale) return;
    st.searchCapsLoaded = true;
    if (res.ok && res.data) {
      st.searchCaps = res.data;
    }
    renderSearch();
  }

  function normalizeReleaseTitle(raw) {
    return String(raw || "")
      .toLowerCase()
      .replace(/\.nzb$/i, "")
      .replace(/[._\-\[\]()]+/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function buildPresenceLookup(st) {
    const inQueue = new Set();
    const inHistory = new Set();
    const qSlots = (st.queue && Array.isArray(st.queue.slots) && st.queue.slots) || [];
    for (const s of qSlots) {
      const k = normalizeReleaseTitle(s && (s.filename || s.name));
      if (k) inQueue.add(k);
    }
    const hSlots = (st.history && Array.isArray(st.history.slots) && st.history.slots) || [];
    for (const s of hSlots) {
      const k = normalizeReleaseTitle(s && (s.name || s.filename));
      if (k) inHistory.add(k);
    }
    return { inQueue, inHistory };
  }

  function filterAndSortSearchItems(items) {
    const indexed = items.map((item, idx) => ({ item, idx }));
    const filtered = indexed.filter(({ item }) => {
      if (searchIndexerFilter && item.indexer !== searchIndexerFilter) return false;
      if (searchMinSize > 0 && Number(item.size_bytes || 0) < searchMinSize) return false;
      return true;
    });
    if (searchSort !== "default") {
      filtered.sort((a, b) => {
        const ia = a.item;
        const ib = b.item;
        let cmp = 0;
        if (searchSort === "pub_desc") cmp = Number(ib.pub_date || 0) - Number(ia.pub_date || 0);
        else if (searchSort === "pub_asc") cmp = Number(ia.pub_date || 0) - Number(ib.pub_date || 0);
        else if (searchSort === "size_desc") cmp = Number(ib.size_bytes || 0) - Number(ia.size_bytes || 0);
        else if (searchSort === "size_asc") cmp = Number(ia.size_bytes || 0) - Number(ib.size_bytes || 0);
        else if (searchSort === "indexer_asc") cmp = String(ia.indexer || "").localeCompare(String(ib.indexer || ""));
        else if (searchSort === "title_asc") cmp = String(ia.title || "").localeCompare(String(ib.title || ""));
        return cmp !== 0 ? cmp : a.idx - b.idx;
      });
    }
    return filtered.map((x) => x.item);
  }

  function renderSearch() {
    const st = APP.state;
    const panel = document.getElementById("panel-search");
    if (!panel || panel.hidden || st.authStatus === "scoped_nzb_only") return;
    const statusBox = document.getElementById("search-status-box");
    const toolbar = document.getElementById("search-toolbar");
    const tbody = document.getElementById("search-body");
    const pager = document.getElementById("search-pager");
    if (!tbody || !statusBox) return;

    if (st.searchData !== lastSearchDataRef) {
      lastSearchDataRef = st.searchData;
      selectedSearchTokens.clear();
      queuedSearchTokens.clear();
      const newItems = (st.searchData && Array.isArray(st.searchData.items) && st.searchData.items) || [];
      if (searchIndexerFilter && !newItems.some((it) => it.indexer === searchIndexerFilter)) {
        searchIndexerFilter = "";
      }
    }

    // With no indexer there is nothing to search: point at the setup instead of a box
    // that can only fail. An unloaded config keeps the search box (never guess "none").
    const indexers = st.config && Array.isArray(st.config.indexers) ? st.config.indexers : null;
    const noIndexer = !!indexers && indexers.length === 0;
    const isHttpsPage = !!(window.location && window.location.protocol === "https:");
    const lang = I18N.getLang();
    const rawItems = (st.searchData && Array.isArray(st.searchData.items) && st.searchData.items) || [];
    const presence = buildPresenceLookup(st);
    const dupKey = rawItems
      .map((it) => {
        const norm = normalizeReleaseTitle(it.title);
        if (!norm) return "";
        if (presence.inQueue.has(norm)) return "q";
        if (presence.inHistory.has(norm)) return "h";
        return "";
      })
      .join(",");
    const selectionKey = Array.from(selectedSearchTokens).sort().join("|");
    const queuedKey = Array.from(queuedSearchTokens.entries())
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join("|");

    if (
      lastSearchRender &&
      lastSearchRender.noIndexer === noIndexer &&
      lastSearchRender.loading === st.searchLoading &&
      lastSearchRender.error === st.searchError &&
      lastSearchRender.data === st.searchData &&
      lastSearchRender.searchType === st.searchType &&
      lastSearchRender.searchCat === st.searchCat &&
      lastSearchRender.capsRef === st.searchCaps &&
      lastSearchRender.capsLoaded === st.searchCapsLoaded &&
      lastSearchRender.offset === st.searchOffset &&
      lastSearchRender.limit === st.searchLimit &&
      lastSearchRender.lang === lang &&
      lastSearchRender.isHttpsPage === isHttpsPage &&
      lastSearchRender.sort === searchSort &&
      lastSearchRender.indexerFilter === searchIndexerFilter &&
      lastSearchRender.minSize === searchMinSize &&
      lastSearchRender.selectionKey === selectionKey &&
      lastSearchRender.queuedKey === queuedKey &&
      lastSearchRender.batchAdding === searchBatchAdding &&
      lastSearchRender.dupKey === dupKey
    ) {
      return;
    }
    lastSearchRender = {
      noIndexer,
      loading: st.searchLoading,
      error: st.searchError,
      data: st.searchData,
      searchType: st.searchType,
      searchCat: st.searchCat,
      capsRef: st.searchCaps,
      capsLoaded: st.searchCapsLoaded,
      offset: st.searchOffset,
      limit: st.searchLimit,
      lang,
      isHttpsPage,
      sort: searchSort,
      indexerFilter: searchIndexerFilter,
      minSize: searchMinSize,
      selectionKey,
      queuedKey,
      batchAdding: searchBatchAdding,
      dupKey,
    };

    const emptyEl = document.getElementById("search-empty");
    const mainEl = document.getElementById("search-main");
    if (emptyEl) emptyEl.hidden = !noIndexer;
    if (mainEl) mainEl.hidden = noIndexer;
    if (noIndexer) return;

    if (!st.searchCapsLoaded && !st.searchCapsLoading) {
      loadIndexerCaps();
    }
    syncSearchFormControls(st, lang);

    const selectAllEl = document.getElementById("search-select-all");
    const limitEl = document.getElementById("search-limit");
    if (limitEl && String(limitEl.value) !== String(st.searchLimit)) {
      limitEl.value = String(st.searchLimit);
    }

    const batchAddBtn = document.getElementById("btn-search-add-selected");
    const filterCountEl = document.getElementById("search-filter-count");

    if (st.searchLoading) {
      statusBox.innerHTML = `<div class="banner info" role="status"><span>${esc(I18N.t("Querying enabled indexers in parallel..."))}</span></div>`;
      if (selectAllEl) selectAllEl.disabled = true;
      if (batchAddBtn) batchAddBtn.disabled = true;
      tbody.querySelectorAll("button, input.search-sel").forEach((el) => {
        el.disabled = true;
      });
      if (pager) {
        pager.querySelectorAll("button").forEach((el) => {
          el.disabled = true;
        });
      }
      return;
    }
    if (st.searchError) {
      selectedSearchTokens.clear();
      queuedSearchTokens.clear();
      lastSearchDataRef = null;
      if (toolbar) toolbar.hidden = true;
      if (selectAllEl) {
        selectAllEl.checked = false;
        selectAllEl.indeterminate = false;
        selectAllEl.disabled = true;
      }
      if (batchAddBtn) {
        batchAddBtn.textContent = I18N.t("Add Selected ({n})", { n: 0 });
        batchAddBtn.disabled = true;
      }
      if (filterCountEl) {
        filterCountEl.hidden = true;
        filterCountEl.textContent = "";
      }
      statusBox.innerHTML = `<div class="banner danger" role="alert"><span>${esc(st.searchError)}</span></div>`;
      tbody.innerHTML = "";
      if (pager) pager.innerHTML = "";
      return;
    }
    if (!st.searchData) {
      selectedSearchTokens.clear();
      queuedSearchTokens.clear();
      lastSearchDataRef = null;
      if (toolbar) toolbar.hidden = true;
      if (selectAllEl) {
        selectAllEl.checked = false;
        selectAllEl.indeterminate = false;
        selectAllEl.disabled = true;
      }
      if (batchAddBtn) {
        batchAddBtn.textContent = I18N.t("Add Selected ({n})", { n: 0 });
        batchAddBtn.disabled = true;
      }
      if (filterCountEl) {
        filterCountEl.hidden = true;
        filterCountEl.textContent = "";
      }
      statusBox.innerHTML = `<div class="muted">${esc(I18N.t("Enter a search query to search all enabled indexers concurrently. Download links use opaque server-side tokens so indexer API keys are never exposed in the browser."))}</div>`;
      tbody.innerHTML = `<tr><td colspan="7" class="muted">${esc(I18N.t("No search executed yet."))}</td></tr>`;
      if (pager) pager.innerHTML = "";
      return;
    }

    const d = st.searchData;
    const items = rawItems;
    const errors = d.errors || [];
    const quotaSkipped = Array.isArray(d.quota_skipped) ? d.quota_skipped : [];
    const enabledCount = Number(d.enabled_indexers || 0);
    const queriedCount = Math.max(0, enabledCount - quotaSkipped.length);
    const errText = errors.map(([n, e]) => `${esc(n)}: ${esc(e)}`).join(" | ");
    const cacheAgeSecs = Number(d.cache_age_secs || 0);
    const cacheBadge = d.cached
      ? `<span class="pill info" title="${esc(I18N.t("Served from cache ({secs}s ago)", { secs: cacheAgeSecs }))}">${esc(I18N.t("Cached ({secs}s ago)", { secs: cacheAgeSecs }))}</span>`
      : `<span class="pill ok" title="${esc(I18N.t("Live results from indexers"))}">${esc(I18N.t("Live"))}</span>`;
    const cachedControls = `<span class="search-cache-meta">${cacheBadge}<button type="button" class="secondary sm" id="btn-search-refresh" title="${esc(I18N.t("Bypass cache and re-query indexers"))}">${esc(I18N.t("Refresh"))}</button></span>`;
    const banners = [];
    if (d.enabled === false) {
      banners.push(
        `<div class="banner warn"><span>${esc(I18N.t("Global indexer search is disabled (enable under Config → Indexers)."))}</span></div>`
      );
    } else if (enabledCount === 0) {
      banners.push(
        `<div class="banner warn"><span>${esc(I18N.t("No enabled indexers configured. Add and enable an indexer under Config → Indexers."))}</span></div>`
      );
    } else {
      if (errors.length && !items.length) {
        banners.push(
          `<div class="banner danger search-status-row" role="alert"><span>${esc(I18N.t("All queried indexers failed"))}: ${errText}</span>${cachedControls}</div>`
        );
      } else if (errors.length) {
        banners.push(
          `<div class="banner warn search-status-row"><span>${esc(I18N.t("Some indexers failed"))}: ${errText}</span>${cachedControls}</div>`
        );
      } else if (queriedCount === 0 && quotaSkipped.length > 0 && !items.length) {
        // All enabled indexers were skipped due to quota; the dedicated quota banner below is shown alone.
      } else if (!items.length) {
        banners.push(
          `<div class="banner info search-status-row"><span>${esc(I18N.t("No results. Indexers queried: {n}.", { n: queriedCount }))}</span>${cachedControls}</div>`
        );
      } else {
        banners.push(
          `<div class="banner ok search-status-row"><span>${esc(I18N.t("Results: {count}. Indexers queried: {n}.", { count: items.length, n: queriedCount }))}</span>${cachedControls}</div>`
        );
      }
      if (quotaSkipped.length > 0) {
        const skippedList = quotaSkipped
          .map((s) =>
            I18N.t("{name} ({used}/{limit} in {hours}h, next request in {wait})", {
              name: s.indexer,
              used: s.used,
              limit: s.limit,
              hours: s.window_hours,
              wait: I18N.formatQuotaWait(s.retry_after_secs),
            })
          )
          .join(" | ");
        banners.push(
          `<div class="banner warn" role="status"><span>${esc(I18N.t("Skipped due to API call limit (not searched): {list}", { list: skippedList }))}</span></div>`
        );
      }
    }
    statusBox.innerHTML =
      banners.length > 1 ? `<div class="search-status-stack">${banners.join("")}</div>` : banners.join("");

    // Sync toolbar controls
    if (toolbar) toolbar.hidden = items.length === 0;
    const sortEl = document.getElementById("search-sort");
    if (sortEl) sortEl.value = searchSort;
    const minSizeEl = document.getElementById("search-filter-min-size");
    if (minSizeEl) minSizeEl.value = String(searchMinSize);
    const idxFilterEl = document.getElementById("search-filter-indexer");
    if (idxFilterEl) {
      const uniqueIndexers = Array.from(new Set(items.map((it) => it.indexer).filter(Boolean))).sort((a, b) =>
        a.localeCompare(b)
      );
      idxFilterEl.innerHTML =
        `<option value="">${esc(I18N.t("All indexers"))}</option>` +
        uniqueIndexers.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("");
      idxFilterEl.value = uniqueIndexers.includes(searchIndexerFilter) ? searchIndexerFilter : "";
    }

    const visibleItems = filterAndSortSearchItems(items);
    if (filterCountEl) {
      const isFiltered = Boolean(searchIndexerFilter || searchMinSize > 0);
      filterCountEl.hidden = !isFiltered;
      if (isFiltered) {
        filterCountEl.textContent = I18N.t("Showing {shown} of {total}", {
          shown: visibleItems.length,
          total: items.length,
        });
      }
    }

    const selectableVisible = visibleItems.filter((it) => !queuedSearchTokens.has(it.download_token));
    const selectedVisibleCount = selectableVisible.filter((it) => selectedSearchTokens.has(it.download_token)).length;
    if (selectAllEl) {
      selectAllEl.disabled = selectableVisible.length === 0 || searchBatchAdding;
      selectAllEl.checked = selectableVisible.length > 0 && selectedVisibleCount === selectableVisible.length;
      selectAllEl.indeterminate = selectedVisibleCount > 0 && selectedVisibleCount < selectableVisible.length;
    }
    if (batchAddBtn) {
      batchAddBtn.textContent = I18N.t("Add Selected ({n})", { n: selectedVisibleCount });
      batchAddBtn.disabled = selectedVisibleCount === 0 || searchBatchAdding;
    }

    const thumbSchemeRe = isHttpsPage ? /^https:\/\//i : /^https?:\/\//i;
    tbody.innerHTML = visibleItems.length
      ? visibleItems
          .map((it) => {
            const tok = it.download_token;
            const queuedId = queuedSearchTokens.get(tok);
            const isQueued = queuedId !== undefined;
            const isSelected = !isQueued && selectedSearchTokens.has(tok);
            const normTitle = normalizeReleaseTitle(it.title);
            const dupBadge =
              normTitle && presence.inQueue.has(normTitle)
                ? `<span class="pill ok search-dup-pill">${esc(I18N.t("In Queue"))}</span>`
                : normTitle && presence.inHistory.has(normTitle)
                  ? `<span class="pill search-dup-pill">${esc(I18N.t("In History"))}</span>`
                  : "";
            const thumb =
              typeof it.thumbnail_url === "string" && thumbSchemeRe.test(it.thumbnail_url)
                ? it.thumbnail_url
                : "";
            const titleBody = `<span class="search-title-wrap"><span class="search-title-text">${esc(it.title)}</span>${dupBadge}</span>`;
            const titleCell = thumb
              ? `<div class="search-title-cell"><img class="search-thumb" src="${esc(thumb)}" draggable="false" referrerpolicy="no-referrer" loading="lazy" decoding="async" alt="" />${titleBody}</div>`
              : titleBody;
            const actionBtn = isQueued
              ? `<button type="button" class="sm ok" disabled>${esc(`${I18N.stageLabel("Queued")}${queuedId ? ` (${queuedId.slice(-6)})` : ""}`)}</button>`
              : `<button type="button" class="sm ok" data-search-add="${esc(tok)}" data-search-title="${esc(it.title)}" data-search-cat="${esc(it.category || "")}" ${searchBatchAdding ? "disabled" : ""}>${esc(I18N.t("Add to Queue"))}</button>`;
            return `
          <tr>
            <td data-label="${esc(I18N.t("Select"))}" class="col-check"><input type="checkbox" class="search-sel" data-search-sel="${esc(tok)}" aria-label="${esc(I18N.t("Select"))} ${esc(it.title)}" ${isSelected ? "checked" : ""} ${isQueued || searchBatchAdding ? "disabled" : ""} /></td>
            <td data-label="${esc(I18N.t("Title"))}" class="job-title">${titleCell}</td>
            <td data-label="${esc(I18N.t("Indexer"))}"><span class="pill">${esc(it.indexer)}</span></td>
            <td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(it.size_bytes))}</td>
            <td data-label="${esc(I18N.t("Category"))}">${esc(it.category || "—")}</td>
            <td data-label="${esc(I18N.t("Published"))}" class="col-hide-sm">${esc(I18N.formatTimestamp(it.pub_date))}</td>
            <td data-label="${esc(I18N.t("Action"))}">${actionBtn}</td>
          </tr>`;
          })
          .join("")
      : `<tr><td colspan="7" class="muted">${esc(items.length ? I18N.t("No results match the active filters.") : I18N.t("No items to display."))}</td></tr>`;

    tbody.querySelectorAll("img.search-thumb").forEach((img) => {
      img.addEventListener(
        "error",
        () => {
          img.hidden = true;
        },
        { once: true }
      );
    });

    APP.renderPager(pager, {
      prevId: "s-prev",
      nextId: "s-next",
      label: I18N.t("Offset {start} (limit {limit})", { start: st.searchOffset, limit: st.searchLimit }),
      hasPrev: st.searchOffset > 0,
      hasNext: items.length >= st.searchLimit,
      onPrev: () => { st.searchOffset = Math.max(0, st.searchOffset - st.searchLimit); executeIndexerSearch(); },
      onNext: () => { st.searchOffset += st.searchLimit; executeIndexerSearch(); },
    });
  }

  async function executeIndexerSearch(opts = {}) {
    const st = APP.state;
    const q = String(st.searchQuery || "").trim();
    if (!hasRunnableSearch(st)) {
      st.searchLoading = false;
      st.searchData = null;
      st.searchError = I18N.t("Enter a search query or structured ID.");
      renderSearch();
      return;
    }
    const startIdentity = APP.getIdentitySeq();
    st.searchLoading = true;
    st.searchError = "";
    renderSearch();
    const params = {
      q,
      search_type: st.searchType || "search",
      cat: String(st.searchCat || "").trim(),
      offset: st.searchOffset,
      limit: st.searchLimit,
    };
    if (st.searchType === "tvsearch") {
      if (String(st.searchSeason || "").trim()) params.season = String(st.searchSeason).trim();
      if (String(st.searchEp || "").trim()) params.ep = String(st.searchEp).trim();
      if (String(st.searchTvdbId || "").trim()) params.tvdbid = String(st.searchTvdbId).trim();
      if (String(st.searchImdbId || "").trim()) params.imdbid = String(st.searchImdbId).trim();
      if (String(st.searchTmdbId || "").trim()) params.tmdbid = String(st.searchTmdbId).trim();
    } else if (st.searchType === "movie") {
      if (String(st.searchImdbId || "").trim()) params.imdbid = String(st.searchImdbId).trim();
      if (String(st.searchTmdbId || "").trim()) params.tmdbid = String(st.searchTmdbId).trim();
    }
    if (opts && opts.nocache) params.nocache = "1";
    const res = await APP.apiRequest(
      "search_indexers",
      params,
      { channel: "indexer_search" }
    );
    if (res.stale || APP.getIdentitySeq() !== startIdentity) return;
    st.searchLoading = false;
    st.searchError = res.ok ? "" : res.error || I18N.t("Search failed");
    st.searchData = res.ok ? (res.data && res.data.search) || { items: [], errors: [] } : null;
    renderSearch();
  }

  async function addSelectedSearchItems() {
    if (searchBatchAdding || APP.state.searchLoading || APP.state.searchError) return;
    const st = APP.state;
    const rawItems = (st.searchData && Array.isArray(st.searchData.items) && st.searchData.items) || [];
    const visible = filterAndSortSearchItems(rawItems);
    const targets = visible.filter(
      (it) => selectedSearchTokens.has(it.download_token) && !queuedSearchTokens.has(it.download_token)
    );
    if (!targets.length) return;
    const startIdentity = APP.getIdentitySeq();
    searchBatchAdding = true;
    renderSearch();
    let added = 0;
    let failed = 0;
    let stopped = false;
    try {
      for (const it of targets) {
        if (APP.getIdentitySeq() !== startIdentity) {
          stopped = true;
          break;
        }
        const res = await APP.apiRequest(
          "addurl",
          { download_token: it.download_token, nzbname: it.title, cat: it.category || "" },
          { method: "POST" }
        );
        if (res.stale || res.status === 401 || res.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) {
          stopped = true;
          break;
        }
        if (res.ok) {
          const id = ((res.data && res.data.nzo_ids) || [])[0] || "";
          queuedSearchTokens.set(it.download_token, id);
          selectedSearchTokens.delete(it.download_token);
          added++;
        } else {
          failed++;
        }
      }
    } finally {
      searchBatchAdding = false;
      if (APP.getIdentitySeq() === startIdentity) {
        renderSearch();
      }
    }
    if (stopped || APP.getIdentitySeq() !== startIdentity) return;
    if (failed === 0 && added > 0) {
      APP.showToast(I18N.t("Added {added} item(s) to the queue.", { added }), "ok");
    } else if (added > 0 && failed > 0) {
      APP.showToast(I18N.t("Added {added} item(s); {failed} failed.", { added, failed }), "warn", true);
    } else if (failed > 0) {
      APP.showToast(I18N.t("Failed to add {failed} selected item(s).", { failed }), "danger", true);
    }
  }

  /* ==================== FIRST-RUN WIZARD ==================== */
  function defaultWizardMigrateFlags() {
    return {
      import_servers: true,
      import_categories: true,
      import_sorting: true,
      import_switches: false,
      overwrite_existing: false,
    };
  }

  let wizardStep = 1;
  let wizardTestResult = null;
  let wizardMigrateOpen = false;
  let wizardMigratePendingFile = null;
  let wizardMigrateFileSeq = 0;
  let wizardMigratePreview = null;
  let wizardMigrateError = "";
  let wizardMigrateBusyMode = "";
  let wizardMigrateResult = null;
  let wizardMigrateFlags = defaultWizardMigrateFlags();

  function resetWizardMigrationState() {
    wizardMigrateOpen = false;
    wizardMigratePendingFile = null;
    wizardMigratePreview = null;
    wizardMigrateResult = null;
    wizardMigrateError = "";
    wizardMigrateBusyMode = "";
    wizardMigrateFlags = defaultWizardMigrateFlags();
    wizardMigrateFileSeq += 1;
    const fileInput = document.getElementById("wiz-migrate-file") || document.getElementById("wiz-mig-file");
    if (fileInput) fileInput.value = "";
    lastWizardRenderKey = null;
  }

  function resetSensitiveViewState() {
    resetWizardMigrationState();
    wizardStep = 1;
    wizardTestResult = null;
    selectedSearchTokens.clear();
    queuedSearchTokens.clear();
    searchBatchAdding = false;
    lastSearchRender = null;
    lastSearchDataRef = null;
    lastSearchCapsRef = null;
    lastSearchCapsLang = "";
    searchSort = "default";
    searchIndexerFilter = "";
    searchMinSize = 0;
    for (const id of [
      "search-q",
      "search-season",
      "search-ep",
      "search-tvdbid",
      "search-imdbid",
      "search-tmdbid",
    ]) {
      const el = document.getElementById(id);
      if (el) el.value = "";
    }
    const typeEl = document.getElementById("search-type");
    if (typeEl) typeEl.value = "search";
    const catEl = document.getElementById("search-cat");
    if (catEl) {
      catEl.innerHTML = `<option value="">${esc(I18N.t("All categories"))}</option>`;
      catEl.value = "";
    }
    const structuredRow = document.getElementById("search-structured-row");
    if (structuredRow) structuredRow.hidden = true;
    lastQueueBodyHtml = null;
    lastFilesBodyHtml = null;
    lastHistoryBodyHtml = null;
    historyBatchRetrying = false;
    activeQueueDrag = null;
    pendingQueueRenderAfterDrag = false;
    selectedQueueMeta.clear();
    inlinePwEditors.clear();
    inlinePwComposing = false;
    inlinePwComposingScope = "";
    pendingQueueRenderAfterCompose = false;
    pendingHistoryRenderAfterCompose = false;
    updateComparison([]);
    selectedHistoryMeta.clear();
    if (APP.state && APP.state.selectedQueueIds) APP.state.selectedQueueIds.clear();
    if (APP.state && APP.state.selectedHistoryIds) APP.state.selectedHistoryIds.clear();
    for (const id of ["q-batch-cat", "q-batch-prio", "queue-cat-filter", "history-cat-filter"]) {
      const el = document.getElementById(id);
      if (el && el.dataset) delete el.dataset.sig;
    }
  }

  function renderWizardMigrateCard() {
    const isApplying = wizardMigrateBusyMode === "apply";
    const isBusy = wizardMigrateBusyMode !== "";
    const pv = wizardMigratePreview;
    const srvs = (pv && pv.servers) || [];
    const cats = (pv && pv.categories) || [];
    const sortRules = (pv && pv.sorting) || [];
    const switches = Array.isArray(pv && pv.switches) ? pv.switches : [];
    const fmtSwitchVal = (val) => {
      if (typeof val === "boolean") return val ? I18N.t("Yes") : I18N.t("No");
      return String(val ?? "");
    };
    const warns = (pv && pv.warnings) || [];
    const previewHtml = pv
      ? `<div class="stack" id="wiz-migrate-preview-out">
           <div class="banner ok">
             <span>${esc(I18N.t("Dry-run preview: {servers} servers, {categories} categories, {sorting} sorting rules", { servers: srvs.length, categories: cats.length, sorting: sortRules.length }))}</span>
           </div>
           ${
             srvs.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Servers"))} (${srvs.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${srvs
                        .map((s) => {
                          const flags = [
                            s.ssl ? "TLS" : I18N.t("Plain"),
                            `${s.connections} ${I18N.t("Connections")}`,
                            `${I18N.t("Priority")} ${s.priority}`,
                            s.enabled ? I18N.t("Enabled") : I18N.t("Disabled"),
                            s.has_password ? I18N.t("Password set") : "",
                            s.exists ? I18N.t("Existing") : "",
                          ]
                            .filter(Boolean)
                            .join(" · ");
                          return `<li><strong>${esc(s.name)}</strong> — ${esc(s.host)}:${esc(s.port)} (${esc(flags)})</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             cats.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Categories"))} (${cats.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${cats
                        .map((c) => {
                          const extra = [c.dir || "", c.exists ? I18N.t("Existing") : ""]
                            .filter(Boolean)
                            .join(" · ");
                          return `<li><strong>${esc(c.name)}</strong>${extra ? ` — ${esc(extra)}` : ""}</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             sortRules.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Sorting"))} (${sortRules.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${sortRules
                        .map((r) => {
                          const extra = [
                            r.sort_type || "generic",
                            r.is_active ? I18N.t("Enabled") : I18N.t("Disabled"),
                            r.exists ? I18N.t("Existing") : "",
                          ]
                            .filter(Boolean)
                            .join(" · ");
                          return `<li><strong>${esc(r.name)}</strong> (${esc(extra)})</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             switches.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Switches"))} (${switches.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${switches
                        .map((item) => {
                          const cur = fmtSwitchVal(item.current);
                          const inc = fmtSwitchVal(item.incoming);
                          return `<li><strong>${esc(item.name)}</strong>: ${esc(cur)} → ${esc(inc)}</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             warns.length
               ? `<div class="banner warn">
                    <div class="stack">
                      <strong>${esc(I18N.t("Warnings"))}</strong>
                      <ul style="margin:0;padding-left:18px;">
                        ${warns.map((w) => `<li>${esc(w)}</li>`).join("")}
                      </ul>
                    </div>
                  </div>`
               : ""
           }
           <div class="stack">
             ${uiCheck({ id: "wiz-mig-servers", label: I18N.t("Import Servers"), checked: wizardMigrateFlags.import_servers, disabled: isApplying })}
             ${uiCheck({ id: "wiz-mig-categories", label: I18N.t("Import Categories"), checked: wizardMigrateFlags.import_categories, disabled: isApplying })}
             ${uiCheck({ id: "wiz-mig-sorting", label: I18N.t("Import Sorting Rules"), checked: wizardMigrateFlags.import_sorting, disabled: isApplying })}
             ${uiCheck({ id: "wiz-mig-switches", label: I18N.t("Import Switches"), checked: wizardMigrateFlags.import_switches, disabled: isApplying })}
             ${uiCheck({ id: "wiz-mig-overwrite", label: I18N.t("Overwrite existing entries with same name"), checked: wizardMigrateFlags.overwrite_existing, disabled: isApplying })}
           </div>
           <div class="row">
             <button type="button" class="ok" id="wiz-migrate-apply-btn" ${isBusy || !wizardMigratePendingFile ? "disabled" : ""}>${esc(I18N.t("Apply Migration"))}</button>
           </div>
         </div>`
      : "";

    const migFileName = (wizardMigratePendingFile && wizardMigratePendingFile.name) || "";
    return `
      <details id="wiz-migrate-card" class="card" style="margin-top:12px;" ${wizardMigrateOpen ? "open" : ""}>
        <summary style="cursor:pointer;font-weight:600;">${esc(I18N.t("Migrating from SABnzbd?"))}</summary>
        <div class="stack" style="margin-top:12px;">
          <p class="muted">${esc(I18N.t("Upload your existing sabnzbd.ini file to preview and selectively import servers, categories, sorting rules, and switches. Passwords and keys are never echoed back in the preview."))}</p>
          <label class="field">
            <span>${esc(I18N.t("SABnzbd configuration file (.ini)"))}</span>
            <input id="wiz-migrate-file" type="file" accept=".ini,.txt" ${isApplying ? "disabled" : ""} />
          </label>
          ${migFileName ? `<div class="muted">${esc(I18N.t("Selected file: {name}", { name: migFileName }))}</div>` : ""}
          <div class="row">
            <button type="button" class="secondary" id="wiz-migrate-preview-btn" ${isBusy ? "disabled" : ""}>${esc(I18N.t("Preview Import"))}</button>
          </div>
          ${wizardMigrateError ? `<div class="banner danger" role="alert"><span>${esc(wizardMigrateError)}</span></div>` : ""}
          ${previewHtml}
        </div>
      </details>
    `;
  }

  async function previewWizardMigration() {
    if (wizardMigrateBusyMode) return;
    const fileInput = document.getElementById("wiz-migrate-file");
    const picked = (fileInput && fileInput.files && fileInput.files[0]) || null;
    if (picked && picked !== wizardMigratePendingFile) {
      wizardMigratePendingFile = picked;
      wizardMigrateFileSeq += 1;
      wizardMigratePreview = null;
      wizardMigrateResult = null;
      wizardMigrateFlags = defaultWizardMigrateFlags();
    }
    const file = wizardMigratePendingFile;
    if (!file) {
      wizardMigrateError = I18N.t("Please select a sabnzbd.ini file first.");
      wizardMigrateOpen = true;
      renderWizard();
      return;
    }
    if (file.size > 512 * 1024) {
      wizardMigrateError = I18N.t("INI file exceeds the 512 KiB size limit.");
      wizardMigratePreview = null;
      wizardMigrateOpen = true;
      renderWizard();
      return;
    }
    const startIdentity = APP.getIdentitySeq();
    const startFileSeq = wizardMigrateFileSeq;
    wizardMigrateBusyMode = "preview";
    wizardMigrateError = "";
    wizardMigrateOpen = true;
    renderWizard();
    try {
      const fd = new FormData();
      fd.append("ini_file", file, file.name || "sabnzbd.ini");
      const res = await APP.apiRequest("migrate_preview", {}, { method: "POST", body: fd });
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      if (res.stale) return;
      if (!res.ok) {
        wizardMigratePreview = null;
        wizardMigrateError = res.error || I18N.t("Failed to preview migration");
      } else {
        wizardMigratePreview = res.data;
        wizardMigrateError = "";
      }
    } catch (err) {
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      wizardMigratePreview = null;
      wizardMigrateError = (err && err.message) || I18N.t("Failed to preview migration");
    } finally {
      if (APP.getIdentitySeq() === startIdentity && wizardMigrateFileSeq === startFileSeq) {
        wizardMigrateBusyMode = "";
        renderWizard();
      }
    }
  }

  async function applyWizardMigration() {
    if (wizardMigrateBusyMode || !wizardMigratePendingFile) return;
    const file = wizardMigratePendingFile;
    if (file.size > 512 * 1024) {
      wizardMigrateError = I18N.t("INI file exceeds the 512 KiB size limit.");
      wizardMigrateOpen = true;
      renderWizard();
      return;
    }
    const startIdentity = APP.getIdentitySeq();
    const startFileSeq = wizardMigrateFileSeq;
    wizardMigrateBusyMode = "apply";
    wizardMigrateError = "";
    renderWizard();
    try {
      const fd = new FormData();
      fd.append("ini_file", file, file.name || "sabnzbd.ini");
      fd.append("import_servers", wizardMigrateFlags.import_servers ? "1" : "0");
      fd.append("import_categories", wizardMigrateFlags.import_categories ? "1" : "0");
      fd.append("import_sorting", wizardMigrateFlags.import_sorting ? "1" : "0");
      fd.append("import_switches", wizardMigrateFlags.import_switches ? "1" : "0");
      fd.append("overwrite_existing", wizardMigrateFlags.overwrite_existing ? "1" : "0");
      const res = await APP.apiRequest("migrate_apply", {}, { method: "POST", body: fd });
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      if (res.stale) return;
      if (!res.ok) {
        wizardMigrateError = res.error || I18N.t("Failed to apply migration");
        APP.showToast(wizardMigrateError, "danger", true);
        return;
      }
      const imp = (res.data && res.data.imported) || {};
      wizardMigrateResult = imp;
      wizardMigratePendingFile = null;
      wizardMigratePreview = null;
      wizardMigrateError = "";
      wizardMigrateFlags = defaultWizardMigrateFlags();
      const fileInput = document.getElementById("wiz-migrate-file");
      if (fileInput) fileInput.value = "";
      await APP.loadSharedMetadata();
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      if (APP.state.authInfo && Number(imp.servers || 0) > 0) {
        APP.state.authInfo.needs_setup = false;
      }
      APP.showToast(
        I18N.t("Migration applied: {servers} servers, {categories} categories, {sorting} sorting rules, {switches} switches imported.", {
          servers: imp.servers || 0,
          categories: imp.categories || 0,
          sorting: imp.sorting || 0,
          switches: imp.switches || 0,
        }),
        "ok"
      );
      wizardStep = 3;
    } catch (err) {
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      wizardMigrateError = (err && err.message) || I18N.t("Failed to apply migration");
      APP.showToast(wizardMigrateError, "danger", true);
    } finally {
      if (APP.getIdentitySeq() === startIdentity && wizardMigrateFileSeq === startFileSeq) {
        wizardMigrateBusyMode = "";
        renderWizard();
      }
    }
  }

  function bindWizardMigrateEvents() {
    const details = document.getElementById("wiz-migrate-card");
    if (!details) return;
    details.addEventListener("toggle", () => {
      wizardMigrateOpen = details.open;
    });

    const fileInput = document.getElementById("wiz-migrate-file");
    if (fileInput) {
      fileInput.addEventListener("change", () => {
        if (wizardMigrateBusyMode === "apply") return;
        const picked = fileInput.files && fileInput.files[0];
        if (!picked) return;
        wizardMigratePendingFile = picked;
        wizardMigrateFileSeq += 1;
        wizardMigrateBusyMode = "";
        wizardMigratePreview = null;
        wizardMigrateResult = null;
        wizardMigrateError = "";
        wizardMigrateFlags = defaultWizardMigrateFlags();
        wizardMigrateOpen = true;
        renderWizard();
      });
    }

    const previewBtn = document.getElementById("wiz-migrate-preview-btn");
    if (previewBtn) {
      previewBtn.addEventListener("click", () => {
        previewWizardMigration();
      });
    }

    const flagMap = [
      ["wiz-mig-servers", "import_servers"],
      ["wiz-mig-categories", "import_categories"],
      ["wiz-mig-sorting", "import_sorting"],
      ["wiz-mig-switches", "import_switches"],
      ["wiz-mig-overwrite", "overwrite_existing"],
    ];
    for (const [elId, key] of flagMap) {
      const cb = document.getElementById(elId);
      if (cb) {
        cb.addEventListener("change", () => {
          if (wizardMigrateBusyMode === "apply") {
            cb.checked = !!wizardMigrateFlags[key];
            return;
          }
          wizardMigrateFlags = { ...wizardMigrateFlags, [key]: !!cb.checked };
        });
      }
    }

    const applyBtn = document.getElementById("wiz-migrate-apply-btn");
    if (applyBtn) {
      applyBtn.addEventListener("click", () => {
        applyWizardMigration();
      });
    }
  }

  function renderWizard() {
    const panel = document.getElementById("panel-wizard");
    if (!panel || panel.hidden) return;
    const prefs = window.NZB_PREFS.get();
    const wizKey = JSON.stringify({
      step: wizardStep,
      test: wizardTestResult,
      lang: I18N.getLang(),
      theme: prefs.theme,
      skin: prefs.skin,
      migOpen: wizardMigrateOpen,
      migFile: (wizardMigratePendingFile && wizardMigratePendingFile.name) || "",
      migFileSeq: wizardMigrateFileSeq,
      migPreview: wizardMigratePreview,
      migErr: wizardMigrateError,
      migBusyMode: wizardMigrateBusyMode,
      migFlags: wizardMigrateFlags,
      migRes: wizardMigrateResult,
    });
    if (wizKey === lastWizardRenderKey) return;
    lastWizardRenderKey = wizKey;
    panel.innerHTML = `
      <div class="card" style="max-width:680px;margin:0 auto;">
        <div class="row-between">
          <h2>${esc(I18N.t("Setup wizard (step {step} of 3)", { step: wizardStep }))}</h2>
          <button type="button" class="secondary sm" id="wiz-skip">${esc(I18N.t("Skip to Queue"))}</button>
        </div>
        ${
          wizardStep === 1
            ? `<div class="stack">
                 <p>${esc(I18N.t("Choose your preferred interface language and theme. You can change these anytime under {path}.", { path: `${I18N.t("navConfig")} → ${I18N.configLabel("preferences")}` }))}</p>
                 <label class="field"><span>${esc(I18N.t("Language"))}</span>
                   <select id="wiz-lang">
                     ${uiOptions(APP.LANG_OPTIONS, I18N.getLang())}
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
                     <option value="auto" ${prefs.theme === "auto" ? "selected" : ""}>${esc(I18N.t("System Auto"))}</option>
                     <option value="dark" ${prefs.theme === "dark" ? "selected" : ""}>${esc(I18N.t("modeDark"))}</option>
                     <option value="light" ${prefs.theme === "light" ? "selected" : ""}>${esc(I18N.t("modeLight"))}</option>
                   </select>
                 </label>
                 <div class="row"><button type="button" id="wiz-next-1">${esc(I18N.t("Next: Configure News Server"))}</button></div>
                 ${renderWizardMigrateCard()}
               </div>`
            : wizardStep === 2
            ? `<div class="stack">
                 <form id="wiz-srv-form" class="stack">
                   <p>${esc(I18N.t("Enter your Usenet provider details and test the connection before saving."))}</p>
                   <div class="grid-2">
                     <label class="field"><span>${esc(I18N.t("Name"))}</span><input id="wiz-name" type="text" value="primary" required /></label>
                     <label class="field"><span>${esc(I18N.t("Host"))}</span><input id="wiz-host" type="text" placeholder="news.example.com" required /></label>
                     <label class="field"><span>${esc(I18N.t("Port"))}</span><input id="wiz-port" type="number" value="563" min="1" max="65535" required /></label>
                     <label class="field"><span>${esc(I18N.t("Connections"))}</span><input id="wiz-conns" type="number" value="8" min="1" max="100" required /></label>
                     <label class="field"><span>${esc(I18N.t("Username"))}</span><input id="wiz-user" type="text" /></label>
                     <label class="field"><span>${esc(I18N.t("Password"))}</span><input id="wiz-pass" type="password" /></label>
                     <label class="field"><span>TLS</span><select id="wiz-ssl"><option value="1">${esc(I18N.t("Enabled (TLS)"))}</option><option value="0">${esc(I18N.t("Plain"))}</option></select></label>
                     <label class="field"><span>${esc(I18N.t("Cert Verification"))}</span><select id="wiz-verify"><option value="2">${esc(I18N.t("Medium (Chain + Hostname)"))}</option><option value="3">${esc(I18N.t("Strict"))}</option><option value="1">${esc(I18N.t("Minimal"))}</option><option value="0">${esc(I18N.t("Disabled"))}</option></select></label>
                   </div>
                   <div id="wiz-test-out">${wizardTestResult ? `<div class="banner ${wizardTestResult.ok ? "ok" : "danger"}"><span>[${esc(wizardTestResult.category)}] ${esc(wizardTestResult.message)}</span></div>` : ""}</div>
                   <div class="row">
                     <button type="button" class="secondary" id="wiz-back-2">${esc(I18N.t("Back"))}</button>
                     <button type="button" class="secondary" id="wiz-test-btn">${esc(I18N.t("Test Connection"))}</button>
                     <button type="submit" class="ok" id="wiz-save-btn">${esc(I18N.t("Save Provider & Finish"))}</button>
                   </div>
                 </form>
                 ${renderWizardMigrateCard()}
               </div>`
            : `<div class="stack">
                 <div class="banner ok"><span>${esc(
                   wizardMigrateResult
                     ? I18N.t("Setup complete! Imported {servers} servers, {categories} categories, {sorting} sorting rules, and {switches} switches.", {
                         servers: wizardMigrateResult.servers || 0,
                         categories: wizardMigrateResult.categories || 0,
                         sorting: wizardMigrateResult.sorting || 0,
                         switches: wizardMigrateResult.switches || 0,
                       })
                     : I18N.t("Setup complete! Your provider has been saved and verified.")
                 )}</span></div>
                 <div class="row">
                   <button type="button" class="ok" id="wiz-go-queue">${esc(I18N.t("Open Queue"))}</button>
                   <button type="button" class="secondary" id="wiz-go-servers">${esc(I18N.t("Manage Providers"))}</button>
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
        const langRes = await APP.apiRequest("set_config", { section: "misc", keyword: "language", value: lang }, { method: "POST" });
        await APP.apiRequest("set_config", { section: "misc", keyword: "ui_color_scheme", value: theme }, { method: "POST" });
        const themeRes = await APP.apiRequest("set_config", { section: "misc", keyword: "ui_theme", value: skin }, { method: "POST" });
        // Saved as the server default: drop any per-browser override. If the
        // server refused (e.g. config_lock), keep the pick for this browser.
        if (themeRes.ok) APP.setServerUiDefaults({ theme: skin, mode: theme });
        if (langRes.ok) APP.setServerUiDefaults({ language: lang });
        window.NZB_PREFS.set({ lang: langRes.ok ? "" : lang, theme, skin: themeRes.ok ? "" : skin });
        wizardStep = 2;
        renderWizard();
      });
      bindWizardMigrateEvents();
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
          APP.showToast(res.error || I18N.t("Failed to save provider"), "danger", true);
          return;
        }
        wizardMigrateResult = null;
        await APP.loadSharedMetadata();
        if (APP.state.authInfo) APP.state.authInfo.needs_setup = false;
        wizardStep = 3;
        renderWizard();
      });
      bindWizardMigrateEvents();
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
      await postAndRefresh("queue", { name: "move", value: id, value2: act });
    } else if (act === "inline-pw") {
      openInlinePassword("q", id);
    } else if (act === "cancel-pp") {
      await postAndRefresh("cancel_pp", { value: id }, I18N.t("abortPostProcSent"));
    } else if (act === "delete") {
      confirmQueueDelete([id], [slot ? `${slot.filename} (${id})` : id], trigger, [slot ? slot.work_dir || "" : ""]);
    }
  }

  function openQueueRowMenu(trigger, id) {
    const q = APP.state.queue || {};
    const slots = q.slots || [];
    const slotIdx = slots.findIndex((s) => s.nzo_id === id);
    const slot = slotIdx >= 0 ? slots[slotIdx] : null;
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
    const totalCount = Number(q.noofslots_total ?? q.noofslots ?? slots.length);
    const canUp = canSlotMoveUp(slot, totalCount, slotIdx);
    const canDown = canSlotMoveDown(slot, totalCount, slotIdx);
    const needsPw = queueSlotNeedsPassword(slot);
    APP.openMenu(trigger, [
      needsPw && { label: I18N.t("Enter Password & Resume"), onSelect: run("inline-pw") },
      needsPw && { sep: true },
      { label: `${I18N.t("editJob")}…`, onSelect: run("edit") },
      { label: I18N.t("showFiles"), onSelect: run("files") },
      { sep: true },
      { label: I18N.t("moveTop"), disabled: !canUp, onSelect: run("top") },
      { label: I18N.t("moveUp"), disabled: !canUp, onSelect: run("up") },
      { label: I18N.t("moveDown"), disabled: !canDown, onSelect: run("down") },
      { label: I18N.t("moveBottom"), disabled: !canDown, onSelect: run("bottom") },
      { sep: true },
      { label: `${I18N.t("delete")}…`, tone: "danger", onSelect: run("delete") },
    ], { label: slot.filename });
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

  const historyNzbRequests = new Set();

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
        APP.showToast(I18N.t("Added “{name}” to the queue (ID: {id})", { name: item.name, id: res.data.nzo_id }), "ok");
        await APP.refreshActiveView(true);
      }
    } finally {
      historyNzbRequests.delete(key);
    }
  }

  async function runHistoryAction(act, id, trigger) {
    const slots = (APP.state.history && APP.state.history.slots) || [];
    const item = slots.find((s) => s.nzo_id === id);
    if (act === "rerun" || act === "export-nzb") {
      if (!item?.has_saved_nzb) return;
      const identity = APP.getIdentitySeq();
      if (act === "export-nzb") return submitHistoryNzb(item, true, identity);
      APP.openModal({
        title: I18N.t("Run again"),
        bodyEl: I18N.t("Download “{name}” again as a new job? The original history entry will be kept.", { name: item.name }),
        triggerEl: trigger,
        actions: [
          { label: I18N.t("cancel"), className: "secondary" },
          { label: I18N.t("Run again"), className: "ok", onClick: () => submitHistoryNzb(item, false, identity) },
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
      const again = document.querySelector(`button.job-toggle[data-id="${CSS.escape(id)}"]`);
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
        APP.showToast(I18N.t("Retrying “{name}” (ID: {id})", { name: item ? item.name : id, id: (r.data && r.data.nzo_id) || id }), "ok");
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
          I18N.t("Re-running post-processing for “{name}” (ID: {id})", {
            name: item ? item.name : id,
            id: (r.data && r.data.nzo_id) || id,
          }),
          "ok"
        );
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    } else if (act === "cancel-pp") {
      await postAndRefresh("cancel_pp", { value: id }, I18N.t("abortPostProcSent"));
    } else if (act === "inline-pw") {
      openInlinePassword("h", id);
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
    const needsPw = historyItemNeedsPassword(item);
    APP.openMenu(trigger, [
      needsPw && {
        label: item.can_repostprocess ? I18N.t("Enter Password & Unpack") : I18N.t("Enter Password & Retry"),
        onSelect: run("inline-pw"),
      },
      needsPw && { sep: true },
      { label: expanded ? I18N.t("hideDetails") : I18N.t("showDetails"), onSelect: run("toggle") },
      !isActive && { label: I18N.t("Run again"), disabled: !item.has_saved_nzb, onSelect: run("rerun") },
      !isActive && { label: I18N.t("Export NZB"), disabled: !item.has_saved_nzb, hint: item.has_saved_nzb ? "" : I18N.t("NZB unavailable"), onSelect: run("export-nzb") },
      isFailed && item.can_repostprocess && { label: I18N.t("Re-run Post-Processing"), onSelect: run("repostprocess") },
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
    document.getElementById("btn-global-resume").addEventListener("click", () => APP.postAction("resume"));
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
        APP.showToast(v === "0" ? I18N.t("Speed limit removed") : I18N.t("Speed limit set to {limit}", { limit: v }), "ok");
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
    async function runQueueBatchMutation(params, okToastFn) {
      const ids = Array.from(APP.state.selectedQueueIds);
      if (!ids.length) return;
      const reqIdentitySeq = APP.getIdentitySeq();
      const r = await APP.apiRequest("queue", { ...params, value: ids.join(",") }, { method: "POST" });
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      if (r.httpStatus === 401 || r.status === 401) return;
      const d = r.data && typeof r.data === "object" ? r.data : null;
      const hasCounts =
        d &&
        typeof d.updated === "number" &&
        typeof d.total === "number" &&
        (r.ok || r.httpStatus === 200 || (r.httpStatus == null && d.status === false));
      if (hasCounts) {
        const updated = d.updated;
        const total = d.total;
        const failed = Math.max(0, total - updated);
        if (updated === total && total > 0) {
          if (okToastFn) APP.showToast(okToastFn(updated, total, d), "ok");
        } else if (updated > 0) {
          APP.showToast(
            I18N.t("Updated {updated} of {total} job(s); {failed} could not be updated.", {
              updated,
              total,
              failed,
            }),
            "warn",
            true
          );
        } else {
          const explicitErr = localizeQueueMoveError(d.error);
          APP.showToast(
            explicitErr || I18N.t("None of the {total} selected job(s) could be updated.", { total }),
            "danger",
            true
          );
        }
      } else if (!r.ok) {
        APP.showToast(r.error, "danger", true);
      } else if (okToastFn) {
        APP.showToast(okToastFn(ids.length, ids.length, d), "ok");
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    }
    document.getElementById("btn-q-batch-pause").addEventListener("click", () =>
      runQueueBatchMutation({ name: "pause" }, (updated) =>
        I18N.t("Paused {n} job(s).", { n: updated })
      )
    );
    document.getElementById("btn-q-batch-resume").addEventListener("click", () =>
      runQueueBatchMutation({ name: "resume" }, (updated) =>
        I18N.t("Resumed {n} job(s).", { n: updated })
      )
    );
    function formatBatchMoveToast(d, updated, movedKey) {
      const moved = d && typeof d.moved === "number" ? d.moved : updated;
      if (moved <= 0) return I18N.t("Selected job(s) are already in position.");
      return I18N.t(movedKey, { n: moved });
    }
    const btnQBatchTop = document.getElementById("btn-q-batch-top");
    if (btnQBatchTop) {
      btnQBatchTop.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "top" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) to top.")
        )
      );
    }
    const btnQBatchUp = document.getElementById("btn-q-batch-up");
    if (btnQBatchUp) {
      btnQBatchUp.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "up" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) up.")
        )
      );
    }
    const btnQBatchDown = document.getElementById("btn-q-batch-down");
    if (btnQBatchDown) {
      btnQBatchDown.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "down" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) down.")
        )
      );
    }
    const btnQBatchBottom = document.getElementById("btn-q-batch-bottom");
    if (btnQBatchBottom) {
      btnQBatchBottom.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "bottom" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) to bottom.")
        )
      );
    }
    const btnQBatchCat = document.getElementById("btn-q-batch-cat");
    if (btnQBatchCat) {
      btnQBatchCat.addEventListener("click", () => {
        const catSel = document.getElementById("q-batch-cat");
        const cat = catSel ? catSel.value : "*";
        return runQueueBatchMutation({ name: "change_cat", value2: cat }, (updated) =>
          I18N.t("Updated category for {n} job(s).", { n: updated })
        );
      });
    }
    const btnQBatchPrio = document.getElementById("btn-q-batch-prio");
    if (btnQBatchPrio) {
      btnQBatchPrio.addEventListener("click", () => {
        const prioSel = document.getElementById("q-batch-prio");
        const prio = prioSel && prioSel.value !== "" ? prioSel.value : "0";
        return runQueueBatchMutation({ name: "priority", value2: prio }, (updated) =>
          I18N.t("Updated priority for {n} job(s).", { n: updated })
        );
      });
    }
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
    const qBody = document.getElementById("queue-body");
    bindInlinePasswordEvents(qBody, "q");
    qBody.addEventListener("click", async (ev) => {
      if (qSel.handleRowClick(ev)) return;
      const pwBtn = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("button[data-pw-act]") : null;
      if (pwBtn) {
        const pwAct = pwBtn.dataset.pwAct;
        const pwScope = pwBtn.dataset.pwScope || "q";
        const pwId = pwBtn.dataset.id;
        if (pwAct === "submit") await submitInlinePassword(pwScope, pwId);
        else if (pwAct === "cancel") closeInlinePassword(pwScope, pwId);
        return;
      }
      const btn = ev.target.closest("button[data-q-act]");
      if (!btn) return;
      const act = btn.dataset.qAct;
      const id = btn.dataset.id;
      if (act === "menu") openQueueRowMenu(btn, id);
      else await runQueueAction(act, id, btn);
    });
    qBody.addEventListener("keydown", async (ev) => {
      const keyDirMap = { ArrowUp: "up", ArrowDown: "down", Home: "top", End: "bottom" };
      if (!Object.hasOwn(keyDirMap, ev.key)) return;
      const handle = ev.target && typeof ev.target.closest === "function" ? ev.target.closest(".q-drag-handle") : null;
      if (!handle) return;
      ev.preventDefault();
      if (handle.disabled) return;
      const id = handle.dataset.dragId;
      const q = APP.state.queue || {};
      const slots = q.slots || [];
      const idx = slots.findIndex((s) => s.nzo_id === id);
      const slot = idx >= 0 ? slots[idx] : null;
      if (!slot) return;
      const totalCount = Number(q.noofslots_total ?? q.noofslots ?? slots.length);
      const dir = keyDirMap[ev.key];
      const allowed =
        dir === "up" || dir === "top"
          ? canSlotMoveUp(slot, totalCount, idx)
          : canSlotMoveDown(slot, totalCount, idx);
      if (!allowed) return;
      await runQueueAction(dir, id, handle);
      const ae = document.activeElement;
      const focusMovedElsewhere =
        ae &&
        ae !== document.body &&
        ae !== handle &&
        (!ae.dataset || ae.dataset.dragId !== id) &&
        ae.isConnected !== false;
      if (!focusMovedElsewhere) {
        focusQueueDragHandle(qBody, id);
      }
    });
    qBody.addEventListener("dragstart", (ev) => {
      const handle = ev.target && typeof ev.target.closest === "function" ? ev.target.closest(".q-drag-handle") : null;
      if (!handle || handle.disabled) {
        ev.preventDefault();
        return;
      }
      const id = handle.dataset.dragId;
      const q = APP.state.queue || {};
      const slots = q.slots || [];
      const slot = slots.find((s) => s.nzo_id === id);
      if (!slot || slot.status === "Fetching") {
        ev.preventDefault();
        return;
      }
      const prio = String(slot.priority || "Normal");
      const visibleMeta = new Map(
        slots.map((s, i) => [s.nzo_id, { priority: String(s.priority || "Normal"), status: s.status, index: Number(s.index ?? i) }])
      );
      let ids = [id];
      if (APP.state.selectedQueueIds.has(id) && APP.state.selectedQueueIds.size > 1) {
        const candidates = [];
        for (const selId of APP.state.selectedQueueIds) {
          const meta = visibleMeta.get(selId) || selectedQueueMeta.get(selId);
          if (meta && meta.status !== "Fetching" && meta.priority === prio) {
            candidates.push({ id: selId, index: Number(meta.index ?? 0) });
          }
        }
        candidates.sort((a, b) => a.index - b.index);
        if (candidates.length) ids = candidates.map((c) => c.id);
      }
      activeQueueDrag = { ids, primaryId: id, priority: prio, overId: null, pos: null };
      pendingQueueRenderAfterDrag = false;
      if (ev.dataTransfer) {
        ev.dataTransfer.effectAllowed = "move";
        if (typeof ev.dataTransfer.setData === "function") {
          try {
            ev.dataTransfer.setData("text/plain", id);
          } catch {}
        }
        const tr = typeof handle.closest === "function" ? handle.closest("tr[data-nzo-id]") : null;
        if (tr && typeof ev.dataTransfer.setDragImage === "function") {
          try {
            ev.dataTransfer.setDragImage(tr, 16, Math.min(24, (tr.offsetHeight || 32) / 2));
          } catch {}
        }
      }
      for (const dragId of ids) {
        const row = typeof qBody.querySelector === "function" ? qBody.querySelector(`tr[data-nzo-id="${cssEsc(dragId)}"]`) : null;
        if (row && row.classList) row.classList.add("q-dragging");
      }
    });
    qBody.addEventListener("dragover", (ev) => {
      if (!activeQueueDrag) return;
      const tr = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("tr[data-nzo-id]") : null;
      if (!tr) return;
      const targetId = tr.dataset.nzoId;
      if (tr.dataset.movable !== "1") {
        clearQueueDropIndicators(qBody);
        activeQueueDrag.overId = null;
        activeQueueDrag.pos = null;
        if (ev.dataTransfer) ev.dataTransfer.dropEffect = "none";
        return;
      }
      if (tr.dataset.prio !== activeQueueDrag.priority) {
        ev.preventDefault();
        clearQueueDropIndicators(qBody);
        if (tr.classList) tr.classList.add("q-drop-invalid");
        activeQueueDrag.overId = targetId;
        activeQueueDrag.pos = null;
        if (ev.dataTransfer) ev.dataTransfer.dropEffect = "move";
        return;
      }
      ev.preventDefault();
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = "move";
      let pos = "after";
      if (typeof tr.getBoundingClientRect === "function" && Number.isFinite(ev.clientY)) {
        const rect = tr.getBoundingClientRect();
        if (rect && rect.height > 0 && ev.clientY < rect.top + rect.height / 2) {
          pos = "before";
        }
      }
      clearQueueDropIndicators(qBody);
      const isSelfNoop =
        activeQueueDrag.ids.includes(targetId) || targetId === activeQueueDrag.primaryId;
      if (!isSelfNoop && tr.classList) {
        tr.classList.add(pos === "before" ? "q-drop-before" : "q-drop-after");
      }
      activeQueueDrag.overId = targetId;
      activeQueueDrag.pos = pos;
    });
    qBody.addEventListener("dragleave", (ev) => {
      if (!activeQueueDrag) return;
      if (!ev.relatedTarget || (typeof qBody.contains === "function" && !qBody.contains(ev.relatedTarget))) {
        clearQueueDropIndicators(qBody);
        activeQueueDrag.overId = null;
        activeQueueDrag.pos = null;
      }
    });
    qBody.addEventListener("dragend", () => {
      if (!activeQueueDrag) return;
      finishQueueDrag(qBody, true);
    });
    qBody.addEventListener("drop", async (ev) => {
      if (!activeQueueDrag) return;
      ev.preventDefault();
      const drag = activeQueueDrag;
      const tr = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("tr[data-nzo-id]") : null;
      if (!tr || tr.dataset.movable !== "1") {
        finishQueueDrag(qBody, true);
        return;
      }
      const targetId = tr.dataset.nzoId;
      if (tr.dataset.prio !== drag.priority) {
        finishQueueDrag(qBody, true);
        APP.showToast(I18N.t("Cannot reorder across different priority tiers; change priority first."), "warn");
        return;
      }
      let pos = drag.overId === targetId && drag.pos ? drag.pos : "after";
      if (typeof tr.getBoundingClientRect === "function" && Number.isFinite(ev.clientY)) {
        const rect = tr.getBoundingClientRect();
        if (rect && rect.height > 0) {
          pos = ev.clientY < rect.top + rect.height / 2 ? "before" : "after";
        }
      }
      finishQueueDrag(qBody, true);
      if (drag.ids.includes(targetId) || targetId === drag.primaryId) {
        return;
      }
      const reqIdentitySeq = APP.getIdentitySeq();
      const r = await APP.apiRequest(
        "queue",
        { name: "move", value: drag.ids.join(","), value2: `${pos}:${targetId}` },
        { method: "POST" }
      );
      if (r.stale || APP.getIdentitySeq() !== reqIdentitySeq || r.httpStatus === 401 || r.status === 401) return;
      if (!r.ok) {
        const d = r.data && typeof r.data === "object" ? r.data : null;
        if (d && typeof d.updated === "number" && typeof d.total === "number" && d.updated > 0 && d.updated < d.total) {
          APP.showToast(
            I18N.t("Updated {updated} of {total} job(s); {failed} could not be updated.", {
              updated: d.updated,
              total: d.total,
              failed: Math.max(0, d.total - d.updated),
            }),
            "warn",
            true
          );
        } else if (d && typeof d.error === "string" && d.error.trim()) {
          APP.showToast(localizeQueueMoveError(d.error), "danger", true);
        } else if (d && typeof d.updated === "number" && typeof d.total === "number" && d.total > 1 && d.updated === 0) {
          APP.showToast(I18N.t("None of the {total} selected job(s) could be updated.", { total: d.total }), "danger", true);
        } else if (r.error) {
          APP.showToast(r.error, "danger", true);
        }
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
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
        targetNames: ids.map((id) => { const s = slots.find((x) => x.nzo_id === id); return s ? s.name : id; }),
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
    bindInlinePasswordEvents(hBody, "h");
    hBody.addEventListener("click", async (ev) => {
      if (hSel.handleRowClick(ev)) return;
      const pwBtn = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("button[data-pw-act]") : null;
      if (pwBtn) {
        const pwAct = pwBtn.dataset.pwAct;
        const pwScope = pwBtn.dataset.pwScope || "h";
        const pwId = pwBtn.dataset.id;
        if (pwAct === "submit") await submitInlinePassword(pwScope, pwId);
        else if (pwAct === "cancel") closeInlinePassword(pwScope, pwId);
        return;
      }
      const copyBtn = ev.target.closest("button[data-copy-scriptlog]");
      if (copyBtn) {
        const pre = document.querySelector(`pre[data-scriptlog-pre="${CSS.escape(copyBtn.dataset.copyScriptlog)}"]`);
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

    // Indexer search controls
    document.getElementById("search-empty-cta").addEventListener("click", () => APP.navigate("config", "nzbsearch"));
    document.getElementById("search-type").addEventListener("change", (ev) => {
      APP.state.searchType = ev.target.value || "search";
      syncSearchFormControls(APP.state, I18N.getLang());
      renderSearch();
    });
    document.getElementById("search-cat").addEventListener("change", (ev) => {
      APP.state.searchCat = ev.target.value || "";
    });
    document.getElementById("search-q").addEventListener("input", (ev) => {
      APP.state.searchQuery = ev.target.value;
    });
    for (const [id, key] of [
      ["search-season", "searchSeason"],
      ["search-ep", "searchEp"],
      ["search-tvdbid", "searchTvdbId"],
      ["search-imdbid", "searchImdbId"],
      ["search-tmdbid", "searchTmdbId"],
    ]) {
      document.getElementById(id).addEventListener("input", (ev) => {
        APP.state[key] = ev.target.value;
        const qEl = document.getElementById("search-q");
        if (qEl) qEl.required = !hasActiveStructuredId(APP.state);
      });
    }
    document.getElementById("search-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      APP.state.searchType = document.getElementById("search-type").value || "search";
      APP.state.searchQuery = document.getElementById("search-q").value;
      APP.state.searchCat = document.getElementById("search-cat").value;
      APP.state.searchSeason = document.getElementById("search-season").value;
      APP.state.searchEp = document.getElementById("search-ep").value;
      APP.state.searchTvdbId = document.getElementById("search-tvdbid").value;
      APP.state.searchImdbId = document.getElementById("search-imdbid").value;
      APP.state.searchTmdbId = document.getElementById("search-tmdbid").value;
      if (!hasRunnableSearch(APP.state)) {
        APP.state.searchError = I18N.t("Enter a search query or structured ID.");
        renderSearch();
        document.getElementById("search-q")?.focus();
        return;
      }
      APP.state.searchOffset = 0;
      executeIndexerSearch();
    });
    document.getElementById("search-status-box").addEventListener("click", (ev) => {
      if (ev.target.closest("#btn-search-refresh")) {
        executeIndexerSearch({ nocache: true });
      }
    });
    document.getElementById("search-sort").addEventListener("change", (ev) => {
      searchSort = ev.target.value || "default";
      renderSearch();
    });
    document.getElementById("search-filter-indexer").addEventListener("change", (ev) => {
      searchIndexerFilter = ev.target.value || "";
      renderSearch();
    });
    document.getElementById("search-filter-min-size").addEventListener("change", (ev) => {
      searchMinSize = Number(ev.target.value) || 0;
      renderSearch();
    });
    document.getElementById("search-limit").addEventListener("change", (ev) => {
      const nextLimit = Number(ev.target.value) || 25;
      if (APP.state.searchLimit === nextLimit) return;
      APP.state.searchLimit = nextLimit;
      APP.state.searchOffset = 0;
      if (hasRunnableSearch(APP.state)) {
        executeIndexerSearch();
      } else {
        renderSearch();
      }
    });
    document.getElementById("search-select-all").addEventListener("change", (ev) => {
      const rawItems = (APP.state.searchData && Array.isArray(APP.state.searchData.items) && APP.state.searchData.items) || [];
      const visible = filterAndSortSearchItems(rawItems);
      const checked = Boolean(ev.target.checked);
      for (const it of visible) {
        if (queuedSearchTokens.has(it.download_token)) continue;
        if (checked) selectedSearchTokens.add(it.download_token);
        else selectedSearchTokens.delete(it.download_token);
      }
      renderSearch();
    });
    document.getElementById("btn-search-add-selected").addEventListener("click", () => {
      addSelectedSearchItems();
    });
    document.getElementById("search-body").addEventListener("change", (ev) => {
      if (APP.state.searchLoading || APP.state.searchError || !APP.state.searchData) return;
      const chk = ev.target.closest("input[data-search-sel]");
      if (!chk) return;
      const tok = chk.dataset.searchSel;
      if (!tok || queuedSearchTokens.has(tok)) return;
      if (chk.checked) selectedSearchTokens.add(tok);
      else selectedSearchTokens.delete(tok);
      renderSearch();
    });
    document.getElementById("search-body").addEventListener("click", async (ev) => {
      if (APP.state.searchLoading || APP.state.searchError || !APP.state.searchData) return;
      const btn = ev.target.closest("button[data-search-add]");
      if (!btn || btn.disabled) return;
      btn.disabled = true;
      const startIdentity = APP.getIdentitySeq();
      const tok = btn.dataset.searchAdd;
      const title = btn.dataset.searchTitle;
      const cat = btn.dataset.searchCat;
      const res = await APP.apiRequest(
        "addurl",
        { download_token: tok, nzbname: title, cat },
        { method: "POST" }
      );
      if (res.stale || res.status === 401 || res.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) return;
      if (!res.ok) {
        APP.showToast(I18N.t("Could not add “{title}”: {error}", { title, error: res.error }), "danger", true);
        btn.disabled = false;
      } else {
        const id = ((res.data && res.data.nzo_ids) || [])[0] || "";
        queuedSearchTokens.set(tok, id);
        selectedSearchTokens.delete(tok);
        renderSearch();
        APP.showToast(I18N.t("Added “{name}” to the queue (ID: {id})", { name: title, id }), "ok");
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
      else lastError = `${f.name}: ${res.error || I18N.t("Invalid NZB")}`;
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
    resetWizardMigrationState,
    resetSensitiveViewState,
  };
})();
