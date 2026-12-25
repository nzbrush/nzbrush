(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc, uiField } = APP;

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

  // Work resets for each pass or archive set. Never show it as the percentage
  // of an entire job, or turn an unknown denominator into a 0% bar.
  function postprocReadout(p, key) {
    if (!p) return "";
    const step = {
      scan: I18N.t("Scanning for PAR2 blocks"),
      rebuild: I18N.t("Rebuilding files"),
      hash: "MD5",
      fetch: I18N.stageLabel("Fetching"),
    }[p.operation] || I18N.t("Current step");
    const elapsed = I18N.t("Stage elapsed: {time}", { time: I18N.formatDuration(p.elapsed_ms / 1000) });
    if (!p.operation) return `<div class="muted pp-elapsed">${esc(elapsed)}</div>`;
    const pct = Number.isFinite(p.percentage) && p.total_bytes > 0 ? Math.min(100, Math.max(0, p.percentage)) : null;
    const sizes = [I18N.formatBytes(p.done_bytes)];
    if (pct != null) sizes.push(I18N.formatBytes(p.total_bytes));
    const speed = Number.isFinite(p.bytes_per_sec) ? I18N.formatSpeed(p.bytes_per_sec) : "";
    const eta = pct != null && p.bytes_per_sec > 0 && Number.isFinite(p.eta_secs)
      ? `${I18N.etaLabel()} ${I18N.formatEta(p.eta_secs)}` : "";
    const percent = pct == null ? "" : `<strong>${esc(pct.toLocaleString(I18N.locale(), { maximumFractionDigits: 1 }))}%</strong>`;
    return `<div class="pp-stats" data-hint-key="${esc(key)}" title="${esc(elapsed)}">
      <span>${esc(step)} ${percent}</span>
      <span class="muted">${esc(sizes.join(" / "))}</span>
      ${speed ? `<span>${esc(speed)}</span>` : ""}
      ${eta ? `<span>${esc(eta)}</span>` : ""}
    </div>${pct == null ? "" : `<div class="progress-bar" aria-hidden="true"><div class="progress-fill" style="width:${pct}%"></div></div>`}`;
  }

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

    const recovery = document.getElementById("queue-recovery-banner");
    if (recovery) recovery.hidden = !(authed && (q?.startup_repair_pending ?? st.status?.startup_repair_pending));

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
        stateEl.textContent = q.pause_int && q.pause_int !== "0" ? `${qStatus} · ${I18N.t("Resumes in {time}", { time: q.pause_int })}` : qStatus;
      }
      const bps = downloading ? (q.rate ? q.rate.bps ?? 0 : Number(q.bytespersec || 0)) : 0;
      const etaBps = q.rate ? q.rate.etaBps : bps;
      const limit = Number(q.speedlimit_abs || 0);
      const limited = limit > 0;
      const limitTxt = limited ? ` · ${I18N.t("limitShort", { limit: I18N.formatSpeed(limit) })}` : "";
      const speedText = downloading && q.rate && q.rate.bps == null ? "—" : I18N.formatSpeed(bps, limit);
      setMetric(speedEl, `${speedText}${limitTxt}`, downloading || bps > 0 || limited);

      const estimate = q.download_estimate === undefined ? q : q.download_estimate;
      let etaText = "—";
      if (estimate && estimate.bytes_total && downloading && etaBps != null) {
        if (etaBps < 1) etaText = I18N.t("etaUnknown");
        else if (!q.rate && q.eta_known && estimate.bytes_left === q.bytes_left) etaText = I18N.formatEta(q.timeleft, q.etaSampleMs);
        else etaText = I18N.formatEta(Math.ceil(estimate.bytes_left / etaBps), q.etaSampleMs);
      }
      setMetric(etaEl, etaText, downloading && !!estimate?.bytes_total);
      if (etaEl) etaEl.title = downloading && estimate && etaBps >= 1
        ? I18N.formatTimestamp(Math.floor((q.etaSampleMs ?? Date.now()) / 1000) + Math.ceil(estimate.bytes_left / etaBps)) : "";

      const hasWork = estimate?.bytes_total > 0;
      // Keep "1.60 GiB" on one line so a narrow tile wraps at the slash, never inside a size.
      const left = hasWork ? I18N.formatBytes(estimate.bytes_left).replace(/ /g, "\u00A0") : "";
      const total = hasWork ? I18N.formatBytes(estimate.bytes_total).replace(/ /g, "\u00A0") : "";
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
      const btnPause = document.getElementById("pause-split");
      const timer = document.getElementById("btn-pause-duration");
      if (q.paused && timer?.getAttribute("aria-expanded") === "true") APP.closeMenu(false);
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

    // With auto-refresh every couple of seconds a manual refresh adds nothing, so the
    // button steps aside; it returns for slower or manual refresh and whenever a sync
    // has failed, where retrying by hand is the obvious next move. "r" still works.
    const refreshBtn = document.getElementById("btn-refresh-now");
    if (refreshBtn) {
      const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
      refreshBtn.hidden = secs > 0 && secs < 3 && !st.lastSyncError;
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
      timed && {
        label: I18N.t("cancelTimer"),
        onSelect: () => postAndRefresh("queue", { name: "cancel_timed_pause" }, I18N.t("Automatic resume cancelled. The queue is still paused.")),
      },
      !q.pp_paused && { label: I18N.t("pausePp"), onSelect: () => postAndRefresh("pause_pp") },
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
    const statusDetail = st.authError || I18N.t("HTTP 401 — credentials required before loading queue, history, or servers.");

    const sig = `${I18N.renderKey()}|${st.authStatus}|${st.authError}|${info.has_web_login ? 1 : 0}|${noCreds ? 0 : 1}`;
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
        <p class="muted">${esc(I18N.t("New installs print the Admin API key when NZBrush first starts (for a container: docker logs) and save it as api_key in nzbrush.toml."))}</p>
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
      <p class="muted">${esc(I18N.t("Switching identity immediately clears all loaded queue, history, server, and form data before authenticating with the new key."))}</p>
      ${uiField({ id: "switch-key-val", type: "password", label: I18N.t("New API Key or NZB Key"), placeholder: I18N.t("Enter new API key") })}
    `;
    APP.openModal({
      title: I18N.t("authSwitchId"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        { label: I18N.t("Apply Key"), className: "primary", id: "modal-apply-key", onClick: async () => { await APP.setApiKey(document.getElementById("switch-key-val").value); } },
      ],
    });
  }

  function pauseFor(minutes) {
    return postAndRefresh("pause", { value: String(minutes) }, I18N.t("Downloads paused for {n} minutes", { n: minutes }));
  }

  function openPauseMenu(trigger) {
    APP.openMenu(trigger, [
      ...[5, 15, 30, 60].map(n => ({
        label: I18N.t("{n} min", { n }),
        onSelect: () => pauseFor(n),
      })),
      { sep: true },
      { label: `${I18N.t("Custom duration")}…`, onSelect: openTimedPauseModal },
    ], { align: "start" });
  }

  function openTimedPauseModal(triggerEl) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      ${uiField({ id: "custom-pause-mins", type: "number", min: 1, max: 10080, label: I18N.t("Duration in minutes"), value: 10 })}
      <span class="muted">${esc(I18N.t("Post-processing is unaffected."))}</span>
    `;
    const minutes = wrap.querySelector("#custom-pause-mins");
    APP.openModal({
      title: I18N.t("Custom duration"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        {
          label: I18N.t("Pause"),
          className: "primary",
          id: "modal-confirm-timed-pause",
          onClick: async () => {
            const m = minutes.valueAsNumber;
            if (!Number.isInteger(m) || !minutes.validity.valid) {
              minutes.focus();
              APP.showToast(I18N.t("Enter 1–10080 whole minutes."), "danger", true);
              return true;
            }
            return !(await pauseFor(m)).ok;
          },
        },
      ],
    });
  }

  /* ==================== SHARED VIEW HELPERS ==================== */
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

  function cssEsc(val) {
    const s = String(val ?? "");
    return typeof CSS !== "undefined" && typeof CSS.escape === "function"
      ? CSS.escape(s)
      : s.replace(/["\\]/g, "\\$&");
  }

  function jobFailure(message) {
    if (!message) return "";
    const blocks = /^PAR2 repair failed for set [a-f0-9]{8}: need (\d+) blocks?, only (\d+) available$/i.exec(message);
    const reason = blocks
      ? I18N.t("PAR2 repair failed · Recovery blocks needed: {needed}, available: {available}", { needed: blocks[1], available: blocks[2] })
      : I18N.jobText(I18N.message(message));
    return `<div class="job-failure"><svg class="icon" aria-hidden="true"><use href="#i-job-error"/></svg><span dir="auto">${esc(reason)}</span></div>`;
  }

  function isPasswordFailure(msg) {
    return /archive requires a password|tried password sources:/i.test(String(msg || ""));
  }

  function createInlinePasswordController({ scope, tbodyId, render, onClearError, onSubmit }) {
    const scopePrefix = `${scope}:`;
    const actAttr = scope === "q" ? "data-q-act" : "data-h-act";
    const editors = new Map();
    let composing = false;
    let pendingRenderAfterCompose = false;

    function renderHtml(id, openLabel, submitLabel) {
      const pwKey = `${scope}:${id}`;
      const ed = editors.get(pwKey);
      if (!ed) {
        return `<div class="inline-pw-bar"><button type="button" class="secondary sm inline-pw-open" ${actAttr}="inline-pw" data-id="${esc(id)}">${esc(openLabel)}</button></div>`;
      }
      return `<div class="inline-pw-form" data-pw-scope="${esc(scope)}" data-id="${esc(id)}"><div class="inline-pw-row">${APP.secretControl(`<input type="password" spellcheck="false" autocapitalize="off" autocorrect="off" class="inline-pw-input sm" data-pw-input="${esc(pwKey)}" autocomplete="new-password" aria-label="${esc(I18N.t("Archive password"))}" placeholder="${esc(I18N.t("Archive password"))}" value="${esc(ed.draft)}" ${ed.busy ? "disabled" : ""} />`, I18N.t("Archive password"))}<button type="button" class="primary sm" data-pw-act="submit" data-pw-scope="${esc(scope)}" data-id="${esc(id)}" ${ed.busy ? "disabled" : ""}>${esc(submitLabel)}</button><button type="button" class="secondary sm" data-pw-act="cancel" data-pw-scope="${esc(scope)}" data-id="${esc(id)}" ${ed.busy ? "disabled" : ""}>${esc(I18N.t("cancel"))}</button></div>${ed.error ? `<div class="field-error" role="alert">${esc(ed.error)}</div>` : ""}</div>`;
    }

    function captureSelection(tbody) {
      const toggle = document.activeElement?.matches?.(".secret-toggle");
      const ae = toggle ? document.activeElement.previousElementSibling : document.activeElement;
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
      return { pwKey, start, end, toggle, visible: ae.type === "text" };
    }

    function restoreSelection(tbody, saved) {
      if (!saved || !tbody || typeof tbody.querySelector !== "function") return;
      const el = tbody.querySelector(`input[data-pw-input="${cssEsc(saved.pwKey)}"]`);
      if (!el || !el.dataset || el.dataset.pwInput !== saved.pwKey) return;
      if (saved.visible) APP.setSecretVisible(el, true);
      const target = saved.toggle ? el.nextElementSibling : el;
      try {
        target.focus({ preventScroll: true });
      } catch {
        try {
          target.focus();
        } catch {}
      }
      if (typeof saved.start === "number" && typeof saved.end === "number" && typeof el.setSelectionRange === "function") {
        try {
          el.setSelectionRange(saved.start, saved.end);
        } catch {}
      }
    }

    function isComposingInTbody(tbody) {
      if (!composing) return false;
      return true;
    }

    function deferRenderIfComposing(tbody) {
      if (!isComposingInTbody(tbody)) return false;
      pendingRenderAfterCompose = true;
      return true;
    }

    function focusInput(pwKey) {
      const tbody = document.getElementById(tbodyId);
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

    function prune(slotMap, totalCount, needsFn) {
      for (const [pwKey, ed] of Array.from(editors.entries())) {
        if (!pwKey.startsWith(scopePrefix) || ed.busy) continue;
        const entry = slotMap.get(pwKey.slice(scopePrefix.length));
        if (totalCount === 0 || (entry && !needsFn(entry)) || (!entry && !ed.draft)) {
          editors.delete(pwKey);
        }
      }
      while (editors.size > 32) {
        const victim = Array.from(editors.entries()).find(([, v]) => !v.busy);
        if (!victim) break;
        editors.delete(victim[0]);
      }
    }

    function open(id) {
      const pwKey = `${scope}:${id}`;
      if (!editors.has(pwKey)) {
        editors.set(pwKey, { draft: "", busy: false, error: "" });
      }
      render();
      focusInput(pwKey);
    }

    function close(id) {
      const pwKey = `${scope}:${id}`;
      const ed = editors.get(pwKey);
      if (ed && ed.busy) return;
      editors.delete(pwKey);
      if (composing) {
        composing = false;
      }
      render();
      const tbody = document.getElementById(tbodyId);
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

    async function submit(id) {
      const pwKey = `${scope}:${id}`;
      const ed = editors.get(pwKey);
      if (!ed || ed.busy) return;

      const tbody = document.getElementById(tbodyId);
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
        render();
        focusInput(pwKey);
        return;
      }

      const reqIdentitySeq = APP.getIdentitySeq();
      ed.busy = true;
      ed.error = "";
      render();

      await onSubmit(id, rawPw, reqIdentitySeq, {
        fail(errMsg) {
          const cur = editors.get(pwKey);
          if (cur) {
            cur.busy = false;
            cur.error = errMsg || I18N.t("Retry failed");
          }
          render();
          focusInput(pwKey);
        },
        clear() {
          editors.delete(pwKey);
        },
      });
    }

    function bindEvents(tbody) {
      if (!tbody) return;
      const findPwInput = (ev) =>
        (ev.target && typeof ev.target.closest === "function" && ev.target.closest(".inline-pw-input")) ||
        (ev.target && ev.target.dataset && ev.target.dataset.pwInput ? ev.target : null);

      tbody.addEventListener("compositionstart", (ev) => {
        if (!findPwInput(ev)) return;
        composing = true;
      });
      tbody.addEventListener("compositionend", (ev) => {
        const inp = findPwInput(ev);
        if (inp && inp.dataset && inp.dataset.pwInput) {
          const ed = editors.get(inp.dataset.pwInput);
          if (ed && typeof inp.value === "string") ed.draft = inp.value;
        }
        if (!composing) return;
        composing = false;
        if (pendingRenderAfterCompose) {
          pendingRenderAfterCompose = false;
          render();
        }
      });
      tbody.addEventListener("focusout", (ev) => {
        if (!findPwInput(ev) || !composing) return;
        composing = false;
        if (pendingRenderAfterCompose) {
          pendingRenderAfterCompose = false;
          render();
        }
      });
      tbody.addEventListener("input", (ev) => {
        const inp = findPwInput(ev);
        if (!inp || !inp.dataset || !inp.dataset.pwInput) return;
        const pwKey = inp.dataset.pwInput;
        const ed = editors.get(pwKey);
        if (!ed) return;
        ed.draft = String(inp.value ?? "");
        if (ed.error) {
          ed.error = "";
          const form = typeof inp.closest === "function" ? inp.closest(".inline-pw-form") : null;
          const errEl = form && typeof form.querySelector === "function" ? form.querySelector('.field-error[role="alert"]') : null;
          if (errEl && typeof errEl.remove === "function") errEl.remove();
          if (typeof onClearError === "function") onClearError();
        }
      });
      tbody.addEventListener("keydown", (ev) => {
        const inp = findPwInput(ev);
        if (!inp || !inp.dataset || !inp.dataset.pwInput) return;
        if (ev.isComposing || composing) return;
        const id = inp.dataset.pwInput.slice(2);
        if (ev.key === "Enter") {
          ev.preventDefault();
          submit(id);
        } else if (ev.key === "Escape") {
          ev.preventDefault();
          if (typeof ev.stopPropagation === "function") ev.stopPropagation();
          close(id);
        }
      });
    }

    function deleteEntry(id) {
      editors.delete(`${scope}:${id}`);
    }

    function reset() {
      editors.clear();
      composing = false;
      pendingRenderAfterCompose = false;
    }

    return {
      renderHtml,
      captureSelection,
      restoreSelection,
      deferRenderIfComposing,
      focusInput,
      prune,
      open,
      close,
      submit,
      bindEvents,
      deleteEntry,
      reset,
    };
  }

  /* ==================== VIEW REGISTRY & RESET ==================== */
  const resetCallbacks = [];

  function registerReset(fn) {
    if (typeof fn === "function") resetCallbacks.push(fn);
  }

  function resetSensitiveViewState() {
    for (const fn of resetCallbacks) fn();
  }

  const viewsMain = {
    renderHeaderAndAuth,
    resetSensitiveViewState,
  };

  function registerView(exportsObj) {
    if (exportsObj && typeof exportsObj === "object") {
      Object.assign(viewsMain, exportsObj);
    }
  }

  /* ==================== SHELL CONTROLS & GLOBAL NZB DROP ==================== */
  function bindShellControls() {
    document.getElementById("mobile-nav-more").addEventListener("click", ({ currentTarget }) => {
      const links = document.querySelectorAll(".primary-nav :is([data-tab=config], [data-tab=status], [data-tab=wizard]):not([hidden])");
      APP.openMenu(currentTarget, Array.from(links, (link) => ({
        label: link.querySelector(".nav-label").textContent + (link.querySelector(".badge:not([hidden])") ? " · " + link.querySelector(".badge").textContent : ""),
        onSelect: () => link.click(),
      })));
    });
    document.querySelectorAll(".batch-more").forEach((button) => {
      const bar = button.parentElement;
      const expand = (open) => button.setAttribute("aria-expanded", String(open));
      button.addEventListener("click", () => expand(button.getAttribute("aria-expanded") !== "true"));
      bar.addEventListener("click", (event) => {
        if (event.target.closest(".row button[id^=btn-]")) expand(false);
      });
      bar.addEventListener("keydown", (event) => {
        if (event.key === "Escape") {
          expand(false);
          button.focus();
        }
      });
      new MutationObserver(() => {
        if (bar.hidden) expand(false);
      }).observe(bar, { attributes: true, attributeFilter: ["hidden"] });
    });
    const btn403Add = document.getElementById("btn-403-go-add");
    if (btn403Add) btn403Add.addEventListener("click", () => APP.navigate("add"));
    const btn403Sw = document.getElementById("btn-403-switch");
    if (btn403Sw) btn403Sw.addEventListener("click", (ev) => openSwitchIdentityModal(ev.currentTarget));
    document.getElementById("btn-account").addEventListener("click", (ev) => openAccountMenu(ev.currentTarget));
    document.getElementById("btn-refresh-now").addEventListener("click", () => APP.refreshActiveView(true));

    document.getElementById("btn-global-pause").addEventListener("click", () => postAndRefresh("pause"));
    document.getElementById("btn-pause-duration").addEventListener("click", (ev) => openPauseMenu(ev.currentTarget));
    document.getElementById("btn-global-resume").addEventListener("click", () => APP.postAction("resume"));
    document.getElementById("btn-pp-resume").addEventListener("click", () => postAndRefresh("resume_pp"));
    document.getElementById("btn-more-actions").addEventListener("click", (ev) => openMoreActionsMenu(ev.currentTarget));

    document.getElementById("toggle-metrics").addEventListener("click", ({ currentTarget }) => {
      currentTarget.setAttribute("aria-expanded", String(currentTarget.getAttribute("aria-expanded") !== "true"));
    });
    document.getElementById("btn-speedlimit").addEventListener("click", (ev) => openSpeedLimit(ev.currentTarget));
  }

  function openSpeedLimit(triggerEl) {
    const identity = APP.getIdentitySeq();
    const max = Number(APP.state.queue?.bandwidth_max || 0);
    const wrap = document.createElement("div");
    wrap.className = "stack";
    const needsMax = I18N.t("Set the maximum line speed before using percentages.");
    wrap.innerHTML = `
      <div class="row">
        <button type="button" class="secondary" data-limit="0">${esc(I18N.t("Unlimited"))}</button>
        ${[25, 50, 75].map(n => `<button type="button" class="secondary" data-limit="${n}%" ${max ? "" : "disabled"}>${n}%</button>`).join("")}
      </div>
      <div class="muted">${esc(max ? `100% = ${I18N.formatSpeed(max)}` : needsMax)}</div>
      <label for="speedlimit-val">${esc(I18N.t("Custom"))}</label>
      <div class="limit-input">
        <input type="text" id="speedlimit-val" placeholder="${esc(I18N.t("e.g. {example}", { example: "5M / 50%" }))}" enterkeyhint="done" />
        <select aria-label="${esc(I18N.t("Speed limit"))}">
          <option value="">${esc(I18N.t("Automatic"))}</option>
          <option value="K">KiB/s</option><option value="M">MiB/s</option><option value="G">GiB/s</option>
          <option value="%" ${max ? "" : "disabled"}>%</option>
        </select>
      </div>`;
    const input = wrap.querySelector("input");
    const unit = wrap.querySelector("select");
    const dialog = APP.openModal({
      triggerEl, title: I18N.t("Speed limit"), bodyEl: wrap,
      actions: [
        { label: I18N.t("cancel") },
        {
          label: I18N.t("setLimit"), className: "primary", id: "btn-set-speedlimit",
          onClick: async () => {
            const raw = input.value.trim();
            if (!raw) { input.focus(); return true; }
            const value = raw === "0" ? "0" : raw + unit.value;
            const percent = value.endsWith("%") || (/^\d+$/.test(value) && Number(value) <= 100);
            const n = Number(value.replace(/%$/, ""));
            if (percent && (!/^\d+\s*%?$/.test(value) || !Number.isInteger(n) || n < 0 || n > 100 || (n && !max))) {
              APP.showToast(n && !max ? needsMax : "0–100%", "warn");
              return true;
            }
            const r = await APP.apiRequest("queue", { name: "speedlimit", value }, { method: "POST" });
            if (r.stale || APP.getIdentitySeq() !== identity) return true;
            if (!r.ok) { APP.showToast(r.error, "danger", true); return true; }
            const bps = Number(r.data.speedlimit_abs);
            APP.showToast(bps ? I18N.t("Speed limit set to {limit}", { limit: I18N.formatSpeed(bps) }) : I18N.t("Speed limit removed"), "ok");
            await APP.refreshActiveView(true);
            return !dialog.isConnected;
          },
        },
      ],
    });
    const apply = dialog.querySelector("#btn-set-speedlimit");
    wrap.querySelectorAll("[data-limit]").forEach(btn => btn.addEventListener("click", () => {
      if (apply.disabled) return;
      input.value = btn.dataset.limit;
      unit.value = "";
      apply.click();
    }));
    input.addEventListener("keydown", ev => {
      if (ev.key === "Enter" && !ev.isComposing) { ev.preventDefault(); apply.click(); }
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
    const identity = APP.getIdentitySeq();
    let ok = 0;
    let lastError = "";
    for (const f of files) {
      const fd = new FormData();
      fd.append("nzbfile", f, f.name);
      const res = await APP.apiRequest("addfile", {}, { method: "POST", body: fd });
      if (res.stale || res.httpStatus === 401 || APP.getIdentitySeq() !== identity) return;
      if (res.ok && ((res.data && res.data.nzo_ids) || []).length) ok += 1;
      else lastError = `${f.name}: ${res.error || I18N.t("Invalid NZB")}`;
    }
    const n = files.length;
    if (ok === n) APP.showToast(I18N.t("dropAdded", { n }), "ok");
    else if (ok > 0) APP.showToast(I18N.t("dropPartial", { ok, n, failed: n - ok }) + ` ${lastError}`, "warn", true);
    else APP.showToast(I18N.t("dropFailed", { error: lastError }), "danger", true);
    if (ok > 0 && APP.state.authStatus === "authenticated") await APP.refreshActiveView(true);
  }

  window.addEventListener("DOMContentLoaded", bindShellControls);
  window.addEventListener("DOMContentLoaded", bindGlobalNzbDrop);
  window.NZB_VIEWS_SHARED = {
    postprocReadout,
    postAndRefresh,
    syncCatFilter,
    openCatFilterMenu,
    cssEsc,
    isPasswordFailure,
    jobFailure,
    createInlinePasswordController,
    registerReset,
    registerView,
  };
  window.NZB_VIEWS_MAIN = viewsMain;
})();
