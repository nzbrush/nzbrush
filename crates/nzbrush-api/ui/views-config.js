(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc, uiField, uiSelect, uiCheck, uiOptions, uiTable, bindPostForm } = APP;

  // The API splits these fields on literal commas. Line-based URL fields use separate labels.
  const listLabel = (label, effect) => {
    const text = I18N.t("{label} (comma-separated)", { label });
    return effect ? `${text} · ${settingTiming(effect)}` : text;
  };

  // Keep canonical mode references explicit for contract checks
  const CFG_MODES = { setServer: "mode=set_server", setCat: "mode=set_category" };
  void CFG_MODES;

  let creatingSection = null;
  let editingServerName = null;
  let editingCatName = null;
  let editingRssName = null;
  let editingRssFilters = [];
  let editingIndexer = null;
  let rssPreviewData = null;
  let lastRenderedSection = null;
  let lastConfigHash = null;

  function focusSoon(id) {
    setTimeout(() => {
      const el = document.getElementById(id);
      if (el && typeof el.focus === "function") el.focus();
    }, 0);
  }

  const exposureOptions = () => [
    [0, I18N.t("0 - Local network only")],
    [1, I18N.t("1 - Add NZB only")],
    [2, I18N.t("2 - API only (no config writes)")],
    [3, I18N.t("3 - Full API (no config writes)")],
    [4, I18N.t("4 - Full Web UI (no config writes)")],
    [5, I18N.t("5 - Full Web UI (including config)")],
  ];
  // Reuse form labels for saved values. Unknown values from newer daemons stay visible.
  const optionLabel = (options, value) => options.find(([key]) => key === value)?.[1] ?? value;
  const dupOptions = () => [[0, I18N.t("Off")], [1, I18N.t("Ignore")], [2, I18N.t("pauseDownloads")], [3, I18N.t("Fail")], [4, I18N.t("Tag")]];
  const scheduleActions = () => [
    ["pause_download", I18N.t("Pause Download")],
    ["resume_download", I18N.t("Resume Download")],
    ["pause_post_proc", I18N.t("Pause Post-Processing")],
    ["resume_post_proc", I18N.t("Resume Post-Processing")],
    ["speed_limit", I18N.t("Set Speed Limit (bytes/s)")],
    ["enable_server", I18N.t("Enable Server")],
    ["disable_server", I18N.t("Disable Server")],
    ["pause_category", I18N.t("Pause Category")],
    ["resume_category", I18N.t("Resume Category")],
    ["set_priority", I18N.t("Set Category Priority")],
    ["scan_watch_dir", I18N.t("Scan Watch Dir")],
    ["read_rss", I18N.t("Read RSS")],
    ["backup", I18N.t("Backup State DB")],
    ["purge_history", I18N.t("Purge History")],
    ["reset_quota", I18N.t("Reset Quota")],
  ];
  const rssRuleActions = () => [
    ["accept", I18N.t("Accept")],
    ["reject", I18N.t("Reject")],
    ["requires", I18N.t("Requires")],
    ["requires_cat", I18N.t("Requires Category")],
    ["min_size", I18N.t("Min Size")],
    ["max_size", I18N.t("Max Size")],
    ["max_age", I18N.t("Max Age (days)")],
    ["from_season_episode", I18N.t("From Season/Episode")],
  ];

  function resetEditors() {
    creatingSection = editingServerName = editingCatName = editingRssName = editingIndexer = null;
    lastRenderedSection = lastConfigHash = rssPreviewData = null;
    editingRssFilters = [];
  }

  function invalidateAndRender() {
    APP.state.dirtyForms?.clear();
    lastConfigHash = null;
    renderConfig();
  }

  function moveInArray(arr, idx, dir) {
    const target = dir === "up" ? idx - 1 : idx + 1;
    if (target < 0 || target >= arr.length) return false;
    const [item] = arr.splice(idx, 1);
    arr.splice(target, 0, item);
    return true;
  }

  function confirmChange(btn, message, detail = "", action = "", title = btn.textContent.trim()) {
    const identity = APP.getIdentitySeq();
    const body = document.createElement("div");
    body.className = "stack";
    body.innerHTML = (detail ? `<p class="mono">${esc(detail)}</p>` : "") + `<p>${esc(message)}</p>`;
    return new Promise(resolve => {
      APP.openModal({
        title, bodyEl: body, triggerEl: btn,
        onClose: () => resolve(false),
        actions: [
          { label: I18N.t("cancel"), className: "secondary" },
          { label: action || title, className: "secondary danger", onClick: () => {
            APP.closeModal();
            resolve(identity === APP.getIdentitySeq());
            return true;
          } },
        ],
      });
    });
  }

  const confirmClear = (btn, detail = "") => confirmChange(btn, I18N.t("This cannot be undone."), detail);
  const confirmProxyRemoval = btn => confirmChange(btn,
    I18N.t("This removes the saved proxy settings. New connections may go directly to the destination."));

  // Use the browser's constraints, but keep all feedback visible after focus moves.
  const fieldErrors = new WeakMap();
  let errorId = 0;

  function clearFieldError(input) {
    const previous = fieldErrors.get(input);
    if (!previous) return;
    const { target, message } = previous;
    const ids = (target.getAttribute("aria-describedby") || "").split(/\s+/).filter(id => id && id !== message.id);
    if (ids.length) target.setAttribute("aria-describedby", ids.join(" "));
    else target.removeAttribute("aria-describedby");
    target.removeAttribute("aria-invalid");
    message.remove();
    input.removeEventListener("input", clearOnEdit);
    input.removeEventListener("change", clearOnEdit);
    fieldErrors.delete(input);
  }

  function clearOnEdit(ev) {
    clearFieldError(ev.currentTarget);
  }

  function markFieldError(input, text) {
    clearFieldError(input);
    const target = input._selectTrigger || input;
    const message = document.createElement("span");
    message.id = "cfg-error-" + ++errorId;
    message.className = "field-error config-field-error";
    message.textContent = text;
    target.after(message);
    target.setAttribute("aria-invalid", "true");
    target.setAttribute("aria-describedby", [target.getAttribute("aria-describedby"), message.id].filter(Boolean).join(" "));
    fieldErrors.set(input, { target, message });
    input.addEventListener("input", clearOnEdit);
    input.addEventListener("change", clearOnEdit);
    return target;
  }

  function revealError(target) {
    if (!target?.isConnected || target.closest("[hidden]")) return;
    for (let parent = target.parentElement; parent; parent = parent.parentElement) {
      if (parent.tagName === "DETAILS") parent.open = true;
    }
    const focus = () => {
      if (!target.isConnected) return;
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "center", inline: "nearest" });
    };
    // runFormSave releases inert in its finally handler.
    if (target.closest("[inert]")) requestAnimationFrame(focus);
    else focus();
  }

  function constraintMessage(input) {
    if (!input.willValidate || input.closest("[hidden]")) return "";
    const v = input.validity;
    if (v.customError) return input.validationMessage;
    const value = input.value.trim();
    if (v.valueMissing || (input.required && !value && input.dataset.trim === "1")) return I18N.t("Required");
    if (v.rangeUnderflow) return I18N.t("Minimum: {value}", { value: input.min });
    if (v.rangeOverflow) return I18N.t("Maximum: {value}", { value: input.max });
    const socks = input.id === "px-socks5";
    if (value && (socks || ["px-http", "px-https", "idx-url", "px-test-url"].includes(input.id))) {
      let url;
      try { url = new URL(value); } catch { /* Invalid address */ }
      const schemes = socks ? ["socks5:", "socks5h:"] : ["http:", "https:"];
      if (!url?.hostname || !schemes.includes(url.protocol) || url.port === "0" || !/^[a-z0-9]+:\/\/[^/]/i.test(value)
          || (socks && (url.search || url.hash || (url.pathname && url.pathname !== "/")))) {
        return I18N.t("Invalid address. Example: {example}", { example: socks ? "socks5://localhost:1080" : "https://example.com" });
      }
    }
    return input.validationMessage;
  }

  function bindConfigValidation(host) {
    host.querySelectorAll("form").forEach(form => {
      form.noValidate = true;
      const fields = () => Array.from(form.querySelectorAll("input, select, textarea"));
      form.addEventListener("submit", ev => {
        let first;
        for (const input of fields()) {
          clearFieldError(input);
          const text = constraintMessage(input);
          if (text) {
            const target = markFieldError(input, text);
            first ||= target;
          }
        }
        if (first) {
          ev.preventDefault();
          ev.stopImmediatePropagation();
          revealError(first);
        }
      }, true);

      form.showSaveError = result => {
        if (!form.isConnected || result.stale) return;
        const keyword = result.data?.keyword || result.data?.field;
        if (!keyword) return; // Generic failures stay in the form's notification.
        const input = fields().find(el => el.dataset.param === keyword && !el.disabled);
        if (input) revealError(markFieldError(input, result.error || I18N.t("Error")));
      };
    });
  }

  async function saveMiscPair(keyword, value) {
    const res = await APP.apiRequest("set_config", { section: "misc", keyword, value }, { method: "POST" });
    if (!res.ok) APP.showToast(I18N.t("Failed to save {key}: {error}", { key: res.data?.keyword || keyword, error: res.error }), "danger", true);
    return res;
  }

  function bindSave(form, save) {
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      return APP.runFormSave(form, () => save(form));
    });
  }

  function bindMiscForm(formId, { okMsg, restartMsg = "", reloadMeta = false, onSaved }) {
    const form = document.getElementById(formId);
    if (!form) return;
    bindSave(form, async (submitted) => {
      const entries = APP.collectFormEntries(form);
      const res = await saveMiscPair("batch", JSON.stringify(entries));
      if (!res.ok) return form.showSaveError(res);
      APP.formSaved(submitted);
      const restartNeeded = !!res.data?.restart_required;
      for (const [k, v] of entries) onSaved?.(k, v);
      if (reloadMeta) await APP.loadSharedMetadata();
      APP.showToast(I18N.t(restartNeeded && restartMsg ? restartMsg : okMsg), "ok");
      await APP.refreshActiveView(true);
    });
  }

  function confirmConfigDelete({ entityLabel, displayName, mode, params, triggerEl, onDeleted = null, conflictMsg = null }) {
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <p>${esc(I18N.t("Delete {kind} “{name}”? Saved credentials and rules cannot be recovered.", { kind: entityLabel, name: displayName }))}</p>
      <div id="cfg-del-feedback" class="field-error" role="alert"></div>
    `;
    APP.openModal({
      title: I18N.t("Confirm Delete"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary", id: "modal-cancel-cfg-del" },
        {
          label: I18N.t("delete"),
          className: "secondary danger",
          id: "modal-confirm-cfg-del",
          onClick: async () => {
            const r = await APP.apiRequest(mode, params, { method: "POST" });
            if (!r.ok) {
              const msg =
                r.httpStatus === 409 && conflictMsg
                  ? conflictMsg
                  : r.error || I18N.t("Failed to delete {name}", { name: displayName });
              const fb = document.getElementById("cfg-del-feedback");
              if (fb) fb.textContent = msg;
              APP.showToast(msg, "danger", true);
              if (r.httpStatus === 409) {
                await APP.refreshActiveView(true);
                return false;
              }
              return true;
            }
            if (typeof onDeleted === "function") await onDeleted();
            APP.showToast(I18N.t("Deleted {name}", { name: displayName }), "ok");
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
  }

  function delBinding(selector, dataKey, entityLabel, mode, { paramKey = "name", onDeleted = null, labelFor = null } = {}) {
    return {
      selector,
      onClick: (btn) => {
        const val = btn.dataset[dataKey];
        confirmConfigDelete({
          entityLabel,
          displayName: labelFor ? labelFor(val) : val,
          mode,
          params: { [paramKey]: val },
          triggerEl: btn,
          onDeleted: onDeleted ? () => onDeleted(val) : null,
        });
      },
    };
  }

  /* ==================== 1. GENERAL ==================== */
  /* Server-wide default design theme + colour mode (config `ui_theme` / `ui_color_scheme`). */
  function mountServerAppearance(cfg) {
    const mount = document.getElementById("cfg-appearance-host");
    if (!mount || typeof APP.buildAppearancePanel !== "function") return;
    const misc = (cfg && cfg.misc) || {};
    let serverTheme = (APP.findUiTheme(misc.ui_theme) || APP.serverUiTheme()).id;
    let serverMode = ["auto", "light", "dark"].includes(misc.ui_color_scheme) ? misc.ui_color_scheme : "auto";
    const patchCachedMisc = (patch) => {
      if (APP.state.config && APP.state.config.misc) Object.assign(APP.state.config.misc, patch);
    };
    const panel = APP.buildAppearancePanel({
      scope: "server",
      getTheme: () => serverTheme,
      getMode: () => serverMode,
      onTheme: async (id) => {
        if (id === serverTheme) return;
        const r = await saveMiscPair("ui_theme", id);
        if (!r.ok) return;
        serverTheme = id;
        patchCachedMisc({ ui_theme: id });
        APP.setServerUiDefaults({ theme: id });
        // Make the new default visible right away in this browser too.
        window.NZB_PREFS.set({ skin: "" });
        APP.showToast(I18N.t("themeSaved", { name: APP.findUiTheme(id).name }), "ok");
      },
      onMode: async (mode) => {
        if (mode === serverMode) return;
        const r = await saveMiscPair("ui_color_scheme", mode);
        if (!r.ok) return;
        serverMode = mode;
        patchCachedMisc({ ui_color_scheme: mode });
        APP.setServerUiDefaults({ mode });
        window.NZB_PREFS.set({ theme: mode });
        APP.showToast(I18N.t("modeSaved", { mode: I18N.t(mode === "auto" ? "modeAuto" : mode === "dark" ? "modeDark" : "modeLight") }), "ok");
      },
    });
    mount.replaceChildren(panel.el);
  }

  function renderGeneral(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const cliOverridden = new Set(Array.isArray(m.cli_overridden_fields) ? m.cli_overridden_fields : []);
    const hostOverridden = cliOverridden.has("host");
    const portOverridden = cliOverridden.has("port");
    const sessions = APP.state.sessions || [];
    const reconnectUrl = `${window.location.protocol}//${m.host || "127.0.0.1"}:${m.port || 8080}${m.url_base ? "/" + String(m.url_base).replace(/^\/+|\/+$/g, "") : ""}/`;
    const getBackupWritePerm = () => {
      const auth = APP.state.authInfo || APP.state.auth || {};
      const configLocked = Boolean(m.config_lock || auth.config_lock);
      const canWriteConfig = auth.can_write_config !== false && !configLocked;
      const reason = canWriteConfig
        ? ""
        : configLocked
          ? I18N.t("Configuration is locked")
          : I18N.t("External configuration modification is disabled");
      return { configLocked, canWriteConfig, reason };
    };
    const initialBackupPerm = getBackupWritePerm();
    const backupPermAttrs = `${initialBackupPerm.canWriteConfig ? "" : " disabled"}${initialBackupPerm.reason ? ` title="${esc(initialBackupPerm.reason)}"` : ""}`;

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>${esc(I18N.t("General, Network & Access"))}</h2>
        <form id="cfg-general-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "g-host", param: hostOverridden ? undefined : "host", disabled: hostOverridden, trim: true, label: hostOverridden ? I18N.t("Listen Host (CLI/env override)") : I18N.t("Listen Host (Restart required)"), value: m.host || "127.0.0.1" })}
            ${uiField({ id: "g-port", param: portOverridden ? undefined : "port", disabled: portOverridden, trim: true, type: "number", min: 1, max: 65535, label: portOverridden ? I18N.t("Listen Port (CLI/env override)") : I18N.t("Listen Port (Restart required)"), value: m.port || 8080 })}
            ${uiField({ id: "g-urlbase", param: "url_base", trim: true, label: I18N.t("URL Base Prefix (Restart required)"), value: m.url_base || "", placeholder: "/nzbrush" })}
            ${uiSelect({ id: "g-exposure", param: "inet_exposure", label: `${I18N.t("External Access (inet_exposure)")} · ${settingTiming("hot")}`, options: exposureOptions(), selected: Number(m.inet_exposure ?? 5) })}
            ${uiField({ id: "g-bwmax", param: "bandwidth_max", trim: true, label: `${I18N.t("Max Line Speed (bandwidth_max, e.g. 100M)")} · ${settingTiming("hot")}`, value: m.bandwidth_max || "", placeholder: I18N.t("e.g. 50M or 0") })}
            ${uiField({ id: "g-xff", param: "xff_trusted_hosts", trim: true, label: listLabel(I18N.t("Trusted proxy hosts and CIDR ranges"), "hot"), value: (m.xff_trusted_hosts || []).join(", "), placeholder: "127.0.0.1, 10.0.0.0/8" })}
            ${uiField({ id: "g-prefixes", param: "script_env_prefixes", trim: true, label: listLabel(I18N.t("Script environment variable prefixes"), "next_use"), value: (m.script_env_prefixes || []).join(", ") })}
            <div class="stack">
              ${uiSelect({ id: "g-lang", param: "language", label: I18N.t("Default UI Language"), options: APP.LANG_OPTIONS, selected: I18N.normalize(m.language) })}
              ${I18N.getLang() !== I18N.normalize(m.language) ? `<button type="button" class="secondary sm" id="g-follow-language">${esc(I18N.t("useServerDefault"))}</button>` : ""}
            </div>
            ${uiField({ id: "g-refresh", param: "ui_refresh_secs", type: "number", min: 0, max: 3600, label: I18N.t("Default UI Refresh (secs, 0=off)"), value: m.ui_refresh_secs ?? 2 })}
          </div>
          ${uiCheck({ id: "g-lock", param: "config_lock", checked: !!m.config_lock, labelHtml: `${esc(I18N.t("Prevent configuration changes via the API or Web UI"))} (<code>config_lock</code>)` })}
          ${cliOverridden.size > 0 ? `<div class="muted" id="g-cli-override-note">${esc(I18N.t("CLI/environment override active for: {fields}. Update launch arguments or environment variables to change these settings.", { fields: Array.from(cliOverridden).join(", ") }))}</div>` : ""}
          <div class="muted">${esc(I18N.t("Effective reconnect URL after network change:"))} <code class="mono" id="g-reconnect-preview">${esc(reconnectUrl)}</code></div>
          <div class="row"><button type="submit">${esc(I18N.t("save"))}</button></div>
        </form>
      </div>

      <div class="grid-2">
        <div class="card stack">
          <h2>${esc(I18N.t("API Credentials"))}</h2>
          <p class="muted">${esc(I18N.t("Admin API Key grants full control; NZB Key can only submit NZBs (returns HTTP 403 on queue/history/config)."))}</p>
          <div class="row-between"><span>${esc(I18N.t("Admin API Key:"))} <code class="mono">${esc(m.api_key || I18N.t("Not set"))}</code></span><button type="button" class="secondary caution sm" id="btn-rot-api">${esc(I18N.t("Rotate Admin Key"))}</button></div>
          <div class="row-between"><span>${esc(I18N.t("Add-Only NZB Key:"))} <code class="mono">${esc(m.nzb_key || I18N.t("Not set"))}</code></span><button type="button" class="secondary caution sm" id="btn-rot-nzb">${esc(I18N.t("Rotate NZB Key"))}</button></div>
          <div id="rotated-key-box" class="banner ok" hidden></div>
        </div>

        <div class="card stack">
          <h2>${esc(I18N.t("Web Login Account & Active Sessions"))}</h2>
          <p class="muted">${esc(I18N.t("Optional username/password login creates HttpOnly browser sessions. Leave blank to use API key authentication only."))}</p>
          <form id="cfg-weblogin-form" class="stack">
            ${timingBadge("hot")}
            <div class="grid-2">
              ${uiField({ id: "g-webuser", label: I18N.t("Web Username"), value: m.web_username || "", placeholder: I18N.t("Optional admin username") })}
              ${uiField({ id: "g-webpass", type: "password", label: I18N.t("Web Password"), value: "", placeholder: m.has_web_login ? I18N.t("Saved — leave blank to keep") : I18N.t("Enter password") })}
            </div>
            <div class="row">
              <button type="submit" class="sm">${esc(I18N.t("Save Web Login"))}</button>
              <button type="button" class="secondary caution sm" id="btn-disable-weblogin">${esc(I18N.t("Disable Web Login"))}</button>
              <button type="button" class="secondary danger sm" id="btn-revoke-all-sessions">${esc(I18N.t("Revoke All Sessions"))}</button>
            </div>
          </form>
          <h3>${esc(I18N.t("Active Sessions"))} (${sessions.length})</h3>
          ${uiTable({
            headers: [I18N.t("Session"), I18N.t("User"), "IP", I18N.t("Last Seen"), I18N.t("Action")],
            emptyText: I18N.t("No active web login sessions."),
            rows: sessions.map(
              (s) => `<tr><td data-label="${esc(I18N.t("Session"))}" class="col-job mono">${esc(s.id_short)}${s.current ? ` (${esc(I18N.t("Current"))})` : ""}</td><td data-label="${esc(I18N.t("User"))}">${esc(s.username)}</td><td data-label="IP" class="mono">${esc(s.remote_ip)}</td><td data-label="${esc(I18N.t("Last Seen"))}">${esc(I18N.formatTimestamp(s.last_seen))}</td><td data-label="${esc(I18N.t("Action"))}" class="col-actions"><button type="button" class="secondary danger sm" data-revoke-sid="${esc(s.id)}">${esc(I18N.t("Revoke"))}</button></td></tr>`
            ),
          })}
        </div>
      </div>

      <div class="card stack">
        <h2>${esc(I18N.t("Backup & Restore"))}</h2>
        <div class="grid-2">
          <div class="detail-box stack">
            <h3>${esc(I18N.t("Configuration Backup (TOML)"))}</h3>
            <p class="muted">${esc(I18N.t("Back up settings without passwords or API keys. After restoring, check your servers and indexers."))}</p>
            ${uiField({ id: "bk-cfg-path", label: I18N.t("Config Backup File Path"), value: (m.admin_dir || "") + "/nzbrush_config_backup.toml" })}
            ${uiCheck({ id: "bk-preserve-keys", checked: true, label: I18N.t("Keep current API and NZB keys and web login on restore") })}
            <div class="row">
              <button type="button" id="btn-bk-cfg">${esc(I18N.t("Backup Config"))}</button>
              <button type="button" class="warn" id="btn-rs-cfg">${esc(I18N.t("Restore Config"))}</button>
            </div>
          </div>
          <div class="detail-box stack">
            <h3>${esc(I18N.t("State Database Backup (SQLite)"))}</h3>
            <p class="muted">${esc(I18N.t("Backs up active queue, history records, server usage statistics, RSS seen items, and warnings (does NOT overwrite TOML config)."))}</p>
            ${uiField({ id: "bk-db-path", label: I18N.t("State DB Backup File Path"), value: (m.admin_dir || "") + "/manual_backup.db" })}
            <div class="row">
              <button type="button" id="btn-bk-db">${esc(I18N.t("Backup State DB"))}</button>
              <button type="button" class="warn" id="btn-rs-db">${esc(I18N.t("Restore State DB"))}</button>
            </div>
          </div>
        </div>
        <div class="detail-box stack">
          <h3>${esc(I18N.t("Automatic Scheduled Backups"))}</h3>
          <p class="muted">${esc(I18N.t("Automatically creates credential-redacted TOML config and scrubbed SQLite state backups in admin_dir/backups and rotates older automatic backups."))}</p>
          <form id="cfg-autobackup-form" class="stack">
            ${timingBadge("next_cycle")}
            ${uiCheck({ id: "ab-enabled", param: "auto_backup_enabled", checked: !!m.auto_backup_enabled, label: I18N.t("Enable automatic backups") })}
            <div class="grid-2">
              ${uiSelect({
                id: "ab-interval",
                param: "auto_backup_interval",
                label: I18N.t("Schedule"),
                options: [
                  ["daily", I18N.t("Daily")],
                  ["weekly", I18N.t("Weekly")],
                ],
                selected: m.auto_backup_interval === "weekly" ? "weekly" : "daily",
              })}
              ${uiField({
                id: "ab-retention",
                param: "auto_backup_retention",
                type: "number",
                min: 1,
                max: 365,
                trim: true,
                label: I18N.t("Keep last N backups"),
                value: m.auto_backup_retention ?? 7,
              })}
            </div>
            <div class="row">
              ${uiCheck({ id: "ab-inc-cfg", param: "auto_backup_include_config", checked: m.auto_backup_include_config !== false, label: I18N.t("Include Config TOML (redacted)") })}
              ${uiCheck({ id: "ab-inc-db", param: "auto_backup_include_state_db", checked: m.auto_backup_include_state_db !== false, label: I18N.t("Include State Database (SQLite)") })}
            </div>
            <div class="row">
              <button type="submit"${backupPermAttrs}>${esc(I18N.t("Save Auto-Backup Settings"))}</button>
              <button type="button" class="secondary" id="btn-run-autobackup"${backupPermAttrs}>${esc(I18N.t("Run Auto-Backup Now"))}</button>
            </div>
            <div id="ab-perm-note" class="muted"${initialBackupPerm.reason ? "" : " hidden"}>${esc(initialBackupPerm.reason)}</div>
          </form>
          <div id="autobackup-status" class="stack" aria-live="polite">
            <div class="muted">${esc(I18N.t("Loading..."))}</div>
          </div>
        </div>
        <div class="detail-box stack">
          <h3>${esc(I18N.t("Upload & Restore State DB (.db)"))}</h3>
          <p class="muted">${esc(I18N.t("Upload a previously downloaded SQLite state database snapshot (.db, .sqlite, .sqlite3) to restore queue, history, server statistics, warnings, and RSS seen items without changing live TOML configuration or credentials."))}</p>
          <div class="row" style="flex-wrap:wrap;align-items:center;">
            <input type="file" id="bk-upload-file" accept=".db,.sqlite,.sqlite3"${backupPermAttrs} />
            <button type="button" class="warn" id="btn-upload-restore-db"${backupPermAttrs}>${esc(I18N.t("Upload & Restore .db"))}</button>
          </div>
          <div id="bk-upload-perm-note" class="muted"${initialBackupPerm.reason ? "" : " hidden"}>${esc(initialBackupPerm.reason)}</div>
        </div>
        <div id="bk-result" aria-live="polite"></div>
      </div>
    `;

    const followLanguage = () => {
      APP.setServerUiDefaults({ language: m.language });
      window.NZB_PREFS.set({ lang: "" });
    };
    document.getElementById("g-follow-language")?.addEventListener("click", followLanguage);
    bindMiscForm("cfg-general-form", {
      onSaved(key, value) {
        // The form posts every field, including an unchanged server default.
        if (key !== "language" || value === I18N.normalize(m.language)) return;
        m.language = value;
        followLanguage();
      },
      okMsg: "General settings saved.",
      restartMsg: "General settings saved. Network changes (host/port/url_base) require a daemon restart to take effect.",
    });

    const bindRotate = (btnId, keyword, field, label, applyKey = false) => {
      document.getElementById(btnId).addEventListener("click", async () => {
        if (!await confirmChange(document.getElementById(btnId), I18N.t("The old key will stop working immediately. Update any apps that use it."))) return;
        const r = await saveMiscPair(keyword, "1");
        if (r.ok && r.data[field]) {
          const box = document.getElementById("rotated-key-box");
          box.hidden = false;
          box.innerHTML = `<span>${esc(label)} (${esc(I18N.t("Copy now"))}): <code class="mono">${esc(r.data[field])}</code></span>`;
          if (applyKey) await APP.setApiKey(r.data[field]);
        }
      });
    };
    bindRotate("btn-rot-api", "rotate_api_key", "api_key", I18N.t("New Admin API Key"), true);
    bindRotate("btn-rot-nzb", "rotate_nzb_key", "nzb_key", I18N.t("New Add-Only NZB Key"), false);

    bindSave(document.getElementById("cfg-weblogin-form"), async (submitted) => {
      const u = document.getElementById("g-webuser").value.trim();
      const p = document.getElementById("g-webpass").value;
      if (!(await saveMiscPair("web_username", u)).ok) return;
      if (p && !(await saveMiscPair("web_password", p)).ok) return;
      APP.formSaved(submitted);
      APP.showToast(I18N.t("Web login account updated."), "ok");
      await APP.refreshActiveView(true);
    });

    APP.bindActionButtons(host, [
      {
        selector: "#btn-disable-weblogin",
        confirm: btn => confirmChange(btn, I18N.t("This will sign out all web sessions. You will need the admin API key to sign in.")),
        onClick: async () => {
          if (!(await saveMiscPair("disable_web_login", "1")).ok) return;
          APP.showToast(I18N.t("Web login disabled."), "ok");
          await APP.refreshActiveView(true);
        },
      },
      {
        selector: "#btn-revoke-all-sessions",
        confirm: btn => confirmClear(btn),
        onClick: async () => {
          const r = await APP.apiRequest("revoke_session", { id: "all" }, { method: "POST" });
          if (r.ok) APP.showToast(I18N.t("Sessions revoked: {n}", { n: r.data.revoked }), "ok");
          await APP.refreshActiveView(true);
        },
      },
      {
        selector: "[data-revoke-sid]",
        onClick: async (btn) => {
          await APP.apiRequest("revoke_session", { id: btn.dataset.revokeSid }, { method: "POST" });
          await APP.refreshActiveView(true);
        },
      },
    ]);

    const bkOut = document.getElementById("bk-result");
    const cfgPath = () => document.getElementById("bk-cfg-path").value.trim();
    const dbPath = () => document.getElementById("bk-db-path").value.trim();
    for (const [btnId, mode, getParams, failPrefix, renderOk, refreshOnOk] of [
      ["btn-bk-cfg", "backup_config", () => ({ value: cfgPath() }), I18N.t("Backup failed"), (d) => `${esc(I18N.t("Config backed up to"))} <code>${esc(d.path)}</code> · ${esc(I18N.formatTimestamp(d.timestamp))}. ${esc(I18N.t("Passwords, API keys and signed URLs are excluded."))}`, false],
      ["btn-rs-cfg", "restore_config", () => ({ value: cfgPath(), preserve_keys: document.getElementById("bk-preserve-keys").checked ? "1" : "0" }), I18N.t("Restore failed"), (d) => `${esc(I18N.t("Settings restored from {name}.", { name: d.path }))} (${esc(I18N.t("Credentials preserved"))}: ${esc(d.preserved_credentials ? I18N.t("Yes") : I18N.t("No"))} · ${esc(I18N.t("Restart required"))}: ${esc(d.restart_required ? I18N.t("Yes") : I18N.t("No"))}).`, true],
      ["btn-bk-db", "backup", () => ({ value: dbPath() }), I18N.t("DB Backup failed"), (d) => `${esc(I18N.t("State DB backed up to"))} <code>${esc(d.path)}</code>. ${esc(I18N.t("Passwords, API keys and signed URLs are excluded."))}`, false],
      ["btn-rs-db", "restore", () => ({ value: dbPath() }), I18N.t("DB Restore failed"), (d) => `${esc(I18N.t("State DB restored from {name}.", { name: d.path }))}`, true],
    ]) {
      document.getElementById(btnId).addEventListener("click", async () => {
        const identity = APP.getIdentitySeq();
        const params = getParams();
        if (mode === "restore_config" || mode === "restore") {
          const config = mode === "restore_config";
          const message = config
            ? I18N.t("This will replace the current settings. You may need to enter passwords and API keys again.") +
              " " + I18N.t("Keep current API and NZB keys and web login on restore") + " · " + I18N.t(params.preserve_keys === "1" ? "Yes" : "No")
            : I18N.t("This replaces the live SQLite state database (queue, history, server statistics, warnings, and RSS seen items). Active downloads and post-processing must be paused or finished first. Live TOML configuration and credentials are not changed.");
          if (!await confirmChange(document.getElementById(btnId), message, params.value, I18N.t("Restore"))) return;
        }
        const r = await APP.apiRequest(mode, params, { method: "POST" });
        if (r.stale || identity !== APP.getIdentitySeq() || r.httpStatus === 401) return;
        bkOut.innerHTML = r.ok
          ? `<div class="banner ok"><span>${renderOk(r.data)}</span></div>`
          : `<div class="banner danger"><span>${failPrefix}: ${esc(r.error)}</span></div>`;
        if (r.ok && refreshOnOk) await APP.refreshActiveView(true);
        if (!r.ok || identity !== APP.getIdentitySeq() || mode !== "restore_config") return;
        // A refresh replaces the form. Keep the follow-up notice visible across that redraw.
        const missing = r.data.missing_credentials;
        if (Array.isArray(missing) && missing.length) {
          const sections = new Map([
            ["servers", "server"], ["indexers", "nzbsearch"], ["notifications", "notify"],
            ["rss_feeds", "rss"], ["proxy", "proxy"], ["misc", "general"],
          ]);
          const entries = new Set(missing.map(({ section, name }) => {
            const label = I18N.configLabel(sections.get(section) || "general");
            return name && sections.has(section) && !["misc", "proxy"].includes(section)
              ? `${label} · ${name}` : label;
          }));
          const body = document.createElement("div");
          body.innerHTML = `<p>${esc(I18N.t("Check these settings and re-enter missing credentials."))}</p>
            <ul>${Array.from(entries, item => `<li>${esc(item)}</li>`).join("")}</ul>`;
          APP.openModal({ title: I18N.t("Settings restored from {name}.", { name: r.data.path }), bodyEl: body,
            actions: [{ label: I18N.t("close") }] });
        }
      });
    }

    const abStatusEl = document.getElementById("autobackup-status");
    const inFlightBackupDownloads = new Set();
    const downloadAutoBackupFile = async (filename, btn) => {
      const startIdentity = APP.getIdentitySeq();
      const key = `${startIdentity}:${filename}`;
      if (inFlightBackupDownloads.has(key)) return;
      inFlightBackupDownloads.add(key);
      if (btn) btn.disabled = true;
      try {
        const headers = { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" };
        if (APP.state.apiKey) {
          headers["X-Api-Key"] = APP.state.apiKey;
        } else if (APP.state.csrfToken) {
          headers["X-CSRF-Token"] = APP.state.csrfToken;
        }
        const form = new URLSearchParams();
        form.set("value", filename);
        const resp = await fetch(APP.buildUrl("download_auto_backup"), {
          method: "POST",
          headers,
          body: form.toString(),
          credentials: "same-origin",
        });
        if (APP.getIdentitySeq() !== startIdentity) return;
        if (!resp.ok) {
          let errMsg = `HTTP ${resp.status}`;
          try {
            const txt = await resp.text();
            const parsed = txt ? JSON.parse(txt) : null;
            if (parsed && parsed.error) errMsg = parsed.error;
          } catch (_) {}
          APP.showToast(`${I18N.t("Backup download failed")}: ${errMsg}`, "danger", true);
          return;
        }
        const blob = await resp.blob();
        if (APP.getIdentitySeq() !== startIdentity) return;
        const link = document.createElement("a");
        link.download = filename;
        link.href = URL.createObjectURL(blob);
        document.body.appendChild(link);
        try {
          link.click();
        } finally {
          link.remove();
          setTimeout(() => URL.revokeObjectURL(link.href), 30000);
        }
      } catch (err) {
        if (APP.getIdentitySeq() !== startIdentity) return;
        APP.showToast(`${I18N.t("Backup download failed")}: ${err?.message || String(err)}`, "danger", true);
      } finally {
        inFlightBackupDownloads.delete(key);
        if (btn && btn.isConnected) btn.disabled = false;
      }
    };

    const renderAutoBackupStatus = (ab) => {
      if (!abStatusEl || !ab) return;
      const lastRun = ab.last_run_at ? I18N.formatTimestamp(ab.last_run_at) : I18N.t("Never");
      const nextRun = ab.next_due_at ? I18N.formatTimestamp(ab.next_due_at) : I18N.t("Disabled");
      const files = Array.isArray(ab.files) ? ab.files : [];
      const { canWriteConfig, reason } = getBackupWritePerm();
      const rows = files.map((f) => {
        const isStateDb = f.kind === "state_db" || String(f.filename || "").endsWith(".db");
        const kindLabel = isStateDb ? I18N.t("State DB") : I18N.t("Config TOML");
        const restoreBtn = isStateDb
          ? ` <button type="button" class="warn sm" data-ab-restore="${esc(f.filename)}"${canWriteConfig ? "" : " disabled"}${reason ? ` title="${esc(reason)}"` : ""}>${esc(I18N.t("Restore"))}</button>`
          : "";
        return `<tr><td class="col-job mono" data-label="${esc(I18N.t("Filename"))}">${esc(f.filename)}</td><td data-label="${esc(I18N.t("Type"))}"><span class="pill">${esc(kindLabel)}</span></td><td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(f.size_bytes || 0))}</td><td data-label="${esc(I18N.t("Modified"))}">${esc(I18N.formatTimestamp(f.modified_at))}</td><td class="col-actions" data-label="${esc(I18N.t("Actions"))}"><button type="button" class="secondary sm" data-ab-download="${esc(f.filename)}">${esc(I18N.t("Download"))}</button>${restoreBtn}</td></tr>`;
      });
      abStatusEl.innerHTML = `
        <div class="row muted">
          <span><strong>${esc(I18N.t("Last Run"))}:</strong> ${esc(lastRun)}</span>
          <span><strong>${esc(I18N.t("Next Run"))}:</strong> ${esc(nextRun)}</span>
          ${ab.backup_dir ? `<span><strong>${esc(I18N.t("Folder"))}:</strong> <code class="mono">${esc(ab.backup_dir)}</code></span>` : ""}
        </div>
        ${uiTable({
          headers: [I18N.t("Filename"), I18N.t("Type"), I18N.t("Size"), I18N.t("Modified"), I18N.t("Actions")],
          emptyText: I18N.t("No automatic backups yet."),
          rows,
        })}
      `;
    };

    const confirmRestoreAutoBackup = (filename, triggerEl) => {
      const startIdentity = APP.getIdentitySeq();
      const bodyEl = document.createElement("div");
      bodyEl.className = "stack";
      bodyEl.innerHTML = `
        <p>${esc(I18N.t("Restore live queue and history from automatic backup “{name}”?", { name: filename }))}</p>
        <p class="muted">${esc(I18N.t("This replaces the live SQLite state database (queue, history, server statistics, warnings, and RSS seen items). Active downloads and post-processing must be paused or finished first. Live TOML configuration and credentials are not changed."))}</p>
      `;
      APP.openModal({
        title: I18N.t("Restore State DB Backup"),
        bodyEl,
        triggerEl,
        actions: [
          { label: I18N.t("Cancel"), className: "secondary" },
          {
            label: I18N.t("Restore"),
            className: "warn",
            onClick: async () => {
              if (APP.getIdentitySeq() !== startIdentity) return;
              const r = await APP.apiRequest("restore_auto_backup", { value: filename }, { method: "POST" });
              if (r.stale || r.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) return;
              if (r.ok) {
                APP.showToast(I18N.t("State DB restored from {name}.", { name: filename }), "ok");
                if (bkOut.isConnected) {
                  bkOut.innerHTML = `<div class="banner ok"><span>${esc(I18N.t("State DB restored from {name}.", { name: filename }))}</span></div>`;
                }
                if (r.data.auto_backup) renderAutoBackupStatus(r.data.auto_backup);
                await APP.refreshActiveView(true);
              } else {
                const msg = `${I18N.t("DB Restore failed")}: ${r.error}`;
                APP.showToast(msg, "danger", true);
                if (bkOut.isConnected) {
                  bkOut.innerHTML = `<div class="banner danger"><span>${esc(msg)}</span></div>`;
                }
              }
            },
          },
        ],
      });
    };

    abStatusEl?.addEventListener("click", (ev) => {
      const dlBtn = ev.target.closest("[data-ab-download]");
      if (dlBtn) {
        downloadAutoBackupFile(dlBtn.dataset.abDownload, dlBtn);
        return;
      }
      const rsBtn = ev.target.closest("[data-ab-restore]");
      if (rsBtn && !rsBtn.disabled && getBackupWritePerm().canWriteConfig) {
        confirmRestoreAutoBackup(rsBtn.dataset.abRestore, rsBtn);
      }
    });
    const loadAutoBackupStatus = async () => {
      if (!abStatusEl) return;
      const startIdentity = APP.getIdentitySeq();
      const r = await APP.apiRequest("auto_backup_status", {}, { allowErrorStatus: true });
      if (r.stale || r.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity || !abStatusEl.isConnected) return;
      if (!r.ok || !r.data?.auto_backup) {
        abStatusEl.innerHTML = `<div class="muted">${esc(r.error || I18N.t("Failed to load auto-backup status."))}</div>`;
        return;
      }
      renderAutoBackupStatus(r.data.auto_backup);
    };

    bindMiscForm("cfg-autobackup-form", {
      okMsg: "Auto-backup settings saved.",
    });

    document.getElementById("btn-run-autobackup")?.addEventListener("click", async () => {
      if (!getBackupWritePerm().canWriteConfig) return;
      const startIdentity = APP.getIdentitySeq();
      const r = await APP.apiRequest("run_auto_backup", {}, { method: "POST" });
      if (r.stale || r.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity || !bkOut.isConnected) return;
      if (r.ok) {
        const rep = r.data.report || {};
        const created = [rep.config_backup?.filename, rep.state_db_backup?.filename].filter(Boolean);
        bkOut.innerHTML = `<div class="banner ok"><span>${esc(I18N.t("Automatic backup completed:"))} <code>${esc(created.join(", "))}</code></span></div>`;
        if (r.data.auto_backup) renderAutoBackupStatus(r.data.auto_backup);
        else loadAutoBackupStatus();
      } else {
        bkOut.innerHTML = `<div class="banner danger"><span>${esc(I18N.t("Auto-backup failed"))}: ${esc(r.error)}</span></div>`;
      }
    });

    let uploadRestoreInFlight = false;
    const uploadFileInput = document.getElementById("bk-upload-file");
    const uploadRestoreBtn = document.getElementById("btn-upload-restore-db");
    const runAutoBackupBtn = document.getElementById("btn-run-autobackup");
    const uploadPermNote = document.getElementById("bk-upload-perm-note");
    const abPermNote = document.getElementById("ab-perm-note");
    const syncUploadRestoreState = () => {
      const { canWriteConfig, reason } = getBackupWritePerm();
      const disabled = uploadRestoreInFlight || !canWriteConfig;
      for (const el of [uploadRestoreBtn, uploadFileInput]) {
        if (!el || !el.isConnected) continue;
        el.disabled = disabled;
        if (reason) el.title = reason;
        else el.removeAttribute("title");
      }
      if (runAutoBackupBtn && runAutoBackupBtn.isConnected) {
        runAutoBackupBtn.disabled = !canWriteConfig;
        if (reason) runAutoBackupBtn.title = reason;
        else runAutoBackupBtn.removeAttribute("title");
      }
      for (const noteEl of [uploadPermNote, abPermNote]) {
        if (!noteEl || !noteEl.isConnected) continue;
        noteEl.hidden = !reason;
        noteEl.textContent = reason;
      }
    };
    syncUploadRestoreState();
    uploadRestoreBtn?.addEventListener("click", () => {
      if (!getBackupWritePerm().canWriteConfig || uploadRestoreInFlight) return;
      const file = uploadFileInput?.files?.[0];
      if (!file) {
        const msg = I18N.t("Please choose a SQLite backup file (.db, .sqlite, .sqlite3) first.");
        APP.showToast(msg, "warn", true);
        if (bkOut && bkOut.isConnected) {
          bkOut.innerHTML = `<div class="banner warn"><span>${esc(msg)}</span></div>`;
        }
        return;
      }
      const startIdentity = APP.getIdentitySeq();
      const bodyEl = document.createElement("div");
      bodyEl.className = "stack";
      bodyEl.innerHTML = `
        <p>${esc(I18N.t("Restore live queue and history from uploaded backup “{name}” ({size})?", { name: file.name, size: I18N.formatBytes(file.size || 0) }))}</p>
        <p class="muted">${esc(I18N.t("This replaces the live SQLite state database (queue, history, server statistics, warnings, and RSS seen items). Active downloads and post-processing must be paused or finished first. Live TOML configuration and credentials are not changed."))}</p>
      `;
      APP.openModal({
        title: I18N.t("Restore State DB Backup"),
        bodyEl,
        triggerEl: uploadRestoreBtn,
        actions: [
          { label: I18N.t("Cancel"), className: "secondary" },
          {
            label: I18N.t("Restore"),
            className: "warn",
            onClick: async () => {
              if (!getBackupWritePerm().canWriteConfig || uploadRestoreInFlight || APP.getIdentitySeq() !== startIdentity) return;
              uploadRestoreInFlight = true;
              const origLabel = uploadRestoreBtn.textContent;
              uploadRestoreBtn.textContent = I18N.t("Uploading and restoring...");
              syncUploadRestoreState();
              try {
                const fd = new FormData();
                fd.append("backup_file", file, file.name);
                const r = await APP.apiRequest("restore_uploaded_backup", {}, { method: "POST", body: fd });
                if (r.stale || r.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) return;
                if (r.ok) {
                  if (uploadFileInput) uploadFileInput.value = "";
                  const restored = r.data?.restored || {};
                  const restoredName = restored.filename || file.name;
                  const restoredSize = I18N.formatBytes(restored.size_bytes ?? file.size ?? 0);
                  APP.showToast(I18N.t("State DB restored from {name}.", { name: restoredName }), "ok");
                  if (bkOut && bkOut.isConnected) {
                    bkOut.innerHTML = `<div class="banner ok"><span>${esc(I18N.t("State DB restored from {name}.", { name: restoredName }))} (${esc(restoredSize)}).</span></div>`;
                  }
                  if (r.data?.auto_backup) renderAutoBackupStatus(r.data.auto_backup);
                  await APP.refreshActiveView(true);
                } else {
                  const msg = `${I18N.t("DB Restore failed")}: ${r.error}`;
                  APP.showToast(msg, "danger", true);
                  if (bkOut && bkOut.isConnected) {
                    bkOut.innerHTML = `<div class="banner danger"><span>${esc(msg)}</span></div>`;
                  }
                }
              } finally {
                uploadRestoreInFlight = false;
                if (uploadRestoreBtn && uploadRestoreBtn.isConnected) {
                  uploadRestoreBtn.textContent = origLabel;
                }
                syncUploadRestoreState();
              }
            },
          },
        ],
      });
    });

    loadAutoBackupStatus();
  }

  /* ==================== 2. FOLDERS ==================== */
  function openDirBrowserModal(targetInputId, triggerEl) {
    const input = document.getElementById(targetInputId);
    let currentPath = input ? input.value.trim() : "";
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <div class="row-between">
        <strong class="mono" id="dir-cur-path">${esc(I18N.t("loading"))}</strong>
        <button type="button" class="secondary sm" id="dir-up-btn">${esc(I18N.t("Up"))}</button>
      </div>
      <div id="dir-list" class="stack" style="max-height:260px;overflow:auto;"></div>
      <div id="dir-err" class="field-error"></div>
    `;

    async function loadDir(p) {
      const r = await APP.apiRequest("browse_dir", p ? { path: p } : {});
      const listEl = wrap.querySelector("#dir-list");
      const errEl = wrap.querySelector("#dir-err");
      if (!r.ok) {
        errEl.textContent = r.error || I18N.t("Cannot read directory");
        return;
      }
      errEl.textContent = "";
      currentPath = r.data.current || "";
      wrap.querySelector("#dir-cur-path").textContent = currentPath;
      const upBtn = wrap.querySelector("#dir-up-btn");
      upBtn.disabled = !r.data.parent;
      upBtn.onclick = () => r.data.parent && loadDir(r.data.parent);
      const dirs = r.data.directories || [];
      listEl.innerHTML = dirs.length
        ? dirs.map((d) => `<button type="button" class="secondary sm" style="justify-content:flex-start;" data-dir-path="${esc(d.path)}">${esc(d.name)}/</button>`).join("")
        : `<div class="muted">${esc(I18N.t("No subdirectories"))}</div>`;
      listEl.querySelectorAll("[data-dir-path]").forEach((b) => b.addEventListener("click", () => loadDir(b.dataset.dirPath)));
    }

    APP.openModal({
      title: I18N.t("Browse Server Directories"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        { label: I18N.t("Select Current Directory"), className: "primary", onClick: () => { if (input && currentPath) input.value = currentPath; } },
      ],
    });
    loadDir(currentPath);
  }

  function renderFolders(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const fields = [
      ["f-download", "download_dir", I18N.t("Temporary Download Folder (download_dir)"), m.download_dir || ""],
      ["f-complete", "complete_dir", I18N.t("Completed Download Folder (complete_dir)"), m.complete_dir || ""],
      ["f-admin", "admin_dir", I18N.t("Admin / State Folder (admin_dir)"), m.admin_dir || ""],
      ["f-watch", "dirscan_dir", I18N.t("Watched Folder (watch_dir)"), m.dirscan_dir || ""],
      ["f-script", "script_dir", I18N.t("Scripts Folder (script_dir)"), m.script_dir || ""],
      ["f-backup", "nzb_backup_dir", I18N.t("NZB Backup Folder (nzb_backup_dir)"), m.nzb_backup_dir || ""],
      ["f-pwfile", "password_file", I18N.t("Password Dictionary File (optional)"), m.password_file || "", true],
    ];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>${esc(I18N.t("Folders & Disk Guardrails"))}</h2>
        <p class="muted">${esc(I18N.t("Use Browse to inspect directories on the NZBrush daemon filesystem."))}</p>
        <form id="cfg-folders-form" class="stack">
          ${fields
            .map(
              ([id, key, label, val, noBrowse]) => `
            <div class="row" style="align-items:flex-end;">
              ${uiField({ id, param: key, trim: true, label: `${label} · ${settingTiming(key === "admin_dir" ? "restart" : key === "dirscan_dir" ? "next_cycle" : "next_use")}`, value: val, style: "flex:1;min-width:220px;" })}
              ${noBrowse ? "" : `<button type="button" class="secondary" data-browse-for="${id}">${esc(I18N.t("Browse"))}</button>`}
            </div>`
            )
            .join("")}
          <div class="grid-3">
            ${uiField({ id: "f-minfree", param: "min_free_space_bytes", trim: true, label: I18N.t("Minimum Free Space (bytes or e.g. 2G)"), value: m.min_free_space_bytes || 0 })}
            ${uiField({ id: "f-watchsecs", param: "watch_dir_scan_secs", trim: true, type: "number", min: 1, label: `${I18N.t("Watch Scan Interval (seconds)")} · ${settingTiming("next_cycle")}`, value: m.watch_dir_scan_secs || 5 })}
            ${uiField({ id: "f-roots", param: "allowed_root_dirs", trim: true, label: listLabel(I18N.t("Allowed root directories"), "hot"), value: (m.allowed_root_dirs || []).join(", ") })}
          </div>
          <div class="row"><button type="submit">${esc(I18N.t("save"))}</button></div>
        </form>
      </div>
    `;
    APP.bindActionButtons(host, [{ selector: "[data-browse-for]", onClick: (btn) => openDirBrowserModal(btn.dataset.browseFor, btn) }]);
    bindMiscForm("cfg-folders-form", { okMsg: "Folder settings saved.", reloadMeta: true });
  }

  /* ==================== 3. SERVERS ==================== */
  function renderServers(host, cfg, lockBanner) {
    // Listed in the order the downloader tries them: priority 0 first; equal
    // priorities keep their configured order (Array.prototype.sort is stable).
    const servers = APP.byServerPriority(cfg.servers || [], (sv) => sv.priority, (sv) => sv.enabled);
    const sStats = (APP.state.serverStats && APP.state.serverStats.servers) || {};
    const liveByName = Object.fromEntries(((APP.state.status && APP.state.status.servers) || []).map((ls) => [ls.servername, ls]));
    const days = new Intl.NumberFormat(I18N.locale(), { style: "unit", unit: "day" });
    const seconds = new Intl.NumberFormat(I18N.locale(), { style: "unit", unit: "second" });
    const editing = editingServerName ? servers.find((s) => s.name === editingServerName) || null : null;
    const serverLabel = id => servers.find(s => s.name === id)?.displayname || id;
    const showServerForm = creatingSection === "server" || Boolean(editing);

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.configLabel("server"))} (${servers.length})</h2>
          <div class="row">
            <button type="button" class="primary sm" id="btn-srv-new">${esc(I18N.t("Add Server"))}</button>
            ${servers.length ? `<button type="button" class="ghost icon-btn sm" id="btn-srv-more" aria-haspopup="menu" aria-expanded="${APP.isMenuOpen("btn-srv-more")}" aria-label="${esc(I18N.t("More actions"))}" title="${esc(I18N.t("More actions"))}"><svg class="icon" aria-hidden="true"><use href="#i-more"/></svg></button>` : ""}
          </div>
        </div>
        <p class="muted">${esc(I18N.t("Connection settings apply to new connections. Active transfers may continue on existing connections."))}</p>
        ${uiTable({
          headers: [I18N.t("Server"), I18N.t("Host"), I18N.t("Status / Live Conns"), I18N.t("Priority / Policy"), I18N.t("Usage & Articles"), I18N.t("Actions")],
          emptyText: I18N.t("No servers configured."),
          rows: servers.map((sv) => {
            const st = sStats[sv.name] || {};
            const live = liveByName[sv.name] || {};
            const triedSum = Object.values(st.articles_tried || {}).reduce((a, b) => a + Number(b || 0), 0);
            const failedSum = Object.values(st.articles_failed || {}).reduce((a, b) => a + Number(b || 0), 0);
            const availText =
              triedSum === 0
                ? I18N.t("Unknown (0 tried)")
                : `${Number(st.availability ?? 100).toFixed(1)}% (${triedSum - failedSum}/${triedSum}, ${I18N.t("Failed")} ${failedSum})`;
            const policyTags = [
              sv.enabled ? `<span class="pill ok">${esc(I18N.t("Enabled"))}</span>` : `<span class="pill">${esc(I18N.t("Disabled"))}</span>`,
              sv.required ? `<span class="pill">${esc(I18N.t("Required server"))}</span>` : "",
              sv.optional ? `<span class="pill">${esc(I18N.t("Optional"))}</span>` : "",
              sv.ssl ? `<span class="pill info">TLS(${sv.ssl_verify})</span>` : `<span class="pill">${esc(I18N.t("Plain"))}</span>`,
            ]
              .filter(Boolean)
              .join(" ");
            const sn = esc(sv.name);
            return `
              <tr>
                <td data-label="${esc(I18N.t("Server"))}" class="col-job"><div class="job-title">${esc(sv.displayname || sv.name)}</div>${sv.expire_date ? `<div class="muted mono">${esc(I18N.t("Expiry date"))} ${esc(sv.expire_date)}</div>` : ""}</td>
                <td data-label="${esc(I18N.t("Host"))}" class="mono server-host"><span>${esc(sv.host)}<span class="server-port">:${esc(sv.port)}</span></span></td>
                <td data-label="${esc(I18N.t("Live Conns"))}">
                  <div>${policyTags}</div>
                  <div class="muted">${esc(I18N.t("Active"))}: ${Number(live.serveractiveconn || 0)}/${sv.connections} (${esc(I18N.t("Idle"))} ${Number(live.serveridleconn || 0)}) · ${esc(I18N.formatSpeed(live.serverbps || 0))}</div>
                  ${live.servererror ? `<div class="field-error">${esc(live.servererror)}</div>` : ""}
                </td>
                <td data-label="${esc(I18N.t("Priority / Policy"))}" class="server-policy">
                  <div>${esc(I18N.t("Priority"))} ${esc(sv.priority)}</div>
                  <div>${esc(I18N.t("Retention"))} ${esc(sv.retention ? days.format(sv.retention) : I18N.t("No retention limit"))}</div>
                  <div>${esc(I18N.t("Timeout"))} ${esc(seconds.format(sv.timeout ?? 30))}</div>
                </td>
                <td data-label="${esc(I18N.t("Usage"))}"><div>${esc(I18N.t("Total"))} ${esc(I18N.formatBytes(st.total || 0))} (${esc(I18N.t("Today"))} ${esc(I18N.formatBytes(st.day || 0))})</div><div class="muted">${esc(availText)}</div></td>
                <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                  <div class="action-group">
                    <button type="button" class="secondary sm" data-srv-edit="${sn}">${esc(I18N.t("editJob"))}</button>
                    <button type="button" class="secondary sm" data-srv-toggle="${sn}" data-enabled="${sv.enabled ? "1" : "0"}">${sv.enabled ? I18N.t("Disable") : I18N.t("Enable")}</button>
                    <button type="button" class="secondary sm" data-srv-test="${sn}">${esc(I18N.t("Test"))}</button>
                    <button type="button" class="secondary caution sm" data-srv-reset="${sn}">${esc(I18N.t("Clear Stats"))}</button>
                    <button type="button" class="secondary danger sm" data-srv-del="${sn}">${esc(I18N.t("delete"))}</button>
                  </div>
                </td>
              </tr>`;
          }),
        })}
      </div>

      ${
        showServerForm
          ? `<div class="card">
        <h2>${editing ? esc(I18N.t("Edit server: {name}", { name: serverLabel(editing.name) })) : esc(I18N.t("Add Server"))}</h2>
        <p class="muted">${
          editing
            ? I18N.t("Leave credentials blank to keep them. Select Clear to remove them.")
            : I18N.t("Configure a new NNTP server. Use Test Connection to verify host, TLS, and credentials without saving.")
        }</p>
        <form id="cfg-server-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "srv-display", param: "display_name", trim: true, label: I18N.t("Name"), value: editing ? editing.displayname || editing.name : "" })}
            ${uiField({ id: "srv-host", param: "host", trim: true, label: I18N.t("Host (domain or IP)"), value: editing ? editing.host : "", required: true })}
            ${uiField({ id: "srv-port", param: "port", type: "number", min: 1, max: 65535, label: I18N.t("Port"), value: editing ? editing.port : 563, required: true })}
            ${uiField({ id: "srv-conns", param: "connections", type: "number", min: 1, max: 200, label: I18N.t("Connections"), value: editing ? editing.connections : 8, required: true })}
            ${uiField({ id: "srv-prio", param: "priority", type: "number", min: 0, max: 99, label: I18N.t("Priority (0 = highest)"), value: editing ? editing.priority : 0 })}
            ${uiField({ id: "srv-user", label: I18N.t("Username"), value: editing ? editing.username || "" : "", placeholder: editing && editing.username ? I18N.t("Saved") : I18N.t("Optional username") })}
            ${uiField({ id: "srv-pass", type: "password", label: I18N.t("Password"), value: "", placeholder: editing && editing.has_password ? I18N.t("Saved — leave blank to keep") : I18N.t("Optional password") })}
            ${uiSelect({ id: "srv-ssl", param: "ssl", label: "TLS", options: [[1, I18N.t("TLS Enabled")], [0, I18N.t("Plain TCP")]], selected: !editing || editing.ssl ? 1 : 0 })}
            ${uiSelect({ id: "srv-verify", param: "ssl_verify", label: I18N.t("Certificate Verification"), optionsHtml: APP.tlsVerifyOptions(editing && editing.ssl_verify != null ? editing.ssl_verify : 2) })}
            ${uiField({ id: "srv-ciphers", param: "ssl_ciphers", trim: true, label: I18N.t("TLS Ciphers (optional)"), value: editing ? editing.ssl_ciphers || "" : "" })}
            ${uiSelect({ id: "srv-ipver", param: "ip_version", label: I18N.t("IP Version"), options: [["auto", I18N.t("Automatic")], ["v4_only", I18N.t("IPv4 Only")], ["v6_only", I18N.t("IPv6 Only")]], selected: editing && editing.ip_version ? editing.ip_version : "auto" })}
            ${uiField({ id: "srv-timeout", param: "timeout_secs", type: "number", min: 1, label: I18N.t("Timeout (seconds)"), value: editing ? editing.timeout || 30 : 30 })}
            ${uiField({ id: "srv-retention", param: "retention_days", type: "number", min: 0, label: I18N.t("Retention (days, 0=unlimited)"), value: editing ? editing.retention || 0 : 0 })}
            ${uiField({ id: "srv-expire", param: "expire_date", trim: true, label: I18N.t("Expiry Date (YYYY-MM-DD)"), value: editing ? editing.expire_date || "" : "", placeholder: "YYYY-MM-DD" })}
            ${uiField({ id: "srv-quota", param: "quota", trim: true, label: I18N.t("Quota (e.g. 500G or blank)"), value: editing ? editing.quota || "" : "" })}
            ${uiField({ id: "srv-pipe", param: "articles_per_request", trim: true, type: "number", min: 1, label: I18N.t("Pipelining Override (blank=default)"), value: editing && editing.articles_per_request != null ? editing.articles_per_request : "" })}
            ${uiField({ id: "srv-notes", param: "notes", label: I18N.t("Notes"), value: editing ? editing.notes || "" : "" })}
          </div>
          <div class="row">
            ${uiCheck({ id: "srv-enabled", param: "enabled", checked: !editing || editing.enabled, label: I18N.t("Enabled") })}
            ${uiCheck({ id: "srv-required", param: "required", checked: !!(editing && editing.required), label: I18N.t("Pause the queue if this server fails") })}
            ${uiCheck({ id: "srv-optional", param: "optional", checked: !!(editing && editing.optional), label: I18N.t("Temporarily skip this server on failure") })}
            ${uiCheck({ id: "srv-sendgroup", param: "send_group", checked: !!(editing && editing.send_group), label: I18N.t("Send GROUP") })}
            ${editing ? `${uiCheck({ id: "srv-clear-user", label: I18N.t("Clear saved username") })}${uiCheck({ id: "srv-clear-pass", label: I18N.t("Clear saved password") })}` : ""}
          </div>
          <div id="srv-test-banner" aria-live="polite"></div>
          <div class="row form-actions">
            <button type="submit" id="btn-srv-save">${editing ? I18N.t("save") : I18N.t("Add Server")}</button>
            <button type="button" class="secondary" id="btn-srv-test-form">${esc(I18N.t("Test Connection (No Save)"))}</button>
            <button type="button" class="secondary" id="btn-srv-cancel-edit">${esc(editing ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    const srvForm = document.getElementById("cfg-server-form");
    let serverId = editing?.name;
    const buildServerParams = () => {
      const p = APP.collectFormParams(srvForm);
      serverId ??= APP.newServerId();
      p.name = serverId;
      p.display_name ||= p.host;
      const uVal = document.getElementById("srv-user").value;
      const pVal = document.getElementById("srv-pass").value;
      if (document.getElementById("srv-clear-user")?.checked) p.clear_username = "1";
      else if (uVal !== "" || !editing) p.username = uVal;
      if (document.getElementById("srv-clear-pass")?.checked) p.clear_password = "1";
      else if (pVal !== "") p.password = pVal;
      return p;
    };

    APP.bindActionButtons(host, [
      {
        selector: "#btn-srv-new",
        onClick: () => {
          editingServerName = null;
          creatingSection = "server";
          invalidateAndRender();
          focusSoon("srv-display");
        },
      },
      {
        selector: "#btn-srv-cancel-edit",
        onClick: () => {
          editingServerName = null;
          creatingSection = null;
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-srv-more",
        onClick: btn => APP.openMenu(btn, [{
          label: I18N.t("Reset All Stats"), tone: "danger",
          onSelect: async trigger => {
            const title = I18N.t("Reset All Stats");
            if (await confirmChange(trigger, I18N.t("This cannot be undone."), "", title, title)) {
              await APP.postAction("reset_server_stats", { server: "all", scope: "all" }, { okMsg: I18N.t("Reset all server statistics.") });
            }
          },
        }]),
      },
      {
        selector: "[data-srv-edit]",
        onClick: (btn) => {
          creatingSection = null;
          editingServerName = btn.dataset.srvEdit;
          invalidateAndRender();
        },
      },
      {
        selector: "[data-srv-toggle]",
        mode: "set_server",
        params: (btn) => ({ name: btn.dataset.srvToggle, enabled: btn.dataset.enabled === "1" ? "0" : "1" }),
        okMsg: (_r, btn) => `${serverLabel(btn.dataset.srvToggle)} · ${I18N.t(btn.dataset.enabled === "1" ? "Disabled" : "Enabled")}`,
      },
      {
        selector: "[data-srv-test]",
        onClick: async (btn) => {
          btn.disabled = true;
          const r = await APP.apiRequest("test_server", { name: btn.dataset.srvTest }, { method: "POST" });
          const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
          APP.showToast(`${I18N.t("Test")} ${serverLabel(btn.dataset.srvTest)} [${tr.category}]: ${tr.message}`, tr.ok ? "ok" : "danger", !tr.ok);
          btn.disabled = false;
        },
      },
      {
        selector: "[data-srv-reset]",
        confirm: btn => confirmClear(btn, serverLabel(btn.dataset.srvReset)),
        mode: "reset_server_stats",
        params: (btn) => ({ server: btn.dataset.srvReset, scope: "all" }),
        okMsg: (_r, btn) => I18N.t("Statistics cleared for {name}.", { name: serverLabel(btn.dataset.srvReset) }),
      },
      delBinding("[data-srv-del]", "srvDel", I18N.t("Server"), "del_server", {
        labelFor: serverLabel,
        onDeleted: (name) => { if (editingServerName === name) editingServerName = null; },
      }),
      {
        selector: "#btn-srv-test-form",
        onClick: async (btn) => {
          btn.disabled = true;
          const banner = document.getElementById("srv-test-banner");
          banner.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Testing NNTP connection (configuration will NOT be modified)..."))}</span></div>`;
          const r = await APP.apiRequest("test_server", buildServerParams(), { method: "POST" });
          const tr = (r.data && r.data.result) || { ok: false, category: "error", message: r.error };
          banner.innerHTML = `<div class="banner ${tr.ok ? "ok" : "danger"}" role="${tr.ok ? "status" : "alert"}"><span><strong>[${esc(tr.category)}]</strong> ${esc(tr.message)} (${esc(I18N.t("Configuration unchanged"))})</span></div>`;
          btn.disabled = false;
        },
      },
    ]);

    if (srvForm) {
      bindPostForm(srvForm, "set_server", {
        params: buildServerParams,
        errMsg: (r) => r.error || I18N.t("Failed to save server"),
        refreshOnError: false,
        onSuccess: () => {
          creatingSection = null;
          editingServerName = null;
          lastConfigHash = null;
        },
        okMsg: (_r, p) => I18N.t("Saved server “{name}”.", { name: p.display_name }),
      });
    }
  }

  /* ==================== 4. CATEGORIES ==================== */
  function renderCategories(host, cfg, lockBanner) {
    const cats = cfg.categories || [];
    const m = cfg.misc || {};
    const scripts = APP.state.scripts || ["None"];
    const prefixes = (m.script_env_prefixes || ["NZBRUSH_"]).join(", ");
    const editCat = editingCatName ? cats.find((c) => c.name === editingCatName) || null : null;

    function effectiveDirPreview(dirStr) {
      const base = m.complete_dir || "/complete";
      if (!dirStr) return `${base}/<job_name>/`;
      const omitSubdir = dirStr.endsWith("*");
      const cleaned = dirStr.replace(/\*+$/, "");
      const root = cleaned.startsWith("/") ? cleaned : `${base}/${cleaned}`;
      return omitSubdir ? `${root}/ (no job subdir — trailing *)` : `${root}/<job_name>/`;
    }

    const scriptOpts = [["inherit", I18N.t("Inherit global default")], ...scripts.map((s) => [s, s === "None" ? I18N.t("None (explicitly disable script)") : s])];
    const showCatForm = creatingSection === "categories" || Boolean(editCat);

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Categories"))} (${cats.length})</h2>
          <button type="button" class="primary sm" id="btn-cat-new">${esc(I18N.t("Add Category"))}</button>
        </div>
        ${timingBadge("next_use")}
        <p class="muted">${esc(I18N.t("End the category path with * to extract directly into that folder without creating a job subfolder."))}
          ${esc(I18N.t("Script environment variable prefixes"))}: <code>${esc(prefixes)}</code></p>
        ${uiTable({
          headers: [I18N.t("Name"), I18N.t("Priority"), I18N.t("postProcessing"), I18N.t("Script"), I18N.t("Effective Target Path"), I18N.t("Groups / Tags"), I18N.t("Actions")],
          rows: cats.map(
            (c) => `
            <tr>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${esc(c.name)}</td>
              <td data-label="${esc(I18N.t("Priority"))}">${c.priority == null ? `<span class="pill">${esc(I18N.t("Inherit default"))}</span>` : `<span class="pill info">${esc(c.priority)}</span>`}</td>
              <td data-label="${esc(I18N.t("postProcessing"))}">${c.pp == null ? `<span class="pill">${esc(I18N.t("Inherit"))} (${esc(m.default_pp ?? 3)})</span>` : `<span class="pill info">${esc(I18N.t(optionLabel(APP.PP_LEVELS, c.pp)))}</span>`}</td>
              <td data-label="${esc(I18N.t("Script"))}">${c.script == null ? `<span class="pill">${esc(I18N.t("Inherit"))}</span>` : c.script === "None" ? `<span class="pill">${esc(I18N.t("Explicitly Disabled (None)"))}</span>` : `<span class="pill">${esc(c.script)}</span>`}</td>
              <td data-label="${esc(I18N.t("Target Path"))}" class="mono">${esc(effectiveDirPreview(c.dir))}</td>
              <td data-label="${esc(I18N.t("Groups"))}">${esc((c.groups || []).join(", ") || "—")}</td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-cat-edit="${esc(c.name)}">${esc(I18N.t("editJob"))}</button>
                  ${c.name === "*" ? "" : `<button type="button" class="secondary danger sm" data-cat-del="${esc(c.name)}">${esc(I18N.t("delete"))}</button>`}
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      ${
        showCatForm
          ? `<div class="card">
        <h2>${editCat ? esc(I18N.t("Edit category: {name}", { name: editCat.name })) : esc(I18N.t("Add Category"))}</h2>
        <form id="cfg-cat-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "c-name", param: "name", trim: true, label: I18N.t("Category Name"), value: editCat ? editCat.name : "", required: true })}
            ${uiField({ id: "c-dir", param: "dir", label: I18N.t("Folder / Path (append * to omit job subdir)"), value: editCat ? editCat.dir || "" : "", placeholder: I18N.t("e.g. tv or /media/tv*") })}
            ${uiField({ id: "c-order", param: "order", type: "number", label: I18N.t("Order"), value: editCat ? editCat.order || 0 : 10 })}
            ${uiSelect({ id: "c-prio", param: "priority", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: editCat && editCat.priority != null ? editCat.priority : "inherit", prefix: ["inherit", I18N.t("Inherit global default")] }) })}
            ${uiSelect({ id: "c-pp", param: "pp", label: I18N.t("postProcessing"), optionsHtml: APP.ppOptions({ selected: editCat && editCat.pp != null ? editCat.pp : "inherit", prefix: ["inherit", `${I18N.t("Inherit global default")} (${m.default_pp ?? 3})`] }) })}
            ${uiSelect({ id: "c-script", param: "script", label: I18N.t("Script"), options: scriptOpts, selected: editCat && editCat.script != null ? editCat.script : "inherit" })}
          </div>
          ${uiField({ id: "c-groups", param: "groups", label: listLabel(I18N.t("Indexer categories and newsgroups")), value: editCat ? (editCat.groups || []).join(", ") : "", placeholder: "tv, alt.binaries.tv*" })}
          <div class="muted">${esc(I18N.t("Effective path preview:"))} <code class="mono" id="c-dir-preview">${esc(effectiveDirPreview(editCat ? editCat.dir : ""))}</code></div>
          <div class="row form-actions">
            <button type="submit">${esc(I18N.t("Save Category"))}</button>
            <button type="button" class="secondary" id="c-cancel-edit">${esc(editCat ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    document.getElementById("c-dir")?.addEventListener("input", (ev) => {
      document.getElementById("c-dir-preview").textContent = effectiveDirPreview(ev.target.value);
    });
    APP.bindActionButtons(host, [
      {
        selector: "#btn-cat-new",
        onClick: () => {
          editingCatName = null;
          creatingSection = "categories";
          invalidateAndRender();
          focusSoon("c-name");
        },
      },
      {
        selector: "#c-cancel-edit",
        onClick: () => {
          creatingSection = null;
          editingCatName = null;
          invalidateAndRender();
        },
      },
      {
        selector: "[data-cat-edit]",
        onClick: (b) => {
          creatingSection = null;
          editingCatName = b.dataset.catEdit;
          invalidateAndRender();
        },
      },
      delBinding("[data-cat-del]", "catDel", I18N.t("category"), "del_category", {
        onDeleted: async (name) => {
          if (editingCatName === name) editingCatName = null;
          await APP.loadSharedMetadata();
        },
      }),
    ]);

    if (document.getElementById("cfg-cat-form")) {
      bindPostForm("cfg-cat-form", "set_category", {
        refreshOnError: false,
        onSuccess: async () => {
          creatingSection = null;
          editingCatName = null;
          await APP.loadSharedMetadata();
        },
        okMsg: (_r, p) => I18N.t("Saved category “{name}”.", { name: p.name }),
      });
    }
  }

  /* ==================== 5. SWITCHES ==================== */
  function renderSwitches(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const scripts = APP.state.scripts || ["None"];
    const queueChecks = [
      ["sw-directwrite", "direct_write", I18N.t("Direct Write (write decoded segments straight to disk)")],
      ["sw-directunpack", "direct_unpack", I18N.t("Direct Unpack (extract RAR volumes while downloading)")],
      ["sw-precheck", "pre_check", I18N.t("Pre-Check articles before downloading")],
      ["sw-failhopeless", "fail_hopeless_jobs", I18N.t("Abort hopeless jobs when missing blocks exceed recovery")],
      ["sw-allowinc", "allow_incomplete_nzb", I18N.t("Try to read incomplete NZB files")],
      ["sw-toponly", "top_only", I18N.t("Wait for the first job if its category is paused or propagation is pending")],
      ["sw-disconn", "disconnect_on_empty_queue", I18N.t("Close idle NNTP connections when the queue is empty")],
    ];
    const ppChecks = [
      ["sw-flat", "flat_unpack", I18N.t("Ignore subfolders when unpacking")],
      ["sw-rec", "enable_recursive", I18N.t("Process nested archives and PAR2 files")],
      ["sw-keepbroken", "keep_broken_archives", I18N.t("Keep Broken Archives (retain intact/partial files with .broken marker)")],
      ["sw-sfv", "sfv_check", I18N.t("SFV Verification")],
      ["sw-onlyver", "only_process_verified", I18N.t("Only unpack verified jobs during post-processing")],
      ["sw-deobf", "deobfuscate_final_filenames", I18N.t("Deobfuscate final filenames")],
      ["sw-repsp", "replace_spaces", I18N.t("Replace spaces with underscores")],
      ["sw-repdot", "replace_dots", I18N.t("Replace dots with spaces")],
      ["sw-repill", "replace_illegal", I18N.t("Replace illegal filesystem characters")],
      ["sw-scriptfail", "script_can_fail", I18N.t("Mark job Failed if post-processing script exits non-zero")],
    ];

    host.innerHTML = `
      ${lockBanner}
      <form id="cfg-switches-form" class="stack">
        <div class="grid-2">
          <div class="card stack">
            <h2>${esc(I18N.t("Queue & Download Switches"))}</h2>
            ${timingBadge("next_use")}
            ${uiSelect({ id: "sw-defpp", param: "default_pp", label: `${I18N.t("Default Post-Processing Level")} · ${settingTiming("job")}`, optionsHtml: APP.ppOptions({ selected: Number(m.default_pp ?? 3) }) })}
            ${queueChecks.map(([id, param, label]) => uiCheck({ id, param, checked: !!m[param], label })).join("")}
            <div class="grid-2">
              ${uiField({ id: "sw-retries", param: "max_art_tries", type: "number", min: 1, label: `${I18N.t("Max Article Retries")} · ${settingTiming("next_use")}`, value: m.max_art_tries ?? 3 })}
              ${uiField({ id: "sw-propdelay", param: "propagation_delay", type: "number", min: 0, label: I18N.t("Wait after posting (minutes)"), value: m.propagation_delay ?? 0 })}
            </div>
          </div>

          <div class="card stack">
            <h2>${esc(I18N.t("Post-Processing, Naming & Archives"))}</h2>
            ${timingBadge("next_use")}
            ${ppChecks.map(([id, param, label]) => uiCheck({ id, param, checked: !!m[param], label })).join("")}
            <div class="grid-2">
              ${uiSelect({ id: "sw-prescript", param: "pre_script", label: I18N.t("Pre-Queue Script"), options: I18N.scriptOptions(scripts), selected: m.pre_script || "None" })}
              ${uiSelect({ id: "sw-endscript", param: "end_queue_script", label: I18N.t("End-of-Queue Script"), options: I18N.scriptOptions(scripts), selected: m.end_queue_script || "None" })}
            </div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card stack">
            <h2>${esc(I18N.t("Encrypted archives, file extensions and duplicate jobs"))}</h2>
            ${timingBadge("next_use")}
            ${uiSelect({ id: "sw-pwrar", param: "pause_on_pwrar", label: I18N.t("Encrypted Archive Policy (pause_on_pwrar)"), options: [[0, I18N.t("0 - Ignore / try anyway")], [1, I18N.t("1 - Pause job")], [2, I18N.t("2 - Abort / fail job")]], selected: Number(m.pause_on_pwrar || 0) })}
            ${uiField({ id: "sw-unwext", param: "unwanted_extensions", label: listLabel(I18N.t("File extensions to check")), value: (m.unwanted_extensions || []).join(", "), placeholder: "exe, scr, vbs" })}
            ${uiSelect({ id: "sw-unwmode", param: "unwanted_extensions_mode", label: I18N.t("Action on extension match"), options: [[0, I18N.t("0 - Off")], [1, I18N.t("1 - Pause")], [2, I18N.t("2 - Fail")]], selected: Number(m.unwanted_extensions_mode || 0) })}
            ${uiField({ id: "sw-cleanup", param: "cleanup_list", label: listLabel(I18N.t("File extensions to remove after processing")), value: (m.cleanup_list || []).join(", "), placeholder: "nfo, sfv, srr" })}
            ${uiField({ id: "sw-qcignore", param: "quick_check_ext_ignore", label: listLabel(I18N.t("File extensions to ignore during PAR2 quick checks")), value: (m.quick_check_ext_ignore || []).join(", "), placeholder: "nfo, sfv, srr" })}
            <div class="grid-3">
              ${uiSelect({ id: "sw-nodup", param: "no_dupes", label: I18N.t("Exact Dupes"), options: dupOptions(), selected: Number(m.no_dupes || 0) })}
              ${uiSelect({ id: "sw-noserdup", param: "no_series_dupes", label: I18N.t("Series Dupes"), options: dupOptions(), selected: Number(m.no_series_dupes || 0) })}
              ${uiSelect({ id: "sw-nosmartdup", param: "no_smart_dupes", label: I18N.t("Smart Dupes"), options: dupOptions(), selected: Number(m.no_smart_dupes || 0) })}
            </div>
          </div>

          <div class="card stack">
            <h2>${esc(I18N.t("Quota & History Retention"))}</h2>
            <div class="grid-2">
              ${uiField({ id: "sw-qsize", param: "quota_size", trim: true, label: I18N.t("Quota Size (e.g. 500G or blank=disabled)"), value: m.quota_size || "" })}
              ${uiSelect({ id: "sw-qperiod", param: "quota_period", label: I18N.t("Quota Period"), options: [["none", I18N.t("None (Disabled)")], ["day", I18N.t("Daily")], ["week", I18N.t("Weekly")], ["month", I18N.t("Monthly")]], selected: m.quota_period || "none" })}
            </div>
            ${uiCheck({ id: "sw-qresume", param: "quota_resume", checked: !!m.quota_resume, label: I18N.t("Auto-resume queue when quota period resets") })}
            ${uiField({ id: "sw-hret", param: "history_retention", trim: true, labelHtml: `${esc(I18N.t("History Retention Policy"))} (<code>all</code>, <code>keep:100</code>, <code>days:30</code>, <code>archive</code>)`, value: m.history_retention || "all" })}
            <div class="muted" id="sw-hret-preview"></div>
          </div>
        </div>

        <div class="row"><button type="submit">${esc(I18N.t("save"))}</button></div>
      </form>
    `;

    const updateHretPreview = () => {
      const input = document.getElementById("sw-hret");
      const v = input.value.trim().toLowerCase() || "all";
      const match = /^(keep|days):([0-9]+)$/.exec(v);
      const count = Number(match?.[2]);
      const valid = v === "all" || v === "archive" || (count > 0 && count <= 4294967295);
      const error = valid ? "" : I18N.t("Use all, archive, keep:N or days:N (1 ≤ N ≤ 4294967295).");
      input.setCustomValidity(error);
      document.getElementById("sw-hret-preview").textContent =
        error || (v === "all"
          ? I18N.t("Preview: Keep all history entries indefinitely (no automatic archive/deletion).")
          : v === "archive"
          ? I18N.t("Preview: Completed entries are marked archived rather than permanently deleted.")
          : match[1] === "keep"
          ? I18N.t("Recent entries to keep: {count}. Older entries will be deleted.", { count })
          : I18N.t("Days to keep: {count}. Older entries will be deleted.", { count }));
    };
    updateHretPreview();
    document.getElementById("sw-hret").addEventListener("input", updateHretPreview);
    bindMiscForm("cfg-switches-form", { okMsg: "Switches saved." });
  }

  /* ==================== 6. SORTING ==================== */
  function renderSorting(host, cfg, lockBanner) {
    const mediaTypes = [["tv", I18N.t("TV")], ["movie", I18N.t("Movie")], ["date", I18N.t("Date")], ["generic", I18N.t("Generic")]];
    const rules = cfg.sorting || [];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Sorting & Renaming Rules"))} (${rules.length})</h2>
          <button type="button" class="primary sm" id="btn-sort-new">${esc(I18N.t("Add Sorting Rule"))}</button>
        </div>
        ${timingBadge("next_use")}
        <p class="muted">${esc(I18N.t("The first enabled rule matching the category and media type is used."))}
          <code>%sn</code> (${esc(I18N.t("Show name"))}), <code>%s/%0s</code> (${esc(I18N.t("Season"))}),
          <code>%e/%0e</code> (${esc(I18N.t("Episode"))}), <code>%en</code> (${esc(I18N.t("Episode title"))}),
          <code>%title</code>, <code>%y</code> (${esc(I18N.t("Year"))}), <code>%ext</code>.</p>
        ${uiTable({
          headers: ["#", I18N.t("Name"), I18N.t("Type"), I18N.t("Categories"), I18N.t("Template"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No sorting rules configured."),
          rows: rules.map(
            (r, i) => `
            <tr>
              <td data-label="#">${i + 1}</td>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${esc(r.name)}</td>
              <td data-label="${esc(I18N.t("Type"))}"><span class="pill">${esc(optionLabel(mediaTypes, r.sort_type))}</span></td>
              <td data-label="${esc(I18N.t("Categories"))}">${esc((r.categories || []).join(", ") || I18N.t("All (*)"))}</td>
              <td data-label="${esc(I18N.t("Template"))}" class="mono">${esc(r.template)}</td>
              <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${r.enabled ? "ok" : ""}">${r.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span></td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-sort-move="up" data-idx="${i}" ${i === 0 ? "disabled" : ""}>↑</button>
                  <button type="button" class="secondary sm" data-sort-move="down" data-idx="${i}" ${i === rules.length - 1 ? "disabled" : ""}>↓</button>
                  <button type="button" class="secondary danger sm" data-sort-del="${esc(r.name)}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      ${
        creatingSection === "sorting"
          ? `<div class="card">
        <h2>${esc(I18N.t("Add Sorting Rule"))}</h2>
        <form id="cfg-sort-form" class="stack">
          <div class="grid-2">
            ${uiField({ id: "so-name", param: "name", trim: true, label: I18N.t("Rule Name"), placeholder: I18N.t("e.g. TV Standard"), required: true })}
            ${uiSelect({ id: "so-type", param: "sort_type", label: I18N.t("Media Type"), options: mediaTypes })}
          </div>
          ${uiField({ id: "so-tpl", param: "template", trim: true, label: I18N.t("Template"), value: "%sn/Season %0s/%sn - S%0sE%0e.%ext", required: true })}
          <div class="row">
            <button type="button" class="secondary sm" data-preset="%sn/Season %0s/%sn - S%0sE%0e.%ext" data-ptype="tv">${esc(I18N.t("Preset: TV"))}</button>
            <button type="button" class="secondary sm" data-preset="%title (%y)/%title (%y).%ext" data-ptype="movie">${esc(I18N.t("Preset: Movie"))}</button>
            <button type="button" class="secondary sm" data-preset="%sn/%y/%sn - %y-%m-%d.%ext" data-ptype="date">${esc(I18N.t("Preset: Date"))}</button>
          </div>
          ${uiField({ id: "so-cats", param: "categories", trim: true, label: I18N.t("Categories (comma-separated, blank for all)"), placeholder: "tv, anime" })}
          ${uiCheck({ id: "so-en", param: "enabled", checked: true, label: I18N.t("Enabled") })}
          <div class="row form-actions">
            <button type="submit">${esc(I18N.t("Save Sorting Rule"))}</button>
            <button type="button" class="secondary" id="btn-sort-cancel">${esc(I18N.t("cancel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }

      <div class="card">
        <h2>${esc(I18N.t("Live Sorting Preview"))}</h2>
        <p class="muted">${esc(I18N.t("Evaluates the current ordered saved rules against a sample release name."))}</p>
        <form id="cfg-sort-preview-form" class="stack">
          ${uiField({ id: "sp-sample", param: "sample", trim: true, label: I18N.t("Sample Release Name"), value: "Example.Show.S02E05.Pilot.1080p", required: true })}
          <div class="grid-2">
            ${uiField({ id: "sp-cat", param: "category", trim: true, label: I18N.t("Category"), value: "tv" })}
            ${uiField({ id: "sp-ext", param: "ext", trim: true, label: I18N.t("Extension"), value: "mkv" })}
          </div>
          <div class="row"><button type="submit" class="secondary">${esc(I18N.t("Run Preview"))}</button></div>
        </form>
        <div id="sp-result" style="margin-top:0.75rem;" aria-live="polite"></div>
      </div>
    `;

    APP.bindActionButtons(host, [
      {
        selector: "#btn-sort-new",
        onClick: () => {
          creatingSection = "sorting";
          invalidateAndRender();
          focusSoon("so-name");
        },
      },
      {
        selector: "#btn-sort-cancel",
        onClick: () => {
          creatingSection = null;
          invalidateAndRender();
        },
      },
      {
        selector: "[data-preset]",
        onClick: (b) => {
          document.getElementById("so-tpl").value = b.dataset.preset;
          document.getElementById("so-type").value = b.dataset.ptype;
        },
      },
      {
        selector: "[data-sort-move]",
        mode: "reorder_sorting",
        params: (b) => {
          const names = rules.map((r) => r.name);
          return moveInArray(names, Number(b.dataset.idx), b.dataset.sortMove) ? { order: names.join(",") } : null;
        },
      },
      delBinding("[data-sort-del]", "sortDel", I18N.t("sorting rule"), "del_sorting"),
    ]);

    if (document.getElementById("cfg-sort-form")) {
      bindPostForm("cfg-sort-form", "set_sorting", {
        onSuccess: () => { creatingSection = null; },
        okMsg: I18N.t("Sorting rule saved."),
      });
    }

    document.getElementById("cfg-sort-preview-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest("preview_sorting", APP.collectFormParams(ev.currentTarget));
      const out = document.getElementById("sp-result");
      if (!r.ok) {
        out.innerHTML = `<div class="banner danger"><span>${esc(r.error)}</span></div>`;
        return;
      }
      const d = r.data;
      out.innerHTML = d.matched
        ? `<div class="banner ok"><span>${esc(I18N.t("Matched rule"))} <strong>${esc(d.matched_rule)}</strong> → <code class="mono">${esc(d.preview_path)}</code></span></div>`
        : `<div class="banner warn"><span>${esc(I18N.t("No rule matched"))}: ${esc(d.reason)} (fallback: <code class="mono">${esc(d.preview_path || "")}</code>)</span></div>`;
    });
  }

  /* ==================== 7. NOTIFICATIONS ==================== */
  function renderNotifications(host, cfg, lockBanner) {
    const channels = cfg.notifications || [];
    const recs = APP.state.notificationsLog || [];
    const events = new Map([
      ["startup", I18N.t("Service started")], ["shutdown", I18N.t("Service stopped")],
      ["pause_resume", I18N.t("Paused or resumed")], ["download", I18N.t("NZB added")],
      ["pp", I18N.t("Post-processing started")], ["complete", I18N.t("Completed")],
      ["failed", I18N.t("Failed")], ["queue_done", I18N.t("Queue finished")],
      ["warning", I18N.t("Warnings")], ["error", I18N.t("Error")],
      ["disk_full", I18N.t("Disk full")], ["quota", I18N.t("Quota reached")],
    ]);
    // Saved channels use serialized enum names while delivery records use API tokens.
    const aliases = new Map([["nzb_added", "download"], ["post_process_start", "pp"], ["quota_reached", "quota"]]);
    const eventLabel = (value) => {
      if (value === "login_failed" || value === "new_login") return I18N.t("Login failed");
      return events.get(aliases.get(value) || value) ?? value;
    };
    const kindOptions = [
      ["webhook", I18N.t("Webhook (HTTP POST)")],
      ["smtp", I18N.t("SMTP Email")],
      ["apprise", I18N.t("Apprise URLs")],
      ["script", I18N.t("Notification Script")],
      ["desktop", I18N.t("OS Desktop Notification")],
    ];

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Notification Channels"))} (${channels.length})</h2>
          <button type="button" class="primary sm" id="btn-notify-new">${esc(I18N.t("Add Notification Channel"))}</button>
        </div>
        ${timingBadge("notification")}
        <p class="muted">${esc(I18N.t("Supports Webhook, SMTP Email, Apprise, Notification Script, and OS Desktop notifications (OS permissions apply for local Desktop alerts)."))}</p>
        ${uiTable({
          headers: [I18N.t("Name"), I18N.t("Type"), I18N.t("Events"), I18N.t("Categories"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No notification channels configured."),
          rows: channels.map(
            (c) => `
            <tr>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${esc(c.name)}</td>
              <td data-label="${esc(I18N.t("Type"))}"><span class="pill">${esc(optionLabel(kindOptions, c.kind?.type) || "—")}</span></td>
              <td data-label="${esc(I18N.t("Events"))}">${esc((c.events || []).map(eventLabel).join(", ") || I18N.t("All events"))}</td>
              <td data-label="${esc(I18N.t("Categories"))}">${esc((c.categories || []).join(", ") || I18N.t("All (*)"))}</td>
              <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${c.enabled ? "ok" : ""}">${c.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span></td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-n-test="${esc(c.name)}">${esc(I18N.t("Test saved channel"))}</button>
                  <button type="button" class="secondary danger sm" data-n-del="${esc(c.name)}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      ${
        creatingSection === "notify"
          ? `<div class="card">
        <h2>${esc(I18N.t("Add Notification Channel"))}</h2>
        <form id="cfg-notify-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "n-name", param: "name", trim: true, label: I18N.t("Channel Name"), placeholder: I18N.t("e.g. local-webhook"), required: true })}
            ${uiSelect({ id: "n-kind", param: "kind", label: I18N.t("Type"), options: kindOptions })}
            ${uiField({ id: "n-cats", param: "categories", trim: true, label: I18N.t("Categories (comma-separated, blank for all)"), placeholder: "tv, movies" })}
          </div>
          <div id="n-kind-fields" class="grid-2">
            ${uiField({ id: "n-url", param: "url", type: "url", label: I18N.t("Webhook URL"), placeholder: "http://127.0.0.1:9999/hook" })}
          </div>
          <div>
            <div class="muted" style="margin-bottom:0.35rem;">${esc(I18N.t("Trigger Events (leave all unchecked for ALL events):"))}</div>
            <div class="row">${Array.from(events, ([value, label]) => uiCheck({ className: "n-ev-chk", value, label })).join("")}</div>
          </div>
          ${uiCheck({ id: "n-enabled", param: "enabled", checked: true, label: I18N.t("Enabled") })}
          <div id="n-test-out" aria-live="polite"></div>
          <div class="row form-actions">
            <button type="submit">${esc(I18N.t("Save Channel"))}</button>
            <button type="button" class="secondary" id="btn-n-test-draft">${esc(I18N.t("Test Draft (Unsaved)"))}</button>
            <button type="button" class="secondary" id="btn-notify-cancel">${esc(I18N.t("cancel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }

      <div class="card">
        <h2>${esc(I18N.t("Recent Notification Deliveries"))} (${recs.length})</h2>
        ${uiTable({
          headers: [I18N.t("Time"), I18N.t("Channel"), I18N.t("Event"), I18N.t("Result"), I18N.t("Details")],
          emptyText: I18N.t("No notifications dispatched in this session yet."),
          rows: recs
            .slice(-20)
            .reverse()
            .map(
              (r) => `<tr><td data-label="${esc(I18N.t("Time"))}" class="mono">${esc(I18N.formatTimestamp(r.timestamp))}</td><td data-label="${esc(I18N.t("Channel"))}">${esc(r.channel)}</td><td data-label="${esc(I18N.t("Event"))}">${esc(eventLabel(r.event))}</td><td data-label="${esc(I18N.t("Result"))}"><span class="pill ${r.success ? "ok" : "danger"}">${r.success ? I18N.t("Delivered") : I18N.t("Failed")}</span></td><td data-label="${esc(I18N.t("Details"))}">${esc(r.error || r.title)}</td></tr>`
            ),
        })}
      </div>
    `;

    document.getElementById("n-kind")?.addEventListener("change", (ev) => {
      const k = ev.target.value;
      const box = document.getElementById("n-kind-fields");
      box.innerHTML =
        k === "smtp"
          ? [
              uiField({ id: "n-smtp-host", param: "host", trim: true, label: I18N.t("SMTP Host"), placeholder: "127.0.0.1" }),
              uiField({ id: "n-smtp-port", param: "port", type: "number", label: I18N.t("SMTP Port"), value: 25 }),
              uiField({ id: "n-smtp-from", param: "from", trim: true, label: I18N.t("From"), value: "nzbrush@localhost" }),
              uiField({ id: "n-smtp-to", param: "to", trim: true, label: listLabel(I18N.t("Recipients")), placeholder: "admin@example.test" }),
              uiField({ id: "n-smtp-user", param: "username", label: I18N.t("Username (optional)") }),
              uiField({ id: "n-smtp-pass", param: "password", type: "password", label: I18N.t("Password (optional)") }),
            ].join("")
          : k === "apprise"
          ? uiField({ id: "n-apprise-urls", param: "urls", type: "textarea", label: I18N.t("Apprise URLs (one per line)"), placeholder: "json://127.0.0.1:9999/apprise", style: "grid-column:1/-1;" })
          : k === "script"
          ? uiSelect({ id: "n-script-name", param: "script_name", label: I18N.t("Script"), options: I18N.scriptOptions(APP.state.scripts) })
          : k === "desktop"
          ? `<div class="muted">${esc(I18N.t("Uses native OS desktop notification mechanism when available on the daemon host."))}</div>`
          : uiField({ id: "n-url", param: "url", type: "url", label: I18N.t("Webhook URL"), placeholder: "http://127.0.0.1:9999/hook", style: "grid-column:1/-1;" });
    });

    const notifyForm = document.getElementById("cfg-notify-form");
    const collectNotifyParams = () =>
      Object.assign(APP.collectFormParams(notifyForm), {
        events: Array.from(host.querySelectorAll(".n-ev-chk:checked")).map((c) => c.value).join(","),
      });

    if (notifyForm) {
      bindPostForm(notifyForm, "set_notification", {
        params: collectNotifyParams,
        onSuccess: () => { creatingSection = null; },
        okMsg: I18N.t("Notification channel saved."),
      });
    }

    APP.bindActionButtons(host, [
      {
        selector: "#btn-notify-new",
        onClick: () => {
          creatingSection = "notify";
          invalidateAndRender();
          focusSoon("n-name");
        },
      },
      {
        selector: "#btn-notify-cancel",
        onClick: () => {
          creatingSection = null;
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-n-test-draft",
        onClick: async () => {
          const out = document.getElementById("n-test-out");
          out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Testing unsaved draft configuration..."))}</span></div>`;
          const r = await APP.apiRequest("test_notification", collectNotifyParams(), { method: "POST" });
          const rec = r.data && r.data.record;
          out.innerHTML = r.ok
            ? `<div class="banner ok"><span>${esc(I18N.t("Test notification sent to “{name}”", { name: rec.channel }))} · ${esc(I18N.t("Configuration unchanged"))}</span></div>`
            : `<div class="banner danger"><span>${esc(I18N.t("Test (draft) failed"))}: ${esc((rec && rec.error) || r.error)}</span></div>`;
        },
      },
      {
        selector: "[data-n-test]",
        mode: "test_notification",
        params: (b) => ({ name: b.dataset.nTest, use_saved: "1" }),
        okMsg: (_r, b) => I18N.t("Test notification sent to “{name}”", { name: b.dataset.nTest }),
        errMsg: (r) => `${I18N.t("Test failed")}: ${(r.data && r.data.record && r.data.record.error) || r.error}`,
      },
      delBinding("[data-n-del]", "nDel", I18N.t("notification channel"), "del_notification"),
    ]);
  }

  /* ==================== 8. SCHEDULING ==================== */
  function renderScheduling(host, cfg, lockBanner) {
    const list = cfg.scheduling || [];
    const actions = scheduleActions();
    const serverNames = new Map((cfg.servers || []).map(s => [s.name, s.displayname || s.name]));
    const tz = (APP.state.status && APP.state.status.timezone) || Intl.DateTimeFormat().resolvedOptions().timeZone || "Local";
    const weekday = new Intl.DateTimeFormat(I18N.locale(), { weekday: "short", timeZone: "UTC" });
    const dayNames = Array.from({ length: 7 }, (_, i) => weekday.format(Date.UTC(2024, 0, i + 1)));

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.configLabel("scheduling"))} (${list.length})</h2>
          <button type="button" class="primary sm" id="btn-sch-new">${esc(I18N.t("Add Schedule"))}</button>
        </div>
        ${timingBadge("next_cycle")}
        <p class="muted">${esc(I18N.t("Schedules use the server time zone ({zone}).", { zone: tz }))}</p>
        ${uiTable({
          headers: [I18N.t("Time"), I18N.t("Days of the week"), I18N.t("Action"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No schedules configured."),
          rows: list.map((s) => {
            const act = s.action || {};
            const targetSrv = act.server;
            const missingSrv = targetSrv && !serverNames.has(targetSrv);
            const daysTxt = !s.days || !s.days.length ? I18N.t("Every day") : s.days.map((d) => dayNames[d - 1] || d).join(", ");
            return `
              <tr>
                <td data-label="${esc(I18N.t("Time"))}" class="mono">${String(s.hour).padStart(2, "0")}:${String(s.minute).padStart(2, "0")}</td>
                <td data-label="${esc(I18N.t("Days of the week"))}">${esc(daysTxt)}</td>
                <td data-label="${esc(I18N.t("Action"))}">
                  <code>${esc(optionLabel(actions, act.action) || JSON.stringify(act))}</code>
                  ${act.bps != null ? ` (${esc(I18N.formatSpeed(act.bps))})` : ""}${act.server ? ` [${esc(serverNames.get(act.server) || act.server)}]` : ""}${act.category ? ` [${esc(act.category)}]` : ""}
                  ${missingSrv ? `<div class="field-error">${esc(I18N.t("Server “{name}” does not exist.", { name: targetSrv }))}</div>` : ""}
                </td>
                <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${s.enabled ? "ok" : ""}">${s.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span></td>
                <td data-label="${esc(I18N.t("Actions"))}" class="col-actions"><button type="button" class="secondary danger sm" data-sch-del="${esc(s.id)}">${esc(I18N.t("delete"))}</button></td>
              </tr>`;
          }),
        })}
      </div>

      ${
        creatingSection === "scheduling"
          ? `<div class="card">
        <h2>${esc(I18N.t("Add Schedule"))}</h2>
        <form id="cfg-sch-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "sch-h", param: "hour", type: "number", min: 0, max: 23, label: I18N.t("Hour (0-23)"), value: 2, required: true })}
            ${uiField({ id: "sch-m", param: "minute", type: "number", min: 0, max: 59, label: I18N.t("Minute (0-59)"), value: 0, required: true })}
            ${uiSelect({ id: "sch-act", param: "action", label: I18N.t("Action"), options: actions })}
            <div id="sch-args" style="display:contents"></div>
          </div>
          <div class="row">${dayNames.map((dn, idx) => uiCheck({ className: "sch-day", value: idx + 1, label: dn })).join("")}</div>
          ${uiCheck({ id: "sch-en", param: "enabled", checked: true, label: I18N.t("Enabled") })}
          <div class="row form-actions">
            <button type="submit">${esc(I18N.t("Save Schedule"))}</button>
            <button type="button" class="secondary" id="btn-sch-cancel">${esc(I18N.t("cancel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    APP.bindActionButtons(host, [
      {
        selector: "#btn-sch-new",
        onClick: () => {
          creatingSection = "scheduling";
          invalidateAndRender();
          focusSoon("sch-h");
        },
      },
      {
        selector: "#btn-sch-cancel",
        onClick: () => {
          creatingSection = null;
          invalidateAndRender();
        },
      },
      delBinding("[data-sch-del]", "schDel", I18N.t("schedule"), "del_schedule", { paramKey: "id" }),
    ]);
    if (document.getElementById("cfg-sch-form")) {
      const action = document.getElementById("sch-act");
      const args = document.getElementById("sch-args");
      const renderScheduleArgs = () => {
        const kind = action.value;
        const field = { id: "sch-arg", param: "arg", trim: true, required: true };
        if (kind === "speed_limit") {
          args.innerHTML = uiField({ ...field, label: I18N.t("Set Speed Limit (bytes/s)"), type: "number", min: 0, placeholder: "10485760" });
        } else if (kind === "enable_server" || kind === "disable_server") {
          if (!serverNames.size) {
            args.innerHTML = `<span class="field-error">${esc(I18N.t("No servers configured."))}</span>`;
          } else {
            const options = (cfg.servers || []).map(s => [s.name, (s.displayname || s.name) + " · " + s.host + ":" + s.port]);
            args.innerHTML = uiSelect({ ...field, label: I18N.t("Server"), options });
          }
        } else if (["pause_category", "resume_category", "set_priority"].includes(kind)) {
          args.innerHTML = uiField({ ...field, label: I18N.t("Category Name") }) +
            (kind === "set_priority" ? uiSelect({ id: "sch-arg2", param: "arg2", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: 0 }) }) : "");
        } else {
          args.innerHTML = "";
        }
      };
      action.addEventListener("change", renderScheduleArgs);
      renderScheduleArgs();
      bindPostForm("cfg-sch-form", "set_schedule", {
        params: (form) => {
          if (["enable_server", "disable_server"].includes(action.value) && !serverNames.size) {
            APP.showToast(I18N.t("No servers configured."), "warn");
            return null;
          }
          return { ...APP.collectFormParams(form), days: Array.from(host.querySelectorAll(".sch-day:checked")).map(c => c.value).join(",") };
        },
        onSuccess: () => { creatingSection = null; },
        okMsg: I18N.t("Schedule saved."),
      });
    }
  }

  /* ==================== 9. RSS ==================== */
  function renderRss(host, cfg, lockBanner) {
    const feeds = cfg.rss || [];
    const m = cfg.misc || {};
    const hasReadRssSchedule = (cfg.scheduling || []).some((s) => s.enabled && s.action && s.action.action === "read_rss");
    const editFeed = editingRssName ? feeds.find((f) => f.name === editingRssName) || null : null;
    const showRssForm = creatingSection === "rss" || Boolean(editFeed);

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("RSS Feeds"))} (${feeds.length})</h2>
          <div class="row">
            <span class="pill">${hasReadRssSchedule ? I18N.t("Check RSS on schedule") : I18N.t("Check every {n} minutes", { n: m.rss_rate || 30 })}</span>
            <button type="button" class="primary sm" id="btn-rss-new">${esc(I18N.t("Add RSS Feed"))}</button>
          </div>
        </div>
        ${timingBadge("next_cycle")}
        ${uiTable({
          headers: [I18N.t("Feed"), I18N.t("URLs"), I18N.t("Rules"), I18N.t("Options"), I18N.t("Actions")],
          emptyText: I18N.t("No RSS feeds configured."),
          rows: feeds.map((f) => {
            const fn = esc(f.name);
            return `
            <tr>
              <td data-label="${esc(I18N.t("Feed"))}" class="col-job job-title">${fn}</td>
              <td data-label="${esc(I18N.t("URLs"))}" class="mono">${(f.uri || []).map(esc).join("<br>")}</td>
              <td data-label="${esc(I18N.t("Rules"))}">${(f.filters || []).length}</td>
              <td data-label="${esc(I18N.t("Options"))}">
                <span class="pill ${f.enabled ? "ok" : ""}">${f.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span>
                ${f.is_cart ? `<span class="pill info">${esc(I18N.t("Cart"))}</span>` : ""}${f.allow_duplicates ? `<span class="pill">${esc(I18N.t("Allow Dupes"))}</span>` : ""}
              </td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-rss-edit="${fn}">${esc(I18N.t("Edit / Rules"))}</button>
                  <button type="button" class="secondary sm" data-rss-preview="${fn}">${esc(I18N.t("Preview"))}</button>
                  <button type="button" class="secondary sm" data-rss-read="${fn}">${esc(I18N.t("Read Now"))}</button>
                  <button type="button" class="primary sm" data-rss-force="${fn}">${esc(I18N.t("Download matching items"))}</button>
                  <button type="button" class="secondary caution sm" data-rss-clear="${fn}">${esc(I18N.t("Clear RSS item history"))}</button>
                  <button type="button" class="secondary danger sm" data-rss-del="${fn}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`;
          }),
        })}
      </div>

      ${
        showRssForm
          ? `<div class="card">
        <h2>${editFeed ? esc(I18N.t("Edit feed and rules: {name}", { name: editFeed.name })) : esc(I18N.t("Add RSS Feed"))}</h2>
        <form id="cfg-rss-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "rss-name", param: "name", trim: true, label: I18N.t("Feed Name"), value: editFeed ? editFeed.name : "", required: true })}
            ${uiField({ id: "rss-cat", param: "category", trim: true, label: I18N.t("Default Category"), value: editFeed ? editFeed.cat || "" : "", placeholder: I18N.t("Optional") })}
            ${uiField({ id: "rss-prio", param: "priority", trim: true, type: "number", label: I18N.t("Default Priority"), value: editFeed && editFeed.priority !== -100 ? editFeed.priority : "", placeholder: I18N.t("Inherit default") })}
          </div>
          ${uiField({ id: "rss-uris", param: "uris", type: "textarea", label: I18N.t("Feed URL(s) — one URL per line (multi-URL supported; one failing URL does not block others)"), value: editFeed ? (editFeed.uri || []).join("\n") : "", placeholder: "https://indexer.example/rss?t=5000&apikey=..." })}
          <div class="row">
            ${uiCheck({ id: "rss-en", param: "enabled", checked: !editFeed || editFeed.enabled, label: I18N.t("Enabled") })}
            ${uiCheck({ id: "rss-cart", param: "is_cart", checked: !!(editFeed && editFeed.is_cart), label: I18N.t("Indexer Cart Feed") })}
            ${uiCheck({ id: "rss-dupes", param: "allow_duplicates", checked: !!(editFeed && editFeed.allow_duplicates), label: I18N.t("Allow Duplicate / Re-fetch Cart Entries") })}
          </div>

          <h3>${esc(I18N.t("Ordered Filter Rules ("))}<span id="rss-rules-count">${editingRssFilters.length}</span>)</h3>
          <div id="rss-rules-list" class="stack"></div>
          <div class="row">
            <select id="rf-action">${uiOptions(rssRuleActions())}</select>
            <input id="rf-pattern" type="text" placeholder="${esc(I18N.t("Pattern (e.g. *1080p* or re:S02E)"))}" style="flex:1;min-width:180px;" />
            <input id="rf-cat" type="text" placeholder="${esc(I18N.t("Map cat (opt)"))}" style="width:120px;" />
            <button type="button" class="secondary" id="btn-rf-add">${esc(I18N.t("Add Rule"))}</button>
          </div>

          <div class="row form-actions">
            <button type="submit">${esc(I18N.t("Save RSS Feed"))}</button>
            <button type="button" class="secondary" id="btn-rss-preview-draft">${esc(I18N.t("Preview Current Rules (No Enqueue)"))}</button>
            <button type="button" class="secondary" id="btn-rss-cancel-edit">${esc(editFeed ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }

      <div id="rss-preview-host">${renderRssPreviewHtml(rssPreviewData)}</div>
    `;

    function renderRssRulesList() {
      rssForm?.dispatchEvent?.(new Event("ruleschanged"));
      const listEl = document.getElementById("rss-rules-list");
      const cntEl = document.getElementById("rss-rules-count");
      if (cntEl) cntEl.textContent = String(editingRssFilters.length);
      if (!listEl) return;
      listEl.innerHTML = editingRssFilters.length
        ? editingRssFilters
            .map(
              (rl, idx) => `
          <div class="row detail-box" style="justify-content:space-between;">
            <span><strong>#${idx + 1}</strong> <span class="pill">${esc(optionLabel(rssRuleActions(), rl.action))}</span> <code>${esc(rl.pattern)}</code> ${rl.category ? `→ ${esc(I18N.t("Category"))} · ${esc(rl.category)}` : ""}</span>
            <div class="action-group">
              <button type="button" class="secondary sm" data-rf-move="up" data-idx="${idx}" ${idx === 0 ? "disabled" : ""}>↑</button>
              <button type="button" class="secondary sm" data-rf-move="down" data-idx="${idx}" ${idx === editingRssFilters.length - 1 ? "disabled" : ""}>↓</button>
              <button type="button" class="secondary danger sm" data-rf-del="${idx}">${esc(I18N.t("Remove"))}</button>
            </div>
          </div>`
            )
            .join("")
        : `<div class="muted">${esc(I18N.t("No filter rules added yet."))}</div>`;
      APP.bindActionButtons(listEl, [
        { selector: "[data-rf-move]", onClick: (b) => { if (moveInArray(editingRssFilters, Number(b.dataset.idx), b.dataset.rfMove)) renderRssRulesList(); } },
        { selector: "[data-rf-del]", onClick: (b) => { editingRssFilters.splice(Number(b.dataset.rfDel), 1); renderRssRulesList(); } },
      ]);
    }
    const rssForm = document.getElementById("cfg-rss-form");
    if (showRssForm) renderRssRulesList();
    const collectRssParams = () => Object.assign(APP.collectFormParams(rssForm), { filters_json: JSON.stringify(editingRssFilters) });

    const runRssPreview = async (params) => {
      const r = await APP.apiRequest("rss_preview", params, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else {
        rssPreviewData = r.data.preview;
        const ph = document.getElementById("rss-preview-host");
        if (ph) ph.innerHTML = renderRssPreviewHtml(rssPreviewData);
      }
    };

    if (rssForm) {
      bindPostForm(rssForm, "set_rss", {
        params: collectRssParams,
        refreshOnError: false,
        onSuccess: () => {
          creatingSection = null;
          editingRssName = null;
          editingRssFilters = [];
        },
        okMsg: (_r, p) => I18N.t("Saved RSS feed “{name}”.", { name: p.name }),
      });
    }

    APP.bindActionButtons(host, [
      {
        selector: "#btn-rss-new",
        onClick: () => {
          editingRssName = null;
          editingRssFilters = [];
          rssPreviewData = null;
          creatingSection = "rss";
          invalidateAndRender();
          focusSoon("rss-name");
        },
      },
      {
        selector: "#btn-rss-cancel-edit",
        onClick: () => {
          creatingSection = null;
          editingRssName = null;
          editingRssFilters = [];
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-rf-add",
        onClick: () => {
          const patEl = document.getElementById("rf-pattern");
          const pattern = patEl.value.trim();
          if (!pattern) return;
          editingRssFilters.push({ action: document.getElementById("rf-action").value, pattern, category: document.getElementById("rf-cat").value.trim() || null, enabled: true });
          patEl.value = "";
          renderRssRulesList();
        },
      },
      { selector: "#btn-rss-preview-draft", onClick: () => runRssPreview(collectRssParams()) },
      {
        selector: "[data-rss-edit]",
        onClick: (b) => {
          const f = feeds.find((x) => x.name === b.dataset.rssEdit);
          creatingSection = null;
          editingRssName = b.dataset.rssEdit;
          editingRssFilters = f ? JSON.parse(JSON.stringify(f.filters || [])) : [];
          invalidateAndRender();
        },
      },
      { selector: "[data-rss-preview]", onClick: (b) => runRssPreview({ name: b.dataset.rssPreview }) },
      { selector: "[data-rss-read]", mode: "rss_read", params: (b) => ({ name: b.dataset.rssRead }), refresh: false, okMsg: (r, b) => I18N.t("“{name}” — RSS items seen: {seen}, queued: {queued}", { name: b.dataset.rssRead, seen: r.data.report.items_seen, queued: (r.data.report.items_enqueued || []).length }) },
      { selector: "[data-rss-force]", mode: "rss_force_download", params: (b) => ({ name: b.dataset.rssForce }), refresh: false, okMsg: (r, b) => I18N.t("“{name}” — matching items queued: {n}", { name: b.dataset.rssForce, n: (r.data.report.items_enqueued || []).length }) },
      { selector: "[data-rss-clear]", confirm: btn => confirmClear(btn, btn.dataset.rssClear), mode: "rss_clear_downloaded", params: (b) => ({ name: b.dataset.rssClear }), refresh: false, okMsg: (r, b) => I18N.t("“{name}” — RSS history entries cleared: {n}", { name: b.dataset.rssClear, n: r.data.cleared }) },
      delBinding("[data-rss-del]", "rssDel", I18N.t("RSS feed"), "del_rss", {
        onDeleted: (name) => { if (editingRssName === name) editingRssName = null; },
      }),
    ]);
  }

  function renderRssPreviewHtml(data) {
    if (!data) return "";
    const decisions = new Map([
      ["downloaded", I18N.t("Already downloaded")],
      ["seen", I18N.t("Previously seen")],
      ["matched", I18N.t("Matches filters")],
      ["rejected", I18N.t("Filtered out")],
      ["initial_skip_matched", I18N.t("Matches, skipped on first check")],
      ["initial_skip_rejected", I18N.t("Filtered out on first check")],
    ]);
    return `<div class="card">
      <div class="row-between">
        <h2>${esc(I18N.t("RSS Rule Preview"))}: ${esc(data.feed_name)} (${data.items.length})</h2>
        <span class="pill">${data.is_first_poll ? I18N.t("First check") : I18N.t("Subsequent check")}</span>
      </div>
      ${(data.url_errors || []).length ? `<div class="banner warn"><span>${esc(I18N.t("URL error(s)"))}: ${data.url_errors.map(([u, e]) => `${esc(u)}: ${esc(e)}`).join(" | ")}</span></div>` : ""}
      ${uiTable({
        headers: [I18N.t("Title"), I18N.t("Decision"), I18N.t("Rule #"), I18N.t("Size"), I18N.t("Effective Cat")],
        rows: data.items.map(
          (it) => `<tr><td data-label="${esc(I18N.t("Title"))}" class="col-job job-title">${esc(it.title)}</td><td data-label="${esc(I18N.t("Decision"))}"><span class="pill ${it.decision === "matched" ? "ok" : it.decision === "initial_skip_matched" ? "info" : ""}">${esc(decisions.get(it.decision) ?? it.decision)}</span></td><td data-label="${esc(I18N.t("Rule #"))}">${it.matched_rule_index != null ? "#" + (it.matched_rule_index + 1) : "—"}</td><td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(it.size_bytes))}</td><td data-label="${esc(I18N.t("Effective Cat"))}">${esc(it.effective_category || I18N.t("Auto (*)"))}</td></tr>`
        ),
      })}
    </div>`;
  }

  /* ==================== 10. INDEXERS ==================== */
  function clearIndexerSecretInput() {
    const el = document.getElementById("idx-key");
    if (el) {
      el.value = "";
      el.disabled = false;
    }
    const chk = document.getElementById("idx-clear-key");
    if (chk) chk.checked = false;
  }

  function indexerTestSummary(data) {
    if (data && data.caps) {
      const maxLimit = data.caps.max_limit;
      const catCount = Array.isArray(data.caps.categories) ? data.caps.categories.length : 0;
      if (maxLimit != null && catCount > 0) {
        return I18N.t("Indexer reachable. Max limit: {max}, {cats} categories ({ms} ms)", {
          max: maxLimit,
          cats: catCount,
          ms: data.latency_ms,
        });
      }
      if (maxLimit != null) {
        return I18N.t("Indexer reachable. Max limit: {max} ({ms} ms)", {
          max: maxLimit,
          ms: data.latency_ms,
        });
      }
      if (catCount > 0) {
        return I18N.t("Indexer reachable. {cats} categories detected ({ms} ms)", {
          cats: catCount,
          ms: data.latency_ms,
        });
      }
      return I18N.t("Indexer reachable ({ms} ms)", { ms: data.latency_ms });
    }
    return I18N.t("Indexer reachable. Sample results: {count} ({ms} ms)", {
      count: data.items_found,
      ms: data.latency_ms,
    });
  }

  function renderIndexers(host, cfg, lockBanner) {
    const idxs = cfg.indexers || [];
    const m = cfg.misc || {};
    const editingRecord = editingIndexer ? idxs.find((i) => i.name === editingIndexer.name) || null : null;
    if (editingRecord) {
      editingIndexer = {
        name: editingRecord.name,
        originalUrl: String(editingRecord.url || "").trim(),
        credentialVersion: editingRecord.credential_version,
        revision: editingRecord.revision,
        apiKeyConfigured: Boolean(editingRecord.api_key_configured),
      };
    } else if (editingIndexer) {
      editingIndexer = null;
    }
    const editing = editingRecord;
    const editingKeyConfigured = Boolean(editing && editing.api_key_configured);
    const showIndexerForm = creatingSection === "nzbsearch" || Boolean(editing);
    const WINDOW_PRESETS = ["1", "6", "12", "24", "168"];
    const useProxyChecked = editing ? editing.use_proxy !== false : true;
    const limitEnabled = Boolean(editing && editing.api_limit_count != null);
    const limitWindowHours =
      editing && editing.api_limit_window_hours != null ? Number(editing.api_limit_window_hours) : 24;
    const limitCountVal = editing && editing.api_limit_count != null ? String(editing.api_limit_count) : "";
    const selectedWindowPreset = WINDOW_PRESETS.includes(String(limitWindowHours))
      ? String(limitWindowHours)
      : "custom";

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Newznab Indexers"))} (${idxs.length})</h2>
          <div class="row">
            <button type="button" class="primary sm" id="btn-idx-new">${esc(I18N.t("Add Indexer"))}</button>
            ${uiCheck({ id: "idx-global-en", checked: m.search_enabled !== false, label: I18N.t("Enable Built-In Parallel Indexer Search") })}
          </div>
        </div>
        ${timingBadge("http")}
        <p class="muted">${esc(I18N.t("Enabled indexers are queried in parallel so a slow or failing indexer never blocks results from fast indexers. API keys are redacted on display and never exposed in browser download links."))}</p>
        ${uiTable({
          headers: [I18N.t("Name"), "URL", I18N.t("API Key"), I18N.t("API Quota"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No indexers configured."),
          rows: idxs.map((i) => {
            const configured = Boolean(i.api_key_configured);
            const iname = esc(i.name);
            const ver = i.credential_version != null ? String(i.credential_version) : "";
            const rev = i.revision != null ? String(i.revision) : "";
            const quotaHtml =
              i.api_limit_count != null
                ? (() => {
                    const used = Number(i.api_calls_used || 0);
                    const limit = Number(i.api_limit_count);
                    const winHours = Number(i.api_limit_window_hours || 24);
                    const cls = i.api_limit_exceeded
                      ? "danger"
                      : limit > 0 && used / limit >= 0.8
                      ? "warn"
                      : "ok";
                    const retryHint =
                      i.api_limit_exceeded && i.api_limit_retry_after_secs != null
                        ? I18N.t("Next request in {wait}", { wait: I18N.formatQuotaWait(i.api_limit_retry_after_secs) })
                        : "";
                    return `<span class="pill ${cls}"${retryHint ? ` title="${esc(retryHint)}"` : ""}>${esc(`${used}/${limit} (${winHours}h)`)}</span>${retryHint ? ` <span class="muted">${esc(retryHint)}</span>` : ""}`;
                  })()
                : `<span class="muted">${esc(I18N.t("{used} / 24h (Unlimited)", { used: i.api_calls_used || 0 }))}</span>`;
            return `
            <tr>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${iname}</td>
              <td data-label="URL" class="mono">${esc(i.url)}</td>
              <td data-label="${esc(I18N.t("API Key"))}"><span class="pill ${configured ? "ok" : ""}">${esc(configured ? I18N.t("Configured") : I18N.t("Not set"))}</span></td>
              <td data-label="${esc(I18N.t("API Quota"))}">${quotaHtml}</td>
              <td data-label="${esc(I18N.t("metricStatus"))}">
                <div class="row">
                  <span class="pill ${i.enabled ? "ok" : ""}">${esc(i.enabled ? I18N.t("Enabled") : I18N.t("Disabled"))}</span>
                  <span class="pill">${esc(i.use_proxy === false ? I18N.t("Direct") : I18N.t("Proxy"))}</span>
                </div>
              </td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-idx-edit="${iname}">${esc(I18N.t("editJob"))}</button>
                  <button type="button" class="secondary sm" data-idx-test="${iname}">${esc(I18N.t("Test"))}</button>
                  <button type="button" class="secondary sm" data-idx-toggle="${iname}" data-en="${i.enabled ? "1" : "0"}" data-ver="${esc(ver)}" data-rev="${esc(rev)}">${i.enabled ? I18N.t("Disable") : I18N.t("Enable")}</button>
                  <button type="button" class="secondary danger sm" data-idx-del="${iname}" data-ver="${esc(ver)}" data-rev="${esc(rev)}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`;
          }),
        })}
      </div>

      ${
        showIndexerForm
          ? `<div class="card">
        <h2>${editing ? esc(I18N.t("Edit indexer: {name}", { name: editing.name })) : esc(I18N.t("Add Indexer"))}</h2>
        ${
          editing
            ? `<span class="pill ${editingKeyConfigured ? "ok" : ""}">${esc(editingKeyConfigured ? I18N.t("Configured") : I18N.t("Not set"))}</span>`
            : ""
        }
        <p class="muted">${esc(
          editing
            ? I18N.t("Non-destructive edit: unchanged fields and existing API key are preserved when the URL is unchanged. Changing the URL automatically clears the stored key.")
            : I18N.t("Configure a new generic Newznab indexer. Use Test Indexer to verify connectivity without saving.")
        )}</p>
        <form id="cfg-idx-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "idx-name", param: "name", trim: true, label: I18N.t("Name"), value: editing ? editing.name : "", readonly: !!editing, placeholder: I18N.t("e.g. my-indexer"), required: true })}
            ${uiField({ id: "idx-url", param: "url", trim: true, type: "url", label: I18N.t("Newznab API URL"), value: editing ? editing.url : "", placeholder: "https://indexer.example/api", required: true })}
            ${uiField({ id: "idx-key", type: "password", autocomplete: "new-password", label: editingKeyConfigured ? I18N.t("Replace API key") : I18N.t("API Key"), value: "", placeholder: editingKeyConfigured ? I18N.t("Configured — leave blank to keep") : I18N.t("Optional API key") })}
          </div>
          <div id="idx-url-change-banner" aria-live="polite" hidden></div>
          <div class="row">
            ${uiCheck({ id: "idx-en", param: "enabled", checked: !editing || editing.enabled, label: I18N.t("Enabled") })}
            ${uiCheck({ id: "idx-use-proxy", checked: useProxyChecked, label: I18N.t("Use proxy for API calls") })}
            ${uiCheck({ id: "idx-limit-en", checked: limitEnabled, label: I18N.t("Limit API calls per rolling window") })}
            ${
              editingKeyConfigured
                ? `${uiCheck({ id: "idx-clear-key", label: I18N.t("Clear API key") })}<button type="button" class="secondary sm" id="btn-idx-replace-key">${esc(I18N.t("Replace API key"))}</button>`
                : ""
            }
          </div>
          <div id="idx-quota-fields" class="grid-3 idx-quota-fields"${limitEnabled ? "" : " hidden"}>
            ${uiSelect({
              id: "idx-limit-window-preset",
              label: I18N.t("Window preset"),
              selected: selectedWindowPreset,
              options: [
                ["1", "1h"],
                ["6", "6h"],
                ["12", "12h"],
                ["24", "24h"],
                ["168", I18N.t("7d (168h)")],
                ["custom", I18N.t("Custom")],
              ],
            })}
            <label class="field">
              <span>${esc(I18N.t("Window (hours)"))}</span>
              <input id="idx-limit-window" type="number" min="1" max="720" step="1" value="${esc(String(limitWindowHours))}"${limitEnabled ? " required" : " disabled"} />
            </label>
            <label class="field">
              <span>${esc(I18N.t("Max API calls"))}</span>
              <input id="idx-limit-count" type="number" min="1" step="1" placeholder="${esc(I18N.t("e.g. 1000"))}" value="${esc(limitCountVal)}"${limitEnabled ? " required" : " disabled"} />
            </label>
          </div>
          <div id="idx-test-out" aria-live="polite"></div>
          <div class="row form-actions">
            <button type="submit" id="btn-idx-save">${esc(editing ? I18N.t("Save Indexer Changes") : I18N.t("Save Indexer"))}</button>
            <button type="button" class="secondary" id="btn-idx-test-draft">${esc(I18N.t("Test Indexer (No Save)"))}</button>
            <button type="button" class="secondary" id="btn-idx-cancel-edit">${esc(editing ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    const idxForm = document.getElementById("cfg-idx-form");
    const urlInput = document.getElementById("idx-url");
    const keyInput = document.getElementById("idx-key");
    const clearChk = document.getElementById("idx-clear-key");
    const urlBanner = document.getElementById("idx-url-change-banner");
    const useProxyChk = document.getElementById("idx-use-proxy");
    const limitEnChk = document.getElementById("idx-limit-en");
    const quotaFields = document.getElementById("idx-quota-fields");
    const limitWindowPreset = document.getElementById("idx-limit-window-preset");
    const limitWindowInput = document.getElementById("idx-limit-window");
    const limitCountInput = document.getElementById("idx-limit-count");

    const syncQuotaFields = () => {
      const enabled = Boolean(limitEnChk && limitEnChk.checked);
      if (quotaFields) quotaFields.hidden = !enabled;
      if (limitWindowPreset) limitWindowPreset.disabled = !enabled;
      if (limitWindowInput) {
        limitWindowInput.disabled = !enabled;
        limitWindowInput.required = enabled;
      }
      if (limitCountInput) {
        limitCountInput.disabled = !enabled;
        limitCountInput.required = enabled;
      }
    };
    if (limitEnChk) {
      limitEnChk.addEventListener("change", syncQuotaFields);
    }
    if (limitWindowPreset && limitWindowInput) {
      limitWindowPreset.addEventListener("change", () => {
        if (limitWindowPreset.value !== "custom") {
          limitWindowInput.value = limitWindowPreset.value;
        }
      });
      const syncPresetFromWindow = () => {
        const val = String(limitWindowInput.value || "").trim();
        limitWindowPreset.value = WINDOW_PRESETS.includes(val) ? val : "custom";
      };
      limitWindowInput.addEventListener("input", syncPresetFromWindow);
      limitWindowInput.addEventListener("change", syncPresetFromWindow);
    }
    syncQuotaFields();

    let lastObservedUrl = editingIndexer ? editingIndexer.originalUrl : "";
    const syncUrlChangeNotice = () => {
      if (!urlInput) return;
      const currentUrl = String(urlInput.value || "").trim();
      if (currentUrl !== lastObservedUrl) {
        clearIndexerSecretInput();
        lastObservedUrl = currentUrl;
      }
      if (editingIndexer && urlBanner) {
        const changed = currentUrl !== editingIndexer.originalUrl;
        if (changed) {
          urlBanner.hidden = false;
          urlBanner.innerHTML = `<div class="banner warn" role="status"><span>${esc(
            editingIndexer.apiKeyConfigured
              ? I18N.t("URL changed: saving will clear the previously stored API key. Enter a new API key below if the new endpoint requires one.")
              : I18N.t("URL changed: enter an API key below if the new endpoint requires one.")
          )}</span></div>`;
        } else {
          urlBanner.hidden = true;
          urlBanner.innerHTML = "";
        }
      }
    };
    if (urlInput) {
      urlInput.addEventListener("input", syncUrlChangeNotice);
      urlInput.addEventListener("change", syncUrlChangeNotice);
    }
    if (clearChk && keyInput) {
      clearChk.addEventListener("change", () => {
        if (clearChk.checked) {
          keyInput.value = "";
          keyInput.disabled = true;
        } else {
          keyInput.disabled = false;
        }
      });
    }

    const buildIndexerParams = () => {
      const p = APP.collectFormParams(idxForm);
      if (editingIndexer && editingIndexer.credentialVersion != null) {
        p.expected_version = String(editingIndexer.credentialVersion);
      }
      if (editingIndexer && editingIndexer.revision != null) {
        p.expected_revision = String(editingIndexer.revision);
      }
      const kVal = keyInput ? keyInput.value : "";
      const clearChecked = Boolean(clearChk && clearChk.checked);
      if (clearChecked) {
        p.clear_api_key = "1";
      } else if (kVal !== "") {
        p.api_key = kVal;
      }
      p.use_proxy = useProxyChk && useProxyChk.checked ? "1" : "0";
      if (limitEnChk && limitEnChk.checked) {
        p.api_limit_enabled = "1";
        p.api_limit_count = String((limitCountInput && limitCountInput.value) || "").trim();
        p.api_limit_window_hours = String((limitWindowInput && limitWindowInput.value) || "24").trim();
      } else {
        p.api_limit_enabled = "0";
      }
      return p;
    };

    document.getElementById("idx-global-en").addEventListener("change", async (ev) => {
      await saveMiscPair("search_enabled", ev.target.checked ? "1" : "0");
      APP.showToast(ev.target.checked ? I18N.t("Indexer search enabled.") : I18N.t("Indexer search disabled."), "ok");
      await APP.refreshActiveView(true);
    });

    if (idxForm) {
      bindSave(idxForm, async (submitted) => {
        const r = await APP.apiRequest("set_indexer", buildIndexerParams(), { method: "POST" });
        if (!r.ok) {
          if (r.httpStatus === 409) {
            clearIndexerSecretInput();
            APP.showToast(I18N.t("Indexer was modified elsewhere. Refresh and try again."), "danger", true);
            await APP.refreshActiveView(true);
          } else {
            idxForm.showSaveError(r);
            APP.showToast(r.error || I18N.t("Failed to save indexer"), "danger", true);
          }
          return;
        }
        APP.formSaved(submitted);
        clearIndexerSecretInput();
        creatingSection = null;
        editingIndexer = null;
        lastConfigHash = null;
        APP.showToast(r.data && r.data.notice ? r.data.notice : I18N.t("Indexer saved."), "ok");
        await APP.refreshActiveView(true);
      });
    }

    APP.bindActionButtons(host, [
      {
        selector: "#btn-idx-new",
        onClick: () => {
          clearIndexerSecretInput();
          editingIndexer = null;
          creatingSection = "nzbsearch";
          invalidateAndRender();
          focusSoon("idx-name");
        },
      },
      {
        selector: "#btn-idx-cancel-edit",
        onClick: () => {
          clearIndexerSecretInput();
          creatingSection = null;
          editingIndexer = null;
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-idx-replace-key",
        onClick: () => {
          if (clearChk) clearChk.checked = false;
          if (keyInput) {
            keyInput.value = "";
            keyInput.disabled = false;
            keyInput.focus();
          }
        },
      },
      {
        selector: "[data-idx-edit]",
        onClick: (b) => {
          const rec = idxs.find((i) => i.name === b.dataset.idxEdit);
          if (!rec) return;
          clearIndexerSecretInput();
          creatingSection = null;
          editingIndexer = {
            name: rec.name,
            originalUrl: String(rec.url || "").trim(),
            credentialVersion: rec.credential_version,
            revision: rec.revision,
            apiKeyConfigured: Boolean(rec.api_key_configured),
          };
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-idx-test-draft",
        onClick: async (btn) => {
          btn.disabled = true;
          const out = document.getElementById("idx-test-out");
          out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Testing indexer draft (configuration will NOT be modified)..."))}</span></div>`;
          const r = await APP.apiRequest("test_indexer", buildIndexerParams(), { method: "POST" });
          if (!r.ok && r.httpStatus === 409) {
            const msg = I18N.t("Indexer was modified elsewhere. Refresh and try again.");
            out.innerHTML = `<div class="banner danger" role="alert"><span>${esc(msg)}</span></div>`;
            APP.showToast(msg, "danger", true);
            await APP.refreshActiveView(true);
          } else {
            out.innerHTML = r.ok
              ? `<div class="banner ok" role="status"><span>${esc(indexerTestSummary(r.data))} (${esc(I18N.t("Configuration unchanged"))})</span></div>`
              : `<div class="banner danger" role="alert"><span>${esc(I18N.t("Test failed"))}: ${esc(r.error)} (${esc(I18N.t("Configuration unchanged"))})</span></div>`;
          }
          btn.disabled = false;
        },
      },
      {
        selector: "[data-idx-test]",
        mode: "test_indexer",
        params: (b) => ({ name: b.dataset.idxTest }),
        refresh: false,
        okMsg: (r, b) => `${b.dataset.idxTest} · ${indexerTestSummary(r.data)}`,
        errMsg: (r) => `${I18N.t("Test failed")}: ${r.error}`,
      },
      {
        selector: "[data-idx-toggle]",
        onClick: async (b) => {
          const p = { name: b.dataset.idxToggle, enabled: b.dataset.en === "1" ? "0" : "1" };
          if (b.dataset.ver) p.expected_version = b.dataset.ver;
          if (b.dataset.rev) p.expected_revision = b.dataset.rev;
          const r = await APP.apiRequest("set_indexer", p, { method: "POST" });
          if (!r.ok) {
            APP.showToast(
              r.httpStatus === 409 ? I18N.t("Indexer was modified elsewhere. Refresh and try again.") : r.error,
              "danger",
              true
            );
          }
          await APP.refreshActiveView(true);
        },
      },
      {
        selector: "[data-idx-del]",
        onClick: (btn) => {
          const val = btn.dataset.idxDel;
          const params = { name: val };
          if (btn.dataset.ver) params.expected_version = btn.dataset.ver;
          if (btn.dataset.rev) params.expected_revision = btn.dataset.rev;
          confirmConfigDelete({
            entityLabel: I18N.t("indexer"),
            displayName: val,
            mode: "del_indexer",
            params,
            triggerEl: btn,
            conflictMsg: I18N.t("Indexer was modified elsewhere. Refresh and try again."),
            onDeleted: () => {
              if (editingIndexer && editingIndexer.name === val) {
                clearIndexerSecretInput();
                editingIndexer = null;
              }
            },
          });
        },
      },
    ]);
  }

  /* ==================== 11. SPECIAL ==================== */
  function timingBadge(effect, scope = "") {
    return `<span class="pill setting-timing">${scope ? esc(scope) + " · " : ""}${esc(settingTiming(effect))}</span>`;
  }

  function settingTiming(effect) {
    switch (effect) {
      case "connection": return I18N.t("New connections");
      case "job": return I18N.t("New jobs");
      case "notification": return I18N.t("Next notification");
      case "http": return I18N.t("New HTTP requests");
      case "next_use": return I18N.t("Next task or processing stage");
      case "next_cycle": return I18N.t("Next polling cycle");
      case "restart_on_decrease": return I18N.t("Restart to reduce the limit");
      case "restart": return I18N.t("Restart required");
      case "live":
      case "hot": return I18N.t("Immediate");
      default: return I18N.t("Unknown");
    }
  }

  function renderSpecial(host, _cfg, lockBanner) {
    const items = APP.state.specialMeta || [];
    const types = new Map([
      ["integer", I18N.t("Integer")], ["optional_integer", I18N.t("Optional integer")],
      ["boolean", I18N.t("Boolean")], ["bytes", I18N.t("Bytes")],
      ["optional_path", I18N.t("Optional path")], ["csv", I18N.t("Comma-separated")],
    ]);
    const boolOptions = [[1, I18N.t("Enabled")], [0, I18N.t("Disabled")]];
    const defaultLabel = (value) => {
      if (value == null || value === "") return I18N.t("Not set");
      return typeof value === "boolean" ? optionLabel(boolOptions, Number(value)) : value;
    };
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Special Advanced Settings"))} (${items.length})</h2>
          <input id="special-filter" type="search" placeholder="${esc(I18N.t("Filter special keys..."))}" style="min-width:220px;" />
        </div>
        <p class="muted">${esc(I18N.t("Compare each setting with its default and check when changes take effect."))}</p>
        ${uiTable({
          bodyId: "special-body",
          headers: [I18N.t("Setting"), I18N.t("Type / Timing"), I18N.t("Current Value"), I18N.t("Default"), I18N.t("Actions")],
          rows: items.map(
            (it) => `
            <tr data-spec-row="${esc(it.key)} ${esc(I18N.message(it.description))}">
              <td data-label="${esc(I18N.t("Setting"))}" class="col-job"><div class="mono"><strong>${esc(it.key)}</strong> ${it.is_default ? "" : `<span class="pill">${esc(I18N.t("Non-default"))}</span>`}</div><div class="muted">${esc(I18N.message(it.description))}</div></td>
              <td data-label="${esc(I18N.t("Type / Timing"))}"><span class="pill">${esc(types.get(it.type) ?? it.type)}</span> <span class="pill setting-timing ${it.effect?.startsWith("restart") ? "info" : ""}">${esc(settingTiming(it.effect))}</span></td>
              <td data-label="${esc(I18N.t("Current Value"))}">
                ${
                  it.type === "boolean"
                    ? `<select data-spec-input="${esc(it.key)}">${uiOptions(boolOptions, it.current ? 1 : 0)}</select>`
                    : `<input type="text" data-spec-input="${esc(it.key)}" value="${esc(it.current == null ? "" : it.current)}" style="min-width:130px;" />`
                }
              </td>
              <td data-label="${esc(I18N.t("Default"))}" class="mono">${esc(defaultLabel(it.default))}</td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="primary sm" data-spec-save="${esc(it.key)}">${esc(I18N.t("save"))}</button>
                  <button type="button" class="secondary sm" data-spec-reset="${esc(it.key)}" ${it.is_default ? "disabled" : ""}>${esc(I18N.t("Reset"))}</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>
    `;

    document.getElementById("special-filter").addEventListener("input", (ev) => {
      const q = ev.target.value.trim().toLowerCase();
      host.querySelectorAll("[data-spec-row]").forEach((tr) => {
        tr.hidden = q && !tr.dataset.specRow.toLowerCase().includes(q);
      });
    });
    APP.bindActionButtons(host, [
      {
        selector: "[data-spec-save]",
        onClick: async (btn) => {
          const key = btn.dataset.specSave;
          const input = host.querySelector(`[data-spec-input="${CSS.escape(key)}"]`);
          const row = btn.closest("[data-spec-row]");
          await APP.runFormSave(row, async () => {
            if (input) clearFieldError(input);
            const result = await saveMiscPair(key, input ? input.value : "");
            if (!result.ok && input?.isConnected && !result.stale) {
              revealError(markFieldError(input, result.error || I18N.t("Error")));
            }
            if (result.ok) {
              APP.formSaved(row);
              APP.showToast(`${key} · ${I18N.t("Saved")} · ${settingTiming(result.data.effect)}`, "ok");
              await APP.refreshActiveView(true);
            }
          });
        },
      },
      { selector: "[data-spec-reset]", mode: "reset_special", params: (btn) => ({ key: btn.dataset.specReset }), refreshOnError: false, okMsg: (r, btn) => `${I18N.t("Restored default for {key}", { key: btn.dataset.specReset })} · ${settingTiming(r.data.effect)}` },
    ]);
  }

  /* ==================== 12. PROXY (NZBrush Extension) ==================== */
  function renderProxy(host, cfg, lockBanner) {
    const px = cfg.proxy || {};
    const nntpConnectMode =
      px.nntp_over_http_connect === true ? "enabled"
      : px.nntp_over_http_connect === false ? "disabled"
      : (px.nntp_over_http_connect || "auto");
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <h2>${esc(I18N.t("HTTP(S) & SOCKS5 Proxy Configuration"))}</h2>
        <div class="row">${timingBadge("connection", "NNTP")}${timingBadge("http")}</div>
        <p class="muted">${esc(I18N.t("SOCKS5 takes precedence over HTTP and HTTPS proxies."))}
          ${esc(I18N.t("In Auto mode NNTP uses HTTP CONNECT with an http:// proxy. If only an https:// proxy is configured, NNTP connects directly."))}
          ${esc(I18N.t("Targets matching no_proxy connect directly. Saved credentials stay masked until you replace or clear them."))}</p>
        <form id="cfg-proxy-form" class="stack">
          <div class="grid-2">
            ${uiField({ id: "px-socks5", param: "socks5_url", trim: true, labelHtml: `${esc(I18N.t("SOCKS5 Proxy URL"))} (<code>socks5://</code> ${esc(I18N.t("or"))} <code>socks5h://</code>)`, value: px.socks5_url || "", placeholder: "socks5://user:pass@127.0.0.1:1080" })}
            ${uiField({ id: "px-http", param: "http_proxy", trim: true, label: I18N.t("HTTP Proxy URL"), value: px.http_proxy || "", placeholder: "http://127.0.0.1:8888" })}
            ${uiField({ id: "px-https", param: "https_proxy", trim: true, label: I18N.t("HTTPS Proxy URL"), value: px.https_proxy || "", placeholder: "http://127.0.0.1:8888" })}
            ${uiField({ id: "px-noproxy", param: "no_proxy", trim: true, label: listLabel(`${I18N.t("Bypass Rules")} · no_proxy`), value: (px.no_proxy || []).join(", "), placeholder: "localhost, 127.0.0.1, .internal" })}
          </div>
          ${uiSelect({
            id: "px-nntp-connect",
            param: "nntp_over_http_connect",
            label: I18N.t("NNTP over HTTP CONNECT"),
            selected: nntpConnectMode,
            options: [
              ["auto", I18N.t("Auto (default: use configured http:// proxy)")],
              ["enabled", I18N.t("Enabled (require HTTP CONNECT when an HTTP/HTTPS proxy is configured)")],
              ["disabled", I18N.t("Disabled (direct NNTP unless SOCKS5 is set)")],
            ],
          })}
          <div class="row form-actions">
            <button type="submit">${esc(I18N.t("save"))}</button>
            <button type="button" class="secondary caution" id="btn-px-clear-socks">${esc(I18N.t("Clear SOCKS5"))}</button>
            <button type="button" class="secondary caution" id="btn-px-clear-http">${esc(I18N.t("Clear HTTP/HTTPS"))}</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2>${esc(I18N.t("Proxy diagnostics"))}</h2>
        <form id="cfg-proxy-explain-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "px-test-url", param: "target_url", trim: true, type: "url", label: I18N.t("Target HTTP(S) URL (NZB / RSS / Indexer)"), value: "https://indexer.example.test/api", required: true })}
            ${uiField({ id: "px-test-nntp", param: "nntp_host", trim: true, label: I18N.t("Target NNTP Host"), value: "news.example.test" })}
            ${uiField({ id: "px-test-port", param: "nntp_port", type: "number", label: I18N.t("Target NNTP Port"), value: 563 })}
          </div>
          <div class="row">
            <button type="submit" class="secondary">${esc(I18N.t("Show connection methods"))}</button>
            <button type="button" class="secondary" id="btn-px-live-probe">${esc(I18N.t("Test HTTP connection"))}</button>
          </div>
        </form>
        <div id="px-explain-out" style="margin-top:0.75rem;" aria-live="polite"></div>
      </div>
    `;

    bindPostForm("cfg-proxy-form", "set_proxy", { okMsg: I18N.t("Proxy configuration saved.") });

    const explainForm = document.getElementById("cfg-proxy-explain-form");
    const modes = new Map([
      ["direct", I18N.t("Direct")], ["error", I18N.t("Error")],
      ["http_connect", "HTTP CONNECT"], ["socks5", "SOCKS5"],
      ["http_proxy", "HTTP"], ["https_proxy", "HTTPS"], ["env_proxy", I18N.t("System proxy")],
    ]);

    async function runExplain() {
      const r = await APP.apiRequest("proxy_explain", APP.collectFormParams(explainForm));
      const out = document.getElementById("px-explain-out");
      if (!r.ok) {
        out.innerHTML = `<div class="banner danger"><span>${esc(r.error)}</span></div>`;
        return;
      }
      const rt = r.data.proxy.routes;
      out.innerHTML = uiTable({
        headers: [I18N.t("Subsystem"), I18N.t("Effective Mode"), I18N.t("Proxy"), I18N.t("Reason")],
        rows: [
          ["NNTP", rt.nntp],
          [I18N.t("NZB URL Fetch"), rt.nzb_fetch],
          [I18N.t("RSS Feeds"), rt.rss],
          [I18N.t("Indexers"), rt.indexers],
        ].map(
          ([label, info]) =>
            `<tr><td data-label="${esc(I18N.t("Subsystem"))}" class="col-job"><strong>${esc(label)}</strong></td><td data-label="${esc(I18N.t("Effective Mode"))}"><span class="pill ${info.mode === "error" ? "danger" : info.mode === "direct" ? "" : "info"}">${esc(modes.get(info.mode) || info.mode)}</span></td><td data-label="${esc(I18N.t("Proxy"))}" class="mono">${esc(info.proxy_url || "—")}</td><td data-label="${esc(I18N.t("Reason"))}">${esc(I18N.message(info.reason))}</td></tr>`
        ),
      });
    }

    explainForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      runExplain();
    });

    APP.bindActionButtons(host, [
      { selector: "#btn-px-clear-socks", confirm: confirmProxyRemoval, mode: "set_proxy", params: { clear_socks5: "1" }, refreshOnError: false, okMsg: I18N.t("SOCKS5 proxy cleared.") },
      {
        selector: "#btn-px-clear-http", confirm: confirmProxyRemoval,
        mode: "set_proxy",
        params: { clear_http_proxy: "1", clear_https_proxy: "1" },
        refreshOnError: false,
        okMsg: (r) =>
          r.data && r.data.proxy && r.data.proxy.socks5_url
            ? I18N.t("HTTP/HTTPS proxies cleared. NNTP uses SOCKS5 unless bypassed by no_proxy.")
            : I18N.t("HTTP/HTTPS proxies cleared. NNTP now connects direct."),
      },
      {
        selector: "#btn-px-live-probe",
        onClick: async () => {
          const out = document.getElementById("px-explain-out");
          out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Probing target URL through effective route..."))}</span></div>`;
          const r = await APP.apiRequest("proxy_test", { target_url: document.getElementById("px-test-url").value.trim() }, { method: "POST" });
          const rt = r.data && r.data.route;
          const mode = modes.get(rt?.mode) || rt?.mode || I18N.t("Unknown");
          const route = `<strong>${esc(mode)}</strong>${rt?.proxy_url ? ` (${esc(rt.proxy_url)})` : ""}`;
          out.innerHTML = r.ok
            ? `<div class="banner ok"><span>HTTP ${esc(r.data.http_status)} · ${esc(r.data.latency_ms)} ms · ${route}</span></div>`
            : `<div class="banner danger"><span>${esc(I18N.t("Probe failed"))} (${esc(r.error)}) · ${route}</span></div>`;
        },
      },
    ]);
    runExplain();
  }

  function renderPreferences(host, cfg, banners) {
    const locked = APP.state.authInfo?.config_lock || cfg.misc?.config_lock;
    const prefs = window.NZB_PREFS.get();
    const PAGE_SIZE_OPTIONS = [5, 10, 20, 50, 100].map((n) => [n, I18N.t("{n} items", { n })]);
    const selects = [
      {
        id: "pref-refresh",
        key: "refreshSecs",
        num: true,
        label: I18N.t("Auto-Refresh Interval"),
        options: [[0, I18N.t("Off (Manual only)")], [2, I18N.t("Every 2 seconds")], [5, I18N.t("Every 5 seconds")], [10, I18N.t("Every 10 seconds")], [30, I18N.t("Every 30 seconds")]],
      },
      { id: "pref-qpage", key: "queuePageSize", num: true, label: I18N.t("Queue jobs per page"), options: PAGE_SIZE_OPTIONS },
      { id: "pref-hpage", key: "historyPageSize", num: true, label: I18N.t("History entries per page"), options: PAGE_SIZE_OPTIONS },
      { id: "pref-date", key: "dateFormat", label: I18N.t("Date Format"), options: [["locale", I18N.t("Local Date & Time")], ["iso", "ISO 8601 (UTC)"], ["relative", I18N.t("Relative (e.g. 5m ago)")]] },
      { id: "pref-speed", key: "speedUnit", label: I18N.t("Transfer Rate Unit"), options: [["bytes", I18N.t("Bytes/sec (KiB/s, MiB/s)")], ["bits", I18N.t("Bits/sec (Kbit/s, Mbit/s)")]] },
      { id: "pref-size", key: "sizeUnit", label: I18N.t("Size Unit"), options: [["binary", I18N.t("Binary (KiB / MiB / GiB)")], ["decimal", I18N.t("Decimal (KB / MB / GB)")]] },
      { id: "pref-density", key: "density", label: I18N.t("Layout Density"), options: [["default", I18N.t("Standard")], ["compact", I18N.t("Compact")], ["wide", I18N.t("Full-Width (Wide)")]] },
      {
        id: "pref-skin",
        key: "skin",
        label: I18N.t("designTheme"),
        options: [
          ["", I18N.t("followServerTheme", { name: APP.serverUiTheme().name })],
          ...APP.uiThemes.map((t) => [t.id, t.name + " — " + t.lineage]),
        ],
      },
      { id: "pref-theme", key: "theme", label: I18N.t("colorMode"), options: APP.THEME_OPTIONS },
      { id: "pref-lang", key: "lang", label: I18N.t("Language"), options: APP.LANG_OPTIONS },
    ];

    const PREF_CHECKS = [
      { id: "pref-extra", key: "extraColumns", label: I18N.t("Show the {column} column in the queue", { column: I18N.t("Age / Script") }) },
      { id: "pref-shortcuts", key: "shortcuts", label: I18N.t("Enable keyboard shortcuts (r, /, p, 1-6; disabled while typing)") },
      { id: "pref-confdel", key: "confirmDelete", label: I18N.t("Require delete confirmation modal") },
    ];

    host.innerHTML = `${banners}
      <div class="card stack" id="cfg-appearance-card">
        <h2>${esc(I18N.t("Theme"))}</h2>
        <div id="cfg-appearance-host"></div>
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
          <button type="button" class="secondary" id="pref-save-global" ${locked ? "disabled" : ""}>${esc(I18N.t("Save as Global Server Prefs"))}</button>
          <button type="button" class="secondary" id="pref-load-global">${esc(I18N.t("Load Global Server Prefs"))}</button>
          <button type="button" class="secondary" id="pref-reset">${esc(I18N.t("Reset Local Prefs"))}</button>
        </div>
      </div>
    `;
    mountServerAppearance(cfg);
    APP.bindActionButtons(host, [
      { selector: "#pref-save-global", mode: "set_ui_prefs", params: () => ({ prefs: JSON.stringify(window.NZB_PREFS.get()) }), refresh: false, okMsg: I18N.t("Saved UI preferences to server (admin_dir/ui_prefs.json).") },
      {
        selector: "#pref-load-global",
        onClick: async () => {
          const r = await APP.apiRequest("get_ui_prefs", {});
          if (r.stale) return;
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

    for (const f of [...selects, ...PREF_CHECKS]) {
      document.getElementById(f.id)?.addEventListener("change", (ev) => {
        const el = ev.currentTarget;
        window.NZB_PREFS.set({ [f.key]: el.type === "checkbox" ? el.checked : f.num ? Number(el.value) : el.value });
        APP.showToast(I18N.t("Interface preference saved locally."), "ok");
      });
    }
  }

  const SECTION_RENDERERS = {
    general: renderGeneral,
    preferences: renderPreferences,
    folders: renderFolders,
    server: renderServers,
    categories: renderCategories,
    switches: renderSwitches,
    sorting: renderSorting,
    notify: renderNotifications,
    scheduling: renderScheduling,
    rss: renderRss,
    nzbsearch: renderIndexers,
    special: renderSpecial,
    proxy: renderProxy,
  };

  function renderConfig() {
    const st = APP.state;
    const panel = document.getElementById("panel-config");
    const host = document.getElementById("config-content");
    if (!panel || panel.hidden || !host) return;
    if (st.authStatus === "scoped_nzb_only") {
      host.innerHTML = `<div class="card"><h2>${esc(I18N.t("Configuration Unavailable (HTTP 403)"))}</h2><p>${esc(I18N.t("Your Add-Only NZB key cannot view or modify configuration. Switch to an Admin API key to manage settings."))}</p></div>`;
      return;
    }

    const sec = st.route.configSection || "general";
    const cfg = st.config;
    if (!cfg) {
      host.innerHTML = `<div class="card muted">${esc(I18N.t("Loading configuration..."))}</div>`;
      return;
    }

    document.querySelectorAll(".config-link[data-section]").forEach((el) => {
      const active = el.dataset.section === sec;
      el.classList.toggle("active", active);
      if (active) el.setAttribute("aria-current", "page");
      else el.removeAttribute("aria-current");
    });

    const auth = st.authInfo || st.auth || {};
    const configLocked = Boolean(auth.config_lock || cfg.misc?.config_lock);
    const canWriteConfig = auth.can_write_config !== false && !configLocked;
    const lockBanner =
      auth.config_lock
        ? `<div class="banner warn"><span><strong>${esc(I18N.t("Configuration Locked:"))}</strong> <code>config_lock</code> ${esc(I18N.t("is enabled. Write operations will return HTTP 403 until unlocked in config."))}</span></div>`
        : "";
    const pendingRestart = !!cfg.misc?.pending_restart;
    const pendingRestartFields = Array.isArray(cfg.misc?.pending_restart_fields)
      ? cfg.misc.pending_restart_fields
      : [];
    const restartBanner = pendingRestart
      ? `<div class="banner warn" id="cfg-pending-restart-banner" role="status"><span>${esc(I18N.t("Pending daemon restart: changes to {fields} will take effect after restarting NZBrush.", { fields: pendingRestartFields.join(", ") }))}</span><button type="button" class="secondary caution sm" id="btn-cfg-pending-restart"${configLocked ? " disabled" : ""}>${esc(I18N.t("Restart Daemon"))}</button></div>`
      : "";
    const topBanners = lockBanner + restartBanner;

    if (lastRenderedSection && lastRenderedSection !== sec) {
      creatingSection = null;
      if (lastRenderedSection === "nzbsearch") editingIndexer = null;
    }

    const editingIdxSig = editingIndexer
      ? `${editingIndexer.name}|${editingIndexer.credentialVersion}|${editingIndexer.revision}`
      : "";
    const creatingFlag = creatingSection === sec ? "1" : "0";
    const secExtra =
      sec === "server"
        ? `${creatingFlag}|${editingServerName}|${st.serverStats ? JSON.stringify(st.serverStats) : ""}|${st.status ? JSON.stringify(st.status.servers || []) : ""}`
        : sec === "categories"
        ? `${creatingFlag}|${editingCatName}`
        : sec === "sorting" || sec === "scheduling"
        ? creatingFlag
        : sec === "rss"
        ? `${creatingFlag}|${editingRssName}|${JSON.stringify(editingRssFilters)}|${rssPreviewData ? JSON.stringify(rssPreviewData) : ""}`
        : sec === "nzbsearch"
        ? `${creatingFlag}|${editingIdxSig}`
        : sec === "special"
        ? JSON.stringify(st.specialMeta || [])
        : sec === "notify"
        ? `${creatingFlag}|${String((st.notificationsLog || []).length)}`
        : sec === "preferences"
        ? JSON.stringify(window.NZB_PREFS.get())
        : sec === "general"
        ? String((st.sessions || []).length)
        : "";
    const curHash = `${I18N.renderKey()}|${sec}|${lockBanner ? 1 : 0}|${pendingRestart ? 1 : 0}|${pendingRestartFields.join(",")}|${configLocked ? 1 : 0}|${canWriteConfig ? 1 : 0}|${JSON.stringify(cfg)}|${secExtra}`;
    if (lastRenderedSection === sec && (APP.state.dirtyForms?.size || lastConfigHash === curHash)) return;
    APP.state.dirtyForms?.clear();
    lastRenderedSection = sec;
    lastConfigHash = curHash;

    (SECTION_RENDERERS[sec] || renderGeneral)(host, cfg, topBanners);

    APP.trackConfigForms?.(host, () => editingRssFilters);
    bindConfigValidation(host);
    const restartBtn = document.getElementById("btn-cfg-pending-restart");
    if (restartBtn) {
      restartBtn.addEventListener("click", () => {
        if (restartBtn.disabled) return;
        APP.openModal({
          title: I18N.t("Restart NZBrush Daemon"),
          bodyEl: I18N.t("Restart NZBrush now? Downloads will pause and progress will be saved. This page will reconnect automatically."),
          triggerEl: restartBtn,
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
                APP.showToast(I18N.t("Daemon restart requested."), "warn", true);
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
        });
      });
    }
  }

  window.NZB_VIEWS_CONFIG = {
    renderConfig,
    resetEditors,
  };
})();
