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
  let lastRenderedSection = null;
  let lastConfigHash = null;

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

  function resetEditors() {
    creatingSection = lastRenderedSection = lastConfigHash = null;
    for (const reset of Object.values(SECTION_RESET)) reset();
  }

  function invalidateHash() {
    lastConfigHash = null;
  }

  function invalidateAndRender() {
    APP.state.dirtyForms?.clear();
    lastConfigHash = null;
    renderConfig();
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

  const {
    bindClientKeys, bindNetworkTest, queueChecks, ppChecks, duplicateChecks, openDirBrowserModal, revealEditor, constraintMessage, handleInvalid, loadHttps, bindConfigValidation, clearFieldError, markFieldError, revealError, bindSettingsSearch, resetSettingsSearch,
  } = window.NZB_CONFIG_FIELDS(section => {
    creatingSection = section;
    invalidateAndRender();
  }, invalidateAndRender);

  document.addEventListener("invalid", handleInvalid, true);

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
      if (entries.some(([k,v]) => k === "publish_conflict" && v === "overwrite") &&
          APP.state.config?.misc?.publish_conflict !== "overwrite" &&
          !await confirmChange(document.getElementById("sw-publish_conflict"), I18N.t("This cannot be undone."), "", I18N.t("Overwrite existing files permanently"), I18N.t("When output names conflict"))) return;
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
            ${m.local_ranges ? uiField({ id: "g-local_ranges", param: "local_ranges", trim: true, label: listLabel(I18N.t("Local IPs or CIDRs (replaces private network defaults)"), "hot"), value: m.local_ranges.join(", ") }) : ""}
            ${m.host_whitelist ? uiField({ id: "g-host_whitelist", param: "host_whitelist", trim: true, label: listLabel(I18N.t("Allowed hosts (include your current host, omit ports)"), "hot"), value: m.host_whitelist.join(", ") }) : ""}
            ${m.selftest_host != null ? `<div class="stack">
              ${uiField({id:"g-selftest",param:"selftest_host",trim:true,label:I18N.t("HTTPS test host (save first, bypasses proxies)"),value:m.selftest_host,placeholder:"ip.example.org"})}
              <div class="row"><button type="button" class="secondary sm" id="g-test-ip">${esc(I18N.t("Test Connection"))}</button>${m.ipv6_staging ? `<button type="button" class="secondary sm" id="g-speed">${esc(I18N.t("Test speed"))}</button>` : ""}<output id="g-test-address"></output></div>
            </div>` : ""}
            ${m.selftest_path != null ? uiField({ id: "g-selftest_path", param: "selftest_path", label: I18N.t("Public speed test file path (at least 64 KiB)"), trim:true, value:m.selftest_path, placeholder:"/test.bin" }) : ""}
            ${m.ssdp_broadcast_interval != null ? uiField({ type:"number", min:1, max:600, value:m.ssdp_broadcast_interval, id:"g-ssdp_broadcast_interval", param:"ssdp_broadcast_interval", label:I18N.t("SSDP interval (1–600 seconds)") }) : ""}
            ${m.frame_ancestors ? uiField({ id: "g-frame_ancestors", param: "frame_ancestors", label: listLabel(I18N.t("Trusted HTTPS origins allowed to embed this interface")), trim:true, value:m.frame_ancestors.join(", "), placeholder:"https://dashboard.example.org" }) : ""}
            ${m.xff_trusted_hosts != null ? uiField({ id: "g-xff", param: "xff_trusted_hosts", trim: true, label: listLabel(I18N.t("Trusted proxy hosts and CIDR ranges"), "hot"), value: (m.xff_trusted_hosts || []).join(", "), placeholder: "127.0.0.1, 10.0.0.0/8" }) : ""}
            ${uiField({ id: "g-prefixes", param: "script_env_prefixes", trim: true, label: listLabel(I18N.t("Script environment variable prefixes"), "next_use"), value: (m.script_env_prefixes || []).join(", ") })}
            <div class="stack">
              ${uiSelect({ id: "g-lang", param: "language", label: I18N.t("Default UI Language"), options: APP.LANG_OPTIONS, selected: I18N.normalize(m.language) })}
              ${I18N.getLang() !== I18N.normalize(m.language) ? `<button type="button" class="secondary sm" id="g-follow-language">${esc(I18N.t("useServerDefault"))}</button>` : ""}
            </div>
            ${uiField({ id: "g-refresh", param: "ui_refresh_secs", type: "number", min: 0, max: 3600, label: I18N.t("Default UI Refresh (secs, 0=off)"), value: m.ui_refresh_secs ?? 2 })}
          </div>
          ${uiCheck({ id: "g-auto_browser", param: "auto_browser", checked: !!m.auto_browser, label: I18N.t("Open the Web UI on interactive startup") })}
          ${uiCheck({ id: "g-ipv6_hosting", param: "ipv6_hosting", checked: !!m.ipv6_hosting, label: I18N.t("Listen on IPv4 and IPv6 for localhost (restart required)") })}
          ${uiCheck({ id: "g-api_warnings", param: "api_warnings", checked: !!m.api_warnings, label: I18N.t("Warn about unauthorized API access") })}
          ${uiCheck({ id: "g-helpful_warnings", param: "helpful_warnings", checked: !!m.helpful_warnings, label: I18N.t("Check password files and folder conflicts at startup") })}
          ${uiCheck({ id: "g-check_new_rel", param: "check_new_rel", checked: !!m.check_new_rel, label: I18N.t("Check GitHub for new NZBrush releases daily") })}
          ${m.enable_broadcast != null ? uiCheck({ checked:!!m.enable_broadcast, id:"g-enable_broadcast", param:"enable_broadcast", label:I18N.t("Announce the Web UI over SSDP / Bonjour (bind a private IPv4 address)") }) : ""}
          ${m.keep_awake_supported ? uiCheck({ id: "g-keep_awake", param: "keep_awake", checked: !!m.keep_awake, label: I18N.t("Prevent automatic sleep during downloads and post-processing (macOS and Windows)") }) : ""}
          ${m.verify_xff_header != null ? uiCheck({ id: "g-verify_xff_header", param: "verify_xff_header", label: I18N.t("Use client IPs forwarded by trusted proxies"), checked: !!m.verify_xff_header }) : ""}
          ${m.x_frame_options != null ? uiCheck({ id: "g-x_frame_options", param: "x_frame_options", label: I18N.t("Restrict embedding to this site and trusted origins. Turning this off allows any site to frame the UI."), checked: !!m.x_frame_options }) : ""}
          ${m.ipv6_staging != null ? uiCheck({ id: "g-ipv6_staging", param: "ipv6_staging", label: I18N.t("Allow direct speed tests (up to 16 MiB each for IPv4 and IPv6)"), checked:!!m.ipv6_staging }) : ""}
          ${uiCheck({ id: "g-tray_icon", param: "tray_icon", checked: !!m.tray_icon, label: I18N.t("Show desktop tray icon after restart (Linux requires yad)") })}
          ${uiCheck({ id: "g-lock", param: "config_lock", checked: !!m.config_lock, labelHtml: `${esc(I18N.t("Prevent configuration changes via the API or Web UI"))} (<code>config_lock</code>)` })}
          ${cliOverridden.size > 0 ? `<div class="muted" id="g-cli-override-note">${esc(I18N.t("CLI/environment override active for: {fields}. Update launch arguments or environment variables to change these settings.", { fields: Array.from(cliOverridden).join(", ") }))}</div>` : ""}
          <div class="muted">${esc(I18N.t("Effective reconnect URL after network change:"))} <code class="mono" id="g-reconnect-preview">${esc(reconnectUrl)}</code></div>
          <div class="row"><button type="submit">${esc(I18N.t("save"))}</button></div>
        </form>
      </div>

      ${m.https_ca_pem != null ? `<form id="cfg-ca-form" class="card stack">
        ${uiField({id:"g-https_ca_pem",param:"https_ca_pem",type:"textarea",trim:true,label:I18N.t("Additional trusted CA certificates for outbound HTTPS (PEM, no private keys)"),value:m.https_ca_pem,placeholder:"-----BEGIN CERTIFICATE-----"})}
        <div class="row"><button type="submit">${esc(I18N.t("save"))}</button></div>
      </form>` : ""}
      <div class="card stack" id="cfg-https">HTTPS · ${esc(I18N.t("Loading..."))}</div>
      <div class="grid-2">
        <div class="card stack">
          <h2>${esc(I18N.t("API Credentials"))}</h2>
          <p class="muted">${esc(I18N.t("Admin API Key grants full control; NZB Key can only submit NZBs (returns HTTP 403 on queue/history/config)."))}</p>
          <div class="row-between"><span>${esc(I18N.t("Admin API Key:"))} <code class="mono">${esc(m.api_key || I18N.t("Not set"))}</code></span><button type="button" class="secondary caution sm" id="btn-rot-api">${esc(I18N.t("Rotate Admin Key"))}</button></div>
          <div class="row-between"><span>${esc(I18N.t("Add-Only NZB Key:"))} <code class="mono">${esc(m.nzb_key || I18N.t("Not set"))}</code></span><button type="button" class="secondary caution sm" id="btn-rot-nzb">${esc(I18N.t("Rotate NZB Key"))}</button></div>
          <h3>${esc(I18N.t("Client API keys"))}</h3>
          <div class="stack" id="client-keys"></div>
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
            <div class="row form-actions">
              <button type="button" data-aux class="secondary caution sm" id="btn-disable-weblogin">${esc(I18N.t("Disable Web Login"))}</button>
              <button type="button" data-aux class="secondary danger sm" id="btn-revoke-all-sessions">${esc(I18N.t("Revoke All Sessions"))}</button>
              <button type="submit" class="sm">${esc(I18N.t("Save Web Login"))}</button>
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
          <p class="muted">${esc(I18N.t("Automatically back up sanitized TOML configuration and SQLite state, rotating older backups."))}</p>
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
            <div class="row form-actions">
              <button type="button" data-aux class="secondary" id="btn-run-autobackup"${backupPermAttrs}>${esc(I18N.t("Run Auto-Backup Now"))}</button>
              <button type="submit"${backupPermAttrs}>${esc(I18N.t("Save Auto-Backup Settings"))}</button>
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
    void loadHttps(m, getBackupWritePerm, invalidateHash);
    bindNetworkTest(m, getBackupWritePerm);
    if (m.https_ca_pem != null) bindMiscForm("cfg-ca-form", {okMsg:"General settings saved."});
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

    bindClientKeys(m, backupPermAttrs, confirmChange, invalidateHash);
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

    const renderRestorePreviewHtml = (p) => {
      const live = p?.live || {};
      const snap = p?.snapshot || {};
      const fmtTs = (ts) => (ts ? I18N.formatTimestamp(ts) : "—");
      const rows = [
        [I18N.t("Active Jobs"), live.active_jobs ?? 0, snap.active_jobs ?? 0],
        [I18N.t("Queued"), live.queued_jobs ?? 0, snap.queued_jobs ?? 0],
        [I18N.t("Paused"), live.paused_jobs ?? 0, snap.paused_jobs ?? 0],
        [I18N.t("Fetching"), live.fetching_jobs ?? 0, snap.fetching_jobs ?? 0],
        [I18N.t("History"), live.history_count ?? 0, snap.history_count ?? 0],
        [I18N.t("Archived History"), live.archived_history_count ?? 0, snap.archived_history_count ?? 0],
        [I18N.t("Newest History"), fmtTs(live.newest_history_at), fmtTs(snap.newest_history_at)],
        [I18N.t("Warnings"), live.warnings_count ?? 0, snap.warnings_count ?? 0],
        [I18N.t("RSS Items"), live.rss_items_count ?? 0, snap.rss_items_count ?? 0],
        [I18N.t("Server Stats"), live.server_stats_count ?? 0, snap.server_stats_count ?? 0],
      ].map(([label, curVal, snapVal]) => `<tr><td data-label="${esc(I18N.t("Metric"))}">${esc(label)}</td><td class="mono" data-label="${esc(I18N.t("Current Live DB"))}">${esc(String(curVal))}</td><td class="mono" data-label="${esc(I18N.t("Backup Snapshot"))}">${esc(String(snapVal))}</td></tr>`);
      const notices = [];
      if (p?.active_work_conflict) {
        notices.push(`<div class="banner danger"><span>${esc(I18N.t("Active downloads, post-processing, or URL fetches are currently running. Pause or wait for them to finish before restoring."))}</span></div>`);
      }
      if ((p?.redacted_fetching_jobs || 0) > 0) {
        notices.push(`<div class="banner warn"><span>${esc(I18N.t("{count} pending URL fetch job(s) in this snapshot had credentials removed and will be marked Failed on restore.", { count: p.redacted_fetching_jobs }))}</span></div>`);
      }
      if (p?.schema_migration_needed) {
        notices.push(`<div class="banner ok"><span>${esc(I18N.t("Older snapshot schema detected; staged migration verified successfully."))}</span></div>`);
      }
      if ((p?.preserved_live_quota_calls || 0) > 0) {
        notices.push(`<p class="muted">${esc(I18N.t("{count} live indexer API quota record(s) will be preserved.", { count: p.preserved_live_quota_calls }))}</p>`);
      }
      return `${notices.join("")}${uiTable({
        headers: [I18N.t("Metric"), I18N.t("Current Live DB"), I18N.t("Backup Snapshot")],
        emptyText: "",
        rows,
      })}`;
    };

    const loadRestorePreviewInto = async (previewHost, confirmBtnId, startIdentity, fetchPreview) => {
      const setConfirmDisabled = (disabled) => {
        const btn = document.getElementById(confirmBtnId);
        if (btn && btn.isConnected) btn.disabled = disabled;
      };
      setConfirmDisabled(true);
      previewHost.innerHTML = `<p class="muted">${esc(I18N.t("Inspecting backup snapshot..."))}</p>`;
      const r = await fetchPreview();
      if (r.stale || r.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity || !previewHost.isConnected) {
        return;
      }
      if (!r.ok || !r.data?.preview) {
        previewHost.innerHTML = `<div class="banner danger"><span>${esc(I18N.t("Backup preview failed"))}: ${esc(r.error || I18N.t("Invalid backup snapshot"))}</span></div>`;
        setConfirmDisabled(true);
        return;
      }
      const preview = r.data.preview;
      previewHost.innerHTML = renderRestorePreviewHtml(preview);
      setConfirmDisabled(Boolean(preview.active_work_conflict) || !getBackupWritePerm().canWriteConfig);
    };

    const confirmRestoreAutoBackup = (filename, triggerEl) => {
      const startIdentity = APP.getIdentitySeq();
      const bodyEl = document.createElement("div");
      bodyEl.className = "stack";
      bodyEl.innerHTML = `
        <p>${esc(I18N.t("Restore live queue and history from automatic backup “{name}”?", { name: filename }))}</p>
        <p class="muted">${esc(I18N.t("This replaces the live SQLite state database (queue, history, server statistics, warnings, and RSS seen items). Active downloads and post-processing must be paused or finished first. Live TOML configuration and credentials are not changed."))}</p>
        <div class="stack" data-restore-preview aria-live="polite"></div>
      `;
      const previewHost = bodyEl.querySelector("[data-restore-preview]");
      const confirmBtnId = "btn-confirm-restore-auto-db";
      APP.openModal({
        title: I18N.t("Restore State DB Backup"),
        bodyEl,
        triggerEl,
        actions: [
          { label: I18N.t("Cancel"), className: "secondary" },
          {
            id: confirmBtnId,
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
      loadRestorePreviewInto(previewHost, confirmBtnId, startIdentity, () =>
        APP.apiRequest("preview_backup_restore", { value: filename }, { method: "POST", allowErrorStatus: true }),
      );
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
        <div class="stack" data-restore-preview aria-live="polite"></div>
      `;
      const previewHost = bodyEl.querySelector("[data-restore-preview]");
      const confirmBtnId = "btn-confirm-restore-uploaded-db";
      APP.openModal({
        title: I18N.t("Restore State DB Backup"),
        bodyEl,
        triggerEl: uploadRestoreBtn,
        actions: [
          { label: I18N.t("Cancel"), className: "secondary" },
          {
            id: confirmBtnId,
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
      loadRestorePreviewInto(previewHost, confirmBtnId, startIdentity, () => {
        const previewFd = new FormData();
        previewFd.append("backup_file", file, file.name);
        return APP.apiRequest("preview_backup_restore", {}, { method: "POST", body: previewFd, allowErrorStatus: true });
      });
    });

    loadAutoBackupStatus();
  }

  /* ==================== 2. FOLDERS ==================== */
  function renderFolders(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const fields = [
      ["f-download", "download_dir", I18N.t("Temporary Download Folder (download_dir)"), m.download_dir || ""],
      ["f-complete", "complete_dir", I18N.t("Completed Download Folder (complete_dir)"), m.complete_dir || ""],
      ...(m.backup_dir == null ? [] : [["f-snapshots", "backup_dir", I18N.t("Private backup folder (absolute path, Unix mode 0700)"), m.backup_dir]]),
      ["f-log", "log_dir", I18N.t("Log folder (blank for default)"), m.log_dir || ""],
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
              ${uiField({ id, param: key, trim: true, label: `${label} · ${settingTiming(key === "admin_dir" ? "restart" : key === "log_dir" ? "hot" : key === "dirscan_dir" ? "next_cycle" : "next_use")}`, value: val, style: "flex:1;min-width:220px;" })}
              ${noBrowse ? "" : `<button type="button" class="secondary" data-browse-for="${id}">${esc(I18N.t("Browse"))}</button>`}
            </div>`
            )
            .join("")}
          <div class="grid-2">
            ${uiField({ id: "f-minfree", param: "min_free_space_bytes", trim: true, label: I18N.t("Download folder minimum free space (e.g. 2G)"), value: m.min_free_space_bytes || 0 })}
            ${uiField({ id: "f-complete_free", param: "complete_free", trim: true, label: I18N.t("Completed folder minimum free space (e.g. 2G)"), value: m.complete_free ?? 0 })}
            ${uiCheck({ id: "f-fulldisk_autoresume", param: "fulldisk_autoresume", checked: !!m.fulldisk_autoresume, label: I18N.t("Resume disk-paused jobs when space is available") })}
            ${uiCheck({ id: "f-wait_for_dfolder", param: "wait_for_dfolder", checked: !!m.wait_for_dfolder, label: I18N.t("Wait for the download folder at startup instead of creating it") })}
            ${uiField({ id: "f-wait_ext_drive", param: "wait_ext_drive", trim: true, type: "number", min: 1, max: 60, label: I18N.t("Destination drive attempts (once per second)"), value: m.wait_ext_drive ?? 5 })}
            ${uiField({ id: "f-permissions", param: "permissions", trim: true, label: I18N.t("Unix permissions for completed downloads (blank to inherit)"), value: m.permissions || "", placeholder: "0775" })}
            ${uiField({ id: "f-nomedia_marker", param: "nomedia_marker", trim: true, label: I18N.t("Temporary media scanner marker (blank to disable)"), value: m.nomedia_marker || "", placeholder: ".nomedia" })}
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

  /* ==================== 5. SWITCHES ==================== */
  function renderSwitches(host, cfg, lockBanner) {
    const m = cfg.misc || {};
    const scripts = APP.state.scripts || ["None"];
    const checks = rows => rows.map(([id, param, label]) =>
      uiCheck({ id, param, checked: !!m[param], label: I18N.t(label) })
    ).join("");

    const extensions = m.extensions || [];
    host.innerHTML = `
      ${lockBanner}
      <form id="cfg-switches-form" class="stack">
        <div class="grid-2">
          <div class="card stack">
            <h2>${esc(I18N.t("Queue & Download Switches"))}</h2>
            ${timingBadge("next_use")}
            ${uiSelect({ id: "sw-defpp", param: "default_pp", label: `${I18N.t("Default Post-Processing Level")} · ${settingTiming("job")}`, optionsHtml: APP.ppOptions({ selected: Number(m.default_pp ?? 3) }) })}
            ${checks(queueChecks)}
            <div class="grid-2">
              ${uiField({ id: "sw-retries", param: "max_art_tries", type: "number", min: 1, label: `${I18N.t("Max Article Retries")} · ${settingTiming("next_use")}`, value: m.max_art_tries ?? 3 })}
              ${uiField({ id: "sw-max_url_retries", param: "max_url_retries", type: "number", min: 0, max: 255, label: I18N.t("NZB URL retries"), value: m.max_url_retries ?? 2 })}
              ${uiField({ id: "sw-propdelay", param: "propagation_delay", type: "number", min: 0, label: I18N.t("Wait after posting (minutes)"), value: m.propagation_delay ?? 0 })}
              ${uiSelect({ id: "sw-auto_sort", param: "auto_sort", label: I18N.t("Sort within each priority when adding jobs"), options: [["", I18N.t("Off")], ["remaining asc", I18N.t("Most progress first")], ["remaining_bytes asc", I18N.t("Least remaining data first")], ["avg_age desc", I18N.t("Post age, oldest first")], ["avg_age asc", I18N.t("Post age, newest first")], ["name asc", I18N.t("Name, A → Z")], ["name desc", I18N.t("Name, Z → A")], ["size asc", I18N.t("Size, smallest first")], ["size desc", I18N.t("Size, largest first")]], selected: m.auto_sort || "" })}
              ${uiField({ id: "sw-outgoing_nntp_ip", param: "outgoing_nntp_ip", trim: true, label: I18N.t("Local IP for NNTP connections (blank for automatic)"), value: m.outgoing_nntp_ip || "" })}
              ${uiField({ id: "sw-req_completion_rate", param: "req_completion_rate", trim: true, label: I18N.t("Pre-check threshold including PAR2 (100–200%, 0 = sample only)"), value: m.req_completion_rate ?? 0 })}
              ${uiField({ id: "sw-rss_odd_titles", param: "rss_odd_titles", label: listLabel(I18N.t("RSS download hosts that should use NZB filenames")), value: (m.rss_odd_titles || []).join(", "), placeholder: "example.org" })}
              ${uiField({ id: "sw-size_limit", param: "size_limit", trim: true, label: I18N.t("Pause larger jobs at low priority (e.g. 4.7G, 0 disables)"), value: m.size_limit ?? 0 })}
            </div>
          </div>

          <div class="card stack">
            <h2>${esc(I18N.t("Post-Processing, Naming & Archives"))}</h2>
            ${timingBadge("next_use")}
            ${checks(ppChecks)}
            <div class="grid-2">
              ${uiSelect({ id: "sw-publish_conflict", param: "publish_conflict", label: I18N.t("When output names conflict"), selected:m.publish_conflict || "rename", options:[["rename",I18N.t("Rename the new item")],["skip",I18N.t("Skip existing files")],["overwrite",I18N.t("Overwrite existing files permanently")],["fail",I18N.t("Fail the job")]] })}
              ${uiCheck({ id: "sw-folder_rename", param: "folder_rename", label: I18N.t("Publish new job folders by renaming a staged folder"), checked:m.folder_rename !== false })}
              ${uiField({ id: "sw-max_foldername_length", param: "max_foldername_length", trim: true, type: "number", min: 1, max: 245, label: I18N.t("Maximum folder name length (characters)"), value: m.max_foldername_length ?? 245 })}
              ${m.postproc_priority_supported ? uiField({ id: "sw-nice", param: "nice", label: I18N.t("Post-processing CPU nice increment (0 = inherit, 19 = lowest priority)"), type:"number", min:0, max:19, value:m.nice ?? 0 }) : ""}
              ${m.postproc_priority_supported ? uiSelect({ id: "sw-ionice", param: "ionice", label: I18N.t("Post-processing I/O priority (0 = highest, 7 = lowest)"), options:[["",I18N.t("Inherit")], ...Array.from({length:8},(_,i)=>[String(i),String(i)]), ["idle",I18N.t("Idle")]], selected:m.ionice || "" }) : ""}
              ${uiField({ id: "sw-par2_file_threads", param: "par2_file_threads", trim: true, type: "number", min: 0, max: 64, label: I18N.t("PAR2 file verification threads (0 = inherit)"), value: m.par2_file_threads ?? 0 })}
              ${uiField({ id: "sw-direct_unpack_threads", param: "direct_unpack_threads", trim: true, type: "number", min: 0, max: 4, label: I18N.t("Concurrent Direct Unpack sessions (0 = inherit)"), value: m.direct_unpack_threads ?? 0 })}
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
            ${uiCheck({ id: "sw-extension_allowlist", param: "extension_allowlist", checked: !!m.extension_allowlist, label: I18N.t("Allow only listed extensions (files without an extension are allowed)") })}
            <div class="muted">${esc(I18N.t("Checks NZB filenames and final outputs. Only list archive and PAR2 extensions if you keep these files. An empty allowlist blocks all extensions."))}</div>
            ${uiSelect({ id: "sw-unwmode", param: "unwanted_extensions_mode", label: I18N.t("Action for disallowed extensions"), options: [[0, I18N.t("0 - Off")], [1, I18N.t("1 - Pause")], [2, I18N.t("2 - Fail")]], selected: Number(m.unwanted_extensions_mode || 0) })}
            ${uiField({ id: "sw-cleanup", param: "cleanup_list", label: listLabel(I18N.t("File extensions to remove after processing")), value: (m.cleanup_list || []).join(", "), placeholder: "nfo, sfv, srr" })}
            ${uiField({ id: "sw-ext_rename_ignore", param: "ext_rename_ignore", label: listLabel(I18N.t("Keep these extensions during deobfuscation")), value: (m.ext_rename_ignore || []).join(", ") })}
            ${uiField({ id: "sw-qcignore", param: "quick_check_ext_ignore", label: listLabel(I18N.t("File extensions to ignore during PAR2 quick checks")), value: (m.quick_check_ext_ignore || []).join(", "), placeholder: "nfo, sfv, srr" })}
            <div class="grid-3">
              ${uiSelect({ id: "sw-nodup", param: "no_dupes", label: I18N.t("Exact Dupes"), options: dupOptions(), selected: Number(m.no_dupes || 0) })}
              ${uiSelect({ id: "sw-noserdup", param: "no_series_dupes", label: I18N.t("Series Dupes"), options: dupOptions(), selected: Number(m.no_series_dupes || 0) })}
              ${uiSelect({ id: "sw-nosmartdup", param: "no_smart_dupes", label: I18N.t("Smart Dupes"), options: dupOptions(), selected: Number(m.no_smart_dupes || 0) })}
            </div>
            ${checks(duplicateChecks)}
          </div>

          <div class="card stack">
            <h2>${esc(I18N.t("Quota & History Retention"))}</h2>
            <div class="grid-2">
              ${uiField({ id: "sw-qsize", param: "quota_size", trim: true, label: I18N.t("Quota Size (e.g. 500G or blank=disabled)"), value: m.quota_size || "" })}
              ${uiField({ id: "sw-quota_timezone", param: "quota_timezone", label: I18N.t("Quota reset time zone (IANA)"), trim:true, value:m.quota_timezone || "UTC", placeholder:"Asia/Singapore" })}
              ${uiField({ id: "sw-quota_day", param: "quota_day", trim: true, label: I18N.t("Quota reset day (1 = Monday, optional HH:MM)"), value: m.quota_day || "", placeholder: "1 00:00" })}
              ${uiSelect({ id: "sw-qperiod", param: "quota_period", label: I18N.t("Quota Period"), options: [["none", I18N.t("None (Disabled)")], ["day", I18N.t("Daily")], ["week", I18N.t("Weekly")], ["month", I18N.t("Monthly")], ["manual", I18N.t("Manual reset")]], selected: m.quota_period || "none" })}
            </div>
            ${uiCheck({ id: "sw-qresume", param: "quota_resume", checked: !!m.quota_resume, label: I18N.t("Auto-resume queue when quota period resets") })}
            ${uiCheck({ id: "sw-disable_archive", param: "disable_archive", label: I18N.t("Skip archiving by default when deleting history"), checked:m.disable_archive !== false })}
            ${uiField({ id: "sw-hret", param: "history_retention", trim: true, labelHtml: `${esc(I18N.t("History Retention Policy"))} (<code>all</code>, <code>keep:100</code>, <code>days:30</code>, <code>archive</code>)`, value: m.history_retention || "all" })}
            <div class="muted" id="sw-hret-preview"></div>
          </div>
        </div>

        <div class="row"><button type="submit">${esc(I18N.t("save"))}</button></div>
      </form>
      ${extensions.length ? `<h2>${esc(I18N.t("NZBGet extensions"))}</h2>${extensions.map(window.NZB_VIEWS_CONFIG_SHARED.extensionCard).join("")}` : ""}
    `;

    if (extensions.length) window.NZB_VIEWS_CONFIG_SHARED.bindExtensions(extensions);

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
    for (const [id, opposite] of [["sw-repsp", "sw-replace_underscores"], ["sw-replace_underscores", "sw-repsp"]]) {
      const input = document.getElementById(id);
      input.addEventListener("change", () => {
        if (input.checked) document.getElementById(opposite).checked = false;
      });
    }
    bindMiscForm("cfg-switches-form", { okMsg: "Switches saved." });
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

  function renderSpecial(host, cfg, lockBanner) {
    const auth = APP.state.authInfo || APP.state.auth || {};
    const locked = auth.config_lock || cfg.misc?.config_lock || auth.can_write_config === false;
    const query = host.querySelector("#special-filter")?.value || "";
    const onlyChanged = !!host.querySelector("#special-changed")?.checked;
    const items = (APP.state.specialMeta || []).filter(it => it.key !== "sequential_postproc" || !APP.state.specialMeta.some(s => s.key === "postproc_strategy"));
    const types = new Map([
      ["integer", I18N.t("Integer")], ["optional_integer", I18N.t("Optional integer")],
      ["boolean", I18N.t("Boolean")], ["bytes", I18N.t("Bytes")],
      ["optional_path", I18N.t("Optional path")], ["csv", I18N.t("Comma-separated")],
    ]);
    const boolOptions = [[1, I18N.t("Enabled")], [0, I18N.t("Disabled")]];
    const groups = [
      [I18N.t("Network and connections"), ["max_concurrent_downloads", "articles_per_request", "adaptive_pipeline", "max_pipeline_depth", "adaptive_connections", "article_retry_ms", "article_read_kib"]],
      [I18N.t("Download scheduling"), ["max_inflight_articles", "tail_hedging", "tail_hedge_delay_ms"]],
      [I18N.t("Disk and cache"), ["storage_io_profile", "article_cache_limit_bytes", "max_open_file_handles", "hard_linking", "hard_linking_ignore_ext"]],
      [I18N.t("Verification and repair"), ["par2_streaming_verify", "par2_full_md5_verify", "par2_inplace", "par2_threads", "par2_memory_mb", "par2_time_limit_secs", "quick_check_ext_ignore"]],
      [I18N.t("Extraction and post-processing"), ["postproc_strategy", "sequential_postproc", "pause_on_repair", "pause_on_unpack", "pause_on_script", "postproc_success_scripts", "postproc_failure_scripts", "max_concurrent_unpack", "script_timeout_secs", "script_env_prefixes", "unrar_bin", "sevenz_bin"]],
      [I18N.t("Performance monitoring"), ["download_timeline", "api_logging"]],
    ];
    const grouped = new Set(groups.flatMap(([, keys]) => keys));
    groups.push([I18N.t("Other settings"), items.map(it => it.key).filter(key => !grouped.has(key))]);
    const byKey = new Map(items.map(it => [it.key, it]));
    const profiles = [["auto", I18N.t("Automatic")], ["ssd", "SSD"], ["hdd", "HDD"]];
    const strategies = [
      ["serial", I18N.t("Serial (1 job)")],
      ["balanced", I18N.t("Balanced (1 + fast lane)")],
      ["parallel", I18N.t("Parallel (2 + fast lane)")],
    ];
    types.set("strategy", I18N.t("Post-processing concurrency"));
    types.set("profile", I18N.t("Storage type"));
    const effective = it => {
      if (it.effective == null) return "";
      if (it.fixed_depth) return I18N.t("Fixed depth") + " · " + it.effective;
      if (![0, "auto"].includes(it.current)) return "";
      return (it.type === "profile" ? I18N.t("Storage type") : I18N.t("Effective limit")) + " · " + it.effective;
    };
    function inputFor(it) {
      const attrs = `aria-label="${esc(I18N.message(it.description))}" data-spec-input="${esc(it.key)}" ${locked ? "disabled" : ""}`;
      if (it.type === "boolean") return `<select ${attrs}>${uiOptions(boolOptions, Number(it.current))}</select>`;
      if (it.type === "strategy") return `<select ${attrs}>${uiOptions(strategies, it.current)}</select>`;
      if (it.type === "profile") return `<select ${attrs}>${uiOptions(profiles, it.current)}</select>`;
      const bounds = it.range ? `type="number" required min="${it.range[0]}" max="${it.range[1]}"` : 'type="text"';
      return `<input ${bounds} ${attrs} value="${esc(it.current ?? "")}" />`;
    }
    const defaultLabel = (value, it) => {
      if (it.type === "strategy") return optionLabel(strategies, value);
      if (it.type === "profile" || (value === 0 && it.effective != null)) return I18N.t("Automatic");
      if (value == null || value === "") return I18N.t("Not set");
      return typeof value === "boolean" ? optionLabel(boolOptions, Number(value)) : value;
    };
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Special Advanced Settings"))} (${items.length})</h2>
          <input id="special-filter" type="search" placeholder="${esc(I18N.t("Filter special keys..."))}" style="min-width:0;" />
        </div>
        <label class="check"><input type="checkbox" id="special-changed" /><span>${esc(I18N.t("Show only non-default settings"))}</span></label>
        <p class="muted">${esc(I18N.t("Compare each setting with its default and check when changes take effect."))}</p>
        <div id="special-body">
        ${groups.map(([title, keys]) => {
          const settings = keys.map(key => byKey.get(key)).filter(Boolean);
          if (!settings.length) return "";
          return `<section data-spec-group><h3>${esc(title)}</h3>${uiTable({
          headers: [I18N.t("Setting"), I18N.t("Type / Timing"), I18N.t("Current Value"), I18N.t("Default"), I18N.t("Actions")],
          rows: settings.map(
            (it) => `
            <tr data-nondefault="${!it.is_default}" data-spec-row="${esc(it.key)} ${esc(I18N.message(it.description))} ${esc(title)}">
              <td data-label="${esc(I18N.t("Setting"))}" class="col-job"><div class="mono"><strong>${esc(it.key)}</strong> <span class="pill info" data-spec-badge ${it.is_default ? "hidden" : ""}>${esc(I18N.t("Non-default"))}</span></div><div class="muted">${esc(I18N.message(it.description))}</div></td>
              <td data-label="${esc(I18N.t("Type / Timing"))}"><span class="pill">${esc(types.get(it.type) ?? it.type)}</span> <span class="pill setting-timing ${it.effect?.startsWith("restart") ? "info" : ""}">${esc(settingTiming(it.effect))}</span></td>
              <td data-label="${esc(I18N.t("Current Value"))}">
                ${inputFor(it)}
                ${it.range ? `<div class="muted">${it.range[0]}–${it.range[1]}</div>` : ""}
                <div class="muted" data-spec-effective>${esc(effective(it))}</div>
              </td>
              <td data-label="${esc(I18N.t("Default"))}" class="mono">${esc(defaultLabel(it.default, it))}</td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="primary sm" data-spec-save="${esc(it.key)}" ${locked ? "disabled" : ""}>${esc(I18N.t("save"))}</button>
                  <button type="button" class="secondary sm" data-spec-reset="${esc(it.key)}" ${locked || it.is_default ? "disabled" : ""}>${esc(I18N.t("Restore default"))}</button>
                </div>
              </td>
            </tr>`
          ),
        })}</section>`;
        }).join("")}
        </div>
        <p id="special-empty" class="muted" role="status" hidden>${esc(I18N.t("No matching settings."))}</p>
      </div>
    `;

    const filter = document.getElementById("special-filter");
    const changed = document.getElementById("special-changed");
    const empty = document.getElementById("special-empty");
    filter.value = query;
    changed.checked = onlyChanged;
    function applyFilters() {
      const q = filter.value.trim().toLowerCase();
      let any = false;
      host.querySelectorAll("[data-spec-row]").forEach((tr) => {
        tr.hidden = (changed.checked && tr.dataset.nondefault !== "true") || !tr.dataset.specRow.toLowerCase().includes(q);
        if (!tr.hidden) any = true;
      });
      host.querySelectorAll("[data-spec-group]").forEach(group => {
        if (group.dataset.specGroup != null) group.hidden = !group.querySelector("[data-spec-row]:not([hidden])");
      });
      empty.hidden = any;
    }
    filter.addEventListener("input", applyFilters);
    changed.addEventListener("change", applyFilters);
    applyFilters();

    async function changeSetting(btn, reset) {
      if (locked || btn.disabled) return;
      const key = reset ? btn.dataset.specReset : btn.dataset.specSave;
      const row = btn.closest("[data-spec-row]");
      const input = row.querySelector("[data-spec-input]");
      const apply = async () => {
        clearFieldError(input);
        if (!reset && input.type === "number" && !input.validity.valid) {
          revealError(markFieldError(input, constraintMessage(input)));
          return;
        }
        const result = reset
          ? await APP.apiRequest("reset_special", { key }, { method: "POST" })
          : await saveMiscPair(key, input.value);
        if (result.stale || !row.isConnected) return;
        if (!result.ok) {
          if (reset) APP.showToast(result.error, "danger", true);
          else revealError(markFieldError(input, result.error || I18N.t("Error")));
          return;
        }
        const message = reset ? I18N.t("Restored default for {key}", { key }) : `${key} · ${I18N.t("Saved")}`;
        APP.showToast(`${message} · ${settingTiming(result.data.effect)}`, "ok");
        const previous = APP.state.specialMeta;
        APP.formSaved?.(row);
        await APP.refreshActiveView(true);

        // A sibling draft can defer the complete render. Synchronize only this row
        // with the server's canonical value, including normalized byte sizes and lists.
        if (!row.isConnected || APP.state.specialMeta === previous) return;
        const current = APP.state.specialMeta?.find(item => item.key === key);
        if (!current || (reset && !current.is_default)) return;
        input.value = current.type === "boolean" ? String(Number(current.current)) : current.current ?? "";
        // Storage and pipeline defaults also determine the limits shown on sibling rows.
        for (const item of APP.state.specialMeta) {
          const hint = host.querySelector(`[data-spec-input="${item.key}"]`)?.closest?.("td")?.querySelector("[data-spec-effective]");
          if (hint) hint.textContent = effective(item);
        }
        row.dataset.nondefault = String(!current.is_default);
        row.querySelector("[data-spec-badge]").hidden = current.is_default;
        row.querySelector("[data-spec-reset]").disabled = current.is_default;
        APP.formSaved?.(row);
        applyFilters();
      };
      return APP.runFormSave ? APP.runFormSave(row, apply) : apply();
    }
    APP.bindActionButtons(host, [
      { selector: "[data-spec-save]", onClick: btn => changeSetting(btn, false) },
      { selector: "[data-spec-reset]", onClick: btn => changeSetting(btn, true) },
    ]);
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
      {
        id: "pref-eta",
        key: "etaFormat",
        label: I18N.t("Download ETA display"),
        options: [
          ["duration", I18N.t("Time remaining")],
          ["clock12", I18N.t("Local time (12-hour, AM/PM)")],
          ["clock24", I18N.t("Local time (24-hour)")],
        ],
      },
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
    switches: renderSwitches,
    special: renderSpecial,
  };
  const SECTION_EXTRA = {
    special: (st) => JSON.stringify(st.specialMeta || []),
    preferences: () => JSON.stringify(window.NZB_PREFS.get()),
    general: (st) => String((st.sessions || []).length),
  };
  const SECTION_ON_LEAVE = {};
  const SECTION_RESET = {};
  const SECTION_DRAFT_STATE = {};

  function registerSection(name, render, { extraHash, onLeave, onReset, getDraftState } = {}) {
    SECTION_RENDERERS[name] = render;
    if (typeof extraHash === "function") SECTION_EXTRA[name] = extraHash;
    if (typeof onLeave === "function") SECTION_ON_LEAVE[name] = onLeave;
    if (typeof onReset === "function") SECTION_RESET[name] = onReset;
    if (typeof getDraftState === "function") SECTION_DRAFT_STATE[name] = getDraftState;
  }

  function renderConfig() {
    const st = APP.state;
    const panel = document.getElementById("panel-config");
    const host = document.getElementById("config-content");
    if (!panel || panel.hidden || !host) return;
    if (st.authStatus === "scoped_nzb_only") {
      resetSettingsSearch();
      host.innerHTML = `<div class="card"><h2>${esc(I18N.t("Configuration Unavailable (HTTP 403)"))}</h2><p>${esc(I18N.t("Your Add-Only NZB key cannot view or modify configuration. Switch to an Admin API key to manage settings."))}</p></div>`;
      return;
    }

    const sec = st.route.configSection || "general";
    const cfg = st.config;
    if (!cfg) {
      host.innerHTML = `<div class="card muted">${esc(I18N.t("Loading configuration..."))}</div>`;
      return;
    }

    bindSettingsSearch();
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
      SECTION_ON_LEAVE[lastRenderedSection]?.();
    }

    const creatingFlag = creatingSection === sec ? "1" : "0";
    const secExtra = SECTION_EXTRA[sec] ? SECTION_EXTRA[sec](st, creatingFlag) : "";
    const curHash = `${I18N.renderKey()}|${sec}|${lockBanner ? 1 : 0}|${pendingRestart ? 1 : 0}|${pendingRestartFields.join(",")}|${configLocked ? 1 : 0}|${canWriteConfig ? 1 : 0}|${JSON.stringify(cfg)}|${secExtra}`;
    if (lastRenderedSection === sec && (APP.state.dirtyForms?.size || lastConfigHash === curHash)) return;
    APP.state.dirtyForms?.clear();
    lastRenderedSection = sec;
    lastConfigHash = curHash;

    (SECTION_RENDERERS[sec] || renderGeneral)(host, cfg, topBanners);

    APP.trackConfigForms?.(host, () => SECTION_DRAFT_STATE[sec]?.() ?? []);
    bindConfigValidation(host);
    // Switching to another record replaces the editor without changing routes.
    host.querySelectorAll(
      '[data-srv-edit],[data-cat-edit],[data-rss-edit],[data-idx-edit],button[id$="-new"]'
    ).forEach(btn => btn.addEventListener("click", async ev => {
      if (!APP.state.dirtyForms?.size) return;
      ev.preventDefault();
      ev.stopImmediatePropagation();
      if (!(await APP.confirmDrafts())) return;
      const selector = btn.id ? "#" + CSS.escape(btn.id) :
        Array.from(btn.attributes).filter(a => a.name.endsWith("-edit"))
          .map(a => '[' + a.name + '="' + CSS.escape(a.value) + '"]').join("");
      if (selector) host.querySelector(selector)?.click();
    }, true));
    const restartBtn = document.getElementById("btn-cfg-pending-restart");
    if (restartBtn) {
      restartBtn.addEventListener("click", async () => {
        if (restartBtn.disabled) return;
        let nextAddress = "";
        if (pendingRestartFields.includes("https")) {
          const result = await APP.apiRequest("https_status");
          if (result.stale || !restartBtn.isConnected) return;
          if (!result.ok || !result.data?.settings) return APP.showToast(result.error, "danger", true);
          const tls = result.data.settings;
          const next = new URL(window.location.href);
          const enabled = tls.mode !== "off";
          next.protocol = enabled ? "https:" : "http:";
          if (enabled) next.hostname = tls.domain;
          next.port = String(enabled ? tls.port : cfg.misc.port);
          next.pathname = "/" + (cfg.misc.url_base || "").replace(/^\/+|\/+$/g, "");
          next.search = next.hash = "";
          if (next.origin !== window.location.origin) nextAddress = next.href;
        }
        APP.openModal({
          title: I18N.t("Restart NZBrush Daemon"),
          bodyEl: nextAddress ? I18N.t("Effective reconnect URL after network change:") + " " + nextAddress : I18N.t("Restart NZBrush now? Downloads will pause and progress will be saved. This page will reconnect automatically."),
          triggerEl: restartBtn,
          actions: [
            { label: I18N.t("cancel"), className: "secondary" },
            {
              label: I18N.t("Restart Now"),
              className: "secondary caution",
              onClick: async (button, dialog) => {
                const r = await APP.apiRequest("restart", {}, { method: "POST" });
                if (!r.ok) {
                  APP.showToast(r.error, "danger", true);
                  return true;
                }
                APP.showToast(I18N.t("Daemon restart requested."), "warn", true);
                if (nextAddress) {
                  // Let the user reconnect without forwarding credentials to a different origin.
                  const link = document.createElement("a");
                  link.href = link.textContent = nextAddress;
                  link.rel = "noreferrer";
                  dialog.querySelector(".modal-body").replaceChildren(I18N.t("Daemon restart requested.") + " ", link);
                  button.hidden = true;
                  return true;
                }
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

  window.NZB_VIEWS_CONFIG_SHARED = {
    listLabel,
    optionLabel,
    revealEditor,
    invalidateHash,
    invalidateAndRender,
    getCreatingSection: () => creatingSection,
    setCreatingSection: (sec) => {
      creatingSection = sec;
    },
    confirmChange,
    confirmClear,
    confirmConfigDelete,
    delBinding,
    saveMiscPair,
    bindSave,
    timingBadge,
    registerSection,
    registeredSections: () => Object.keys(SECTION_RENDERERS),
  };

  window.NZB_VIEWS_CONFIG = {
    renderConfig,
    resetEditors,
    resetSettingsSearch,
  };
})();
