(function () {
  const BASE = (window.NZB_BASE || "").replace(/\/+$/, "");
  const API = `${BASE}/api`;
  const PREFS_KEY = "nzbrush_ui_prefs_v2";
  const KEY_STORAGE = "nzbrush_apikey";

  const DEFAULT_PREFS = {
    refreshSecs: 2,
    queuePageSize: 20,
    historyPageSize: 20,
    dateFormat: "locale",
    speedUnit: "bytes",
    sizeUnit: "binary",
    density: "default",
    extraColumns: true,
    confirmDelete: true,
    shortcuts: true,
    theme: "auto",
    lang: "en",
    useGlobalPrefs: false,
  };

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (raw) {
        return Object.assign({}, DEFAULT_PREFS, JSON.parse(raw));
      }
    } catch (_) {}
    return Object.assign({}, DEFAULT_PREFS);
  }

  let currentPrefs = loadPrefs();

  function applyPrefsToDom() {
    const root = document.documentElement;
    root.dataset.theme = currentPrefs.theme || "auto";
    root.dataset.density = currentPrefs.density || "default";
    root.lang = currentPrefs.lang === "zh" ? "zh-CN" : "en";
  }

  window.NZB_PREFS = {
    defaults: DEFAULT_PREFS,
    get() {
      return Object.assign({}, currentPrefs);
    },
    set(patch) {
      currentPrefs = Object.assign({}, currentPrefs, patch);
      try {
        localStorage.setItem(PREFS_KEY, JSON.stringify(currentPrefs));
      } catch (_) {}
      applyPrefsToDom();
      if (window.NZB_APP && window.NZB_APP.onPrefsChanged) {
        window.NZB_APP.onPrefsChanged(currentPrefs);
      }
      return currentPrefs;
    },
    reset() {
      return this.set(DEFAULT_PREFS);
    },
  };
  applyPrefsToDom();

  const CONFIG_SECTIONS = [
    "general",
    "folders",
    "server",
    "categories",
    "switches",
    "sorting",
    "notify",
    "scheduling",
    "rss",
    "nzbsearch",
    "special",
    "proxy",
  ];

  const state = {
    base: BASE,
    api: API,
    apiKey: localStorage.getItem(KEY_STORAGE) || "",
    csrfToken: "",
    authStatus: "loading", // loading | unauthenticated | invalid_key | scoped_nzb_only | network_error | authenticated
    authInfo: null,
    authError: "",
    identitySeq: 0,
    route: { tab: "queue", configSection: "server" },
    // Data snapshots (cleared on identity switch)
    queue: null,
    history: null,
    config: null,
    status: null,
    serverStats: null,
    scripts: ["None"],
    cats: ["*"],
    orphans: null,
    specialMeta: null,
    logs: null,
    notificationsLog: null,
    sessions: null,
    // Query & view state
    queueSearch: "",
    queueCat: "*",
    queuePage: 0,
    queueSortField: "name",
    queueSortDir: "asc",
    selectedQueueIds: new Set(),
    lastQueueAnchorId: null,
    openFilesJobId: null,
    openFilesData: null,
    selectedFileIds: new Set(),

    historyView: "all", // all | completed | failed | archived
    historySearch: "",
    historyCat: "*",
    historyPage: 0,
    selectedHistoryIds: new Set(),
    lastHistoryAnchorId: null,
    expandedHistoryIds: new Set(),
    scriptLogCache: new Map(),

    searchQuery: "",
    searchCat: "",
    searchOffset: 0,
    searchLimit: 25,
    searchData: null,
    searchLoading: false,
    searchError: "",

    // Refresh & staleness tracking
    lastSyncAt: null,
    lastSyncError: "",
    refreshInFlight: false,
    pollTimer: null,
    channelSeq: {},
    channelAbort: {},
    dirtyForms: new Set(),
    modalStack: [],
  };

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function announce(msg) {
    const el = document.getElementById("live-status");
    if (!el) return;
    el.textContent = "";
    requestAnimationFrame(() => {
      el.textContent = String(msg || "");
    });
  }

  function showToast(msg, kind = "info", sticky = false) {
    const host = document.getElementById("toast-container");
    if (!host) return;
    const div = document.createElement("div");
    div.className = `toast ${kind}`;
    div.setAttribute("role", kind === "danger" ? "alert" : "status");
    const txt = document.createElement("div");
    txt.textContent = String(msg || "");
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "secondary sm";
    closeBtn.setAttribute("aria-label", "Dismiss notification");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", () => div.remove());
    div.appendChild(txt);
    div.appendChild(closeBtn);
    host.appendChild(div);
    if (kind !== "danger") announce(msg);
    if (!sticky && kind !== "danger") {
      setTimeout(() => {
        if (div.parentNode) div.remove();
      }, 4500);
    }
  }

  function setGlobalError(msg) {
    const el = document.getElementById("global-error-banner");
    if (!el) return;
    if (!msg) {
      el.hidden = true;
      el.textContent = "";
      return;
    }
    el.hidden = false;
    el.innerHTML = "";
    const span = document.createElement("span");
    span.textContent = msg;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "secondary sm";
    btn.textContent = "Dismiss";
    btn.addEventListener("click", () => setGlobalError(""));
    el.appendChild(span);
    el.appendChild(btn);
  }

  function buildUrl(mode, params = {}) {
    const qs = new URLSearchParams();
    qs.set("mode", mode);
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null) {
        qs.set(k, String(v));
      }
    }
    return `${API}?${qs.toString()}`;
  }

  function nextChannelToken(channel) {
    if (!channel) return null;
    if (state.channelAbort[channel]) {
      try {
        state.channelAbort[channel].abort();
      } catch (_) {}
    }
    const ctrl = new AbortController();
    const seq = (state.channelSeq[channel] || 0) + 1;
    state.channelSeq[channel] = seq;
    state.channelAbort[channel] = ctrl;
    return { channel, seq, signal: ctrl.signal, identitySeq: state.identitySeq };
  }

  function isTokenStale(tok) {
    if (!tok) return false;
    if (tok.identitySeq !== state.identitySeq) return true;
    return state.channelSeq[tok.channel] !== tok.seq;
  }

  async function apiRequest(mode, params = {}, opts = {}) {
    const { method = "GET", body = null, channel = null, allowErrorStatus = false } = opts;
    const tok = nextChannelToken(channel);
    const idSeq = state.identitySeq;
    const headers = {};
    if (state.apiKey) {
      headers["X-Api-Key"] = state.apiKey;
    } else if (method !== "GET" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }
    let url = buildUrl(mode, method === "GET" ? params : {});
    let fetchBody = body;
    if (method === "POST" && !body) {
      const form = new URLSearchParams();
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== null) form.set(k, String(v));
      }
      headers["Content-Type"] = "application/x-www-form-urlencoded;charset=UTF-8";
      fetchBody = form.toString();
    } else if (method === "POST" && body instanceof FormData) {
      // Keep mode in query string for early auth + multipart field parsing
      const qs = new URLSearchParams();
      qs.set("mode", mode);
      for (const [k, v] of Object.entries(params)) {
        if (v !== undefined && v !== null) qs.set(k, String(v));
      }
      url = `${API}?${qs.toString()}`;
    }

    let resp;
    try {
      resp = await fetch(url, {
        method,
        headers,
        body: fetchBody,
        credentials: "same-origin",
        signal: tok ? tok.signal : undefined,
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        return { aborted: true, stale: true, ok: false, httpStatus: 0, error: "Aborted" };
      }
      return {
        ok: false,
        networkError: true,
        httpStatus: 0,
        stale: idSeq !== state.identitySeq,
        error: `Network error: ${err && err.message ? err.message : String(err)}`,
      };
    }

    if (idSeq !== state.identitySeq || isTokenStale(tok)) {
      return { stale: true, ok: false, httpStatus: resp.status, error: "Stale response ignored" };
    }

    let data = null;
    const text = await resp.text();
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { status: false, error: text.slice(0, 300) || `HTTP ${resp.status}` };
    }

    const businessFailed = data && Object.prototype.hasOwnProperty.call(data, "status") && data.status === false;
    const ok = resp.ok && !businessFailed;

    if (resp.status === 401 && mode !== "auth" && mode !== "login" && !allowErrorStatus) {
      handleUnauthorized(data && data.error ? data.error : "Authentication required (HTTP 401)");
    }

    return {
      ok,
      stale: false,
      httpStatus: resp.status,
      data,
      error: ok
        ? ""
        : (data && data.error) ||
          (businessFailed ? "Operation failed (server returned status=false)" : `HTTP ${resp.status}`),
    };
  }

  function clearAllSensitiveState() {
    state.identitySeq += 1;
    for (const ctrl of Object.values(state.channelAbort)) {
      try {
        ctrl.abort();
      } catch (_) {}
    }
    state.channelAbort = {};
    state.queue = null;
    state.history = null;
    state.config = null;
    state.status = null;
    state.serverStats = null;
    state.scripts = ["None"];
    state.cats = ["*"];
    state.orphans = null;
    state.specialMeta = null;
    state.logs = null;
    state.notificationsLog = null;
    state.sessions = null;
    state.openFilesJobId = null;
    state.openFilesData = null;
    state.selectedQueueIds.clear();
    state.selectedHistoryIds.clear();
    state.selectedFileIds.clear();
    state.expandedHistoryIds.clear();
    state.scriptLogCache.clear();
    state.searchData = null;
    state.searchError = "";
    state.lastSyncAt = null;
    state.lastSyncError = "";
    state.csrfToken = "";
    state.dirtyForms.clear();

    // Immediately wipe sensitive DOM regions so no stale data from previous identity remains
    for (const id of [
      "queue-body",
      "history-body",
      "search-body",
      "files-body",
      "config-content",
      "status-content",
    ]) {
      const el = document.getElementById(id);
      if (el) el.innerHTML = "";
    }
    const fd = document.getElementById("files-drawer");
    if (fd) fd.hidden = true;
  }

  function handleUnauthorized(reason) {
    clearAllSensitiveState();
    state.authStatus = state.apiKey ? "invalid_key" : "unauthenticated";
    state.authError = reason || "HTTP 401 Unauthorized";
    stopPolling();
    renderAll();
  }

  function parseRouteFromLocation() {
    let path = window.location.pathname || "/";
    if (BASE && path.startsWith(BASE)) {
      path = path.slice(BASE.length) || "/";
    }
    path = path.replace(/\/+$/, "") || "/";
    if (path === "/" || path === "/queue") return { tab: "queue", configSection: "server" };
    if (path === "/add") return { tab: "add", configSection: "server" };
    if (path === "/history") return { tab: "history", configSection: "server" };
    if (path === "/search") return { tab: "search", configSection: "server" };
    if (path === "/status") return { tab: "status", configSection: "server" };
    if (path === "/wizard") return { tab: "wizard", configSection: "server" };
    if (path === "/config") return { tab: "config", configSection: "general" };
    if (path.startsWith("/config/")) {
      const sec = path.slice("/config/".length).toLowerCase();
      return {
        tab: "config",
        configSection: CONFIG_SECTIONS.includes(sec) ? sec : "general",
      };
    }
    return { tab: "queue", configSection: "server" };
  }

  function routeToPath(route) {
    const p =
      route.tab === "queue"
        ? "/queue"
        : route.tab === "config"
        ? `/config/${route.configSection || "general"}`
        : `/${route.tab}`;
    return `${BASE}${p}`;
  }

  function navigate(tab, configSection = null, push = true) {
    const next = {
      tab,
      configSection: configSection || state.route.configSection || "general",
    };
    state.route = next;
    if (push) {
      const targetUrl = routeToPath(next);
      if (window.location.pathname !== targetUrl) {
        window.history.pushState(next, "", targetUrl);
      }
    }
    updateActivePanels();
    refreshActiveView(true);
  }

  function updateActivePanels() {
    const tab = state.route.tab;
    const authBlocked =
      state.authStatus === "unauthenticated" ||
      state.authStatus === "invalid_key" ||
      state.authStatus === "network_error";
    const loading = state.authStatus === "loading";

    const authGate = document.getElementById("auth-gate");
    const mainApp = document.getElementById("main-panels");
    if (authGate) authGate.hidden = !authBlocked;
    if (mainApp) mainApp.hidden = authBlocked || loading;

    const restrictedBanner = document.getElementById("scoped-banner");
    if (restrictedBanner) {
      restrictedBanner.hidden = state.authStatus !== "scoped_nzb_only";
    }

    const panels = ["queue", "add", "history", "search", "config", "status", "wizard"];
    const show403 = !authBlocked && !loading && state.authStatus === "scoped_nzb_only" && tab !== "add";
    const el403 = document.getElementById("panel-forbidden-403");
    if (el403) el403.hidden = !show403;
    for (const p of panels) {
      const el = document.getElementById(`panel-${p}`);
      if (!el) continue;
      const isVisible = !authBlocked && !loading && !show403 && tab === p;
      el.hidden = !isVisible;
    }

    document.querySelectorAll(".nav-tab[data-tab]").forEach((el) => {
      const active = el.dataset.tab === tab;
      el.classList.toggle("active", active);
      if (active) el.setAttribute("aria-current", "page");
      else el.removeAttribute("aria-current");
    });

    if (tab === "config") {
      document.querySelectorAll(".config-link[data-section]").forEach((el) => {
        const active = el.dataset.section === state.route.configSection;
        el.classList.toggle("active", active);
        if (active) el.setAttribute("aria-current", "page");
        else el.removeAttribute("aria-current");
      });
    }
  }

  /* Accessible Modal with inert background, focus trap, Escape & focus restore */
  let activeModal = null;

  function openModal({ title, bodyEl, actions = [], triggerEl = null, onClose = null }) {
    closeModal(false);
    const prevFocus = triggerEl || document.activeElement;
    const shell = document.getElementById("app-shell");
    if (shell) shell.setAttribute("inert", "");

    const backdrop = document.createElement("div");
    backdrop.className = "modal-backdrop";
    backdrop.id = "active-modal-backdrop";

    const dialog = document.createElement("div");
    dialog.className = "modal-dialog";
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    const titleId = `modal-title-${Date.now()}`;
    dialog.setAttribute("aria-labelledby", titleId);

    const header = document.createElement("div");
    header.className = "modal-header";
    const h2 = document.createElement("h2");
    h2.id = titleId;
    h2.textContent = title;
    const xBtn = document.createElement("button");
    xBtn.type = "button";
    xBtn.className = "secondary sm";
    xBtn.setAttribute("aria-label", "Close dialog");
    xBtn.textContent = "×";
    xBtn.addEventListener("click", () => closeModal(true));
    header.appendChild(h2);
    header.appendChild(xBtn);

    const bodyWrap = document.createElement("div");
    bodyWrap.className = "modal-body";
    if (typeof bodyEl === "string") {
      bodyWrap.textContent = bodyEl;
    } else if (bodyEl) {
      bodyWrap.appendChild(bodyEl);
    }

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    for (const act of actions) {
      const btn = document.createElement("button");
      btn.type = act.type || "button";
      btn.className = act.className || "secondary";
      btn.textContent = act.label;
      if (act.id) btn.id = act.id;
      btn.addEventListener("click", async () => {
        if (act.onClick) {
          btn.disabled = true;
          try {
            const keepOpen = await act.onClick(btn, dialog);
            if (keepOpen !== true) closeModal(false);
          } finally {
            btn.disabled = false;
          }
        } else {
          closeModal(true);
        }
      });
      footer.appendChild(btn);
    }

    dialog.appendChild(header);
    dialog.appendChild(bodyWrap);
    if (actions.length) dialog.appendChild(footer);
    backdrop.appendChild(dialog);

    const onKeyDown = (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        closeModal(true);
        return;
      }
      if (ev.key === "Tab") {
        const focusables = dialog.querySelectorAll(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        );
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKeyDown);
    backdrop.addEventListener("click", (ev) => {
      if (ev.target === backdrop) closeModal(true);
    });

    document.body.appendChild(backdrop);
    activeModal = { backdrop, prevFocus, onKeyDown, onClose };

    // Move focus inside modal
    const firstInput = dialog.querySelector("input:not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled])");
    if (firstInput) firstInput.focus();
    return dialog;
  }

  function closeModal(wasCancelled = false) {
    if (!activeModal) return;
    const { backdrop, prevFocus, onKeyDown, onClose } = activeModal;
    activeModal = null;
    document.removeEventListener("keydown", onKeyDown);
    if (backdrop.parentNode) backdrop.remove();
    const shell = document.getElementById("app-shell");
    if (shell) shell.removeAttribute("inert");
    if (wasCancelled && typeof onClose === "function") onClose();
    if (prevFocus && typeof prevFocus.focus === "function" && document.contains(prevFocus)) {
      prevFocus.focus();
    }
  }

  /* Authentication Bootstrap */
  async function checkAuthAndBoot() {
    state.authStatus = "loading";
    state.authError = "";
    updateActivePanels();

    const authRes = await apiRequest("auth", {}, { channel: "auth", allowErrorStatus: true });
    if (authRes.stale) return;
    if (authRes.networkError) {
      state.authStatus = "network_error";
      state.authError = authRes.error;
      renderAll();
      return;
    }

    const info = authRes.data || {};
    state.authInfo = info;
    state.csrfToken = info.csrf_token || "";

    // Sync server default language/theme only if user has no explicit local override yet
    if (!localStorage.getItem(PREFS_KEY)) {
      const patch = {};
      if (info.language) patch.lang = info.language;
      if (info.color_scheme) patch.theme = info.color_scheme;
      if (typeof info.ui_refresh_secs === "number") patch.refreshSecs = info.ui_refresh_secs;
      if (Object.keys(patch).length) window.NZB_PREFS.set(patch);
    }

    if (info.scope === "invalid") {
      state.authStatus = "invalid_key";
      state.authError = "API key rejected by server (HTTP 401). Please check your key and try again.";
      stopPolling();
      renderAll();
      return;
    }

    if (info.scope === "none" && info.auth_enabled) {
      state.authStatus = "unauthenticated";
      state.authError = "Sign in with an API key or web session to view this NZBrush instance.";
      stopPolling();
      renderAll();
      return;
    }

    if (info.scope === "nzb") {
      state.authStatus = "scoped_nzb_only";
      state.authError = "";
      stopPolling();
      // NZB-only key can add NZBs; default to Add tab if on queue/config and sync URL bar
      if (state.route.tab === "queue") {
        state.route = { tab: "add", configSection: "general" };
        const addUrl = routeToPath(state.route);
        if (window.location.pathname !== addUrl) {
          window.history.replaceState(state.route, "", addUrl);
        }
      }
      renderAll();
      return;
    }

    // Full API or Session authenticated!
    state.authStatus = "authenticated";
    state.authError = "";
    await loadSharedMetadata();
    await refreshActiveView(true);
    startPolling();
  }

  async function loadSharedMetadata() {
    const [catsRes, scriptsRes, cfgRes] = await Promise.all([
      apiRequest("get_cats", {}, { channel: "cats" }),
      apiRequest("get_scripts", {}, { channel: "scripts" }),
      apiRequest("get_config", {}, { channel: "config_boot" }),
    ]);
    if (catsRes.ok && catsRes.data && Array.isArray(catsRes.data.categories)) {
      state.cats = catsRes.data.categories;
    }
    if (scriptsRes.ok && scriptsRes.data && Array.isArray(scriptsRes.data.scripts)) {
      state.scripts = scriptsRes.data.scripts;
    }
    if (cfgRes.ok && cfgRes.data && cfgRes.data.config) {
      state.config = cfgRes.data.config;
    }
  }

  function hasActiveInlineEdit() {
    const ae = document.activeElement;
    if (!ae) return false;
    const tag = ae.tagName;
    if ((tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") && ae.closest("#config-content, #panel-add, #panel-wizard")) {
      return true;
    }
    return state.dirtyForms.size > 0;
  }

  function sampleJobRates(queue, previous, refreshSecs) {
    const now = performance.now();
    queue.sampledAtMs = now;
    if (previous?.sampledAtMs == null) return;
    const priorSlots = new Map(previous.slots.map((s) => [s.nzo_id, s]));
    for (const slot of queue.slots) {
      const prior = priorSlots.get(slot.nzo_id);
      if ((slot.activity ?? slot.status) !== "Downloading" || (prior?.activity ?? prior?.status) !== "Downloading") continue;
      const startMs = prior.rateStartMs ?? previous.sampledAtMs;
      const startBytes = prior.rateStartBytes ?? prior.bytes_downloaded;
      const delta = slot.bytes_downloaded - startBytes;
      const seconds = (now - startMs) / 1000;
      if (!Number.isFinite(delta) || delta < 0 || seconds > Math.max(10, refreshSecs * 3)) continue;
      // Rapid manual refreshes share a baseline with the next scheduled poll.
      if (seconds < 0.5) {
        slot.rateStartMs = startMs;
        slot.rateStartBytes = startBytes;
        slot.payloadBps = prior.payloadBps;
      } else {
        slot.payloadBps = delta / seconds;
      }
    }
  }

  async function refreshActiveView(force = false) {
    if (state.authStatus !== "authenticated") {
      renderAll();
      return;
    }
    if (state.refreshInFlight && !force) return;
    state.refreshInFlight = true;
    try {
      const prefs = window.NZB_PREFS.get();
      const tab = state.route.tab;
      const tasks = [];

      // Always fetch lightweight queue header or current queue page so topbar speed/ETA/disk/status stays fresh
      const qParams =
        tab === "queue"
          ? {
              start: state.queuePage * prefs.queuePageSize,
              limit: prefs.queuePageSize,
              cat: state.queueCat !== "*" ? state.queueCat : undefined,
              search: state.queueSearch.trim() || undefined,
            }
          : { start: 0, limit: 1 };

      tasks.push(
        apiRequest("queue", qParams, { channel: "queue" }).then((r) => {
          if (r.stale) return;
          if (r.ok && r.data && r.data.queue) {
            sampleJobRates(r.data.queue, state.queue, prefs.refreshSecs);
            state.queue = r.data.queue;
            state.lastSyncAt = Math.floor(Date.now() / 1000);
            state.lastSyncError = "";
          } else if (!r.aborted) {
            if (state.queue) state.queue.sampledAtMs = null;
            state.lastSyncError = r.error || "Failed to fetch queue";
          }
        })
      );

      if (tab === "queue" && state.openFilesJobId) {
        tasks.push(
          apiRequest("get_files", { value: state.openFilesJobId }, { channel: "files" }).then((r) => {
            if (!r.stale && r.ok) {
              state.openFilesData = r.data.files || [];
            }
          })
        );
      }

      if (tab === "history") {
        const hParams = {
          start: state.historyPage * prefs.historyPageSize,
          limit: prefs.historyPageSize,
          archive: state.historyView === "archived" ? 1 : 0,
          failed_only: state.historyView === "failed" ? 1 : 0,
          completed_only: state.historyView === "completed" ? 1 : 0,
          cat: state.historyCat !== "*" ? state.historyCat : undefined,
          search: state.historySearch.trim() || undefined,
        };
        tasks.push(
          apiRequest("history", hParams, { channel: "history" }).then((r) => {
            if (r.stale) return;
            if (r.ok && r.data && r.data.history) {
              state.history = r.data.history;
              state.lastSyncAt = Math.floor(Date.now() / 1000);
              state.lastSyncError = "";
            } else if (!r.aborted) {
              state.lastSyncError = r.error || "Failed to fetch history";
            }
          })
        );
      }

      if (tab === "config" && (force || !hasActiveInlineEdit())) {
        const sec = state.route.configSection;
        tasks.push(
          apiRequest("get_config", {}, { channel: "config" }).then((r) => {
            if (!r.stale && r.ok && r.data && r.data.config) {
              state.config = r.data.config;
            }
          })
        );
        if (sec === "server") {
          tasks.push(
            apiRequest("server_stats", {}, { channel: "server_stats" }).then((r) => {
              if (!r.stale && r.ok) state.serverStats = r.data;
            }),
            apiRequest("status", {}, { channel: "status_lite" }).then((r) => {
              if (!r.stale && r.ok && r.data.status) state.status = r.data.status;
            })
          );
        } else if (sec === "special") {
          tasks.push(
            apiRequest("special_meta", {}, { channel: "special" }).then((r) => {
              if (!r.stale && r.ok) state.specialMeta = r.data.items || [];
            })
          );
        } else if (sec === "notify") {
          tasks.push(
            apiRequest("notification_records", {}, { channel: "notif_rec" }).then((r) => {
              if (!r.stale && r.ok) state.notificationsLog = r.data.records || [];
            })
          );
        } else if (sec === "general") {
          tasks.push(
            apiRequest("sessions", {}, { channel: "sessions" }).then((r) => {
              if (!r.stale && r.ok) state.sessions = r.data.sessions || [];
            })
          );
        }
      }

      if (tab === "status") {
        tasks.push(
          apiRequest("fullstatus", {}, { channel: "status" }).then((r) => {
            if (!r.stale && r.ok && r.data && r.data.status) {
              state.status = r.data.status;
              state.lastSyncAt = Math.floor(Date.now() / 1000);
              state.lastSyncError = "";
            }
          }),
          apiRequest("server_stats", {}, { channel: "server_stats" }).then((r) => {
            if (!r.stale && r.ok) state.serverStats = r.data;
          }),
          apiRequest("orphans", {}, { channel: "orphans" }).then((r) => {
            if (!r.stale && r.ok) state.orphans = r.data.orphans || [];
          }),
          apiRequest("get_logs", { limit: 120 }, { channel: "logs" }).then((r) => {
            if (!r.stale && r.ok) state.logs = r.data;
          })
        );
      }

      await Promise.all(tasks);
      renderAll();
    } finally {
      state.refreshInFlight = false;
    }
  }

  function startPolling() {
    stopPolling();
    const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
    if (secs <= 0 || state.authStatus !== "authenticated") return;
    state.pollTimer = setInterval(() => {
      if (document.hidden || activeModal) return;
      if (state.route.tab === "config" && hasActiveInlineEdit()) return;
      refreshActiveView(false);
    }, Math.max(1, secs) * 1000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && state.authStatus === "authenticated") {
      refreshActiveView(false);
    }
  });

  window.addEventListener("popstate", () => {
    state.route = parseRouteFromLocation();
    updateActivePanels();
    refreshActiveView(true);
  });

  // Opt-in keyboard shortcuts (strictly ignored when focus is in form fields)
  document.addEventListener("keydown", (ev) => {
    if (!window.NZB_PREFS.get().shortcuts) return;
    if (activeModal) return;
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const ae = document.activeElement;
    if (ae && (ae.tagName === "INPUT" || ae.tagName === "TEXTAREA" || ae.tagName === "SELECT" || ae.isContentEditable)) {
      return;
    }
    if (ev.key === "r") {
      ev.preventDefault();
      refreshActiveView(true);
      announce("Refreshed");
    } else if (ev.key === "/") {
      const searchEl = document.querySelector(`#panel-${state.route.tab} input[type="search"], #panel-${state.route.tab} input[data-role="search"]`);
      if (searchEl) {
        ev.preventDefault();
        searchEl.focus();
      }
    } else if (ev.key === "1") {
      navigate("queue");
    } else if (ev.key === "2") {
      navigate("add");
    } else if (ev.key === "3") {
      navigate("history");
    } else if (ev.key === "4") {
      navigate("search");
    } else if (ev.key === "5") {
      navigate("config", state.route.configSection || "server");
    } else if (ev.key === "6") {
      navigate("status");
    } else if (ev.key === "p" && state.authStatus === "authenticated" && state.queue) {
      ev.preventDefault();
      const m = state.queue.paused ? "resume" : "pause";
      apiRequest(m, {}, { method: "POST" }).then(() => refreshActiveView(true));
    }
  });

  function renderAll() {
    updateActivePanels();
    if (window.NZB_VIEWS_MAIN) {
      window.NZB_VIEWS_MAIN.renderHeaderAndAuth();
      if (state.authStatus === "authenticated" || state.authStatus === "scoped_nzb_only") {
        if (state.route.tab === "queue") window.NZB_VIEWS_MAIN.renderQueue();
        if (state.route.tab === "add") window.NZB_VIEWS_MAIN.renderAdd();
        if (state.route.tab === "history") window.NZB_VIEWS_MAIN.renderHistory();
        if (state.route.tab === "search") window.NZB_VIEWS_MAIN.renderSearch();
        if (state.route.tab === "wizard") window.NZB_VIEWS_MAIN.renderWizard();
      }
    }
    if (state.authStatus === "authenticated" && state.route.tab === "config" && window.NZB_VIEWS_CONFIG) {
      window.NZB_VIEWS_CONFIG.renderConfig();
    }
    if (state.authStatus === "authenticated" && state.route.tab === "status" && window.NZB_VIEWS_STATUS) {
      window.NZB_VIEWS_STATUS.renderStatus();
    }
  }

  window.NZB_APP = {
    state,
    CONFIG_SECTIONS,
    esc,
    announce,
    showToast,
    setGlobalError,
    buildUrl,
    apiRequest,
    openModal,
    closeModal,
    clearAllSensitiveState,
    navigate,
    checkAuthAndBoot,
    loadSharedMetadata,
    refreshActiveView,
    renderAll,
    startPolling,
    stopPolling,
    onPrefsChanged() {
      startPolling();
      renderAll();
    },
    setApiKey(newKey) {
      clearAllSensitiveState();
      state.apiKey = String(newKey || "").trim();
      try {
        if (state.apiKey) localStorage.setItem(KEY_STORAGE, state.apiKey);
        else localStorage.removeItem(KEY_STORAGE);
      } catch (_) {}
      return checkAuthAndBoot();
    },
    async logout() {
      await apiRequest("logout", {}, { method: "POST", allowErrorStatus: true });
      clearAllSensitiveState();
      state.apiKey = "";
      try {
        localStorage.removeItem(KEY_STORAGE);
      } catch (_) {}
      return checkAuthAndBoot();
    },
  };

  window.addEventListener("DOMContentLoaded", () => {
    state.route = parseRouteFromLocation();
    // Intercept nav link clicks for SPA History navigation (still supports Cmd/Ctrl/middle click!)
    document.addEventListener("click", (ev) => {
      const link = ev.target.closest("a[data-nav-tab]");
      if (!link) return;
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
      ev.preventDefault();
      navigate(link.dataset.navTab, link.dataset.navSection || null, true);
    });
    checkAuthAndBoot();
  });
})();
