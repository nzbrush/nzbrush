(function () {
  // Delegate to dynamic rows as well as controls mounted at startup.
  function installTooltips() {
    let anchor, bubble, timer, hint, touch, suppress;
    let cursor, hoverPoint, size, gap;
    const id = "nzbrush-hint";
    function describeAnchor() {
      anchor.setAttribute("aria-describedby", ((anchor.getAttribute("aria-describedby") || "") + " " + id).trim());
    }
    const selector = "[data-cursor-hint], [data-live-hint], [title]";
    function identity(node) {
      if (!node) return "";
      const d = node.dataset;
      if (node.id) return "id:" + node.id;
      if (d.hintKey) return "key:" + d.hintKey;
      if (d.dragId) return "drag:" + d.dragId;
      if (d.qAct && d.id) return "queue:" + d.qAct + ":" + d.id;
      if (d.hAct && d.id) return "history:" + d.hAct + ":" + d.id;
      if (d.fAct && d.nzf) return "file:" + d.fAct + ":" + d.nzf;
      if (d.abRestore) return "backup:" + d.abRestore;
      return "";
    }
    function readHint(node) {
      return node.dataset.cursorHint || (node.hasAttribute("data-live-hint") ? node.textContent : node.getAttribute("title"));
    }
    function observeAnchor() {
      watch.disconnect();
      if (anchor.hasAttribute("title")) {
        // Suppress native hints (including an ancestor's inherited title).
        // An explicit removal by the renderer must still be observable.
        anchor.setAttribute("title", "");
        watch.observe(anchor, { attributes: true, attributeFilter: ["title"] });
      }
      watch.observe(document.body, { childList: true, subtree: true });
    }
    const watch = new MutationObserver(records => {
      if (!anchor) return;
      if (!anchor.isConnected) {
        // Rebind only to the same action on the same record under the pointer.
        const point = cursor || hoverPoint;
        const target = point ? document.elementFromPoint(point.x, point.y) : document.activeElement;
        const next = target?.closest?.(selector);
        const key = identity(anchor);
        if (!key || identity(next) !== key || !next.getClientRects().length) return hide();
        const text = readHint(next);
        if (!text) return hide();
        if (suppress === anchor) suppress = next;
        anchor = next;
        hint = text;
        observeAnchor();
        // Preserve both the opening deadline and an already visible bubble.
        if (bubble) {
          describeAnchor();
          place();
        }
      } else if (records.some(record => record.type === "attributes")) {
        hint = readHint(anchor);
        if (!hint) return hide();
        observeAnchor();
        if (bubble) place();
      }
    });
    function closeBubble() {
      clearTimeout(timer);
      if (!bubble) return;
      bubble.remove();
      bubble = null;
      const refs = (anchor.getAttribute("aria-describedby") || "").split(/\s+/).filter(x => x && x !== id);
      if (refs.length) anchor.setAttribute("aria-describedby", refs.join(" "));
      else anchor.removeAttribute("aria-describedby");
    }
    function hide() {
      watch.disconnect();
      closeBubble();
      if (hint && anchor?.getAttribute("title") === "") anchor.setAttribute("title", hint);
      anchor = touch = cursor = hoverPoint = size = null;
    }
    function place() {
      if (bubble.textContent !== hint) bubble.textContent = hint;
      size = bubble.getBoundingClientRect();
      // A narrow card can wrap the percentage onto two lines. Measure only
      // when opening or refreshing the hint, never on pointer movement.
      gap = anchor.dataset.cursorHint ? 16 + (anchor.previousElementSibling?.offsetHeight || 0) : 8;
      position();
    }
    function position() {
      const rect = cursor ? null : anchor.getBoundingClientRect();
      const x = (cursor ? cursor.x : rect.left + rect.width / 2) - size.width / 2;
      const above = (cursor ? cursor.y : rect.top) - size.height - gap;
      const y = above >= 8 ? above : (cursor ? cursor.y : rect.bottom) + gap;
      bubble.style.left = Math.max(8, Math.min(innerWidth - size.width - 8, x)) + "px";
      bubble.style.top = Math.max(8, Math.min(innerHeight - size.height - 8, y)) + "px";
    }
    function show(target, delay, pointer) {
      const node = target.closest?.(selector);
      if (anchor && node === anchor) return;
      hide();
      if (!node) return;
      const follows = node.dataset.cursorHint;
      hint = readHint(node);
      if (!hint) return;
      anchor = node;
      touch = pointer?.pointerType === "touch" ? pointer : null;
      if (pointer) {
        const point = { x: pointer.clientX, y: pointer.clientY };
        if (follows && !touch) cursor = point;
        else hoverPoint = point;
      }
      observeAnchor();
      function open() {
        if (!anchor?.isConnected) return hide();
        bubble = document.createElement("div");
        bubble.className = "app-hint";
        bubble.id = id;
        bubble.setAttribute("role", "tooltip");
        document.body.append(bubble);
        describeAnchor();
        place();
        if (touch && !follows) suppress = anchor;
      }
      if (follows) open();
      else timer = setTimeout(open, delay);
    }
    document.addEventListener("pointerover", e => {
      if (e.pointerType !== "touch") show(e.target, 350, e);
    }, true);
    document.addEventListener("pointerout", e => {
      if (e.pointerType !== "touch" && anchor?.contains(e.target) && !anchor.contains(e.relatedTarget)) hide();
    }, true);
    document.addEventListener("focusin", e => {
      if (anchor && !anchor.isConnected && identity(anchor) && identity(anchor) === identity(e.target)) return;
      if (e.target.matches(":focus-visible")) show(e.target, 0);
    });
    document.addEventListener("focusout", e => {
      if (!anchor?.contains(e.target)) return;
      // Removing a focused meter can fire blur before the replacement is mounted.
      if (identity(anchor) && !e.relatedTarget) {
        queueMicrotask(() => { if (anchor === e.target && anchor.isConnected) hide(); });
      } else hide();
    });
    document.addEventListener("pointerdown", e => {
      suppress = null;
      hide();
      if (e.pointerType === "touch") show(e.target, 500, e);
    }, true);
    document.addEventListener("pointermove", e => {
      if (touch && Math.hypot(touch.clientX - e.clientX, touch.clientY - e.clientY) > 10) hide();
      if (hoverPoint && !touch) { hoverPoint.x = e.clientX; hoverPoint.y = e.clientY; }
      if (!touch && anchor?.dataset.cursorHint && anchor.contains(e.target) && e.pointerType !== "touch") {
        cursor = { x: e.clientX, y: e.clientY };
        if (bubble) position();
      }
    }, true);
    document.addEventListener("pointerup", () => {
      if (touch && !bubble) hide();
      else if (touch) timer = setTimeout(hide, 4000);
    }, true);
    document.addEventListener("pointercancel", hide, true);
    document.addEventListener("click", e => {
      const help = e.target.closest?.("button.field-help");
      if (help) {
        if (anchor !== help || !bubble) {
          hide();
          show(help, 0);
        }
        return;
      }
      if (e.detail && suppress?.contains(e.target)) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
      suppress = null;
    }, true);
    document.addEventListener("keydown", e => {
      if (anchor && e.key === "Escape") {
        if (bubble) e.stopImmediatePropagation();
        // Keep the anchor until leave/blur so a refresh cannot reopen a dismissed hint.
        closeBubble();
      }
    }, true);
    document.addEventListener("scroll", hide, true);
    window.addEventListener("resize", hide);
    window.addEventListener("blur", hide);
  }



  const BASE = (window.NZB_BASE || "").replace(/\/+$/, "");
  const API = `${BASE}/api`;
  const PREFS_KEY = "nzbrush_ui_prefs_v2";
  const KEY_STORAGE = "nzbrush_apikey";

  const DEFAULT_PREFS = {
    refreshSecs: 2,
    queuePageSize: 20,
    historyPageSize: 20,
    dateFormat: "locale",
    etaFormat: "duration",
    speedUnit: "bytes",
    sizeUnit: "binary",
    density: "default",
    extraColumns: false,
    confirmDelete: true,
    shortcuts: true,
    theme: "auto",
    // Design theme for this browser only; "" follows the server default (config `ui_theme`).
    skin: "",
    lang: "", // Follow the server until this browser explicitly chooses a language.
    useGlobalPrefs: false,
  };

  /* Design-theme registry (declared in index.html before first paint). */
  const UI_THEMES =
    Array.isArray(window.NZB_UI_THEMES) && window.NZB_UI_THEMES.length
      ? window.NZB_UI_THEMES
      : [{ id: "rush", layout: "sidebar", name: "Rush", lineage: "", desc: "" }];
  const UI_SERVER = window.NZB_UI_SERVER || (window.NZB_UI_SERVER = { theme: UI_THEMES[0].id, mode: "auto" });
  const COLOR_MODES = ["auto", "light", "dark"];
  const darkQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function tr(key, values) {
    return window.NZB_I18N ? window.NZB_I18N.t(key, values) : key;
  }

  function findUiTheme(id) {
    const name = String(id || "").trim().toLowerCase();
    const key = name === "rusty" ? "rush" : name;
    return UI_THEMES.find((t) => t.id === key) || null;
  }

  function serverUiTheme() {
    return findUiTheme(UI_SERVER.theme) || UI_THEMES[0];
  }

  function effectiveUiTheme(prefs) {
    return findUiTheme(prefs && prefs.skin) || serverUiTheme();
  }

  function normalizeColorMode(pref) {
    return COLOR_MODES.includes(pref) ? pref : "auto";
  }

  function resolveColorMode(pref) {
    if (pref === "dark" || pref === "light") return pref;
    return darkQuery && darkQuery.matches ? "dark" : "light";
  }

  let serverLanguage = window.NZB_I18N.normalize(document.documentElement.lang);
  let hasStoredPrefs = false;
  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (raw) {
        const stored = JSON.parse(raw);
        hasStoredPrefs = true;
        return Object.assign({}, DEFAULT_PREFS, stored);
      }
    } catch (_) {}
    // No local prefs yet: start from the server's default colour mode so the
    // pre-paint choice in index.html is not flipped back to "auto".
    return Object.assign({}, DEFAULT_PREFS, { theme: normalizeColorMode(UI_SERVER.mode) });
  }

  let currentPrefs = loadPrefs();
  currentPrefs.lang = currentPrefs.lang ? window.NZB_I18N.normalize(currentPrefs.lang) : "";

  function syncModeToggle(mode) {
    const next = mode === "dark" ? "light" : "dark";
    const icon = document.getElementById("mode-toggle-icon");
    if (icon) icon.setAttribute("href", next === "dark" ? "#i-moon" : "#i-sun");
    const text = tr("toggleMode", { mode: tr(next === "dark" ? "modeDark" : "modeLight").toLowerCase() });
    const label = document.getElementById("mode-toggle-label");
    if (label) label.textContent = text;
    const btn = document.getElementById("btn-mode-toggle");
    if (btn) btn.title = text;
  }

  let renderedLanguage;
  function translateShell() {
    document.querySelectorAll(".config-link[data-section]").forEach((el) => {
      el.textContent = window.NZB_I18N.configLabel(el.dataset.section);
    });
    for (const attr of ["aria-label", "placeholder", "title"]) {
      document.querySelectorAll(`[data-i18n-${attr}]`).forEach((el) => {
        el.setAttribute(attr, tr(el.getAttribute("data-i18n-" + attr)));
      });
    }
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = tr(el.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-label]").forEach((el) => {
      const label = tr(el.dataset.i18nLabel);
      el.setAttribute("aria-label", label);
      el.title = label;
    });
  }

  function applyPrefsToDom() {
    const root = document.documentElement;
    const theme = effectiveUiTheme(currentPrefs);
    const pref = normalizeColorMode(currentPrefs.theme);
    const mode = resolveColorMode(pref);
    root.dataset.ui = theme.id;
    root.dataset.layout = theme.layout || "sidebar";
    root.dataset.theme = pref;
    root.dataset.mode = mode;
    root.dataset.density = currentPrefs.density || "default";
    const language = currentPrefs.lang || serverLanguage;
    if (!window.NZB_I18N.isLoaded(language)) {
      // The catalog is fetched on demand; re-render once it arrives.
      window.NZB_I18N.load(language).then((ok) => {
        if (!ok) return;
        renderedLanguage = undefined;
        applyPrefsToDom();
        if (window.NZB_APP && window.NZB_APP.onPrefsChanged) window.NZB_APP.onPrefsChanged(window.NZB_PREFS.get());
      });
    }
    if (language !== renderedLanguage) {
      root.lang = window.NZB_I18N.locale(language);
      translateShell();
      renderedLanguage = language;
    }
    document.querySelectorAll('[data-i18n="downloadEta"]').forEach((el) => {
      el.textContent = window.NZB_I18N.etaLabel();
    });
    syncModeToggle(mode);
  }

  window.NZB_PREFS = {
    defaults: DEFAULT_PREFS,
    get() {
      return { ...currentPrefs, lang: currentPrefs.lang || serverLanguage };
    },
    set(patch) {
      currentPrefs = Object.assign({}, currentPrefs, patch);
      currentPrefs.lang = currentPrefs.lang ? window.NZB_I18N.normalize(currentPrefs.lang) : "";
      try {
        localStorage.setItem(PREFS_KEY, JSON.stringify(currentPrefs));
        hasStoredPrefs = true;
      } catch (_) {}
      applyPrefsToDom();
      if (window.NZB_APP && window.NZB_APP.onPrefsChanged) {
        window.NZB_APP.onPrefsChanged(this.get());
      }
      return this.get();
    },
    reset() {
      return this.set(DEFAULT_PREFS);
    },
  };
  applyPrefsToDom();
  document.body.hidden = false;

  if (darkQuery) {
    const onSystemScheme = () => {
      if (normalizeColorMode(currentPrefs.theme) === "auto") applyPrefsToDom();
    };
    if (darkQuery.addEventListener) darkQuery.addEventListener("change", onSystemScheme);
    else if (darkQuery.addListener) darkQuery.addListener(onSystemScheme);
  }

  /* Appearance: theme gallery shared by the header dialog (per browser) and
     Config → General (server default). */
  const MODE_ICON = { auto: "i-auto", light: "i-sun", dark: "i-moon" };
  const MODE_LABEL = { auto: "modeAuto", light: "modeLight", dark: "modeDark" };
  const LAYOUT_LABEL = { sidebar: "layoutSidebar", rail: "layoutRail", topnav: "layoutTopnav" };
  const PREVIEW_HTML =
    '<span class="tp-nav"><i class="tp-logo"></i><i class="tp-item on"></i><i class="tp-item"></i><i class="tp-item"></i><i class="tp-item"></i></span>' +
    '<span class="tp-main"><span class="tp-top"><i class="tp-chip"></i><i class="tp-chip"></i><i class="tp-chip"></i></span>' +
    '<span class="tp-card"><i class="tp-line w70"></i><i class="tp-line dim"></i><span class="tp-bar"><i></i></span><i class="tp-line dim w45"></i>' +
    '<span class="tp-btns"><i class="tp-btn"></i><i class="tp-btn alt"></i><i class="tp-btn ok"></i></span></span></span>';

  function buildThemePreview(theme, mode) {
    const el = document.createElement("span");
    el.className = "theme-preview";
    el.dataset.ui = theme.id;
    el.dataset.mode = mode;
    el.dataset.layout = theme.layout || "sidebar";
    el.setAttribute("aria-hidden", "true");
    el.innerHTML = PREVIEW_HTML;
    return el;
  }

  function makePill(text, kind) {
    const pill = document.createElement("span");
    pill.className = kind ? `pill ${kind}` : "pill";
    pill.textContent = text;
    return pill;
  }

  /**
   * opts.scope   "browser" | "server"
   * opts.getTheme() -> selected theme id;  opts.getMode() -> "auto"|"light"|"dark"
   * opts.onTheme(id), opts.onMode(mode)    (may be async)
   * opts.onFollowServer()                  (browser scope only)
   */
  function buildAppearancePanel(opts) {
    const wrap = document.createElement("div");
    wrap.className = "stack appearance-panel";

    const head = document.createElement("div");
    head.className = "appearance-head";
    const hint = document.createElement("p");
    hint.className = "muted appearance-hint";
    hint.textContent = tr(opts.scope === "server" ? "appearanceScopeServer" : "appearanceScopeBrowser");
    const seg = document.createElement("div");
    seg.className = "segmented";
    seg.setAttribute("role", "group");
    seg.setAttribute("aria-label", tr("colorMode"));
    const segBtns = COLOR_MODES.map((m) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "seg-btn plain";
      b.dataset.colorMode = m;
      b.innerHTML = `<svg class="icon" aria-hidden="true"><use href="#${MODE_ICON[m]}"/></svg><span></span>`;
      b.querySelector("span").textContent = tr(MODE_LABEL[m]);
      b.addEventListener("click", async () => {
        await opts.onMode(m);
        refresh();
      });
      seg.appendChild(b);
      return b;
    });
    head.append(hint, seg);
    wrap.appendChild(head);

    let followRow = null;
    let followText = null;
    if (opts.scope === "browser") {
      followRow = document.createElement("div");
      followRow.className = "banner info";
      followText = document.createElement("span");
      const followBtn = document.createElement("button");
      followBtn.type = "button";
      followBtn.className = "secondary sm";
      followBtn.textContent = tr("useServerDefault");
      followBtn.addEventListener("click", async () => {
        await opts.onFollowServer();
        refresh();
      });
      followRow.append(followText, followBtn);
      wrap.appendChild(followRow);
    }

    const gallery = document.createElement("div");
    gallery.className = "theme-gallery";
    gallery.setAttribute("role", "group");
    gallery.setAttribute("aria-label", tr("designTheme"));
    const tiles = UI_THEMES.map((theme) => {
      const tile = document.createElement("button");
      tile.type = "button";
      tile.className = "theme-tile plain";
      tile.dataset.themeId = theme.id;
      const desc = tr(theme.desc?.en || theme.desc || "");
      tile.setAttribute("aria-label", `${theme.name} — ${theme.lineage || ""}`);
      tile.title = desc;

      const name = document.createElement("span");
      name.className = "theme-tile-name";
      const nameText = document.createElement("span");
      nameText.textContent = theme.name;
      const tags = document.createElement("span");
      tags.className = "theme-tile-tags";
      name.append(nameText, tags);

      const pair = document.createElement("span");
      pair.className = "theme-preview-pair";
      pair.append(buildThemePreview(theme, "light"), buildThemePreview(theme, "dark"));

      const lineage = document.createElement("span");
      lineage.className = "theme-tile-lineage";
      lineage.textContent = `${theme.lineage || ""} · ${tr(LAYOUT_LABEL[theme.layout] || "layoutSidebar")}`;
      const descEl = document.createElement("span");
      descEl.className = "theme-tile-desc";
      descEl.textContent = desc;

      tile.append(pair, name, lineage, descEl);
      tile.addEventListener("click", async () => {
        await opts.onTheme(theme.id);
        refresh();
      });
      gallery.appendChild(tile);
      return { tile, tags, theme };
    });
    wrap.appendChild(gallery);

    function refresh() {
      const selTheme = opts.getTheme();
      const selMode = normalizeColorMode(opts.getMode());
      segBtns.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.colorMode === selMode)));
      const serverId = serverUiTheme().id;
      const localId = effectiveUiTheme(currentPrefs).id;
      for (const { tile, tags, theme } of tiles) {
        tile.setAttribute("aria-pressed", String(theme.id === selTheme));
        tags.replaceChildren();
        if (opts.scope === "browser" && theme.id === serverId) tags.appendChild(makePill(tr("themeServerDefault"), "info"));
        if (opts.scope === "server" && theme.id === localId && localId !== selTheme) tags.appendChild(makePill(tr("themeThisBrowser"), "warn"));
      }
      if (followRow) {
        const override = findUiTheme(currentPrefs.skin);
        followRow.hidden = !override;
        if (override) {
          followText.textContent =
            override.id === serverUiTheme().id
              ? tr("appearanceBrowserPinned", { name: override.name })
              : tr("appearanceBrowserOverride", { name: override.name, server: serverUiTheme().name });
        }
      }
    }
    refresh();
    return { el: wrap, refresh };
  }

  function openAppearanceDialog(triggerEl) {
    const panel = buildAppearancePanel({
      scope: "browser",
      getTheme: () => effectiveUiTheme(currentPrefs).id,
      getMode: () => currentPrefs.theme,
      onTheme: (id) => window.NZB_PREFS.set({ skin: id }),
      onMode: (m) => window.NZB_PREFS.set({ theme: m }),
      onFollowServer: () => window.NZB_PREFS.set({ skin: "" }),
    });
    const dialog = openModal({
      title: tr("appearanceTitle"),
      bodyEl: panel.el,
      triggerEl,
      actions: [{ label: tr("done"), className: "primary", id: "modal-appearance-done" }],
    });
    dialog.classList.add("modal-wide");
    const pressed = dialog.querySelector('.theme-tile[aria-pressed="true"]');
    if (pressed) pressed.focus();
  }

  /** Server-side defaults changed (auth info or Config → General save). */
  function setServerUiDefaults({ theme, mode, language } = {}) {
    let changed = false;
    if (language && serverLanguage !== window.NZB_I18N.normalize(language)) {
      serverLanguage = window.NZB_I18N.normalize(language);
      changed = true;
    }
    if (theme && findUiTheme(theme) && UI_SERVER.theme !== findUiTheme(theme).id) {
      UI_SERVER.theme = findUiTheme(theme).id;
      changed = true;
    }
    if (mode && COLOR_MODES.includes(mode) && UI_SERVER.mode !== mode) {
      UI_SERVER.mode = mode;
    }
    if (changed) applyPrefsToDom();
  }

  {
    const modeBtn = document.getElementById("btn-mode-toggle");
    if (modeBtn) {
      modeBtn.addEventListener("click", () => {
        const next = document.documentElement.dataset.mode === "dark" ? "light" : "dark";
        window.NZB_PREFS.set({ theme: next });
      });
    }
    const appearanceBtn = document.getElementById("btn-appearance");
    if (appearanceBtn) appearanceBtn.addEventListener("click", () => openAppearanceDialog(appearanceBtn));
  }

  const CONFIG_SECTIONS = [
    "general",
    "preferences",
    "folders",
    "server",
    "categories",
    "switches",
    "sorting",
    "notify",
    "scheduling",
    "rss",
    "nzbsearch",
    "proxy",
    "special",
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
    telemetryHistory: null,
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
    searchType: "search",
    searchCat: "",
    searchUrlQuery: "",
    searchSeason: "",
    searchEp: "",
    searchImdbId: "",
    searchTvdbId: "",
    searchRageId: "",
    searchTraktId: "",
    searchMazeId: "",
    searchTmdbId: "",
    searchCaps: null,
    searchCapsLoading: false,
    searchCapsLoaded: false,
    searchOffset: 0,
    searchLimit: 25,
    searchData: null,
    searchLoading: false,
    searchError: "",

    // Refresh & staleness tracking
    lastSyncAt: null,
    lastSyncError: "",
    refreshInFlight: 0,
    pollTimer: null,
    sseConnected: false,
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
    msg = window.NZB_I18N.jobText(msg);
    const div = document.createElement("div");
    div.className = `toast ${kind}`;
    div.setAttribute("role", kind === "danger" ? "alert" : "status");
    const txt = document.createElement("div");
    txt.className = "toast-message";
    // Keep measurements together. Let each clause wrap only when it cannot fit on its own.
    const parts = msg.replace(/(\d) (?=(?:[KMGT]i?B|B)(?:\/s)?\b)/g, "$1\u00a0").split(" · ");
    for (const part of parts) {
      const clause = document.createElement("span");
      clause.textContent = part;
      txt.appendChild(clause);
    }
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "secondary sm";
    closeBtn.setAttribute("aria-label", tr("Dismiss notification"));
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
    return div;
  }

  let restartIdentity = null;
  async function restartDaemon(nextAddress = "", button = null, dialog = null) {
    const identity = state.identitySeq;
    if (restartIdentity === identity) return true;
    restartIdentity = identity;
    let notice;
    try {
      const result = await apiRequest("restart", {}, { method: "POST" });
      if (identity !== state.identitySeq || result.stale) return true;
      if (!result.ok) {
        showToast(result.error, "danger", true);
        return true;
      }
      if (nextAddress) {
        // Never forward credentials to a changed origin.
        const link = document.createElement("a");
        link.href = link.textContent = nextAddress;
        link.rel = "noreferrer";
        dialog.querySelector(".modal-body").replaceChildren(tr("Daemon restart requested.") + " ", link);
        button.hidden = true;
        return true;
      }

      notice = showToast(tr("Restart requested; polling for daemon reconnect..."), "warn", true);
      for (let i = 0; i < 50; i++) {
        await new Promise(resolve => setTimeout(resolve, 600));
        if (identity !== state.identitySeq) return true;
        // PID and uptime survive an in-process restart. A version response alone
        // cannot distinguish the draining listener from its replacement.
        // Shutdown may also interrupt a response after its headers arrived.
        const config = await apiRequest("get_config", {}, { channel: "config" }).catch(() => null);
        if (!config) continue;
        if (identity !== state.identitySeq || config.httpStatus === 401) return true;
        if (!config.ok || !config.data?.config?.misc || config.data.restart_requested !== false) continue;
        state.config = config.data.config;
        if (state.route.tab === "config") window.NZB_VIEWS_CONFIG?.renderConfig();
        const probe = await apiRequest("version").catch(() => null);
        if (identity !== state.identitySeq) return true;
        if (!probe?.ok || !probe.data?.version) continue;
        showToast(tr("Reconnected to NZBrush (v{version}).", { version: probe.data.version }), "ok");
        await refreshActiveView(true);
        return !dialog?.isConnected;
      }
      showToast(tr("Timeout"), "danger");
      return true;
    } finally {
      notice?.remove();
      if (restartIdentity === identity) restartIdentity = null;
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
    btn.textContent = tr("Dismiss");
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

  // Each intermediate line is a preview. Only the terminal status frame is
  // an API result. Never replay an interrupted request against paid sources.
  async function readSearchStream(resp, onFrame, stale) {
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      while (!stale()) {
        const { done, value } = await reader.read();
        if (stale() || done) break;
        buffer += decoder.decode(value, { stream: true });
        let end;
        while ((end = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, end);
          buffer = buffer.slice(end + 1);
          if (!line.trim()) continue;
          const frame = JSON.parse(line);
          if (typeof frame.status === "boolean") return frame;
          if (stale()) break;
          onFrame(frame);
        }
      }
      throw new Error("Incomplete search");
    } finally {
      reader.cancel().catch(() => {});
    }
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
        return { aborted: true, stale: true, ok: false, httpStatus: 0, error: tr("Aborted") };
      }
      return {
        ok: false,
        networkError: true,
        httpStatus: 0,
        stale: idSeq !== state.identitySeq,
        error: tr("Network error: {error}", { error: err?.message || String(err) }),
      };
    }

    if (idSeq !== state.identitySeq || isTokenStale(tok)) {
      return { stale: true, ok: false, httpStatus: resp.status, error: tr("Stale response ignored") };
    }

    if (opts.onSearchFrame && resp.ok && resp.headers.get("content-type")?.startsWith("application/x-ndjson")) {
      const stale = () => idSeq !== state.identitySeq || isTokenStale(tok) || tok?.signal.aborted;
      try {
        const data = await readSearchStream(resp, opts.onSearchFrame, stale);
        return { ok: data.status, httpStatus: resp.status, stale: stale(), data, error: data.error };
      } catch {
        return { ok: false, stale: stale(), error: tr("Search failed") };
      }
    }
    if (opts.nzb && resp.ok && resp.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase() === "application/x-nzb") {
      try {
        const blob = await resp.blob();
        if (idSeq !== state.identitySeq || isTokenStale(tok)) return { stale: true, ok: false };
        return { ok: true, blob };
      } catch (err) {
        return { ok: false, error: tr("Network error: {error}", { error: err.message }) };
      }
    }
    let data = null;
    const text = await resp.text();
    if (idSeq !== state.identitySeq || isTokenStale(tok)) {
      return { stale: true, ok: false, httpStatus: resp.status, error: tr("Stale response ignored") };
    }
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { status: false, error: text.slice(0, 300) || `HTTP ${resp.status}` };
    }

    if (typeof data?.error === "string") data.error = window.NZB_I18N.jobText(data.error);
    const businessFailed = data && Object.prototype.hasOwnProperty.call(data, "status") && data.status === false;
    const ok = resp.ok && !businessFailed;
    if (ok && mode === "reset_server_stats") {
      document.getElementById("st-volumes")?.invalidateTraffic?.();
    }

    if (resp.status === 401 && mode !== "auth" && mode !== "login" && !allowErrorStatus) {
      handleUnauthorized(data && data.error ? data.error : tr("Authentication required (HTTP 401)"));
    }

    return {
      ok,
      stale: false,
      httpStatus: resp.status,
      data,
      error: ok
        ? ""
        : (data && data.error) ||
          (businessFailed ? tr("Operation failed") : `HTTP ${resp.status}`),
    };
  }

  function clearAllSensitiveState() {
    state.identitySeq += 1;
    stopEventStream();
    lastStatusFetch.clear();
    state.refreshInFlight = 0;
    deferredRefreshPending = deferredRenderPending = false;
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
    state.telemetryHistory = null;
    state.scripts = ["None"];
    state.cats = ["*"];
    state.orphans = null;
    state.specialMeta = null;
    window.NZB_VIEWS_CONFIG?.resetSettingsSearch?.();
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
    state.searchQuery = "";
    state.searchType = "search";
    state.searchCat = "";
    state.searchUrlQuery = "";
    state.searchSeason = "";
    state.searchEp = "";
    state.searchImdbId = "";
    state.searchTvdbId = "";
    state.searchRageId = "";
    state.searchTraktId = "";
    state.searchMazeId = "";
    state.searchTmdbId = "";
    state.searchCaps = null;
    state.searchCapsLoading = false;
    state.searchCapsLoaded = false;
    state.searchOffset = 0;
    state.searchData = null;
    state.searchLoading = false;
    state.searchError = "";
    state.lastSyncAt = null;
    state.lastSyncError = "";
    state.csrfToken = "";
    if (leavingConfig) closeModal(true);
    state.dirtyForms.clear();
    window.NZB_VIEWS_CONFIG?.resetEditors?.();

    if (window.NZB_VIEWS_MAIN && typeof window.NZB_VIEWS_MAIN.resetSensitiveViewState === "function") {
      window.NZB_VIEWS_MAIN.resetSensitiveViewState();
    }

    // Immediately wipe sensitive DOM regions so no stale data from previous identity remains
    for (const id of [
      "queue-body",
      "queue-postproc",
      "history-body",
      "search-body",
      "files-body",
      "config-content",
      "status-content",
      "panel-wizard",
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
    state.authError = reason || tr("HTTP 401 Unauthorized");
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
        : route.tab === "search"
        ? `/search${state.searchUrlQuery}`
        : `/${route.tab}`;
    return `${BASE}${p}`;
  }

  // Browser reload/close only supports a native confirmation. SPA navigation
  // can instead submit through each existing save path, including its validation.
  window.addEventListener("beforeunload", (ev) => {
    if (!state.dirtyForms.size) return;
    ev.preventDefault();
    ev.returnValue = "";
  });

  let leavingConfig = false;
  async function confirmDrafts() {
    if (leavingConfig) return false;
    leavingConfig = true;
    const identity = state.identitySeq;
    try {
      const choice = await new Promise(resolve => {
        const choose = (value) => () => {
          closeModal();
          resolve(value);
          return true;
        };
        window.NZB_APP.openModal({
          title: tr("Unsaved changes"),
          bodyEl: tr("Save your changes before leaving?"),
          onClose: () => resolve("stay"),
          actions: [
            { label: tr("Keep editing"), className: "secondary" },
            { label: tr("Discard changes"), intent: "discard", onClick: choose("discard") },
            { label: tr("Save Changes"), className: "primary", onClick: choose("save") },
          ],
        });
      });
      if (choice === "stay" || identity !== state.identitySeq) return false;
      for (const form of [...state.dirtyForms]) {
        if (!state.dirtyForms.has(form)) continue;
        if (choice === "save" && !pendingSaves.has(form)) {
          if (form.requestSubmit) form.requestSubmit();
          else form.querySelector("[data-spec-save]")?.click();
        }
        // Invalid fields prevent submit synchronously. Never wait for an event
        // that won't arrive, or navigate after a failed/partial save.
        await pendingSaves.get(form);
        if (identity !== state.identitySeq) return false;
        if (choice === "save" && state.dirtyForms.has(form)) return false;
      }
      if (choice === "discard") state.dirtyForms.clear();
      return !state.dirtyForms.size;
    } finally {
      leavingConfig = false;
    }
  }

  let historyPosition = window.history?.state?.nzPosition ?? 0;
  async function navigate(tab, configSection = null, push = true, onArrive = null) {
    const next = {
      tab,
      configSection: configSection || state.route.configSection || "general",
    };
    const identity = state.identitySeq;
    const targetPosition = window.history.state?.nzPosition;
    if (routeToPath(next) !== routeToPath(state.route) && state.route.tab === "config") {
      if (leavingConfig || (state.dirtyForms.size && !(await confirmDrafts()))) return false;
      if (identity !== state.identitySeq) return false;
      window.NZB_VIEWS_CONFIG?.resetEditors?.();
      document.getElementById("config-content")?.replaceChildren();
    }
    state.route = next;
    if (!push && Number.isInteger(targetPosition)) historyPosition = targetPosition;
    if (push) {
      const targetUrl = routeToPath(next);
      if (window.location.pathname + window.location.search !== targetUrl) {
        window.history.pushState({ ...next, nzPosition: ++historyPosition }, "", targetUrl);
      }
    }
    updateActivePanels();
    await refreshActiveView(true);
    if (state.route === next && identity === state.identitySeq) onArrive?.();
    return true;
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

  /* Shared Declarative Form, Option, Pagination & Action Helpers */
  const PRIORITY_LEVELS = [
    [2, "Force"],
    [1, "High"],
    [0, "Normal"],
    [-1, "Low"],
    [-2, "Paused"],
  ];
  const PP_LEVELS = [
    [0, "0 - Download only"],
    [1, "1 - +Repair"],
    [2, "2 - +Unpack"],
    [3, "3 - +Delete archives"],
  ];
  const THEME_OPTIONS = [
    ["auto", "System Auto"],
    ["dark", "Dark"],
    ["light", "Light"],
  ];
  const LANG_OPTIONS = window.NZB_I18N.languages;

  function uiOptions(items, selectedVal) {
    const hasSel = selectedVal !== undefined && selectedVal !== null;
    const selStr = hasSel ? String(selectedVal) : "";
    return (items || [])
      .map((item) => {
        const [v, l] = Array.isArray(item)
          ? item
          : typeof item === "object" && item !== null
          ? [item.value ?? item.v, item.label ?? item.l]
          : [item, item];
        const isSel = hasSel && String(v) === selStr;
        return `<option value="${esc(v)}"${isSel ? " selected" : ""}>${esc(l)}</option>`;
      })
      .join("");
  }

  function priorityOptions({ selected, prefix = null, withCode = true, matchLabel = false } = {}) {
    const list = [];
    if (prefix) list.push(prefix);
    for (const [v, name] of PRIORITY_LEVELS) {
      const label = name === "Paused" ? tr("Pause") : window.NZB_I18N.priority(name);
      list.push([v, withCode ? `${label} (${v})` : label, name]);
    }
    const hasSel = selected !== undefined && selected !== null;
    const selStr = hasSel ? String(selected) : "";
    return list
      .map(([v, label, rawName]) => {
        const isSel = hasSel && (matchLabel ? rawName === selStr : String(v) === selStr);
        return `<option value="${esc(v)}"${isSel ? " selected" : ""}>${esc(label)}</option>`;
      })
      .join("");
  }

  function ppOptions({ selected, prefix = null } = {}) {
    const list = PP_LEVELS.map(([value, label]) => [value, tr(label)]);
    if (prefix) list.unshift(prefix);
    return uiOptions(list, selected);
  }

  function tlsVerifyOptions(selected = 2, wizardStyle = false) {
    const opts = wizardStyle
      ? [
          [2, tr("Medium (Chain + Hostname)")],
          [3, tr("Strict")],
          [1, tr("Minimal")],
          [0, tr("Disabled")],
        ]
      : [
          [3, tr("Strict (3)")],
          [2, tr("Medium (2)")],
          [1, tr("Minimal (1)")],
          [0, tr("Disabled (0)")],
        ];
    return uiOptions(opts, selected);
  }

  function secretControl(input, label) {
    const action = label ? tr("Show plaintext") + " · " + label : tr("Show plaintext");
    return `<div class="secret-control">${input}<button type="button" class="plain secret-toggle" aria-label="${esc(action)}" aria-pressed="false"><svg class="icon" aria-hidden="true"><use href="#i-eye"></use></svg></button></div>`;
  }

  function setSecretVisible(input, visible) {
    if ((input.type === "text") === visible) return;
    const button = input.nextElementSibling;
    input.type = visible ? "text" : "password";
    button.setAttribute("aria-pressed", String(visible));
    button.querySelector("use").setAttribute("href", visible ? "#i-eye-off" : "#i-eye");
  }

  document.addEventListener("click", event => {
    const button = event.target.closest?.("button.secret-toggle");
    if (!button) return;
    const input = button.previousElementSibling;
    if (input.disabled) return;
    const { selectionStart, selectionEnd, selectionDirection } = input;
    setSecretVisible(input, input.type === "password");
    if (event.detail) input.focus({ preventScroll: true });
    input.setSelectionRange(selectionStart, selectionEnd, selectionDirection);
  });

  document.addEventListener("pointerdown", event => {
    const control = document.activeElement?.closest?.(".secret-control");
    if (control && !control.contains(event.target)) setSecretVisible(control.firstElementChild, false);
  }, true);
  document.addEventListener("focusout", event => {
    const control = event.target.closest?.(".secret-control");
    if (control && event.relatedTarget && !control.contains(event.relatedTarget)) {
      setSecretVisible(control.firstElementChild, false);
    }
  });

  function maskSecrets(root) {
    for (const input of root.querySelectorAll('.secret-control > input[type="text"]')) setSecretVisible(input, false);
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) maskSecrets(document);
  });
  document.addEventListener("reset", event => maskSecrets(event.target));
  window.addEventListener("pagehide", () => maskSecrets(document));
  window.addEventListener("blur", () => maskSecrets(document));

  function labeledField({ id, label = "", labelHtml = "", style, help, type }, input) {
    const lblStyle = style ? ` style="${esc(style)}"` : "";
    const spanHtml = `<span>${labelHtml || esc(label)}</span>`;
    if (type === "password") input = secretControl(input, label);
    if (help && id) {
      const button = `<button type="button" class="plain field-help" aria-label="${esc(label)} · ${esc(tr("Help"))}" title="${esc(help)}"><span aria-hidden="true">i</span></button>`;
      return `<div class="field"${lblStyle}><span class="field-heading"><label for="${esc(id)}">${labelHtml || esc(label)}</label>${button}</span>${input}</div>`;
    }
    if (type === "password" && id) {
      return `<div class="field"${lblStyle}><span><label for="${esc(id)}">${labelHtml || esc(label)}</label></span>${input}</div>`;
    }
    return `<label class="field"${lblStyle}>${spanHtml}${input}</label>`;
  }

  function uiField(opts) {
    const {
      id,
      type = "text",
      value = "",
      placeholder = opts.example ? tr("e.g. {example}", { example: opts.example }) : "",
      min,
      max,
      required = false,
      readonly = false,
      disabled = false,
      autocomplete,
      accept,
      multiple = false,
      param,
      trim = false,
      inputStyle,
    } = opts;
    const attrs = [];
    if (id) attrs.push(`id="${esc(id)}"`);
    if (param) attrs.push(`data-param="${esc(param)}"`);
    if (trim) attrs.push(`data-trim="1"`);
    if (placeholder !== undefined && placeholder !== "") attrs.push(`placeholder="${esc(placeholder)}"`);
    if (inputStyle) attrs.push(`style="${esc(inputStyle)}"`);
    if (readonly) attrs.push("readonly");
    if (disabled) attrs.push("disabled");
    if (required) attrs.push("required");
    if (type === "textarea") {
      return labeledField(opts, `<textarea ${attrs.join(" ")}>${esc(value)}</textarea>`);
    }
    attrs.splice(id ? 1 : 0, 0, `type="${esc(type)}"`);
    if (min !== undefined) attrs.push(`min="${esc(min)}"`);
    if (max !== undefined) attrs.push(`max="${esc(max)}"`);
    if (type === "password") attrs.push('spellcheck="false" autocapitalize="off" autocorrect="off"');
    if (autocomplete) attrs.push(`autocomplete="${esc(autocomplete)}"`);
    if (accept) attrs.push(`accept="${esc(accept)}"`);
    if (multiple) attrs.push("multiple");
    if (type !== "file") attrs.push(`value="${esc(value)}"`);
    const input = `<input ${attrs.join(" ")} />`;
    return labeledField(opts, input);
  }

  function uiSelect(opts) {
    const { id, options, selected, optionsHtml, param } = opts;
    const attrs = [];
    if (id) attrs.push(`id="${esc(id)}"`);
    if (param) attrs.push(`data-param="${esc(param)}"`);
    const inner = optionsHtml != null ? optionsHtml : uiOptions(options, selected);
    return labeledField(opts, `<select ${attrs.join(" ")}>${inner}</select>`);
  }

  function uiCheck(opts) {
    const {
      id,
      label = "",
      labelHtml = "",
      checked = false,
      disabled = false,
      type = "checkbox",
      name,
      value,
      className,
      param,
    } = opts;
    const attrs = [];
    if (id) attrs.push(`id="${esc(id)}"`);
    attrs.push(`type="${esc(type)}"`);
    if (name) attrs.push(`name="${esc(name)}"`);
    if (className) attrs.push(`class="${esc(className)}"`);
    if (value !== undefined) attrs.push(`value="${esc(value)}"`);
    if (param) attrs.push(`data-param="${esc(param)}"`);
    if (checked) attrs.push("checked");
    if (disabled) attrs.push("disabled");
    return `<label class="check"><input ${attrs.join(" ")} /><span>${labelHtml || esc(label)}</span></label>`;
  }

  function collectFormEntries(root) {
    if (!root) return [];
    const out = [];
    root.querySelectorAll("[data-param]").forEach((el) => {
      const k = el.dataset.param;
      if (!k) return;
      const v =
        el.type === "checkbox"
          ? el.checked
            ? "1"
            : "0"
          : el.dataset.trim === "1"
          ? el.value.trim()
          : el.value;
      out.push([k, v]);
    });
    return out;
  }

  // set_server upserts by name. Give each new form its own stable key,
  // even for multiple accounts on the same host or in concurrent tabs.
  function newServerId() {
    const bytes = window.crypto.getRandomValues(new Uint8Array(16));
    return "srv-" + Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  }

  function collectFormParams(root) {
    return Object.fromEntries(collectFormEntries(root));
  }

  async function postAction(mode, params = {}, opts = {}) {
    const { okMsg = null, errMsg = null, refresh = true, refreshOnError = true, onSuccess = null } = opts;
    const r = await apiRequest(mode, params, { method: "POST" });
    if (!r.ok) {
      const msg = typeof errMsg === "function" ? errMsg(r) : errMsg || r.error;
      showToast(msg, "danger", true);
      if (refresh && refreshOnError) await refreshActiveView(true);
      return r;
    }
    if (typeof onSuccess === "function") await onSuccess(r);
    if (r.data?.quota_paused && mode === "resume") showToast(tr("Quota reached"), "warn");
    const msg = typeof okMsg === "function" ? okMsg(r) : okMsg;
    if (msg) showToast(msg, "ok");
    if (refresh) await refreshActiveView(true);
    return r;
  }

  function bindActionButtons(root, bindings) {
    if (!root) return;
    for (const b of bindings) {
      root.querySelectorAll(b.selector).forEach((btn) => {
        btn.addEventListener("click", async (ev) => {
          if (b.confirm && !(await b.confirm(btn))) return;
          if (typeof b.onClick === "function") {
            await b.onClick(btn, ev);
            return;
          }
          const params = typeof b.params === "function" ? b.params(btn, ev) : b.params || {};
          if (params === null) return;
          if (b.disableWhileRunning) btn.disabled = true;
          try {
            await postAction(b.mode, params, {
              okMsg: typeof b.okMsg === "function" ? (r) => b.okMsg(r, btn) : b.okMsg,
              errMsg: typeof b.errMsg === "function" ? (r) => b.errMsg(r, btn) : b.errMsg,
              refresh: b.refresh !== false,
              refreshOnError: b.refreshOnError !== false,
              onSuccess: b.onSuccess ? (r) => b.onSuccess(r, btn) : null,
            });
          } finally {
            if (b.disableWhileRunning) btn.disabled = false;
          }
        });
      });
    }
  }

  function renderPager(el, { prevId, nextId, label, hasPrev, hasNext, onPrev, onNext }) {
    if (!el) return;
    el.innerHTML = `
      <button type="button" class="secondary sm" id="${esc(prevId)}" ${hasPrev ? "" : "disabled"}>${esc(tr("Prev"))}</button>
      <span class="muted">${esc(label)}</span>
      <button type="button" class="secondary sm" id="${esc(nextId)}" ${hasNext ? "" : "disabled"}>${esc(tr("Next"))}</button>
    `;
    document.getElementById(prevId)?.addEventListener("click", onPrev);
    document.getElementById(nextId)?.addEventListener("click", onNext);
  }

  function renderPagePager(el, prefix, pageKey, totalPages) {
    renderPager(el, {
      prevId: `${prefix}-prev-page`,
      nextId: `${prefix}-next-page`,
      label: tr("Page {page} / {total}", { page: state[pageKey] + 1, total: totalPages }),
      hasPrev: state[pageKey] > 0,
      hasNext: state[pageKey] + 1 < totalPages,
      onPrev: () => {
        state[pageKey] = Math.max(0, state[pageKey] - 1);
        refreshActiveView(true);
      },
      onNext: () => {
        state[pageKey] = Math.min(totalPages - 1, state[pageKey] + 1);
        refreshActiveView(true);
      },
    });
  }

  function uiTable({ headers, rows = [], rowsHtml = "", emptyText = "", responsive = true, bodyId = "", className = "" }) {
    const hasRows = rowsHtml ? rowsHtml.length > 0 : rows.length > 0;
    if (!hasRows && emptyText) return `<div class="muted">${esc(emptyText)}</div>`;
    const classes = [responsive ? "responsive-cards" : "", className].filter(Boolean).join(" ");
    const cls = classes ? ` class="${esc(classes)}"` : "";
    const bid = bodyId ? ` id="${esc(bodyId)}"` : "";
    const head = headers.map((h) => `<th>${h}</th>`).join("");
    const body = rowsHtml || rows.join("");
    return `<div class="table-wrap"><table${cls}><thead><tr>${head}</tr></thead><tbody${bid}>${body}</tbody></table></div>`;
  }

  // Keep the live controls (including IME state) in place, never serialize drafts
  // into history, preferences, localStorage or a separate credentials cache.
  const pendingSaves = new WeakMap();
  const baselines = new WeakMap();

  function trackConfigForms(host, rssRules) {
    for (const form of host.querySelectorAll("form, [data-spec-row]")) {
      if (baselines.has(form) || !form.querySelector('button[type="submit"], [data-spec-save]') ||
          ["cfg-sort-preview-form", "cfg-proxy-explain-form"].includes(form.id)) continue;
      const snapshot = () => JSON.stringify([
        ...Array.from(form.querySelectorAll("input, select, textarea"), (field) =>
          [field.id, field.type === "checkbox" || field.type === "radio" ? field.checked : field.value, field.validity?.badInput]),
        form.id === "cfg-rss-form" ? rssRules() : null,
      ]);
      let initial = snapshot();
      baselines.set(form, () => { initial = snapshot(); });
      const check = () => {
        if (form.isConnected === false) return;
        if (initial !== snapshot()) state.dirtyForms.add(form);
        else state.dirtyForms.delete(form);
      };
      form.addEventListener("input", check);
      form.addEventListener("change", check);
      form.addEventListener("ruleschanged", check);
    }
  }

  function formSaved(form) {
    state.dirtyForms.delete(form);
    if (!baselines.has(form)) return;
    maskSecrets(form);
    for (const field of form.querySelectorAll('input[type="password"]')) field.value = "";
    baselines.get(form)();
  }

  function runFormSave(form, save) {
    if (!baselines.has(form)) return save();
    if (pendingSaves.has(form)) return pendingSaves.get(form);
    form.inert = true;
    const task = save().finally(() => {
      pendingSaves.delete(form);
      form.inert = false;
    });
    pendingSaves.set(form, task);
    return task;
  }

  function bindPostForm(formOrId, mode, opts = {}) {
    const form = typeof formOrId === "string" ? document.getElementById(formOrId) : formOrId;
    if (!form) return null;
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const params = typeof opts.params === "function" ? opts.params(form) : collectFormParams(form);
      if (params === null) return;
      return runFormSave(form, async () => {
        const result = await postAction(mode, params, {
          okMsg: typeof opts.okMsg === "function" ? (r) => opts.okMsg(r, params) : opts.okMsg,
          errMsg: opts.errMsg,
          refresh: opts.refresh !== false,
          refreshOnError: !baselines.has(form) && opts.refreshOnError !== false,
          onSuccess: (r) => {
            formSaved(form);
            return opts.onSuccess?.(r, params);
          },
        });
        if (!result.ok) form.showSaveError?.(result);
      });
    });
    return form;
  }

  function bindSearchInput(searchId, searchKey, pageKey) {
    let timer = null;
    document.getElementById(searchId)?.addEventListener("input", (ev) => {
      state[searchKey] = ev.target.value;
      state[pageKey] = 0;
      clearTimeout(timer);
      timer = setTimeout(() => refreshActiveView(true), 180);
    });
  }

  function createSelectionController({ selectAllId, clearBtnId, rowSelector, idDataKey, getSlots, selectedSet, anchorKey, rerender }) {
    document.getElementById(selectAllId)?.addEventListener("change", (ev) => {
      for (const s of getSlots()) {
        if (ev.target.checked) selectedSet.add(s.nzo_id);
        else selectedSet.delete(s.nzo_id);
      }
      rerender();
    });
    document.getElementById(clearBtnId)?.addEventListener("click", () => {
      selectedSet.clear();
      rerender();
    });
    return {
      handleRowClick(ev) {
        const chk = ev.target.closest(rowSelector);
        if (!chk) return false;
        const id = chk.dataset[idDataKey];
        const slots = getSlots();
        const anchorId = state[anchorKey];
        if (ev.shiftKey && anchorId) {
          const idxA = slots.findIndex((s) => s.nzo_id === anchorId);
          const idxB = slots.findIndex((s) => s.nzo_id === id);
          if (idxA >= 0 && idxB >= 0) {
            const [lo, hi] = idxA < idxB ? [idxA, idxB] : [idxB, idxA];
            for (let i = lo; i <= hi; i++) {
              if (chk.checked) selectedSet.add(slots[i].nzo_id);
              else selectedSet.delete(slots[i].nzo_id);
            }
          }
        } else if (chk.checked) {
          selectedSet.add(id);
        } else {
          selectedSet.delete(id);
        }
        state[anchorKey] = id;
        rerender();
        return true;
      },
    };
  }

  function openDeleteConfirmModal({
    title,
    headerHtml,
    names = [],
    listMaxHeight = 140,
    paths = [],
    pathHeadingHtml,
    optionsHtml,
    feedbackId,
    cancelId,
    confirmId,
    confirmLabel,
    triggerEl,
    mode,
    buildParams,
    partialRecordLabel,
    defaultErrMsg,
    onError,
    onSuccess,
    okMsg,
  }) {
    const previewNames = names.slice(0, 8);
    const pathPreview = (paths || []).filter(Boolean).slice(0, 4);
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      ${headerHtml}
      ${
        previewNames.length
          ? `<ul class="mono" style="margin:0;padding-inline-start:1.25rem;max-height:${listMaxHeight}px;overflow:auto;">${previewNames.map((n) => `<li>${esc(window.NZB_I18N.jobText(n))}</li>`).join("")}${names.length > previewNames.length ? `<li>...and ${names.length - previewNames.length} more</li>` : ""}</ul>`
          : ""
      }
      ${pathPreview.length ? `<div class="muted"><strong>${pathHeadingHtml}:</strong><br><span class="mono">${pathPreview.map(path => esc(window.NZB_I18N.jobText(path, "…"))).join("<br>")}</span></div>` : ""}
      ${optionsHtml ? `<div class="detail-box stack">${optionsHtml}</div>` : ""}
      <div id="${feedbackId}" class="field-error" role="alert"></div>
    `;

    openModal({
      title,
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: tr("cancel"), className: "secondary", id: cancelId },
        {
          label: confirmLabel,
          className: "secondary danger",
          id: confirmId,
          onClick: async () => {
            const params = buildParams(wrap);
            const res = await apiRequest(mode, params, { method: "POST" });
            const fb = document.getElementById(feedbackId);
            if (!res.ok) {
              const results = (res.data && res.data.results) || [];
              const partial = results
                .filter((r) => r.record_removed && r.files_requested && !r.files_deleted)
                .map((r) => `${r.name || tr("Job")}: ${partialRecordLabel} (${r.file_error || "error"})`);
              const errMsg = partial.length ? partial.join(" | ") : res.error || defaultErrMsg;
              if (fb) fb.textContent = errMsg;
              showToast(errMsg, "danger", true);
              if (onError) onError(res);
              await refreshActiveView(true);
              return true;
            }
            if (onSuccess) onSuccess(params);
            showToast(okMsg(params.del_files), "ok");
            await refreshActiveView(true);
          },
        },
      ],
    });
  }

  /* Action menu (WAI-ARIA menu button). The popover lives on <body>, not inside the
     trigger's table row, so the periodic re-render of queue/history rows cannot destroy
     an open menu. Items carry their own callbacks; a trigger with data-menu-key can be
     re-rendered while the menu is open and focus still returns to its replacement. */
  let activeMenu = null;

  function menuTrigger(menu) {
    if (menu.trigger && document.contains(menu.trigger)) return menu.trigger;
    return menu.key ? document.querySelector(`[data-menu-key="${CSS.escape(menu.key)}"]`) : null;
  }

  function closeMenu(restoreFocus = true) {
    if (!activeMenu) return null;
    const menu = activeMenu;
    activeMenu = null;
    menu.cleanup();
    menu.pop.remove();
    const trigger = menuTrigger(menu);
    if (trigger) {
      trigger.setAttribute("aria-expanded", "false");
      if (restoreFocus) trigger.focus();
    }
    return trigger;
  }

  function isMenuOpen(key) {
    return !!(activeMenu && key && activeMenu.key === key);
  }

  // listbox: true turns the same popover into a value picker for custom selects:
  // options instead of menu items, aligned under the trigger at least as wide as it,
  // with focus starting on the current value.
  function openMenu(trigger, items, { label = "", listbox = false, align = "auto" } = {}) {
    if (!trigger) return;
    const key = trigger.dataset.menuKey || trigger.id || "";
    if (activeMenu && (activeMenu.trigger === trigger || (key && activeMenu.key === key))) {
      closeMenu(true);
      return;
    }
    closeMenu(false);

    const pop = document.createElement("div");
    pop.className = listbox ? "menu-pop select-pop" : "menu-pop";
    pop.setAttribute("role", listbox ? "listbox" : "menu");
    pop.setAttribute("aria-label", label || trigger.getAttribute("aria-label") || trigger.textContent.trim());
    for (const item of items) {
      if (!item) continue;
      if (item.sep) {
        if (pop.lastElementChild && !pop.lastElementChild.classList.contains("menu-sep")) {
          const sep = document.createElement("div");
          sep.className = "menu-sep";
          sep.setAttribute("role", "separator");
          pop.appendChild(sep);
        }
        continue;
      }
      if (item.heading) {
        const h = document.createElement("div");
        h.className = "menu-heading";
        h.setAttribute("role", "presentation");
        h.textContent = item.heading;
        pop.appendChild(h);
        continue;
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `plain menu-item${item.tone ? " tone-" + item.tone : ""}`;
      btn.setAttribute("role", listbox ? "option" : "menuitem");
      if (listbox) btn.setAttribute("aria-selected", item.selected ? "true" : "false");
      btn.tabIndex = -1;
      const text = document.createElement("span");
      text.textContent = item.label;
      btn.appendChild(text);
      if (item.hint) {
        const hint = document.createElement("span");
        hint.className = "menu-hint";
        hint.textContent = item.hint;
        btn.appendChild(hint);
      }
      if (item.disabled) btn.setAttribute("aria-disabled", "true");
      btn.addEventListener("click", () => {
        if (item.disabled) return;
        const liveTrigger = closeMenu(true);
        if (item.onSelect) item.onSelect(liveTrigger || trigger);
      });
      pop.appendChild(btn);
    }
    if (pop.lastElementChild && pop.lastElementChild.classList.contains("menu-sep")) pop.lastElementChild.remove();

    document.body.appendChild(pop);
    const place = () => {
      const anchor = menuTrigger(activeMenu || { trigger, key });
      if (!anchor) return;
      const r = anchor.getBoundingClientRect();
      const vw = document.documentElement.clientWidth;
      const vh = window.innerHeight;
      const margin = 8;
      const gap = 4;
      const maxWidth = Math.max(0, vw - 2 * margin);
      if (listbox) pop.style.minWidth = `${Math.min(r.width, maxWidth)}px`;

      // Keep the trigger visible even when a long list cannot fit on either side.
      const below = vh - margin - r.bottom - gap;
      const above = r.top - gap - margin;
      const up = pop.getBoundingClientRect().height > below && above > below;
      pop.style.maxHeight = `${Math.max(0, up ? above : below)}px`;

      // Measure after constraining height so the scrollbar is included.
      const { width, height } = pop.getBoundingClientRect();
      const start = listbox || align === "start" || (align === "auto" && r.left + r.width / 2 < vw / 2);
      const left = start ? r.left : r.right - width;
      pop.style.left = `${Math.max(margin, Math.min(left, vw - width - margin))}px`;
      pop.style.top = `${up ? r.top - gap - height : r.bottom + gap}px`;
    };

    const enabledItems = () => Array.from(pop.querySelectorAll(".menu-item:not([aria-disabled='true'])"));
    let typed = "";
    let typedAt = 0;
    const onKey = (ev) => {
      const list = enabledItems();
      const idx = list.indexOf(document.activeElement);
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        closeMenu(true);
      } else if (ev.key === "Tab") {
        // Stop here so a surrounding modal's focus trap does not also act on it.
        ev.preventDefault();
        ev.stopPropagation();
        closeMenu(true);
      } else if (ev.key.length === 1 && ev.key !== " " && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        // Type-ahead: jump to the next item starting with what was typed.
        ev.preventDefault();
        ev.stopPropagation();
        const now = performance.now();
        typed = now - typedAt > 700 ? ev.key.toLowerCase() : typed + ev.key.toLowerCase();
        typedAt = now;
        const order = list.slice(idx + 1).concat(list.slice(0, idx + 1));
        const hit = order.find((el) => el.textContent.trim().toLowerCase().startsWith(typed));
        if (hit) hit.focus();
      } else if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (list.length) list[(idx + 1) % list.length].focus();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        if (list.length) list[(idx - 1 + list.length) % list.length].focus();
      } else if (ev.key === "Home" || ev.key === "End") {
        ev.preventDefault();
        if (list.length) list[ev.key === "Home" ? 0 : list.length - 1].focus();
      }
    };
    const onPointer = (ev) => {
      if (pop.contains(ev.target)) return;
      const t = menuTrigger(activeMenu || { trigger, key });
      if (t && t.contains(ev.target)) return;
      if (t && t._selectLabels && t._selectLabels.some((lab) => lab.contains(ev.target))) return;
      closeMenu(false);
    };
    const onScroll = (ev) => {
      if (ev.target instanceof Node && pop.contains(ev.target)) return;
      closeMenu(false);
    };
    const onResize = () => closeMenu(false);
    pop.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointer, true);
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", onResize);
    activeMenu = {
      pop,
      trigger,
      key,
      listbox,
      cleanup() {
        document.removeEventListener("pointerdown", onPointer, true);
        window.removeEventListener("scroll", onScroll, true);
        window.removeEventListener("resize", onResize);
      },
    };
    trigger.setAttribute("aria-expanded", "true");
    place();
    const current = listbox ? pop.querySelector(".menu-item[aria-selected='true']:not([aria-disabled='true'])") : null;
    const first = current || enabledItems()[0];
    if (first) {
      first.focus();
      if (current) current.scrollIntoView({ block: "nearest" });
    }
  }

  /* Custom select. Native popups cannot follow the active theme, and a page that mixes
     them with the app's own menus looks like two products, so every single-choice
     <select> is shown through one themed trigger that opens the shared popover as a
     listbox. The <select> stays in the DOM as the source of truth: ids, labels, .value,
     change listeners and form reads are untouched. Opt out with data-native. */
  const nativeSelectValue = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
  const nativeSelectIndex = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "selectedIndex");
  let selectSeq = 0;

  function syncSelectTrigger(sel) {
    const trigger = sel._selectTrigger;
    if (!trigger) return;
    const valueEl = trigger.firstElementChild;
    const index = nativeSelectIndex.get.call(sel);
    valueEl.textContent = "";
    // Every option sits in the same grid cell, only the current one visible, so the
    // trigger is as wide as its longest option and never resizes when the value does.
    Array.from(sel.options).forEach((opt, i) => {
      const span = document.createElement("span");
      span.textContent = opt.textContent;
      if (i === index) span.className = "select-current";
      else span.setAttribute("aria-hidden", "true");
      valueEl.appendChild(span);
    });
    trigger.disabled = sel.disabled;
    trigger.hidden = sel.hidden;
    for (const attr of ["style", "title", "aria-invalid"]) {
      const v = sel.getAttribute(attr);
      if (v == null) trigger.removeAttribute(attr);
      else trigger.setAttribute(attr, v);
    }
  }

  function openSelectList(sel) {
    const trigger = sel._selectTrigger;
    if (!trigger || sel.disabled) return;
    const index = nativeSelectIndex.get.call(sel);
    const items = Array.from(sel.options).map((opt, i) =>
      opt.hidden
        ? null
        : {
            label: opt.textContent,
            selected: i === index,
            disabled: opt.disabled,
            onSelect: () => {
              if (!sel.isConnected || i === nativeSelectIndex.get.call(sel)) return;
              nativeSelectIndex.set.call(sel, i);
              syncSelectTrigger(sel);
              sel.dispatchEvent(new Event("input", { bubbles: true }));
              sel.dispatchEvent(new Event("change", { bubbles: true }));
            },
          }
    );
    openMenu(trigger, items, { listbox: true, label: trigger.getAttribute("aria-label") || "" });
  }

  function enhanceSelect(sel) {
    if (sel._selectTrigger || sel.multiple || sel.size > 1 || sel.hasAttribute("data-native")) return;
    const labels = Array.from(sel.labels || []);
    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "plain select-trigger";
    trigger.setAttribute("role", "combobox");
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    trigger.innerHTML = `<span class="select-value"></span><svg class="icon select-chevron" aria-hidden="true"><use href="#i-chevron"/></svg>`;
    if (sel.id) trigger.dataset.menuKey = `select:${sel.id}`;
    // Name the trigger after the select's label (a wrapping label.field names it by its
    // <span>, so the option texts inside the label are not read as part of the name).
    const nameIds = labels.map((lab) => {
      const target = lab.contains(sel) ? lab.querySelector(":scope > span") || lab : lab;
      if (!target.id) target.id = `select-label-${++selectSeq}`;
      return target.id;
    });
    if (nameIds.length) trigger.setAttribute("aria-labelledby", nameIds.join(" "));
    else if (sel.getAttribute("aria-label")) trigger.setAttribute("aria-label", sel.getAttribute("aria-label"));

    sel._selectTrigger = trigger;
    trigger._selectLabels = labels;
    sel.classList.add("select-native");
    sel.tabIndex = -1;
    sel.setAttribute("aria-hidden", "true");
    // Insert the visible trigger BEFORE the hidden <select> so a wrapping <label>
    // targets the custom button as its labeled control instead of popping up the
    // native OS <select> menu when clicking the label title.
    sel.insertAdjacentElement("beforebegin", trigger);
    syncSelectTrigger(sel);

    // Code that sets .value / .selectedIndex directly must still update the trigger.
    Object.defineProperty(sel, "value", {
      configurable: true,
      get: () => nativeSelectValue.get.call(sel),
      set: (v) => {
        nativeSelectValue.set.call(sel, v);
        syncSelectTrigger(sel);
      },
    });
    Object.defineProperty(sel, "selectedIndex", {
      configurable: true,
      get: () => nativeSelectIndex.get.call(sel),
      set: (v) => {
        nativeSelectIndex.set.call(sel, v);
        syncSelectTrigger(sel);
      },
    });
    new MutationObserver(() => syncSelectTrigger(sel)).observe(sel, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["disabled", "hidden", "style", "title", "aria-invalid", "selected", "label"],
    });

    trigger.addEventListener("click", () => openSelectList(sel));
    trigger.addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        ev.preventDefault();
        openSelectList(sel);
      }
    });
    // Explicit <label for="sel-id"> still targets the hidden <select>; intercept so it
    // opens the themed dropdown instead of triggering any native control behavior.
    for (const lab of labels) {
      if (lab.htmlFor && lab.htmlFor === sel.id) {
        lab.addEventListener("click", (ev) => {
          if (trigger.contains(ev.target)) return;
          ev.preventDefault();
          trigger.focus();
          openSelectList(sel);
        });
      }
    }
    // Never allow programmatic focus or synthetic clicks on the hidden <select> to
    // open a native OS dropdown; always route to the visible custom trigger.
    sel.focus = () => trigger.focus();
    sel.addEventListener("mousedown", (ev) => ev.preventDefault());
    sel.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      trigger.focus();
      openSelectList(sel);
    });
    sel.addEventListener("focus", () => trigger.focus());
  }

  function enhanceSelectsIn(node) {
    if (!(node instanceof Element)) return;
    if (node.tagName === "SELECT") enhanceSelect(node);
    else node.querySelectorAll("select").forEach(enhanceSelect);
  }

  new MutationObserver((records) => {
    for (const r of records) r.addedNodes.forEach(enhanceSelectsIn);
  }).observe(document.documentElement, { childList: true, subtree: true });
  if (document.body) enhanceSelectsIn(document.body);
  else document.addEventListener("DOMContentLoaded", () => enhanceSelectsIn(document.body));

  /* Accessible Modal with inert background, focus trap, Escape & focus restore */
  let activeModal = null;

  function openModal({ title, bodyEl, actions = [], triggerEl = null, onClose = null }) {
    closeMenu(false);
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
    h2.textContent = window.NZB_I18N.jobText(title);
    const xBtn = document.createElement("button");
    xBtn.type = "button";
    xBtn.className = "secondary sm";
    xBtn.setAttribute("aria-label", tr("Close dialog"));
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
    // Action contract: optional alternative | safe exit, primary decision.
    // Build in reading order so keyboard navigation never depends on CSS order.
    const alternative = act => act.intent === "discard" || act.intent === "alternate";
    const ordered = [...actions.filter(alternative), ...actions.filter(act => !alternative(act))];
    let safeExit;
    for (const act of ordered) {
      const btn = document.createElement("button");
      btn.type = act.type || "button";
      if (alternative(act)) {
        btn.className = "secondary";
        btn.dataset.alternative = act.intent;
      } else {
        btn.className = act.className || "secondary";
        if (!act.onClick) safeExit ??= btn;
      }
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
        const focusables = Array.from(dialog.querySelectorAll(
          "a[href], button, input, select, textarea, [tabindex]"
        )).filter(el => el.tabIndex >= 0 && !el.matches(":disabled") && el.getClientRects().length);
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

    // Never focus a destructive confirmation or the header close button by default.
    const confirmation = footer.querySelector(".danger, .warn, .caution");
    const editor = !confirmation && Array.from(bodyWrap.querySelectorAll(
      'input:not([type="hidden"]), select, textarea, button.select-trigger'
    )).find(el => !el.matches(":disabled, [readonly]") && el.getClientRects().length);
    (editor || safeExit || xBtn).focus();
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
    setServerUiDefaults({ theme: info.ui_theme, mode: info.color_scheme, language: info.language });

    // Sync server default theme and refresh interval only if user has no explicit local override yet
    if (!hasStoredPrefs) {
      const patch = {};
      if (info.color_scheme) patch.theme = info.color_scheme;
      if (typeof info.ui_refresh_secs === "number") patch.refreshSecs = info.ui_refresh_secs;
      if (Object.keys(patch).length) window.NZB_PREFS.set(patch);
    }

    if (info.credentials_configured === false) {
      state.authStatus = "unauthenticated";
      state.authError =
        info.init_hint ||
        tr("No credentials configured. Run 'nzbrush init' locally or configure api_key / web_username+web_password in nzbrush.toml.");
      stopPolling();
      renderAll();
      return;
    }

    if (info.scope === "invalid") {
      state.authStatus = "invalid_key";
      state.authError = tr("API key rejected by server (HTTP 401). Please check your key and try again.");
      stopPolling();
      renderAll();
      return;
    }

    if (info.scope === "none") {
      state.authStatus = "unauthenticated";
      state.authError = tr("Sign in with an API key or web session to view this NZBrush instance.");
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
          window.history.replaceState({ ...state.route, nzPosition: historyPosition }, "", addUrl);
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
    // A select's value list is open: a re-render now would close it under the pointer.
    if (activeMenu && activeMenu.listbox) return true;
    const ae = document.activeElement;
    if (!ae) return false;
    const tag = ae.tagName;
    const field = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || ae.classList.contains("select-trigger");
    if (field && ae.closest("#config-content, #panel-add, #panel-wizard, #status-content")) {
      return true;
    }
    // renderConfig preserves a dirty editor independently. Do not block the
    // live status header for the entire time a draft exists.
    return false;
  }

  let isPointerDown = false;
  let deferredRefreshPending = false;
  let deferredRenderPending = false;

  function hasActiveSelectionInActivePanel() {
    if (typeof window.getSelection !== "function") return false;
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || !String(sel.toString() || "").length) return false;
    const panel = document.getElementById(`panel-${state.route.tab}`);
    if (!panel || panel.hidden) return false;
    const nodeInPanel = (node) => {
      if (!node) return false;
      const el = node.nodeType === 1 ? node : node.parentNode;
      return Boolean(el && typeof panel.contains === "function" && panel.contains(el));
    };
    return nodeInPanel(sel.anchorNode) || nodeInPanel(sel.focusNode);
  }

  function shouldDeferBackgroundUpdate() {
    return isPointerDown || hasActiveSelectionInActivePanel() || hasActiveInlineEdit();
  }

  function flushDeferredUpdates() {
    if (shouldDeferBackgroundUpdate()) return;
    if (deferredRenderPending) {
      deferredRenderPending = false;
      renderAll();
    }
    if (deferredRefreshPending) {
      deferredRefreshPending = false;
      if (!document.hidden && !activeModal && state.authStatus === "authenticated") {
        refreshActiveView(false);
      }
    }
  }

  document.addEventListener("pointerdown", () => {
    isPointerDown = true;
  }, true);
  const clearPointerDown = () => {
    if (!isPointerDown) return;
    isPointerDown = false;
    setTimeout(flushDeferredUpdates, 0);
  };
  document.addEventListener("pointerup", clearPointerDown, true);
  document.addEventListener("pointercancel", clearPointerDown, true);
  window.addEventListener("blur", clearPointerDown);
  document.addEventListener("selectionchange", () => {
    if (deferredRenderPending || deferredRefreshPending) {
      setTimeout(flushDeferredUpdates, 0);
    }
  });
  document.addEventListener("focusout", () => {
    if (deferredRenderPending || deferredRefreshPending) {
      setTimeout(flushDeferredUpdates, 0);
    }
  });

  const RATE_SAMPLE_MIN_GAP_MS = 500;
  const ETA_WINDOW_MS = 5000;
  // Keep the baseline through the 15s SSE reconciliation gap during stalls.
  const MIN_BASELINE_EXPIRY_MS = 20000;

  // Samples belong to the current queue snapshot and die with it on logout.
  // Interpolate only the boundary interval so uneven polls don't bias averages.
  function sampleRate(previous, bytes, now, refreshSecs) {
    if (!Number.isFinite(bytes)) return null;
    const points = previous?.points || [];
    const last = points[points.length - 1];
    if (!last || now < last.ms || bytes < last.bytes ||
        now - last.ms > Math.max(MIN_BASELINE_EXPIRY_MS, (refreshSecs || 2) * 3000)) {
      return { points: [{ ms: now, bytes }] };
    }
    if (now - last.ms < RATE_SAMPLE_MIN_GAP_MS) return previous;
    points.push({ ms: now, bytes });
    while (points.length > 2 && points[1].ms <= now - ETA_WINDOW_MS) points.shift();
    function average(windowMs) {
      const cutoff = Math.max(points[0].ms, now - windowMs);
      const i = points.findIndex((p) => p.ms > cutoff);
      const a = points[i - 1], b = points[i];
      const start = a.bytes + (b.bytes - a.bytes) * (cutoff - a.ms) / (b.ms - a.ms);
      return (bytes - start) * 1000 / (now - cutoff);
    }
    return { points, bps: average(3000), etaBps: average(ETA_WINDOW_MS) };
  }

  // Download counters restart with the stream, even when the job ID is reused.
  // Old servers and jobs without a live stream only have durable file progress.
  function slotRateStream(slot) {
    return Number.isFinite(slot?.download_counter) && typeof slot.download_stream_id === "string"
      ? slot.download_stream_id || null : null;
  }

  function sampleJobRates(queue, previous, refreshSecs) {
    const now = performance.now();
    queue.sampledAtMs = now;
    // Repainting the same queue snapshot must not push its completion time forward.
    queue.etaSampleMs = Date.now();
    if ((queue.activity ?? queue.status) !== "Downloading" || queue.paused || queue.quota_paused) return;
    if (previous?.sampledAtMs == null) previous = null;
    const sameJobs = queue.transfer_key === previous?.transfer_key;
    queue.rate = sampleRate(sameJobs && previous?.rate, queue.download_counter, now, refreshSecs);
    const priorSlots = new Map((previous?.slots || []).map((s) => [s.nzo_id, s]));
    for (const slot of queue.slots || []) {
      if ((slot.activity ?? slot.status) !== "Downloading") continue;
      const prior = priorSlots.get(slot.nzo_id);
      const stream = slotRateStream(slot);
      const baseline = stream === slotRateStream(prior) ? prior?.rate : null;
      const bytes = stream ? slot.download_counter : slot.bytes_downloaded;
      slot.rate = sampleRate(baseline, bytes, now, refreshSecs);
    }
  }

  // Background diagnostics have very different costs and update frequencies.
  // Navigation, user actions and manual refresh always bypass these intervals.
  const lastStatusFetch = new Map();
  function statusDue(mode, intervalMs, force) {
    const now = performance.now();
    if (!force && now - (lastStatusFetch.get(mode) ?? -Infinity) < intervalMs) return false;
    lastStatusFetch.set(mode, now);
    return true;
  }

  async function refreshActiveView(force = false, changes = null) {
    if (state.authStatus !== "authenticated") {
      renderAll();
      return;
    }
    if (state.refreshInFlight && !force) return;
    if (!changes) sseChanges.clear();
    const identity = state.identitySeq;
    state.refreshInFlight += 1;
    try {
      const prefs = window.NZB_PREFS.get();
      const tab = state.route.tab;
      const tasks = [];

      const configChanged = !changes || changes.has("config");
      const historyChanged = !changes || changes.has("history");
      const refreshStatus = tab === "status" &&
        statusDue("fullstatus", 5000, configChanged || historyChanged || changes.has("activity"));
      const speedOnly = changes?.size === 1 && changes.has("speed");
      // The stream supplies speed, but not per-job progress, ETA or disk space.
      // Keep fetching queue rows on Queue and periodically reconcile the status header.
      if (speedOnly && tab !== "queue" && state.queue && !refreshStatus) {
        state.queue.bytespersec = sseLastSnapshot.speed_bps;
        if (state.queue.rate && state.queue.sampledAtMs != null) {
          state.queue.rate = sampleRate(state.queue.rate, sseLastSnapshot.download_counter, performance.now(), prefs.refreshSecs);
        }
        window.NZB_VIEWS_MAIN?.renderHeaderAndAuth();
        return;
      }

      // Fetch the current queue page or a lightweight header.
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
            state.lastSyncError = r.error || tr("Failed to fetch queue");
          }
        })
      );

      // Search needs to know whether any indexer exists before it offers a search box.
      if (tab === "search" && configChanged) {
        tasks.push(
          apiRequest("get_config", {}, { channel: "config" }).then((r) => {
            if (!r.stale && r.ok && r.data && r.data.config) {
              state.config = r.data.config;
              state.searchCapsLoaded = false;
            }
          })
        );
      }

      if (tab === "queue" && state.openFilesJobId) {
        const id = state.openFilesJobId;
        tasks.push(
          apiRequest("get_files", { value: id }, { channel: "files" }).then((r) => {
            if (!r.stale && state.openFilesJobId === id) {
              state.openFilesData = r.ok ? r.data.files || [] : [];
            }
          })
        );
      }

      if (tab === "history" && historyChanged) {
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
              state.lastSyncError = r.error || tr("Failed to fetch history");
            }
          })
        );
      }

      if (tab === "config" && configChanged && (force || !hasActiveInlineEdit())) {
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
        // A configuration change may alter providers and the incomplete directory.
        const invalidate = force || changes?.has("config");
        if (refreshStatus) {
          tasks.push(
            apiRequest("fullstatus", {}, { channel: "status" }).then((r) => {
              if (!r.stale && r.ok && r.data && r.data.status) {
                state.status = r.data.status;
                state.lastSyncAt = Math.floor(Date.now() / 1000);
                state.lastSyncError = "";
              }
            })
          );
        }
        const diagnostics = [
          ["server_stats", "serverStats", 3000, "server_stats"],
          ["telemetry_history", "telemetryHistory", 5000, "telemetry"],
          ["orphans", "orphans", 60000, "orphans"],
          ["get_logs", "logs", 5000, "logs"],
        ];
        for (const [mode, field, interval, channel] of diagnostics) {
          if (!statusDue(mode, interval, invalidate)) continue;
          const params = mode === "get_logs" ? { limit: 120 } : {};
          tasks.push(apiRequest(mode, params, { channel }).then((r) => {
            if (!r.stale && r.ok) state[field] = mode === "orphans" ? r.data.orphans || [] : r.data;
          }));
        }
      }

      await Promise.all(tasks);
      if (identity !== state.identitySeq) return;
      if (!force && shouldDeferBackgroundUpdate()) {
        deferredRenderPending = true;
      } else {
        deferredRenderPending = false;
        if (changes && tasks.length === 1 && tab !== "queue" && tab !== "search") {
          window.NZB_VIEWS_MAIN?.renderHeaderAndAuth();
        } else {
          renderAll();
        }
      }
    } finally {
      if (identity === state.identitySeq) {
        state.refreshInFlight -= 1;
        if (!state.refreshInFlight && sseChanges.size) scheduleSseRefresh();
      }
    }
  }

  const SSE_BACKOFF_MS = [2000, 5000, 15000, 30000];
  const SSE_RECONCILE_MIN_SECS = 15;
  const SSE_REFRESH_MIN_GAP_MS = RATE_SAMPLE_MIN_GAP_MS;
  let sseAbort = null;
  let sseGen = 0;
  let sseReconnectTimer = null;
  let sseRefreshTimer = null;
  let sseStallTimer = null;
  let sseLastRefreshAt = 0;
  let sseBackoffIndex = 0;
  let sseLastSnapshot = null;
  // Merge revisions across bursts and while a previous request is still running.
  const sseChanges = new Set();

  function sseStreamingSupported() {
    return (
      typeof fetch === "function" &&
      typeof AbortController === "function" &&
      typeof TextDecoder === "function"
    );
  }

  function schedulePollTimer() {
    if (state.pollTimer) {
      if (typeof clearInterval === "function") clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
    const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
    if (secs <= 0 || state.authStatus !== "authenticated") return;
    if (typeof setInterval !== "function") return;
    const effectiveSecs = state.sseConnected
      ? Math.max(SSE_RECONCILE_MIN_SECS, secs)
      : Math.max(1, secs);
    state.pollTimer = setInterval(() => {
      if (document.hidden || activeModal) return;
      if (shouldDeferBackgroundUpdate()) {
        deferredRefreshPending = true;
        return;
      }
      refreshActiveView(false);
    }, effectiveSecs * 1000);
  }

  function scheduleSseRefresh() {
    if (document.hidden || activeModal || state.authStatus !== "authenticated") return;
    if (shouldDeferBackgroundUpdate()) {
      deferredRefreshPending = true;
      return;
    }
    if (sseRefreshTimer || typeof setTimeout !== "function") return;
    const waitMs = Math.max(0, SSE_REFRESH_MIN_GAP_MS - (Date.now() - sseLastRefreshAt));
    sseRefreshTimer = setTimeout(() => {
      sseRefreshTimer = null;
      if (document.hidden || activeModal || state.authStatus !== "authenticated") return;
      if (shouldDeferBackgroundUpdate()) {
        deferredRefreshPending = true;
        return;
      }
      if (state.refreshInFlight || !sseChanges.size) return;
      sseLastRefreshAt = Date.now();
      const changes = new Set(sseChanges);
      sseChanges.clear();
      refreshActiveView(false, changes);
    }, waitMs);
  }

  function handleSseEvent(eventName, rawData) {
    if (eventName !== "state" || !rawData) return;
    let snap;
    try {
      snap = JSON.parse(rawData);
    } catch (_) {
      return;
    }
    const prev = sseLastSnapshot;
    sseLastSnapshot = snap;
    if (!prev) return;
    if (snap.config_revision !== prev.config_revision || snap.pending_restart !== prev.pending_restart) {
      sseChanges.add("config");
    }
    if (snap.pp_tick !== prev.pp_tick && snap.pp_running) {
      if (state.route.tab === "queue") sseChanges.add("queue");
      if (state.route.tab === "history" && state.history?.slots?.some(s => s.loaded)) sseChanges.add("history");
    }
    if (snap.history_seq !== prev.history_seq || snap.pp_running !== prev.pp_running ||
        (snap.pp_running && snap.state_seq !== prev.state_seq)) {
      sseChanges.add("history");
    }
    if (snap.paused !== prev.paused || snap.quota_paused !== prev.quota_paused ||
        snap.pp_paused !== prev.pp_paused || snap.active_downloads !== prev.active_downloads ||
        snap.pp_running !== prev.pp_running) {
      sseChanges.add("activity");
    }
    if (snap.state_seq !== prev.state_seq) sseChanges.add("queue");
    if (snap.download_counter !== prev.download_counter || (snap.speed_bps !== prev.speed_bps && Number.isFinite(snap.speed_bps))) {
      sseChanges.add("speed");
      // Identical snapshots are suppressed. Recheck once after the last
      // transfer has left the short window, before the 15s reconciliation.
      if (sseStallTimer) clearTimeout(sseStallTimer);
      sseStallTimer = null;
      if (snap.speed_bps === 0 && snap.active_downloads && Number.isFinite(snap.download_counter)) {
        sseStallTimer = setTimeout(() => {
          sseStallTimer = null;
          if (!sseLastSnapshot?.active_downloads) return;
          sseChanges.add("speed");
          scheduleSseRefresh();
        }, 3500);
      }
    }
    if (sseChanges.size) scheduleSseRefresh();
  }

  function stopEventStream(rearmPoll = false) {
    sseChanges.clear();
    sseGen += 1;
    if (sseReconnectTimer) {
      if (typeof clearTimeout === "function") clearTimeout(sseReconnectTimer);
      sseReconnectTimer = null;
    }
    if (sseStallTimer) clearTimeout(sseStallTimer);
    sseStallTimer = null;
    if (sseRefreshTimer) {
      if (typeof clearTimeout === "function") clearTimeout(sseRefreshTimer);
      sseRefreshTimer = null;
    }
    if (sseAbort) {
      try {
        sseAbort.abort();
      } catch (_) {}
      sseAbort = null;
    }
    sseLastSnapshot = null;
    const wasConnected = state.sseConnected;
    state.sseConnected = false;
    if (wasConnected && rearmPoll) {
      schedulePollTimer();
    }
  }

  function scheduleSseReconnect(gen, idSeq) {
    if (gen !== sseGen || idSeq !== state.identitySeq) return;
    const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
    if (secs <= 0 || state.authStatus !== "authenticated" || document.hidden) return;
    if (typeof setTimeout !== "function") return;
    const delay = SSE_BACKOFF_MS[Math.min(sseBackoffIndex, SSE_BACKOFF_MS.length - 1)];
    sseBackoffIndex = Math.min(sseBackoffIndex + 1, SSE_BACKOFF_MS.length - 1);
    if (sseReconnectTimer) {
      if (typeof clearTimeout === "function") clearTimeout(sseReconnectTimer);
    }
    sseReconnectTimer = setTimeout(() => {
      sseReconnectTimer = null;
      if (gen !== sseGen || idSeq !== state.identitySeq) return;
      connectEventStream(gen, idSeq);
    }, delay);
  }

  async function connectEventStream(gen, idSeq) {
    if (gen !== sseGen || idSeq !== state.identitySeq) return;
    const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
    if (secs <= 0 || state.authStatus !== "authenticated" || document.hidden) return;
    if (!sseStreamingSupported()) return;

    const ctrl = new AbortController();
    sseAbort = ctrl;
    const headers = { Accept: "text/event-stream" };
    if (state.apiKey) {
      headers["X-Api-Key"] = state.apiKey;
    }

    let resp;
    try {
      resp = await fetch(`${BASE}/ui/events`, {
        method: "GET",
        headers,
        credentials: "same-origin",
        cache: "no-store",
        signal: ctrl.signal,
      });
    } catch (_) {
      if (gen !== sseGen || idSeq !== state.identitySeq) return;
      sseAbort = null;
      if (state.sseConnected) {
        state.sseConnected = false;
        schedulePollTimer();
      }
      scheduleSseReconnect(gen, idSeq);
      return;
    }

    if (gen !== sseGen || idSeq !== state.identitySeq) {
      try {
        ctrl.abort();
      } catch (_) {}
      return;
    }

    if (resp.status === 401) {
      stopEventStream(false);
      handleUnauthorized(tr("Authentication required (HTTP 401)"));
      return;
    }
    if (resp.status === 403) {
      stopEventStream(true);
      return;
    }
    if (!resp.ok) {
      sseAbort = null;
      if (state.sseConnected) {
        state.sseConnected = false;
        schedulePollTimer();
      }
      scheduleSseReconnect(gen, idSeq);
      return;
    }
    if (!resp.body || typeof resp.body.getReader !== "function") {
      // Runtime lacks ReadableStream support; keep standard polling fallback active without looping.
      stopEventStream(true);
      return;
    }

    sseBackoffIndex = 0;
    state.sseConnected = true;
    schedulePollTimer();

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let eventName = "message";
    let dataLines = [];

    const processLine = (line) => {
      if (line === "") {
        if (dataLines.length > 0) {
          handleSseEvent(eventName, dataLines.join("\n"));
          dataLines = [];
        }
        eventName = "message";
        return;
      }
      if (line.startsWith(":")) return;
      const colonIdx = line.indexOf(":");
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      let val = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
      if (val.startsWith(" ")) val = val.slice(1);
      if (field === "event") {
        eventName = val || "message";
      } else if (field === "data") {
        dataLines.push(val);
      }
    };

    try {
      while (gen === sseGen && idSeq === state.identitySeq) {
        const { value, done } = await reader.read();
        if (done) break;
        if (gen !== sseGen || idSeq !== state.identitySeq) break;
        buffer += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buffer.search(/\r\n|\r|\n/)) !== -1) {
          const line = buffer.slice(0, idx);
          const sepLen = buffer[idx] === "\r" && buffer[idx + 1] === "\n" ? 2 : 1;
          buffer = buffer.slice(idx + sepLen);
          processLine(line);
        }
      }
    } catch (_) {
      // Network interruption or abort handled below.
    } finally {
      try {
        reader.releaseLock();
      } catch (_) {}
    }

    if (gen !== sseGen || idSeq !== state.identitySeq) return;
    sseAbort = null;
    if (state.sseConnected) {
      state.sseConnected = false;
      schedulePollTimer();
    }
    scheduleSseReconnect(gen, idSeq);
  }

  function startEventStream() {
    const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
    if (secs <= 0 || state.authStatus !== "authenticated" || document.hidden || !sseStreamingSupported()) {
      stopEventStream(true);
      return;
    }
    if (sseAbort || sseReconnectTimer) return;
    sseGen += 1;
    sseBackoffIndex = 0;
    connectEventStream(sseGen, state.identitySeq);
  }

  function startPolling() {
    const secs = Number(window.NZB_PREFS.get().refreshSecs || 0);
    if (secs <= 0 || state.authStatus !== "authenticated") {
      stopPolling();
      return;
    }
    schedulePollTimer();
    if (!document.hidden) {
      startEventStream();
    }
  }

  function stopPolling() {
    stopEventStream(false);
    if (state.pollTimer) {
      if (typeof clearInterval === "function") clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      stopEventStream(false);
    } else if (state.authStatus === "authenticated") {
      refreshActiveView(false);
      startPolling();
    }
  });

  window.addEventListener("popstate", async () => {
    // More than one Back/Forward can arrive while the dialog is open.
    // Restore the previous entry on cancellation without truncating Forward.
    if (leavingConfig) return;
    const next = parseRouteFromLocation();
    await navigate(next.tab, next.configSection, false);
    const actual = window.history.state?.nzPosition;
    if (Number.isInteger(actual) && historyPosition !== actual) {
      window.history.go(historyPosition - actual);
    }
  });

  // Opt-in keyboard shortcuts (strictly ignored when focus is in form fields)
  document.addEventListener("keydown", (ev) => {
    if (!window.NZB_PREFS.get().shortcuts) return;
    if (activeModal || activeMenu) return;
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
      postAction(m);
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

  // Display only. Sort enabled providers first, then by ascending priority
  // within each group. Stable ties preserve the configured order.
  function byServerPriority(list, priorityOf, enabledOf) {
    const rank = (sv) => {
      const n = Number(priorityOf(sv));
      return Number.isFinite(n) ? n : Number.MAX_SAFE_INTEGER;
    };
    return list.slice().sort((a, b) => Number(!!enabledOf(b)) - Number(!!enabledOf(a)) || rank(a) - rank(b));
  }

  window.NZB_APP = {
    byServerPriority,
    state,
    CONFIG_SECTIONS,
    PRIORITY_LEVELS,
    PP_LEVELS,
    get THEME_OPTIONS() { return THEME_OPTIONS.map(([value, label]) => [value, tr(label)]); },
    LANG_OPTIONS,
    esc,
    uiOptions,
    priorityOptions,
    ppOptions,
    tlsVerifyOptions,
    uiField,
    secretControl,
    setSecretVisible,
    uiSelect,
    uiCheck,
    collectFormEntries,
    collectFormParams,
    newServerId,
    postAction,
    bindActionButtons,
    bindPostForm,
    confirmDrafts,
    trackConfigForms,
    runFormSave,
    formSaved,
    renderPager,
    renderPagePager,
    uiTable,
    bindSearchInput,
    createSelectionController,
    openDeleteConfirmModal,
    announce,
    showToast,
    restartDaemon,
    setGlobalError,
    buildUrl,
    apiRequest,
    openModal,
    closeModal,
    openMenu,
    closeMenu,
    isMenuOpen,
    getIdentitySeq: () => state.identitySeq,
    clearAllSensitiveState,
    navigate,
    checkAuthAndBoot,
    loadSharedMetadata,
    refreshActiveView,
    renderAll,
    startPolling,
    stopPolling,
    startEventStream,
    stopEventStream,
    uiThemes: UI_THEMES,
    findUiTheme,
    serverUiTheme,
    currentUiTheme: () => effectiveUiTheme(currentPrefs),
    buildAppearancePanel,
    openAppearanceDialog,
    setServerUiDefaults,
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
    installTooltips();
    state.route = parseRouteFromLocation();
    window.history.replaceState({ ...state.route, nzPosition: historyPosition }, "", window.location.href);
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
