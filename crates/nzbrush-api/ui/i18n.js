(function () {
  const EN = {
    perfTitle: "Performance",
    perfCompare: "Compare performance",
    perfWall: "From last valid article to completion",
    perfPercent: "Last 1%",
    perfLast16: "Last 16 articles",
    perfLatency: "Article latency",
    perfSlowest: "Slowest article",
    perfHedges: "Hedged requests won / sent",
    perfWire: "Data received by hedged requests",
    perfFirstWin: "First winning copy latency",
    perfDisk: "Disk write P95",
    perfDrain: "Waiting for Direct Unpack to finish",
    perfReread: "PAR2 reread",
    perfNote: "Stages may overlap. Tail and latency metrics cover the final download session.",
    appTitle: "NZBrush",
    skipToContent: "Skip to main content",
    appearance: "Appearance",
    appearanceTitle: "Appearance — this browser",
    appearanceScopeBrowser: "Pick a design for this browser only. Each design has its own light and dark palette.",
    appearanceScopeServer: "Default design and colour mode for every browser that has not picked its own.",
    appearanceBrowserOverride: "This browser uses {name}; the server default is {server}.",
    appearanceBrowserPinned: "This browser is pinned to {name} and will not follow later changes to the server default.",
    useServerDefault: "Use server default",
    followServerTheme: "Server default ({name})",
    designTheme: "Design theme",
    colorMode: "Colour mode",
    modeAuto: "Auto",
    modeLight: "Light",
    modeDark: "Dark",
    toggleMode: "Switch to {mode} mode",
    themeServerDefault: "Server default",
    themeThisBrowser: "This browser",
    themeSaved: "Default design set to {name}.",
    modeSaved: "Default colour mode set to {mode}.",
    layoutSidebar: "Sidebar",
    layoutRail: "Nav rail",
    layoutTopnav: "Top bar",
    done: "Done",
    navQueue: "Queue",
    navAdd: "Add NZB",
    navHistory: "History",
    navSearch: "Search",
    navConfig: "Config",
    navStatus: "Status",
    navWizard: "Setup Wizard",
    authRequiredTitle: "Authentication Required",
    authInvalidTitle: "Invalid Credentials",
    authNetworkTitle: "Connection Error",
    authForbiddenTitle: "Restricted Key Scope",
    authHint: "Enter an Admin API key (full queue, history, config), an Add-Only NZB key (can only submit NZBs), or sign in with web username/password if configured.",
    authSaveKey: "Sign In with Key",
    authSwitchId: "Switch Identity",
    authLogout: "Sign Out",
    statusPaused: "Paused",
    statusIdle: "Idle",
    statusDownloading: "Downloading",
    statusPostProcessing: "Post-Processing",
    ppIdle: "PP enabled · idle",
    ppBusy: "{running} running · {waiting} waiting",
    ppPaused: "Paused · {waiting} waiting",
    ppPausedReason: "Post-processing is paused",
    etaUnknown: "Unknown",
    transferRemaining: "Remaining",
    downloadEta: "ETA",
    networkSpeed: "Speed",
    downloadSpeed: "Speed {speed}",
    directUnpackProgress: "Direct Unpack {progress}",
    abortPostProc: "Abort",
    abortPostProcTitle: "Stop post-processing and mark this job Failed. Files already published are kept.",
    abortPostProcSent: "Abort requested",
    downloadedSize: "Downloaded {size}",
    downloadProgress: "{pct}% · {done} / {total}",
    unknownSize: "Unknown size",
    queueCount: "Showing {shown} of {total} jobs",
    filteredQueueCount: "{matched} of {total} jobs match",
    nzbSize: "NZB size {size}",
    jobCount: "{n} jobs",
    historyCount: "{n} entries",
    historyPageCount: "{shown} of {total} entries",
    filteredHistoryCount: "{matched} of {total} entries match",
    metricStatus: "Status",
    freeSpace: "Free space",
    quota: "Quota",
    quotaLeft: "{left} left",
    quotaExhausted: "Used up",
    postProcessing: "Post-processing",
    limitShort: "limit {limit}",
    pausedBecause: "Paused: {reason}",
    syncFailed: "Sync failed",
    account: "Account",
    identityAdminKey: "Signed in with the admin API key",
    identityNzbKey: "Add-only NZB key",
    identitySession: "Signed in as {user}",
    configLocked: "config locked",
    pauseDownloads: "Pause",
    resumeDownloads: "Resume",
    cancelTimer: "Cancel automatic resume",
    pausePp: "Pause post-processing",
    resumePp: "Resume post-processing",
    scanWatch: "Scan watch folder now",
    pollRss: "Poll RSS feeds now",
    more: "More",
    setLimit: "Set",
    reorderQueue: "Reorder queue",
    filterByCategory: "Filter by category",
    allCategories: "All categories",
    categoryFilterOn: "Showing category: {cat}",
    reorderHeading: "Reorder the queue by",
    sortNameAsc: "Name, A → Z",
    sortNameDesc: "Name, Z → A",
    sortSizeAsc: "Size, smallest first",
    sortSizeDesc: "Size, largest first",
    sortAgeAsc: "Post age, oldest first",
    sortAgeDesc: "Post age, newest first",
    sortPriority: "Priority, highest first",
    sortCategory: "Category, A → Z",
    editJob: "Edit",
    showFiles: "Files",
    moveTop: "Move to top",
    moveUp: "Move up",
    moveDown: "Move down",
    moveBottom: "Move to bottom",
    showDetails: "Show details",
    hideDetails: "Hide details",
    retryWithOptions: "Retry with password or NZB",
    archive: "Archive",
    unarchive: "Unarchive",
    cleanUp: "Clean up",
    searchNoIndexerTitle: "No indexer yet",
    searchNoIndexerBody: "Search asks your Newznab indexers for NZBs. Add one under Config → Indexers and the search box appears here.",
    searchNoIndexerCta: "Add an indexer",
    dropNzbTitle: "Drop NZB files to add them to the queue",
    dropNzbHint: "Other files are ignored.",
    dropAdded: "Added {n} NZB file(s) to the queue.",
    dropPartial: "Added {ok} of {n} NZB file(s); {failed} rejected.",
    dropFailed: "No NZB was added: {error}",
    fileSkip: "Skip",
    queueMerge: "Merge jobs",
    queueSplit: "Split out selected files",
    reshapeConfirm: "Replace the selection with new paused jobs? Only unstarted, paused jobs with matching settings and independent media or documents are supported.",
    reshapeConflict: "Check your selection. Pause jobs before they start, match settings and select independent media or documents only. Passwords, archives and PAR2 are not supported.",
    fileSkipSelected: "Skip selected",
    fileSkipHint: "Remove this file from the job: it will not be downloaded, and any part already fetched is discarded.",
    fileSkipConfirmTitle: "Skip {n} file(s)?",
    fileSkipConfirmBody: "They are removed from this job and will not be downloaded. Parts already fetched are discarded. The rest of the job keeps downloading.",
    retryAllFailed: "Retry all failed",
    deletePageEntries: "Delete the {n} entries on this page",
    deleteAllFailed: "Delete all failed",
    deleteAllCompleted: "Delete all completed",
    notMeasured: "Not measured yet",
    refreshNow: "Refresh",
    lastUpdated: "Updated",
    loading: "Loading...",
    retry: "Retry",
    cancel: "Cancel",
    confirm: "Confirm",
    save: "Save",
    delete: "Delete",
    close: "Close",
    stageLabels: {
      Grabbing: "Grabbing NZB",
      Fetching: "Fetching PAR2",
      Queued: "Queued",
      Paused: "Paused",
      Downloading: "Downloading",
      UnpackingLocal: "Unpacking local volumes",
      Idle: "Idle",
      PostProcessing: "Post-processing",
      WaitingPP: "Waiting for post-processing",
      Verifying: "Verifying",
      Repairing: "Repairing",
      Extracting: "Extracting",
      Unpacking: "Extracting",
      Moving: "Publishing files",
      Running: "Running Script",
      RunningScript: "Running Script",
      Completed: "Completed",
      Failed: "Failed",
    },
    configNav: {
      general: "General",
      preferences: "Interface Preferences",
      folders: "Folders",
      server: "Servers",
      categories: "Categories",
      switches: "Switches",
      sorting: "Sorting",
      notify: "Notifications",
      scheduling: "Schedules",
      rss: "RSS",
      nzbsearch: "Indexers",
      proxy: "Proxy",
      special: "Special",
    },
  };

  const languages = [
    ["en", "English"],
    ["zh", "简体中文"],
    ["zh-TW", "繁體中文"],
    ["ja", "日本語"],
    ["ko", "한국어"],
    ["ru", "Русский"],
    ["es", "Español"],
    ["de", "Deutsch"],
    ["fr", "Français"],
    ["nl", "Nederlands"],
    ["pt", "Português"],
    ["it", "Italiano"],
    ["th", "ไทย"],
  ];
  const locales = { en: "en-US", zh: "zh-CN", "zh-TW": "zh-TW", ja: "ja-JP", ko: "ko-KR", ru: "ru-RU", es: "es-ES", de: "de-DE", fr: "fr-FR", nl: "nl-NL", pt: "pt-BR", it: "it-IT", th: "th-TH" };

  function normalize(value) {
    const tag = String(value || "").trim().replaceAll("_", "-").toLowerCase();
    if (/^zh-(hant|tw|hk|mo)(-|$)/.test(tag)) return "zh-TW";
    const code = tag.split("-")[0];
    return Object.hasOwn(locales, code) ? code : "en";
  }

  // Catalogs are served per language (window.NZB_LOCALE_URLS maps code -> versioned URL) and
  // register themselves on window.NZB_LOCALES. English is the source language: no catalog.
  window.NZB_LOCALES = window.NZB_LOCALES || {};
  const loaderScript = document.currentScript;
  const nonce = (loaderScript && loaderScript.nonce) || "";
  const pending = {};
  const etaFormats = new Map();

  function etaCycle() {
    const format = window.NZB_PREFS?.get().etaFormat;
    return format === "clock12" ? "h12" : format === "clock24" ? "h23" : null;
  }
  const isLoaded = (lang) => lang === "en" || Boolean(window.NZB_LOCALES[lang]);

  // Resolves true once the catalog for `lang` is available (loads it on demand).
  function load(lang) {
    lang = normalize(lang);
    if (isLoaded(lang)) return Promise.resolve(true);
    const url = window.NZB_LOCALE_URLS && window.NZB_LOCALE_URLS[lang];
    if (!url || typeof document.createElement !== "function") return Promise.resolve(false);
    if (!pending[lang]) {
      pending[lang] = new Promise((resolve) => {
        const el = document.createElement("script");
        el.nonce = nonce;
        el.src = url;
        el.onload = () => resolve(isLoaded(lang));
        el.onerror = () => {
          delete pending[lang];
          el.remove();
          resolve(false);
        };
        document.head.appendChild(el);
      });
    }
    return pending[lang];
  }

  // The server renders its own language's catalog in <head>. When this browser prefers another
  // language, pull that catalog in synchronously so the first render is already translated.
  (function preloadPreferredLanguage() {
    if (!nonce || document.readyState !== "loading" || typeof document.write !== "function") return;
    let stored = "";
    try {
      stored = (JSON.parse(localStorage.getItem("nzbrush_ui_prefs_v2") || "null") || {}).lang || "";
    } catch (_) {}
    const lang = normalize(stored || document.documentElement.lang);
    const url = window.NZB_LOCALE_URLS && window.NZB_LOCALE_URLS[lang];
    if (!isLoaded(lang) && url) document.write(`<script nonce="${nonce}" src="${url}"><\/script>`);
  })();

  // Only translate UI strings. Keep server values, user data and API tokens intact.
  function translate(source, lang) {
    const catalog = window.NZB_LOCALES?.[lang];
    return catalog && Object.hasOwn(catalog, source) ? catalog[source] : source;
  }

  function formatScaled(value, base, units, reference = 0) {
    if (!Number.isFinite(value) || value <= 0) return `0 ${units[0]}`;
    // Near a limit like 1 MiB/s keep its unit on both sides of the boundary.
    // Only the unit follows the limit. The displayed number is always measured.
    let scale = reference > 0 && Math.abs(value - reference) <= reference * 0.1 ? reference : value;
    let idx = 0;
    while (scale >= base && idx < units.length - 1) {
      scale /= base;
      value /= base;
      idx++;
    }
    return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[idx]}`;
  }

  window.NZB_I18N = {
    languages,
    normalize,
    load,
    isLoaded,
    // Only filter display text. Keep identifiers intact in requests and DOM bindings.
    jobText(value, replacement) {
      return String(value ?? "").replace(/(?:nzo_id=)?NZBrush_nzo_[a-f0-9]{32}(?:_\d+)?/gi, () => replacement ?? this.t("Job"));
    },
    getLang() {
      return normalize(window.NZB_PREFS?.get().lang || document.documentElement.lang);
    },
    // Render caches key on this instead of getLang(): it changes when a pending catalog
    // arrives, so markup rendered with the English fallback is rebuilt in that language.
    renderKey() {
      const lang = this.getLang();
      return isLoaded(lang) ? lang : `${lang}~pending`;
    },
    locale(lang = this.getLang()) {
      return locales[normalize(lang)];
    },
    t(key, values) {
      const source = Object.hasOwn(EN, key) && typeof EN[key] === "string" ? EN[key] : key;
      const label = translate(source, this.getLang());
      return values ? label.replace(/\{(\w+)\}/g, (_, name) => values[name]) : label;
    },
    // Only known diagnostic messages have translations. Preserve arbitrary server output.
    message(source) {
      return translate(source, this.getLang());
    },
    settingLabel(key, lang, section = false) {
      const source = section ? EN.configNav[key] : (typeof EN[key] === "string" ? EN[key] : key);
      return translate(source, lang).replace("{column}", translate("Age / Script", lang));
    },
    configLabel(section) {
      return Object.hasOwn(EN.configNav, section) ? this.t(EN.configNav[section]) : section;
    },
    priority(name) {
      return ["Force", "High", "Normal", "Low", "Paused"].includes(name) ? this.t(name) : name;
    },
    stageLabel(raw) {
      const s = String(raw || "");
      return Object.hasOwn(EN.stageLabels, s)
        ? this.t(EN.stageLabels[s])
        : this.t("Unknown stage ({stage})", { stage: s });
    },
    formatBytes(bytes, forceUnit, reference = 0) {
      const n = Number(bytes || 0);
      const prefs = window.NZB_PREFS ? window.NZB_PREFS.get() : {};
      const binary = (forceUnit || prefs.sizeUnit || "binary") === "binary";
      const base = binary ? 1024 : 1000;
      const units = binary ? ["B", "KiB", "MiB", "GiB", "TiB"] : ["B", "KB", "MB", "GB", "TB"];
      return formatScaled(n, base, units, reference);
    },
    formatSpeed(bps, limitBps = 0) {
      const n = Number(bps || 0);
      const prefs = window.NZB_PREFS ? window.NZB_PREFS.get() : {};
      if (prefs.speedUnit === "bits") {
        const units = ["bit/s", "Kbit/s", "Mbit/s", "Gbit/s"];
        return formatScaled(n * 8, 1000, units, limitBps * 8);
      }
      return `${this.formatBytes(n, undefined, limitBps)}/s`;
    },
    scriptOptions(scripts) {
      return (scripts || ["None"]).map((name) => [name, name === "None" ? this.t("None (Disabled)") : name]);
    },
    formatQuotaWait(secs) {
      const seconds = Math.max(0, Math.ceil(Number(secs) || 0));
      const unit = (n, unit) => new Intl.NumberFormat(this.locale(), { style: "unit", unit, unitDisplay: "short" }).format(n);
      if (seconds < 60) return unit(seconds, "second");
      // Round up so the displayed wait never suggests retrying before a slot is available.
      const minutes = Math.ceil(seconds / 60);
      if (minutes < 60) return unit(minutes, "minute");
      const hours = unit(Math.floor(minutes / 60), "hour");
      return minutes % 60 ? `${hours} ${unit(minutes % 60, "minute")}` : hours;
    },
    formatDuration(secs) {
      const s = Math.max(0, Math.floor(Number(secs || 0)));
      const h = Math.floor(s / 3600);
      const m = Math.floor((s % 3600) / 60);
      const rem = s % 60;
      if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m ${String(rem).padStart(2, "0")}s`;
      if (m > 0) return `${m}m ${String(rem).padStart(2, "0")}s`;
      return `${rem}s`;
    },
    etaLabel() {
      return etaCycle() ? this.t("Estimated finish") : this.t("downloadEta");
    },
    formatEta(value, sampledMs = Date.now()) {
      // Server estimates use H:MM:SS. Browser samples are already in seconds.
      // Both render the same way, so one row never mixes "27s" and "0:00:27".
      let seconds = value;
      if (typeof value === "string") {
        const match = /^(\d+):([0-5]\d):([0-5]\d)$/.exec(value);
        if (!match) return value;
        seconds = Number(match[1]) * 3600 + Number(match[2]) * 60 + Number(match[3]);
      }
      const cycle = etaCycle();
      if (!cycle) return this.formatDuration(seconds);
      const start = new Date(sampledMs);
      const finish = new Date(sampledMs + seconds * 1000);
      if (!Number.isFinite(finish.getTime())) return this.formatDuration(seconds);
      const includeYear = finish.getFullYear() !== start.getFullYear();
      const includeDate = includeYear || finish.getMonth() !== start.getMonth() || finish.getDate() !== start.getDate();
      const locale = this.locale();
      const key = [locale, cycle, includeDate, includeYear].join("/");
      if (!etaFormats.has(key)) {
        etaFormats.set(key, new Intl.DateTimeFormat(locale, {
          hourCycle: cycle, hour: cycle === "h12" ? "numeric" : "2-digit", minute: "2-digit",
          ...(includeDate ? { month: "numeric", day: "numeric" } : {}),
          ...(includeYear ? { year: "numeric" } : {}),
        }));
      }
      return etaFormats.get(key).format(finish);
    },
    formatTimestamp(ts) {
      const n = Number(ts || 0);
      if (!n) return "—";
      const d = new Date(n * 1000);
      const prefs = window.NZB_PREFS ? window.NZB_PREFS.get() : {};
      const fmt = prefs.dateFormat || "locale";
      if (fmt === "iso") return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
      if (fmt === "relative") {
        const diff = Math.trunc((d.getTime() - Date.now()) / 1000);
        const format = new Intl.RelativeTimeFormat(this.locale(), { style: "short" });
        for (const [unit, seconds] of [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]]) {
          if (Math.abs(diff) >= seconds || seconds === 1) return format.format(Math.trunc(diff / seconds), unit);
        }
      }
      return d.toLocaleString(this.locale());
    },
  };
})();
