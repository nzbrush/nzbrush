// Run with: node --test tools/webui/test_webui_responsive.cjs
// Verifies mobile responsive cards, 13-language data-label safety, theme compatibility, and CSS integrity.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const uiDir = join(__dirname, "../../crates/nzbrush-api/ui");
const readUi = (rel) => readFileSync(join(uiDir, rel), "utf8");

const THEME_FILES = [
  "themes/aurora.css",
  "themes/brutal.css",
  "themes/phosphor.css",
  "themes/rush.css",
  "themes/tonal.css",
];

function stripCssComments(css) {
  let out = "";
  let i = 0;
  let inComment = false;
  let quote = null;
  while (i < css.length) {
    const ch = css[i];
    const next = css[i + 1];
    if (inComment) {
      if (ch === "*" && next === "/") {
        inComment = false;
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (quote) {
      out += ch;
      if (ch === "\\" && i + 1 < css.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inComment = true;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    }
    out += ch;
    i += 1;
  }
  assert.equal(inComment, false, "unclosed CSS block comment");
  assert.equal(quote, null, "unclosed CSS string literal");
  return out;
}

function assertBalancedCssBraces(css, label) {
  const stripped = stripCssComments(css);
  let depth = 0;
  let parenDepth = 0;
  let quote = null;
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (quote) {
      if (ch === "\\" && i + 1 < stripped.length) {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      assert.ok(depth >= 0, `${label}: unexpected closing brace '}' at index ${i}`);
    } else if (ch === "(") parenDepth += 1;
    else if (ch === ")") {
      parenDepth -= 1;
      assert.ok(parenDepth >= 0, `${label}: unexpected closing paren ')' at index ${i}`);
    }
  }
  assert.equal(depth, 0, `${label}: unclosed '{' (remaining depth=${depth})`);
  assert.equal(parenDepth, 0, `${label}: unclosed '(' (remaining depth=${parenDepth})`);
}

function assertEveryTdHasDataLabel(html, tableName) {
  const tbodyMatch = html.match(/<tbody[^>]*>([\s\S]*?)<\/tbody>/);
  assert.ok(tbodyMatch, `${tableName}: missing <tbody>`);
  const body = tbodyMatch[1];
  const tds = [...body.matchAll(/<td\b([^>]*)>/g)];
  assert.ok(tds.length > 0, `${tableName}: expected rendered <td> cells`);
  for (const [, attrs] of tds) {
    if (/\bcolspan=/.test(attrs)) continue;
    assert.match(
      attrs,
      /\bdata-label="[^"]+"/,
      `${tableName}: <td> missing non-empty data-label attribute: <td${attrs}>`
    );
  }
}

test("all WebUI stylesheets have balanced braces and valid comment/string structure", () => {
  for (const rel of ["styles.css", ...THEME_FILES]) {
    assertBalancedCssBraces(readUi(rel), rel);
  }
});

test("no hardcoded English data-label selectors remain in base or theme CSS", () => {
  for (const rel of ["styles.css", ...THEME_FILES]) {
    const css = stripCssComments(readUi(rel));
    const hardcoded = [...css.matchAll(/\[data-label="([^"]+)"\]/g)].map((m) => m[0]);
    assert.deepEqual(
      hardcoded,
      [],
      `${rel} must not rely on English-only data-label selectors: ${hardcoded.join(", ")}`
    );
  }
});

test("tables respond to their own width, keeping selection and card actions together", () => {
  const css = stripCssComments(readUi("styles.css"));
  assert.match(css, /\.table-wrap\s*\{[^}]*container: nz-table \/ inline-size/);
  const narrow = css.split("@container nz-table (max-width: 48rem)").slice(1)
    .map(block => block.split(/\n\}/)[0]).join("\n");
  for (const selector of [
    "table.kv-table", "table.responsive-cards thead", "thead th:has(.page-select-label)",
    "td.col-actions", "#queue-body tr[data-nzo-id]", "#search-body td:last-child",
    "tr.detail-row", "td:has(> [data-spec-input])",
  ]) assert.ok(narrow.includes(selector), selector);
  assert.match(css, /@container nz-table \(width > 48rem\)\s*\{\s*#panel-search \.col-check/);
  const medium = css.split("@container nz-table (48rem < width < 60rem)")[1].split(/\n\}/)[0];
  for (const selector of ["#panel-config", "#panel-status", "th:nth-child(5)", ".server-host", "#st-servers-host", "attr(data-label)"]) {
    assert.ok(medium.includes(selector), selector);
  }
});

test("styles.css defines language-neutral responsive card, breakpoint, and anti-overflow rules", () => {
  const css = stripCssComments(readUi("styles.css"));
  for (const needle of [
    "@media (max-width: 768px)",
    "@media (max-width: 640px)",
    "@media (max-width: 420px)",
    "table.responsive-cards td.col-check",
    "table.responsive-cards td.col-job",
    "table.responsive-cards td.job-title",
    "table.responsive-cards td.col-actions",
    "td:has(> input.q-select)",
    "td:has(> input.h-select)",
    "td:has(> input.f-select)",
    "td:has(> input.search-sel)",
    "td:has(> .job-title)",
    "td:has(> .job-toggle)",
    "td:has(> .search-title-wrap)",
    "td:has(> .search-title-cell)",
    "table.responsive-cards tr.detail-row",
    "table.kv-table",
    "#search-form",
    "#search-structured-row",
    ".search-toolbar",
    "#queue-selection-bar",
    "#history-selection-bar",
    "#panel-history .segmented",
    ".q-drag-handle",
    ".inline-pw-form",
    ".inline-pw-input",
  ]) {
    assert.ok(css.includes(needle), `styles.css missing expected responsive selector/rule: ${needle}`);
  }
});

test("edited WebUI JavaScript files parse cleanly without syntax errors", () => {
  for (const rel of [
    "core.js",
    "views-main.js",
    "views-queue.js",
    "views-history.js",
    "views-search.js",
    "views-wizard.js",
    "views-status.js",
    "views-config-fields.js",
    "views-config.js",
    "views-config-providers.js",
    "views-config-automation.js",
  ]) {
    assert.doesNotThrow(() => new vm.Script(readUi(rel), { filename: rel }), `${rel} syntax error`);
  }
});

test("all split WebUI view scripts load cleanly in exact index.html order", () => {
  const catalogs = { de: JSON.parse(readUi("locales/de.json")) };
  const elements = new Map();
  const makeEl = (id) => ({
    id,
    hidden: false,
    disabled: false,
    checked: false,
    value: "",
    textContent: "",
    innerHTML: "",
    dataset: {},
    setAttribute() {},
    getAttribute() { return null; },
    removeAttribute() {},
    appendChild() {},
    append() {},
    replaceChildren() {},
    classList: { toggle() {}, add() {}, remove() {}, contains: () => false },
    addEventListener() {},
    querySelectorAll: () => [],
    querySelector: () => null,
  });
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };
  const win = {
    NZB_LOCALES: catalogs,
    NZB_PREFS: { get: () => ({ lang: "en" }), set() {}, reset() {} },
    location: { pathname: "/queue", protocol: "http:", host: "127.0.0.1:8080", origin: "http://127.0.0.1:8080" },
    addEventListener() {},
  };
  const doc = {
    documentElement: { lang: "en", dataset: {} },
    body: { hidden: false, appendChild() {} },
    getElementById: getEl,
    createElement: (tag) => makeEl(tag),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
  };
  const ctx = vm.createContext({
    window: win,
    document: doc,
    Intl,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    HTMLSelectElement: class {},
    Element: class {},
    MutationObserver: class { observe() {} },
  });
  for (const rel of [
    "i18n.js",
    "core.js",
    "views-main.js",
    "views-queue.js",
    "views-history.js",
    "views-search.js",
    "views-wizard.js",
    "views-config-fields.js",
    "views-config.js",
    "views-config-providers.js",
    "views-config-automation.js",
    "views-status.js",
  ]) {
    vm.runInContext(readUi(rel), ctx);
  }
  assert.ok(win.NZB_VIEWS_SHARED && typeof win.NZB_VIEWS_SHARED.registerView === "function");
  assert.ok(win.NZB_VIEWS_CONFIG_SHARED && typeof win.NZB_VIEWS_CONFIG_SHARED.registerSection === "function");
  assert.equal(typeof win.NZB_VIEWS_CONFIG.renderConfig, "function");
  assert.equal(typeof win.NZB_VIEWS_CONFIG.resetEditors, "function");
  const configSections = new Set(win.NZB_VIEWS_CONFIG_SHARED.registeredSections());
  for (const section of [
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
  ]) {
    assert.ok(configSections.has(section), `missing registered config section: ${section}`);
  }
  for (const method of [
    "renderHeaderAndAuth",
    "renderQueue",
    "renderAdd",
    "renderHistory",
    "renderSearch",
    "renderWizard",
    "resetWizardMigrationState",
    "resetSensitiveViewState",
  ]) {
    assert.equal(typeof win.NZB_VIEWS_MAIN[method], "function", `missing NZB_VIEWS_MAIN.${method}`);
  }
});

test("views-status.js and views-config modules do not disable responsive cards on tables", () => {
  for (const rel of [
    "views-status.js",
    "views-config.js",
    "views-config-providers.js",
    "views-config-automation.js",
  ]) {
    const src = readUi(rel);
    assert.doesNotMatch(src, /responsive\s*:\s*false/, `${rel} should not pass responsive: false to uiTable`);
  }
});

test("views-status.js renders responsive cards with translated data-labels across locales", () => {
  const catalogs = {};
  for (const lang of ["de", "ru", "th", "zh", "zh-TW", "ja", "ko", "it", "es", "pt", "fr", "nl"]) {
    catalogs[lang] = JSON.parse(readUi(`locales/${lang}.json`));
  }

  for (const lang of ["en", ...Object.keys(catalogs)]) {
    const elements = new Map();
    const makeEl = (id) => ({
      id,
      hidden: false,
      disabled: false,
      textContent: "",
      innerHTML: "",
      dataset: {},
      scrollTop: 0,
      scrollLeft: 0,
      setAttribute() {},
      getAttribute() { return null; },
      removeAttribute() {},
      classList: { toggle() {}, add() {}, remove() {}, contains: () => false },
      addEventListener() {},
      querySelectorAll: () => [],
      querySelector: () => null,
    });
    const getEl = (id) => {
      if (!elements.has(id)) elements.set(id, makeEl(id));
      return elements.get(id);
    };

    const win = {
      NZB_LOCALES: catalogs,
      NZB_PREFS: {
        get: () => ({
          lang,
          refreshSecs: 5,
          queuePageSize: 20,
          historyPageSize: 20,
          dateFormat: "locale",
          speedUnit: "bytes",
          sizeUnit: "binary",
          density: "default",
          skin: "",
          theme: "auto",
          extraColumns: false,
          shortcuts: true,
          confirmDelete: true,
        }),
        set() {},
        reset() {},
      },
      addEventListener() {},
    };
    const doc = {
      documentElement: { lang: "en", dataset: {} },
      body: { hidden: false },
      activeElement: null,
      getElementById: getEl,
      querySelector: () => null,
      querySelectorAll: () => [],
      addEventListener() {},
    };
    const ctx = vm.createContext({
      window: win,
      document: doc,
      Intl,
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      HTMLSelectElement: class {},
      Element: class {},
      MutationObserver: class { observe() {} },
    });
    vm.runInContext(readUi("i18n.js"), ctx);
    vm.runInContext(readUi("core.js"), ctx);
    vm.runInContext(readUi("views-status.js"), ctx);

    const app = win.NZB_APP;
    app.state.authStatus = "admin";
    app.state.telemetryHistory = {
      samples: [
        {
          ts: 1700000000,
          download_bps: 1024 * 1024 * 20,
          disk_write_bps: 1024 * 1024 * 18,
          providers: [{ name: "news.primary.test", bps: 1024 * 1024 * 20, active_conns: 12, tried_delta: 100, failed_delta: 1 }],
        },
        {
          ts: 1700000060,
          download_bps: 1024 * 1024 * 25,
          disk_write_bps: 1024 * 1024 * 22,
          providers: [{ name: "news.primary.test", bps: 1024 * 1024 * 25, active_conns: 14, tried_delta: 120, failed_delta: 2 }],
        },
      ],
    };
    app.state.status = {
      version: "0.9.0",
      pid: 4242,
      uptime: "2h",
      timezone: "UTC",
      configfn: "/etc/nzbrush.toml",
      downloaddir: "/data/incomplete",
      completedir: "/data/complete",
      diskspace1: "100",
      diskspacetotal1: "500",
      diskspace2: "200",
      diskspacetotal2: "500",
      cache_size: "64 MB",
      cache_art: 120,
      active_connections: 14,
      download_pressure: [{ nzo_id: "<test>", signal: "request_limit", inflight: 256, request_limit: 256, remaining: 1234,
        decode_bytes: 1024, decode_limit: 8192, matching_samples: 34, samples: 60, observation_ms: 29500, disk_p95_ms: 7, response_gap_ms: null },
        { nzo_id: "off-page-job", filename: "Movie <2>", signal: "tail", inflight: 1, request_limit: 32,
          remaining: 1, decode_bytes: 0, decode_limit: 8192, samples: 1 }],
      warnings: [{ type: "WARN", time: 1700000050, text: "Provider timeout" }],
      servers: [
        {
          servername: "news.disabled.test", serverpriority: 0, serveractive: false,
        },
        {
          servername: "news.primary.test",
          serverpriority: 8,
          serveractive: true,
          pipeline: { target_depth: 6, first_byte_ewma_us: 1200, backoff_secs: 9, auth_locked: false },
          adaptive_decisions: [
            { kind: "connections", at_ms: 1700000000000, before: 32, after: 28, gain_pct: -8 },
            { kind: "pipeline", at_ms: 1700000060000, before: 8, after: 6, rollback: true, gain_pct: null },
          ],
          serveractiveconn: 14,
          servertotalconn: 20,
          serverbps: 1024 * 1024 * 25,
          servererror: "",
        },
      ],
    };
    app.state.orphans = [
      { folder: "Sample.Release.2026", file_count: 18, size_bytes: 1024 * 1024 * 512, has_nzb: true },
    ];
    app.state.logs = { loglevel: 1, entries: [] };

    win.NZB_VIEWS_STATUS.renderStatus();

    const statusShellHtml = getEl("status-content").innerHTML;
    assert.match(statusShellHtml, /id="st-network"/);
    assert.equal(getEl("st-network").hidden, true, "hide local diagnostics without local configuration");
    const network = getEl("st-network");
    network.querySelector = () => getEl("st-network-form");
    getEl("st-network-form").querySelector = getEl;
    app.state.config = { misc: { selftest_host: "ip.example.org", selftest_path: "/test.bin", ipv6_staging: true } };
    win.NZB_VIEWS_STATUS.renderStatus();
    assert.ok(network.innerHTML.includes(win.NZB_I18N.t("Network diagnostics")));
    assert.equal(getEl("[data-speed]").disabled, false);
    getEl("#st-test-host").value = "other.example.org";
    getEl("st-network-form").oninput();
    win.NZB_VIEWS_STATUS.renderStatus();
    assert.equal(getEl("#st-test-host").value, "other.example.org");
    assert.equal(getEl("[data-check]").disabled, true);
    app.state.config.misc.config_lock = true;
    win.NZB_VIEWS_STATUS.renderStatus();
    assert.equal(getEl("[type=submit]").disabled, true);
    app.state.config = null;
    assert.match(statusShellHtml, /<table class="kv-table"><tbody id="st-diag-tbody">/, `${lang}: diagnostics table missing kv-table`);

    const serverRows = getEl("st-servers-host").innerHTML;
    assert.match(serverRows, /news\.primary\.test[\s\S]*news\.disabled\.test/);
    assert.match(serverRows, /<summary>[^<]*8 → 6[^<]*<\/summary>.*32 → 28.*-8%/);
    assert.ok(serverRows.includes(win.NZB_I18N.t("Rollback")));
    const host = getEl("st-servers-host");
    const primary = { dataset: { decisions: "news.primary.test" }, open: true };
    const other = { dataset: { decisions: "other" }, open: false };
    const refreshed = { dataset: primary.dataset, open: false };
    host.querySelectorAll = () => host.innerHTML === serverRows ? [primary] : [other, refreshed];
    app.state.status.servers[1].serverbps = 1234;
    win.NZB_VIEWS_STATUS.renderStatus();
    assert.equal(other.open, false);
    assert.equal(refreshed.open, true);
    const telemetryHtml = getEl("st-telemetry-host").innerHTML;
    assert.match(telemetryHtml, /<table class="responsive-cards">/, `${lang}: 15m provider health table must use responsive-cards`);
    assertEveryTdHasDataLabel(telemetryHtml, `${lang}: 15m provider health`);
    assert.ok(telemetryHtml.includes(`data-label="${win.NZB_I18N.t("Failure Rate")}"`), `${lang}: expected translated Failure Rate data-label`);

    const pressure = getEl("st-pressure-host").innerHTML;
    assertEveryTdHasDataLabel(pressure, lang + ": download diagnostics");
    assert.ok(pressure.includes(win.NZB_I18N.t("Request window full")));
    assert.ok(pressure.includes("34/60"));
    assert.ok(pressure.includes(win.NZB_I18N.t("Job")));
    assert.doesNotMatch(pressure, /&lt;test&gt;/);
    assert.ok(pressure.includes("Movie &lt;2&gt;"));
    assert.doesNotMatch(pressure, /off-page-job/);
    assert.doesNotMatch(pressure, /undefined|NaN|<test>/);
    app.state.status.download_pressure = [];
    win.NZB_VIEWS_STATUS.renderStatus();
    assert.equal(getEl("st-pressure-host").hidden, true);
    assert.equal(getEl("st-pressure-host").innerHTML, "");
    const serversHtml = getEl("st-servers-host").innerHTML;
    assert.ok(serversHtml.includes(win.NZB_I18N.t("Target depth: {n}", { n: 6 })));
    assert.match(serversHtml, /<table class="responsive-cards">/, `${lang}: live server connections table must use responsive-cards`);
    assertEveryTdHasDataLabel(serversHtml, `${lang}: live server connections`);
    assert.ok(serversHtml.includes('class="col-job"'), `${lang}: server cell should carry .col-job`);

    const orphansHtml = getEl("st-orphans-host").innerHTML;
    assert.match(orphansHtml, /<table class="responsive-cards">/, `${lang}: orphans table must use responsive-cards`);
    assertEveryTdHasDataLabel(orphansHtml, `${lang}: orphan folders`);
    assert.ok(orphansHtml.includes('class="col-actions"'), `${lang}: orphan actions cell should carry .col-actions`);
  }
});

test("views-config.js renders responsive cards with data-labels across config sections", async () => {
  const catalogs = { de: JSON.parse(readUi("locales/de.json")) };
  const elements = new Map();
  const makeEl = (id) => ({
    id,
    hidden: false,
    disabled: false,
    checked: false,
    value: "",
    textContent: "",
    innerHTML: "",
    dataset: {},
    setCustomValidity() {},
    setAttribute() {},
    getAttribute() { return null; },
    removeAttribute() {},
    appendChild() {},
    append() {},
    replaceChildren() {},
    classList: { toggle() {}, add() {}, remove() {}, contains: () => false },
    _listeners: new Map(),
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    },
    async trigger(type, ev = {}) {
      for (const fn of this._listeners.get(type) || []) {
        await fn({ target: this, currentTarget: this, preventDefault() {}, ...ev });
      }
    },
    querySelectorAll: () => [],
    querySelector: () => makeEl("child"),
  });
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };

  const win = {
    NZB_LOCALES: catalogs,
    NZB_PREFS: { get: () => ({ lang: "de" }), set() {}, reset() {} },
    location: { pathname: "/config/general", protocol: "http:", host: "127.0.0.1:8080", origin: "http://127.0.0.1:8080" },
    addEventListener() {},
  };
  const doc = {
    documentElement: { lang: "en", dataset: {} },
    body: { hidden: false },
    getElementById: getEl,
    createElement: (tag) => makeEl(tag),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
  };
  const ctx = vm.createContext({
    window: win,
    document: doc,
    Intl,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    HTMLSelectElement: class {},
    Element: class {},
    MutationObserver: class { observe() {} },
  });
  vm.runInContext(readUi("i18n.js"), ctx);
  vm.runInContext(readUi("core.js"), ctx);
  vm.runInContext(readUi("views-config-fields.js"), ctx);
  vm.runInContext(readUi("views-config.js"), ctx);
  vm.runInContext(readUi("views-config-providers.js"), ctx);
  vm.runInContext(readUi("views-config-automation.js"), ctx);

  const app = win.NZB_APP;
  app.apiRequest = async (mode) => {
    if (mode === "proxy_explain") {
      return {
        ok: true,
        data: {
          proxy: {
            routes: {
              nntp: { mode: "error", bypassed: false, proxy_url: "", reason: "Invalid proxy" },
              nzb_fetch: { mode: "socks5", bypassed: false, proxy_url: "socks5://127.0.0.1:1080", reason: "SOCKS5" },
              rss: { mode: "http", bypassed: false, proxy_url: "http://127.0.0.1:8888", reason: "HTTP" },
              indexers: { mode: "direct", bypassed: true, proxy_url: "", reason: "Bypassed" },
            },
          },
        },
      };
    }
    return { ok: true, data: {} };
  };
  app.state.authStatus = "admin";
  app.state.sessions = [
    { id: "sid-1", id_short: "sid-1", current: true, username: "admin", remote_ip: "127.0.0.1", last_seen: 1700000000 },
  ];
  app.state.status = { servers: [] };
  app.state.serverStats = { servers: {} };
  app.state.scripts = [];
  app.state.notificationsLog = [
    { timestamp: 1700000000, channel: "hook-1", event: "complete", success: true, title: "Done" },
  ];
  app.state.specialMeta = [
    { key: "web_session_lifetime", type: "session_lifetime", effect: "login", description: "Web login duration. While in use, timed sessions renew when less than half their lifetime remains.", current: "15", default: "30", is_default: false },
    { key: "storage_io_profile", type: "profile", description: "Storage type", current: "auto", default: "auto", effective: "SSD", is_default: true },
    { key: "tail_hedge_delay_ms", type: "integer", description: "Wait before duplicate requests (ms)", current: 2000, default: 2000, range: [500,30000], is_default: true },
    { key: "max_concurrent_unpack", type: "integer", description: "Concurrent extractions per storage path (0 = automatic)", current: 0, default: 0, effective: 2, range: [0,4], is_default: true },
    { key: "adaptive_pipeline", type: "boolean", description: "Adaptive pipeline", current: false, default: true, is_default: false },
    { key: "max_pipeline_depth", type: "integer", description: "Maximum pipeline depth", current: 0, default: 0, effective: 2, fixed_depth: true, is_default: true },
    { key: "download_timeline", type: "boolean", description: "Save download timelines for troubleshooting", current: true, default: true, is_default: true },
    { key: "par2_inplace", description: "PAR2", type: "boolean", effect: "next_use", current: false, default: true },
    { key: "allowed_root_dirs", description: "Roots", type: "csv", effect: "hot", current: "", default: "" },
    { key: "article_timeout_secs", description: "Timeout", type: "integer", effect: "live", current: 30, default: 30, is_default: true },
  ];
  app.state.config = {
    misc: { admin_dir: "/admin", complete_dir: "/complete", download_dir: "/dl", https_ca_pem: "MOCK-CA", selftest_host: "ip.example.org", selftest_path: "/test.bin", ipv6_staging: true, tray_icon: true, pending_restart: true, pending_restart_fields: ["tray_icon"] },
    servers: [{ name: "srv1", displayname: "Primary", host: "news.example.test", port: 563, connections: 10, priority: 0, enabled: true, ssl: true, ssl_verify: 2 }],
    categories: [{ name: "tv", dir: "tv", priority: 0, pp: 3, script: "None", groups: ["alt.tv"] }],
    sorting: [{ name: "TV Rule", sort_type: "tv", categories: ["tv"], template: "%sn/S%0sE%0e.%ext", enabled: true }],
    notifications: [{ name: "hook-1", kind: { type: "webhook" }, events: ["complete", "nzb_added", "post_process_start"], categories: ["tv"], enabled: true }],
    scheduling: [{ id: "sch-1", hour: 2, minute: 30, days: [1, 2], action: { action: "pause_download" }, enabled: true }],
    rss: [{ name: "feed-1", uri: ["https://example.test/rss"], filters: [], enabled: true }],
    indexers: [{ id: "stable-id", revision: 3, credential_version: 2, name: "idx-1", url: "https://indexer.example.test", api_key_configured: true, enabled: true, use_proxy: true }],
    proxy: { socks5_url: "", http_proxy: "", https_proxy: "", no_proxy: [] },
  };

  for (const [lang] of win.NZB_I18N.languages) {
    if (lang !== "en") catalogs[lang] = JSON.parse(readUi(`locales/${lang}.json`));
    win.NZB_PREFS.get = () => ({ lang });
    for (const section of ["general", "preferences", "switches", "server", "categories", "sorting", "notify", "scheduling", "rss", "nzbsearch", "special"]) {
      app.state.route = { tab: "config", configSection: section };
      win.NZB_VIEWS_CONFIG.renderConfig();
      const html = getEl("config-content").innerHTML;
      const translated = (key) => app.esc(win.NZB_I18N.t(key));
      const timing = {
        general: "Restart required", switches: "Applies when the next job or processing stage starts",
        server: "Connection settings apply to new connections. Active transfers may continue on existing connections.",
      }[section];
      if (section === "general") {
        const grants = getEl("client-keys").innerHTML;
        assert.match(grants, /class="client-grants"/);
        assert.equal(grants.match(/class="check"/g).length, 8);
        assert.match(grants, /value="queue" checked/);
        assert.doesNotMatch(html, /https_ca_pem|cfg-ca-form|selftest_host|selftest_path|ipv6_staging|g-test-ip|tray_icon|cfg-pending-restart-banner|id="g-(lang|refresh|prefixes)"/);
        assert.match(html, /class="plain field-help"/);
        const example = win.NZB_I18N.t("e.g. {example}", { example: "/nzbrush" });
        assert.ok(html.includes('placeholder="' + app.esc(example) + '"'), lang);
      }
      if (section === "preferences") {
        assert.match(html, /id="cfg-ui-defaults"/);
        assert.match(html, /id="g-lang"/);
        assert.match(html, /id="g-refresh"/);
      }
      if (section === "special" || section === "general" || section === "switches") {
        assert.ok(!html.includes('class="pill setting-timing">' + translated("Immediate") + '</span>'));
      }
      if (["categories","sorting","notify","scheduling","rss","nzbsearch"].includes(section)) {
        assert.doesNotMatch(html, /setting-timing|timing-note/);
      }
      if (section === "switches") assert.equal(html.split(translated(timing)).length - 1, 1);
      if (section === "rss") {
        const interval = new Intl.NumberFormat(win.NZB_I18N.locale(), { style: "unit", unit: "minute", unitDisplay: "long" }).format(30);
        assert.ok(html.includes(win.NZB_I18N.t("Feeds are checked every {interval} by default.", { interval })), lang);
      }
      if (timing) assert.ok(html.includes(translated(timing)), lang + " " + section);
      if (section === "server") {
        assert.ok(html.includes(`<h2>${app.esc(win.NZB_I18N.configLabel("server"))} (1)</h2>`), lang);
        assert.ok(html.includes(`data-label="${translated("Host")}"`), lang);
        assert.match(html, /news\.example\.test<span class="server-port">:563<\/span>/);
        const policy = html.split('class="server-policy">')[1].split("</td>")[0];
        assert.equal(policy.match(/<div>/g).length, 3, lang);
      }
      if (section === "special") {
        assert.match(html, /id="cfg-ca-form"[^>]+data-nondefault="true" data-spec-row="https_ca_pem /);
        assert.match(html, /<textarea id="spec-ca-pem"[^>]+data-param="https_ca_pem"[^>]*>MOCK-CA<\/textarea>/);
        assert.equal(html.match(/<section data-spec-group>/g).length, 7);
        assert.ok(html.includes(translated("Performance monitoring")), lang);
        assert.ok(html.includes(translated("Effective limit") + " · 2"), lang);
        assert.ok(html.includes(translated("Fixed depth") + " · 2"), lang);
        assert.match(html, /min="500" max="30000"/);
        assert.match(html, /id="spec-info-tail_hedge_delay_ms">\s*<span class="pill">[^<]+<span class="spec-range">500–30000<\/span>/);
        assert.match(html, /data-spec-input="tail_hedge_delay_ms" aria-describedby="spec-info-tail_hedge_delay_ms"[^>]*><\/td>/);
        assert.match(html, /data-spec-input="storage_io_profile"[^>]*><option value="auto" selected/);
        assert.ok(html.includes("<strong>web_session_lifetime</strong>"), lang);
        assert.ok(html.includes(`data-spec-row="web_session_lifetime ${translated("Login duration")} `), lang);
        const lifetime = html.split('data-spec-input="web_session_lifetime"')[1].split("</select>")[0];
        assert.deepEqual([...lifetime.matchAll(/<option value="([^"]+)"/g)].map(m => m[1]), ["browser","7","15","30","forever"]);
        assert.ok(lifetime.includes('value="15" selected>' + translated("15 days")), lang);
        assert.ok(html.includes(translated("Applies at the next sign-in")), lang);
        assert.ok(html.includes(translated("Restore default")), lang);
        assert.ok(html.includes(translated("Show only non-default settings")), lang);
        assert.match(html, /data-nondefault="true" data-spec-row="par2_inplace/);
        assert.match(html, /data-spec-reset="article_timeout_secs" disabled/);
        assert.ok(html.includes(translated("Comma-separated")), lang);
        assert.ok(html.includes(translated("Disabled")), lang);
        assert.doesNotMatch(html, />(?:boolean|csv|true|false|integer)</);
      }
      if (section === "notify") {
        assert.ok(html.includes(translated("NZB added")), lang);
        assert.ok(html.includes(translated("Post-processing started")), lang);
      }
      if (section === "categories") assert.ok(html.includes(translated("postProcessing")), lang);
      if (section === "scheduling") {
        assert.ok(html.includes(`<h2>${app.esc(win.NZB_I18N.configLabel("scheduling"))} (1)</h2>`), lang);
        assert.ok(html.includes(translated("Add Schedule")), lang);
        assert.ok(html.includes(translated("Days of the week")), lang);
        assert.ok(html.includes(translated("Pause Download")), lang);
        const select = getEl("sch-act");
        const fields = getEl("sch-args");
        select.value = "set_priority";
        await select.trigger("change");
        assert.ok(fields.innerHTML.includes(translated("Category Name")), lang);
        assert.match(fields.innerHTML, /data-param="arg2"/);
        select.value = "speed_limit";
        await select.trigger("change");
        assert.match(fields.innerHTML, /type="number"/);
        assert.doesNotMatch(fields.innerHTML, /data-param="arg2"/);
        select.value = "enable_server";
        await select.trigger("change");
        assert.match(fields.innerHTML, /<option value="srv1">Primary · news.example.test:563<\/option>/);
        assert.doesNotMatch(fields.innerHTML, /<input/);
        select.value = "read_rss";
        await select.trigger("change");
        assert.equal(fields.innerHTML, "");
      }
      if (section === "sorting") {
        for (const label of ["TV", "Filename", "Job Name", "Resolution", "Decade", "Preview file size (bytes)"]) {
          assert.ok(html.includes(translated(label)), lang + " " + label);
        }
        for (const token of ["%dn", "%fn", "%r", "%0m/%0d", "%decade/%0decade", ".%ext"]) {
          assert.ok(html.includes("<code>" + token + "</code>"), lang + " " + token);
        }
        assert.ok(html.includes('data-param="size_bytes"'));
      }
      const tables = [...html.matchAll(/<table\b[^>]*>[\s\S]*?<\/table>/g)].map((m) => m[0]);
      if (section !== "preferences" && section !== "switches") assert.ok(tables.length > 0, `config/${section}: expected at least one rendered table`);
      for (const tableHtml of tables) {
        assert.match(tableHtml, /^<table class="responsive-cards">/, `config/${section}: table must have responsive-cards`);
        assertEveryTdHasDataLabel(tableHtml, `config/${section}`);
      }
    }
  }

  app.state.route.configSection = "rss";
  app.state.config.misc.rss_rate_secs = 45;
  win.NZB_VIEWS_CONFIG.renderConfig();
  assert.match(getEl("config-content").innerHTML, /45/);
  app.state.config.scheduling.push({ enabled: true, action: { action: "read_rss" } });
  win.NZB_VIEWS_CONFIG.renderConfig();
  assert.ok(getEl("config-content").innerHTML.includes(win.NZB_I18N.t("Scheduled tasks control when feeds are checked.")));
  app.state.config.scheduling.pop();
  delete app.state.config.misc.rss_rate_secs;
  app.state.route.configSection = "special";
  win.NZB_VIEWS_CONFIG.renderConfig();

  // Restore just one modified setting when an unrelated draft prevents a full render.
  {
    const original = { bindActionButtons: app.bindActionButtons, refreshActiveView: app.refreshActiveView,
      apiRequest: app.apiRequest, showToast: app.showToast };
    let reset;
    app.bindActionButtons = (_host, bindings) => {
      reset = bindings.find(b => b.selector === "[data-spec-reset]").onClick;
    };
    app.state.specialMeta = app.state.specialMeta.map(x => ({ ...x, description: x.key }));
    win.NZB_VIEWS_CONFIG.renderConfig();
    const controls = { "[data-spec-input]": { value: "0" }, "[data-spec-badge]": {}, "[data-spec-reset]": {} };
    const row = { isConnected: true, dataset: { nondefault: "true", specRow: "par2_inplace" },
      querySelector: selector => controls[selector], querySelectorAll: () => [] };
    const sibling = { dataset: { nondefault: "false", specRow: "other" }, value: "draft" };
    const host = getEl("config-content");
    const originalQuery = host.querySelectorAll;
    const originalSingle = host.querySelector;
    const hint = { textContent: "" };
    host.querySelector = selector => selector === '[data-spec-input="max_concurrent_unpack"]'
      ? { closest: sel => sel === "[data-spec-row]" ? { querySelector: s => s === "[data-spec-effective]" ? hint : null } : null }
      : originalSingle.call(host, selector);
    host.querySelectorAll = () => [row, sibling];
    const changed = getEl("special-changed");
    changed.checked = true;
    await changed.trigger("change");
    assert.equal(row.hidden, false);
    assert.equal(sibling.hidden, true);
    let ok = false;
    app.showToast = () => {};
    app.apiRequest = async (mode, params, opts) => {
      assert.equal(mode, "reset_special");
      assert.equal(opts.method, "POST");
      assert.equal(JSON.stringify(params), '{"key":"par2_inplace"}');
      return { ok, data: { effect: "next_use" } };
    };
    app.refreshActiveView = async () => {
      app.state.specialMeta = [
        { key: "par2_inplace", type: "boolean", current: true, is_default: true },
        { key: "max_concurrent_unpack", type: "integer", current: 0, effective: 3 },
      ];
    };
    const btn = { dataset: { specReset: "par2_inplace" }, closest: () => row };
    await reset(btn);
    assert.equal(controls["[data-spec-input]"].value, "0");
    ok = true;
    await reset(btn);
    assert.equal(controls["[data-spec-input]"].value, "1");
    assert.equal(controls["[data-spec-reset]"].disabled, true);
    assert.equal(row.hidden, true);
    assert.equal(sibling.value, "draft");
    assert.match(hint.textContent, / · 3$/);
    host.querySelector = originalSingle;
    host.querySelectorAll = originalQuery;
    Object.assign(app, original);
  }

  // The last general form retains the same identity even after an ordinary refresh.
  const request = app.apiRequest;
  let notice;
  let approveRestore = false;
  let restoreRequests = 0;
  app.openModal = opts => {
    if (opts.actions.length === 1) notice = opts;
    else if (approveRestore) opts.actions[1].onClick();
    else opts.onClose();
  };
  app.refreshActiveView = async () => {};
  app.apiRequest = async () => {
    restoreRequests++;
    return { ok: true, data: {
    path: "settings.toml", missing_credentials: [
      { section: "servers", name: "A<B", reason: "do not display raw details" },
      { section: "servers", name: "A<B" },
      { section: "indexers", name: "Indexer 2" },
    ],
    } };
  };
  await getEl("btn-rs-cfg").trigger("click");
  await getEl("btn-rs-db").trigger("click");
  assert.equal(restoreRequests, 0);
  approveRestore = true;
  await getEl("btn-rs-cfg").trigger("click");
  assert.ok(restoreRequests > 0);
  assert.match(notice.title, /settings\.toml/);
  assert.equal(notice.bodyEl.innerHTML.split("A&lt;B").length, 2);
  assert.match(notice.bodyEl.innerHTML, /Indexer 2/);
  assert.doesNotMatch(notice.bodyEl.innerHTML, /raw details|A<B/);

  app.apiRequest = request;
  // Also test Proxy Effective Route Inspector table
  app.state.route = { tab: "config", configSection: "proxy" };
  win.NZB_VIEWS_CONFIG.renderConfig();
  const proxyHtml = getEl("config-content").innerHTML;
  assert.ok(proxyHtml.includes(win.NZB_I18N.t("Proxy changes apply to new connections and requests. Transfers in progress are unaffected.")));
  assert.doesNotMatch(proxyHtml, /setting-timing|value="https:\/\/indexer\.example\.test|value="news\.example\.test/);
  assert.equal(getEl("btn-px-live-probe").disabled, true);
  for (const id of ["px-http", "px-https", "px-socks5", "px-noproxy", "px-url"]) {
    const input = proxyHtml.match(new RegExp('<input id="' + id + '"[^>]*>'))[0];
    assert.doesNotMatch(input, /placeholder=/);
  }
  await getEl("cfg-proxy-explain-form").trigger("submit");
  await new Promise((resolve) => setImmediate(resolve));
  const proxyOut = getEl("px-explain-out").innerHTML;
  assert.match(proxyOut, /<table class="responsive-cards">/, "config/proxy explain table must have responsive-cards");
  assertEveryTdHasDataLabel(proxyOut, "config/proxy explain");
  assert.match(proxyOut, /class="pill danger"/);
  assert.doesNotMatch(proxyOut, /class="pill warn"|\(direct\)/);

  // Test and save share a stable ID, independent of the visible name and host.
  ctx.setTimeout = () => {};
  win.crypto = require("node:crypto").webcrypto;
  const providers = app.state.config.servers;
  providers.push(...[["last", 10], ["first", 8], ["second", 8]].map(([name, priority]) =>
    ({ ...providers[0], name, displayname: name, priority })));
  app.state.config.servers[0].required = true;
  app.state.config.servers[0].enabled = false;
  let buttons;
  app.bindActionButtons = (_root, bindings) => { buttons = bindings; };

  // Duplicate clicks remain suppressed across a render and a fast completion.
  app.state.route = { tab: "config", configSection: "nzbsearch" };
  win.NZB_VIEWS_CONFIG.renderConfig();
  const scrolls = [];
  const focusEditors = [];
  win.innerHeight = 800;
  win.matchMedia = () => ({ matches: true });
  win.scrollBy = ({ top }) => scrolls.push(top);
  for (const id of ["cfg-server-form", "cfg-idx-form", "cfg-cat-form", "cfg-rss-form", "cfg-sch-form", "cfg-sort-form", "cfg-notify-form"]) {
    getEl(id).closest = () => ({
      getBoundingClientRect: () => ({ top: 1200, bottom: 1800, left: 250, right: 1100 }),
      querySelector: () => ({ focus: () => focusEditors.push(id) }),
    });
  }
  buttons.find(b => b.selector === "[data-idx-edit]").onClick({ dataset: { idxEdit: "idx-1" } });
  assert.doesNotMatch(getEl("config-content").innerHTML, /id="idx-name"[^>]*readonly/);
  assert.deepEqual(focusEditors, ["cfg-idx-form"]);
  assert.deepEqual(scrolls, [1184]);
  const savedTestRequest = app.apiRequest;
  const cooldowns = [];
  ctx.setTimeout = (fn, delay) => { if (delay === 800) cooldowns.push(fn); };
  let testCalls = 0;
  app.apiRequest = async () => { testCalls++; return { stale: true }; };
  const testClick = selector => buttons.find(b => b.selector === selector).onClick(
    { dataset: selector.startsWith("[") ? { idxTest: "idx-1" } : {} });
  const savedQuery = doc.querySelectorAll;
  const listTest = makeEl("list-test");
  listTest.dataset.idxTest = "idx-1";
  const draftTest = getEl("btn-idx-test-draft");
  getEl("idx-name").value = "renamed";
  doc.querySelectorAll = selector => selector.includes("[data-idx-test]") ? [listTest, draftTest] : savedQuery(selector);
  const pending = testClick("[data-idx-test]");
  for (const btn of [listTest, draftTest]) {
    assert.equal(btn.textContent, win.NZB_I18N.t("Testing…"));
    assert.equal(btn.disabled, true);
  }
  win.NZB_VIEWS_CONFIG.renderConfig();
  getEl("idx-name").value = "renamed";
  await testClick("#btn-idx-test-draft");
  await pending;
  assert.equal(listTest.textContent, win.NZB_I18N.t("Test"));
  assert.equal(draftTest.textContent, win.NZB_I18N.t("Test Indexer (No Save)"));
  assert.equal(listTest.disabled, true);
  await testClick("[data-idx-test]");
  assert.equal(testCalls, 1);
  cooldowns.shift()();
  await testClick("[data-idx-test]");
  assert.equal(testCalls, 2);
  cooldowns.shift()();
  assert.equal(draftTest.disabled, false);
  const output = getEl("idx-test-out");
  output.isConnected = true;
  output.insertAdjacentHTML = (_, html) => { output.innerHTML += html; };
  app.apiRequest = async (mode, params, opts) => {
    assert.equal(mode, "test_indexer");
    assert.equal(params.expected_indexer_id, "stable-id");
    assert.equal(params.expected_revision, "3");
    assert.equal(params.expected_version, "2");
    assert.equal(params.response_preview, "1");
    assert.equal(opts.method, "POST");
    return { ok: false, data: {
      diagnostics: { search_probe: true, http_status: 403, connection: { path: "/api", route: "direct" } },
      response_preview: { headers: ["CF-Ray: 1234567890abcdef-SIN"], excerpts: ["Access denied <img>"] },
    } };
  };
  await testClick("#btn-idx-test-draft");
  assert.match(output.innerHTML, /<details class="disclosure response-preview">/);
  assert.match(output.innerHTML, /GET · \/api · t=search&amp;limit=1&amp;o=xml/);
  assert.match(output.innerHTML, /CF-Ray: 1234567890abcdef-SIN/);
  assert.match(output.innerHTML, /Access denied &lt;img&gt;/);
  cooldowns.shift()();
  doc.querySelectorAll = savedQuery;
  app.apiRequest = savedTestRequest;
  ctx.setTimeout = () => {};
  app.state.route = { tab: "config", configSection: "server" };
  win.NZB_VIEWS_CONFIG.renderConfig();
  const displayedIds = () => Array.from(getEl("config-content").innerHTML.matchAll(/data-srv-edit="([^"]+)"/g), m => m[1]);
  assert.deepEqual(displayedIds(), ["first", "second", "last", "srv1"]);
  assert.deepEqual(providers.map(s => s.name), ["srv1", "last", "first", "second"]);
  providers[0].enabled = true;
  win.NZB_VIEWS_CONFIG.renderConfig();
  assert.deepEqual(displayedIds(), ["srv1", "first", "second", "last"]);
  providers[0].enabled = false;
  const click = selector => buttons.find(b => b.selector === selector).onClick({ dataset: { srvEdit: "srv1" } });
  const requests = [];
  app.apiRequest = async (_mode, params) => {
    requests.push(params);
    return { data: { result: { ok: true } } };
  };
  app.collectFormParams = () => ({ display_name: "Renamed", host: "news.example.test" });
  click("[data-srv-edit]");
  assert.deepEqual(focusEditors, ["cfg-idx-form", "cfg-server-form"]);
  assert.deepEqual(scrolls, [1184, 1184]);
  const assertCancelRow = (formId, cancelId) => {
    const html = getEl("config-content").innerHTML;
    const form = html.split(`<form id="${formId}"`)[1]?.split("</form>")[0];
    assert.ok(form, formId);
    const start = form.lastIndexOf('<div class="row form-actions">');
    assert.ok(start >= 0, formId);
    const actions = form.slice(start);
    assert.match(actions, /<button type="submit"/);
    assert.ok(actions.includes(`type="button" class="secondary" id="${cancelId}"`), cancelId);
    assert.ok(actions.indexOf(cancelId) < actions.indexOf('type="submit"'));
  };
  assertCancelRow("cfg-server-form", "btn-srv-cancel-edit");
  for (const key of ["adaptive_pipeline", "adaptive_connections"]) {
    assert.ok(getEl("config-content").innerHTML.includes(`data-param="${key}"><option value="inherit" selected`));
  }
  assert.match(getEl("config-content").innerHTML, /id="srv-depth"[^>]+data-param="max_pipeline_depth"/);
  const serverHtml = getEl("config-content").innerHTML;
  const modeOptions = serverHtml.match(/<select id="srv-adapt"[^>]*>(.*?)<\/select>/)[1];
  assert.deepEqual(Array.from(modeOptions.matchAll(/value="([^"]+)"/g), m => m[1]),
    ["inherit", "1", "pipelined", "sequential", "0"]);
  assert.doesNotMatch(serverHtml, /id="srv-name"|class="pill (danger|warn)"/);
  assert.ok(serverHtml.includes(win.NZB_I18N.t("Required server")));
  assert.ok(serverHtml.includes(win.NZB_I18N.t("Disabled")));
  assert.ok(serverHtml.includes(win.NZB_I18N.t("Host (domain or IP)")));
  await click("#btn-srv-test-form");
  assert.equal(requests[0].name, "srv1");
  click("#btn-srv-new");
  await click("#btn-srv-test-form");
  await click("#btn-srv-test-form");
  assert.ok(requests[1].name && requests[1].name !== "srv1");
  assert.equal(requests[1].name, requests[2].name);
  click("#btn-srv-cancel-edit");
  click("#btn-srv-new");
  await click("#btn-srv-test-form");
  assert.notEqual(requests[1].name, requests[3].name);
  click("#btn-srv-cancel-edit");
  for (const [section, key, cancel] of [
    ["server", "srv", "btn-srv-cancel-edit"],
    ["categories", "cat", "c-cancel-edit"],
    ["sorting", "sort", "btn-sort-cancel"],
    ["notify", "notify", "btn-notify-cancel"],
    ["scheduling", "sch", "btn-sch-cancel"],
    ["rss", "rss", "btn-rss-cancel-edit"],
    ["nzbsearch", "idx", "btn-idx-cancel-edit"],
  ]) {
    app.state.route = { tab: "config", configSection: section };
    win.NZB_VIEWS_CONFIG.renderConfig();
    const formId = "cfg-" + (key === "srv" ? "server" : key) + "-form";
    if (key === "cat" || key === "rss") {
      const dataset = key === "cat" ? { catEdit: "tv" } : { rssEdit: "feed-1" };
      buttons.find(b => b.selector === "[data-" + key + "-edit]").onClick({ dataset });
      assert.equal(focusEditors.at(-1), formId);
      click("#" + cancel);
    }
    const before = scrolls.length;
    click("#btn-" + key + "-new");
    assert.equal(scrolls.length, before + 1);
    assert.equal(focusEditors.at(-1), formId);
    if (section === "sorting") {
      const html = getEl("config-content").innerHTML;
      assert.ok(html.includes('data-param="min_size_bytes"'));
      assert.ok(html.includes('data-preset="%sn/%y/%sn - %y-%0m-%0d.%ext" data-ptype="date"'));
      assert.ok(html.includes(win.NZB_I18N.t("Smaller files and samples are moved without renaming.")));
    }
    if (section !== "server") {
      assert.match(getEl("config-content").innerHTML, /class="timing-note">[^<]+<\/span>\s*<div class="row form-actions">/, section);
    }
    assertCancelRow("cfg-" + (key === "srv" ? "server" : key) + "-form", cancel);
    click("#" + cancel);
    assert.ok(!getEl("config-content").innerHTML.includes('id="' + cancel + '"'));
  }
});

test("mobile navigation and selection controls keep a single accessible control per action", () => {
  const html = readUi("index.html");
  const css = readUi("styles.css");
  for (const id of ["queue-select-all-page", "history-select-all-page", "search-select-all"]) {
    assert.equal(html.split('id="' + id + '"').length, 2);
    assert.ok(html.includes('class="page-select-label" for="' + id + '"'));
  }
  for (const view of ["queue", "history"]) {
    assert.ok(html.includes('aria-controls="' + view + '-batch-actions"'));
    assert.ok(html.includes('id="' + view + '-batch-actions"'));
  }
  assert.match(css, /:has\(\.page-select-label\) thead\s*\{[^}]*clip: auto/);
  assert.match(css, /primary-nav\s*\{[^}]*position: fixed/);
});

test("ACME keeps DNS help outside the field columns and styles email like other inputs", () => {
  const fields = readUi("views-config-fields.js");
  const css = readUi("styles.css");
  assert.match(fields, /id="tls-dns" class="tls-grid"[\s\S]*?id="tls-credentials"[\s\S]*?id="tls-dns-note"/);
  assert.match(css, /#tls-dns-note\s*\{[^}]*grid-column:\s*1\s*\/\s*-1/);
  for (const file of ["styles.css", "themes/phosphor.css"]) {
    assert.match(readUi(file), /input\[type="text"\],\s*(?:\[data-ui="phosphor"\]\s*)?input\[type="email"\],/);
  }
  assert.match(css, /input\[type="email"\]:focus-visible/);
});

test("editor actions keep tools before cancel and submit last in DOM order", () => {
  const files = ["views-config", "views-config-fields", "views-config-automation", "views-config-providers", "views-wizard"];
  let count = 0;
  for (const file of files) {
    const rows = readUi(file + ".js").matchAll(/<div class="row form-actions">([\s\S]*?)<\/div>/g);
    for (const [, html] of rows) {
      const buttons = html.match(/<button\b[^>]*>/g);
      assert.match(buttons.at(-1), /type="submit"/, file);
      for (const b of buttons.slice(0, -1)) assert.match(b, /type="button"/, file);
      for (const b of buttons.slice(0, -2)) assert.match(b, /data-aux/, file);
      count++;
    }
  }
  assert.ok(count >= 12);
  assert.doesNotMatch(readUi("styles.css"), /\.modal-footer\s*\{[^}]*column-reverse/);
});

test("modal alternatives are distinct from final destructive confirmations", () => {
  assert.match(readUi("core.js"), /tr\("Discard changes"\), intent: "discard"/);
  assert.match(readUi("styles.css"), /\[data-alternative="discard"\]\s*\{[^}]*var\(--danger-text\)/);
});

test("structured search excludes accessible labels from full-width mobile controls", () => {
  const css = readUi("styles.css");
  assert.match(css, /#search-structured-row > :not\(\.sr-only\)\s*\{\s*width: 100%/);
  assert.doesNotMatch(css, /#search-structured-row > \*\s*\{[^}]*width:\s*100%/);
});

test("row hover is reserved for selectable records across all themes", () => {
  const css = stripCssComments(readUi("styles.css"));
  const rows = css.match(/[^{}]+\{[^{}]*var\(--row-hover\)[^{}]*\}/g) || [];
  assert.equal(rows.length, 1);
  assert.match(rows[0], /:has\(> td > :is\(\.q-select, \.h-select, \.f-select, \.search-sel\):enabled\)/);
  for (const file of ["styles.css", ...THEME_FILES]) {
    const sheet = stripCssComments(readUi(file));
    assert.doesNotMatch(sheet, /\btr:hover\s*\{/, file);
    assert.doesNotMatch(sheet, /\.dropzone:hover/, file);
  }
});

test("implicit text inputs follow explicit text fields in every layout and focus state", () => {
  assert.match(readUi("views-wizard.js"), /id="add-dupe-key" type="text"/);
  for (const file of ["styles.css", ...THEME_FILES]) {
    const css = stripCssComments(readUi(file));
    for (const line of css.split("\n").filter(line => line.includes('input[type="text"]'))) {
      const fallback = line.replace('input[type="text"]', 'input:is(:not([type]), [type=""])');
      assert.ok(css.includes(fallback + "\n" + line), file + ": missing implicit input selector for " + line);
    }
  }
});

test("proxy editors split pasted credentials and never forward masked passwords", () => {
  const controls = new Map();
  function field(id) {
    if (!controls.has(id)) controls.set(id, {
      value: "", checked: false,
      addEventListener(name, fn) { this[name] = fn; },
    });
    return controls.get(id);
  }
  const forms = {};
  let render, errorField;
  const shared = {
    registerSection(name, fn) { if (name === "proxy") render = fn; },
    listField: () => ({}),
    markFieldError(input) { return input; },
    revealError(input) { errorField = input; },
  };
  const app = {
    esc: String, uiField: ({ id, value }) => { field(id).value = value || ""; return ""; },
    uiSelect: () => "", uiCheck: () => "", bindActionButtons() {},
    apiRequest: async () => ({ ok: false, error: "offline" }),
    bindPostForm(id, mode, opts) { forms[id] = opts.params; },
    collectFormParams: () => ({ http_proxy: field("px-http").value, no_proxy: "localhost" }),
  };
  vm.runInNewContext(readUi("views-config-providers.js"), {
    window: { NZB_APP: app, NZB_I18N: { t: key => key }, NZB_VIEWS_CONFIG_SHARED: shared },
    document: { getElementById: field },
  });
  render({}, { proxy: { http_proxy: "http://me%40example:**********@host:80" } }, "");
  const collect = forms["cfg-proxy-form"];
  assert.equal(field("px-http").value, "http://host:80");
  assert.equal(field("px-http-user").value, "me@example");
  assert.equal(field("px-http-pass").value, "");
  assert.deepEqual(collect(), { no_proxy: "localhost" });
  field("px-http-pass").value = " @#/%: ";
  assert.equal(collect().http_proxy, "http://me%40example:%20%40%23%2F%25%3A%20@host:80");
  field("px-http").value = "http://other:80";
  field("px-http").input();
  assert.equal(collect(), null);
  assert.equal(errorField, field("px-http-pass"));
  field("px-http-clear").checked = true;
  field("px-http-clear").change();
  assert.equal(collect().http_proxy, "http://other:80");
  for (const [id, key, scheme] of [["px-socks5", "socks5_url", "socks5h"], ["px-https", "https_proxy", "http"], ["px-url", "proxy_url", "socks5"]]) {
    const full = scheme + "://alice:p%40ss%23%2F@[::1]:1080";
    field(id).value = full;
    field(id).input();
    assert.equal(field(id).value, scheme + "://[::1]:1080");
    assert.equal(field(id + "-user").value, "alice");
    assert.equal(field(id + "-pass").value, "p@ss#/");
    assert.equal((id === "px-url" ? forms["cfg-named-proxy-form"] : collect)()[key], full);
  }
});

test("banner diagnostics and selection counts use the banner foreground in every theme", () => {
  const css = stripCssComments(readUi("styles.css"));
  assert.match(css, /\.banner :is\(strong, \.muted\),\s*\.banner details\.disclosure > summary\s*\{\s*color: inherit;/);
  assert.match(css, /\.banner details\.disclosure > summary::before\s*\{\s*border-color: currentColor;/);
  for (const file of THEME_FILES) {
    // A fixed light fill breaks nested dark-mode labels, pills and focus rings.
    const theme = stripCssComments(readUi(file));
    for (const [, rule] of theme.matchAll(/[^{}]*\.banner\b[^{}]*\{([^{}]*)\}/g)) {
      assert.doesNotMatch(rule, /(?:^|;)\s*background(?:-color)?:\s*#/, file);
    }
  }
});
