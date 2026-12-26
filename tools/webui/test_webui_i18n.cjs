// Run with node --test tools/webui/test_webui_i18n.cjs. No browser or npm packages required.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const ui = join(__dirname, "../../crates/nzbrush-api/ui");
const read = (path) => readFileSync(join(ui, path), "utf8");
const html = read("index.html");
// Keep setting-label and navigation checks in the regular WebUI CI suite.
require("./webui_settings_cases.cjs");
const catalogs = {};
const window = { NZB_LOCALES: catalogs };
const document = { documentElement: { lang: "en" } };
vm.runInNewContext(read("i18n.js"), { window, document, Intl });
const i18n = window.NZB_I18N;
for (const [lang] of i18n.languages) {
  if (lang !== "en") catalogs[lang] = JSON.parse(read(`locales/${lang}.json`));
}

test("every static UI label has a translation in each selectable language", () => {
  const labels = new Set();
  for (const [, key] of html.matchAll(/data-i18n(?:-[a-z-]+)?="([^"]+)"/g)) {
    labels.add(i18n.t(key.replaceAll("&amp;", "&").replaceAll("&quot;", '"')));
  }
  for (const [, desc] of html.matchAll(/desc: "([^"]+)"/g)) labels.add(desc);
  for (const file of [
    "core.js",
    "views-config-fields.js",
    "views-config.js",
    "views-config-providers.js",
    "views-config-automation.js",
    "views-main.js",
    "views-queue.js",
    "views-history.js",
    "views-search.js",
    "views-wizard.js",
    "views-status.js",
    "i18n.js",
  ]) {
    for (const [, key] of read(file).matchAll(/(?:\btr|I18N\.t|this\.t)\(("(?:\\.|[^"\\])*")/g)) {
      labels.add(i18n.t(JSON.parse(key)));
    }
  }
  for (const [lang, catalog] of Object.entries(catalogs)) {
    const missing = [...labels].filter((key) => !Object.hasOwn(catalog, key));
    assert.deepEqual(missing, [], lang);
  }
});

test("locale aliases, interpolation and user data", () => {
  assert.equal(i18n.normalize("zh_CN"), "zh");
  assert.equal(i18n.normalize("zh-Hant-HK"), "zh-TW");
  assert.equal(i18n.normalize("es-MX"), "es");
  assert.equal(i18n.normalize("de-AT"), "de");
  assert.equal(i18n.normalize("fr-CA"), "fr");
  assert.equal(i18n.normalize("nl-BE"), "nl");
  assert.equal(i18n.normalize("pt-BR"), "pt");
  assert.equal(i18n.normalize("it-CH"), "it");
  assert.equal(i18n.normalize("th-TH"), "th");
  assert.equal(i18n.normalize("unsupported"), "en");
  for (const [lang] of i18n.languages) {
    window.NZB_PREFS = { get: () => ({ lang }) };
    assert.equal(i18n.getLang(), lang);
    assert.ok(i18n.t("identitySession", { user: "Queue {user}" }).includes("Queue {user}"));
    assert.ok(i18n.stageLabel("MyStage").includes("MyStage"));
    assert.equal(i18n.message("unrecognized diagnostic"), "unrecognized diagnostic");
    if (lang !== "en") {
      assert.notEqual(i18n.stageLabel("Verifying"), "Verifying");
      assert.notEqual(i18n.t("navQueue"), "Queue");
    }
  }
});

test("the shell is translated before display and can resume following the server", () => {
  assert.match(html, /<body hidden>/);
  const nav = { dataset: { i18n: "navQueue" }, textContent: "Queue" };
  const paints = [];
  const document = {
    documentElement: { lang: "en", dataset: {} },
    body: { set hidden(value) { if (!value) paints.push(nav.textContent); } },
    querySelectorAll: selector => selector === "[data-i18n]" ? [nav] : [],
    getElementById: () => null,
    addEventListener() {},
  };
  let stored = { lang: "zh", refreshSecs: 0 };
  const window = { NZB_LOCALES: catalogs, addEventListener() {} };
  const context = vm.createContext({
    window, document, Intl,
    localStorage: {
      getItem: key => key === "nzbrush_ui_prefs_v2" ? JSON.stringify(stored) : null,
      setItem: (_, value) => { stored = JSON.parse(value); },
    },
    HTMLSelectElement: class {},
    Element: class {},
    MutationObserver: class { observe() {} },
  });
  vm.runInContext(read("i18n.js"), context);
  vm.runInContext(read("core.js"), context);
  assert.deepEqual(paints, ["队列"]);
  const app = window.NZB_APP;
  app.onPrefsChanged = () => {};
  app.setServerUiDefaults({ language: "ja" });
  assert.equal(nav.textContent, "队列");
  window.NZB_PREFS.set({ lang: "" });
  assert.equal(nav.textContent, "キュー");
  assert.equal(document.documentElement.lang, "ja-JP");
  window.NZB_PREFS.set({ density: "compact" });
  assert.equal(stored.lang, "");
  app.setServerUiDefaults({ language: "zh" });
  assert.equal(nav.textContent, "队列");
});

test("switches validate retention and save all fields in one request", async () => {
  const fields = [];
  const calls = [];
  const input = { value: "all", setCustomValidity(msg) { this.error = msg; }, addEventListener(_, fn) { this.update = fn; } };
  const form = { addEventListener(_, fn) { this.submit = fn; } };
  const preview = {};
  const toggle = () => ({ checked: true, addEventListener(_, fn) { this.update = fn; } });
  const elements = { "sw-repsp": toggle(), "sw-replace_underscores": toggle(),
    "panel-config": {}, "config-content": { querySelectorAll: () => [] }, "sw-hret": input,
    "sw-hret-preview": preview, "cfg-switches-form": form };
  const field = ({ param, value, selected, checked }) => {
    fields.push([param, String(value ?? selected ?? Number(!!checked))]);
    return "";
  };
  const app = {
    state: { config: {}, route: { configSection: "switches" } },
    uiField: field, uiSelect: field, uiCheck: field, esc: String, ppOptions: () => "",
    runFormSave: (_, fn) => fn(),
    formSaved() {},
    collectFormEntries: () => fields,
    apiRequest: async (...args) => { calls.push(args); return { ok: true }; },
    showToast() {}, refreshActiveView() {},
  };
  const scope = {
    window: { NZB_APP: app, NZB_I18N: i18n },
    document: { addEventListener() {}, getElementById: (id) => elements[id], querySelectorAll: () => [] },
  };
  vm.runInNewContext(read("views-config-fields.js"), scope);
  vm.runInNewContext(read("views-config.js"), scope);
  vm.runInNewContext(read("views-config-providers.js"), scope);
  vm.runInNewContext(read("views-config-automation.js"), scope);
  scope.window.NZB_VIEWS_CONFIG.renderConfig();
  elements["sw-replace_underscores"].update();
  assert.equal(elements["sw-repsp"].checked, false);
  for (const key of ["start_paused", "enable_all_par", "new_nzb_on_failure", "replace_underscores", "rss_filenames", "size_limit", "max_url_retries",
    "direct_decode", "backup_for_duplicates", "warn_dupl_jobs", "dupes_propercheck", "queue_complete_pers",
    "auto_sort", "quota_day", "req_completion_rate", "fast_fail", "pause_on_post_processing", "preserve_paused_state",
    "extension_allowlist", "rss_odd_titles", "par2_file_threads", "direct_unpack_threads", "enable_filejoin",
    "enable_tsjoin", "enable_par_cleanup", "process_unpacked_par2", "enable_7zip", "enable_tar", "enable_unrar",
    "max_foldername_length", "ext_rename_ignore", "enable_season_sorting", "ignore_unrar_dates",
    "outgoing_nntp_ip", "ipv6_servers", "no_penalties"]) {
    assert.ok(fields.some(([param]) => param === key), key);
  }
  for (const value of ["keep:0", "days:4294967296", "days:-1", "other"]) {
    input.value = value;
    input.update();
    assert.ok(input.error);
    assert.equal(preview.textContent, input.error);
  }
  for (const value of ["all", "archive", " KEEP:001 ", "days:4294967295"]) {
    input.value = value;
    input.update();
    assert.equal(input.error, "");
    assert.doesNotMatch(preview.textContent, /undefined|\{count\}/);
  }
  await form.submit({ preventDefault() {} });
  assert.equal(calls.length, 1);
  const [mode, params, options] = calls[0];
  assert.equal(mode, "set_config");
  assert.equal(options.method, "POST");
  assert.equal(params.keyword, "batch");
  assert.ok(fields.some(([key]) => key === "history_retention"));
  assert.deepEqual(JSON.parse(params.value), fields);
});

function createWebUiHarness(options = {}) {
  class MockFormData {
    constructor() {
      this.entries = [];
    }
    append(name, value, filename) {
      this.entries.push({ name, value, filename });
    }
    getEntry(name) {
      return this.entries.find((e) => e.name === name);
    }
  }

  function makeElement(id) {
    const el = {
      id,
      hidden: false,
      disabled: false,
      checked: false,
      indeterminate: false,
      open: false,
      value: "",
      files: [],
      textContent: "",
      dataset: {},
      className: "",
      _innerHTML: "",
      _listeners: new Map(),
      get innerHTML() {
        return this._innerHTML;
      },
      set innerHTML(val) {
        this._innerHTML = String(val);
        if (id === "panel-wizard") {
          for (const childId of [
            "wiz-skip",
            "wiz-skin",
            "wiz-next-1",
            "wiz-back-2",
            "wiz-test-btn",
            "wiz-srv-form",
            "wiz-go-queue",
            "wiz-go-servers",
            "wiz-migrate-card",
            "wiz-migrate-file",
            "wiz-migrate-preview-btn",
            "wiz-migrate-apply-btn",
            "wiz-mig-servers",
            "wiz-mig-categories",
            "wiz-mig-sorting",
            "wiz-mig-switches",
            "wiz-mig-rss",
            "wiz-mig-schedules",
            "wiz-mig-overwrite",
          ]) {
            if (elements.has(childId)) elements.get(childId)._listeners.clear();
          }
        }
      },
      addEventListener(type, fn) {
        if (!this._listeners.has(type)) this._listeners.set(type, []);
        this._listeners.get(type).push(fn);
      },
      dispatch(type, ev = {}) {
        const fns = this._listeners.get(type) || [];
        let last;
        for (const fn of fns) {
          last = fn({ target: this, currentTarget: this, preventDefault() {}, ...ev });
        }
        return last;
      },
      closest() {
        return null;
      },
      setAttribute() {},
      getAttribute() {
        return null;
      },
      removeAttribute() {},
      querySelector() {
        return makeElement("child");
      },
      querySelectorAll() {
        return [];
      },
      appendChild() {},
      append() {},
      replaceChildren() {},
      scrollIntoView() {},
      focus() {},
      classList: { toggle() {}, add() {}, remove() {}, contains: () => false },
    };
    return el;
  }

  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };

  const domReady = [];
  const winListeners = new Map();
  const document = {
    documentElement: { lang: "en", dataset: {} },
    body: { hidden: false, appendChild() {} },
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeElement(tag),
    addEventListener() {},
  };
  const window = {
    NZB_LOCALES: catalogs,
    location: { pathname: "/wizard", protocol: "http:" },
    history: { pushState() {}, replaceState() {} },
    addEventListener(type, fn) {
      if (type === "DOMContentLoaded") domReady.push(fn);
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
  };
  const store = new Map();
  const context = vm.createContext({
    window,
    document,
    Intl,
    FormData: MockFormData,
    URLSearchParams,
    AbortController,
    setTimeout,
    clearTimeout,
    ...options,
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    HTMLSelectElement: class {},
    Element: class {},
    MutationObserver: class {
      observe() {}
    },
  });
  vm.runInContext(read("i18n.js"), context);
  vm.runInContext(read("core.js"), context);
  vm.runInContext(read("views-main.js"), context);
  vm.runInContext(read("views-queue.js"), context);
  if (options.historyDeleteModal) window.NZB_APP.openDeleteConfirmModal = options.historyDeleteModal;
  vm.runInContext(read("views-history.js"), context);
  vm.runInContext(read("views-search.js"), context);
  vm.runInContext(read("views-wizard.js"), context);
  vm.runInContext(read("views-config-fields.js"), context);
  vm.runInContext(read("views-config.js"), context);
  vm.runInContext(read("views-config-providers.js"), context);
  vm.runInContext(read("views-config-automation.js"), context);
  return {
    window,
    document,
    getEl,
    MockFormData,
    fireWindow(type, ev) {
      for (const fn of winListeners.get(type) || []) fn(ev);
    },
    fireDomReady() {
      // Skip core.js's initial checkAuthAndBoot DOMContentLoaded (index 0); bind views-main handlers.
      for (const fn of domReady.slice(1)) fn();
    },
  };
}

test("NZBGet migration keeps feed and schedule imports opt-in", async () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  app.loadSharedMetadata = async () => {};
  app.showToast = () => {};
  let form;
  app.apiRequest = async (mode, _, opts) => {
    if (mode === "migrate_preview") return { ok: true, data: { format: "nzbget", rss_feeds: 2, schedules: 4 } };
    form = opts.body;
    return { ok: true, data: { imported: { rss_feeds: 2 } } };
  };
  window.NZB_VIEWS_MAIN.renderWizard();
  const input = getEl("wiz-migrate-file");
  input.files = [{ name: "nzbget.conf", size: 420 }];
  input.dispatch("change");
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));
  const html = getEl("panel-wizard").innerHTML;
  assert.match(html, /id="wiz-mig-rss"/);
  assert.match(html, /id="wiz-mig-schedules"/);
  assert.doesNotMatch(html, /id="wiz-mig-(rss|schedules)"[^>]*checked|id="wiz-mig-sorting"/);
  getEl("wiz-mig-rss").checked = true;
  getEl("wiz-mig-rss").dispatch("change");
  getEl("wiz-migrate-apply-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));
  assert.equal(form.getEntry("import_rss").value, "1");
  assert.equal(form.getEntry("import_schedules").value, "0");
});

async function finishWizardWithPendingStorage(misc = {}) {
  const harness = createWebUiHarness();
  const { window, getEl } = harness;
  const app = window.NZB_APP;
  app.state.config = { misc };
  app.loadSharedMetadata = async () => {};
  app.showToast = () => {};
  let resolveStorage;
  const storage = new Promise(resolve => { resolveStorage = resolve; });
  app.apiRequest = async mode => {
    if (mode === "queue") return storage;
    if (mode === "migrate_apply") return { ok: true, data: { imported: { servers: 1 } } };
    return { ok: true, data: { servers: [], categories: [], sorting: [], warnings: [] } };
  };
  window.NZB_VIEWS_MAIN.renderWizard();
  const file = getEl("wiz-migrate-file");
  file.files = [{ name: "test.ini", size: 12 }];
  file.dispatch("change");
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise(resolve => setImmediate(resolve));
  getEl("wiz-migrate-apply-btn").dispatch("click");
  await new Promise(resolve => setImmediate(resolve));
  assert.match(getEl("panel-wizard").innerHTML, /wiz-auto-backup/);
  return { ...harness, resolveStorage };
}

test("wizard shows the configured backup interval and only toggles enablement", async () => {
  for (const interval of ["weekly", "daily", undefined]) {
    const { window, getEl } = await finishWizardWithPendingStorage({ auto_backup_interval: interval });
    const label = interval === "weekly" ? "Weekly" : "Daily";
    assert.ok(getEl("panel-wizard").innerHTML.includes(`Enable automatic backups (${label})`));
    const calls = [];
    window.NZB_APP.apiRequest = async (mode, params) => {
      calls.push([mode, params.keyword, params.value]);
      return { ok: true };
    };
    const box = getEl("wiz-auto-backup");
    box.checked = true;
    await box.dispatch("change");
    assert.deepEqual(calls, [["set_config", "auto_backup_enabled", "1"]]);
  }
});

test("late wizard folder data leaves the live options and pending save intact", async () => {
  const { window, getEl, resolveStorage } = await finishWizardWithPendingStorage();
  const app = window.NZB_APP;
  let finishSave;
  app.apiRequest = () => new Promise(resolve => { finishSave = resolve; });
  const box = getEl("wiz-auto-backup");
  box.isConnected = true;
  box.checked = true;
  const pending = box.dispatch("change");
  const panel = getEl("panel-wizard");
  const before = panel.innerHTML;
  resolveStorage({ ok: true, data: { queue: { download_dir: "/tmp/<test>", complete_dir: "/done" } } });
  await new Promise(resolve => setImmediate(resolve));
  window.NZB_VIEWS_MAIN.renderWizard();
  assert.match(getEl("wiz-storage").innerHTML, /&lt;test&gt;/);
  assert.equal(panel.innerHTML, before);
  assert.ok(box.checked && box.disabled);
  finishSave({ ok: true });
  await pending;
  assert.equal(box.disabled, false);
  assert.equal(app.state.config.misc.auto_backup_enabled, true);
});

test("wizard migration preview and apply append raw File directly without calling file.text()", async () => {
  const { window, getEl, MockFormData } = createWebUiHarness();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const calls = [];
  let metadataReloads = 0;
  app.loadSharedMetadata = async () => {
    metadataReloads += 1;
  };
  app.showToast = () => {};
  app.apiRequest = async (mode, params, opts) => {
    calls.push({ mode, params, opts });
    if (mode === "migrate_preview") {
      return {
        ok: true,
        data: {
          servers: [
            {
              name: "primary",
              host: "news.example.com",
              port: 563,
              connections: 8,
              priority: 0,
              enabled: true,
              ssl: true,
              has_password: true,
              exists: false,
            },
          ],
          categories: [],
          sorting: [],
          warnings: [],
        },
      };
    }
    if (mode === "migrate_apply") {
      return {
        ok: true,
        data: { imported: { servers: 1, categories: 0, sorting: 0, switches: 0 } },
      };
    }
    return { ok: true, data: {} };
  };

  let textCalled = false;
  const rawFile = {
    name: "sabnzbd.ini",
    size: 256,
    text() {
      textCalled = true;
      throw new Error("file.text() must never be called");
    },
  };

  views.renderWizard();
  const fileInput = getEl("wiz-migrate-file");
  fileInput.files = [rawFile];
  fileInput.dispatch("change");

  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));

  assert.equal(textCalled, false);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].mode, "migrate_preview");
  assert.equal(calls[0].opts.method, "POST");
  assert.ok(calls[0].opts.body instanceof MockFormData);
  const previewFileEntry = calls[0].opts.body.getEntry("ini_file");
  assert.equal(previewFileEntry.value, rawFile);
  assert.equal(previewFileEntry.filename, "sabnzbd.ini");

  const overwriteCb = getEl("wiz-mig-overwrite");
  overwriteCb.checked = true;
  overwriteCb.dispatch("change");

  getEl("wiz-migrate-apply-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));

  assert.equal(textCalled, false);
  // The finished step then reads folder sizes; nothing else is sent.
  assert.deepEqual(calls.slice(2).map(c => c.mode), ["queue"]);
  assert.equal(calls[1].mode, "migrate_apply");
  assert.equal(calls[1].opts.method, "POST");
  assert.ok(calls[1].opts.body instanceof MockFormData);
  const applyFileEntry = calls[1].opts.body.getEntry("ini_file");
  assert.equal(applyFileEntry.value, rawFile);
  assert.equal(applyFileEntry.filename, "sabnzbd.ini");
  assert.equal(calls[1].opts.body.getEntry("overwrite_existing").value, "1");
  assert.equal(metadataReloads, 1);
});

test("clearAllSensitiveState resets wizard migration state, overwrite flag, and discards stale in-flight preview", async () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const toasts = [];
  app.showToast = (...args) => toasts.push(args);

  let deferredResolve = null;
  const calls = [];
  app.apiRequest = (mode, params, opts) => {
    calls.push({ mode, params, opts });
    if (calls.length === 1) {
      return Promise.resolve({
        ok: true,
        data: {
          servers: [
            {
              name: "old-user-srv",
              host: "old.example.com",
              port: 563,
              connections: 4,
              priority: 0,
              enabled: true,
              ssl: true,
              has_password: false,
              exists: false,
            },
          ],
          categories: [],
          sorting: [],
          warnings: [],
        },
      });
    }
    if (calls.length === 2) {
      return new Promise((resolve) => {
        deferredResolve = resolve;
      });
    }
    return Promise.resolve({
      ok: true,
      data: { servers: [], categories: [], sorting: [], warnings: [] },
    });
  };

  const fileA = { name: "user-a.ini", size: 100 };
  views.renderWizard();
  const fileInput = getEl("wiz-migrate-file");
  fileInput.value = "C:\\fakepath\\user-a.ini";
  fileInput.files = [fileA];
  fileInput.dispatch("change");

  // 1st preview succeeds and shows preview + lets user tick overwrite_existing
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));
  assert.match(getEl("panel-wizard").innerHTML, /old-user-srv/);

  const overwriteCb = getEl("wiz-mig-overwrite");
  overwriteCb.checked = true;
  overwriteCb.dispatch("change");

  // Start 2nd preview that stays in-flight across identity change
  getEl("wiz-migrate-preview-btn").dispatch("click");
  assert.equal(calls.length, 2);
  assert.ok(deferredResolve);

  const seqBefore = app.getIdentitySeq();
  app.clearAllSensitiveState();
  assert.equal(app.getIdentitySeq(), seqBefore + 1);
  assert.equal(getEl("panel-wizard").innerHTML, "");
  assert.equal(fileInput.value, "");

  // Resolve stale in-flight preview AFTER identity change
  deferredResolve({
    ok: true,
    data: {
      servers: [
        {
          name: "stale-leaked-srv",
          host: "stale.example.com",
          port: 563,
          connections: 4,
          priority: 0,
          enabled: true,
          ssl: true,
          has_password: false,
          exists: false,
        },
      ],
      categories: [],
      sorting: [],
      warnings: [],
    },
  });
  await new Promise((r) => setImmediate(r));

  // Stale response must not mutate state or re-render #panel-wizard
  assert.equal(getEl("panel-wizard").innerHTML, "");

  // Next identity renders wizard cleanly with no pending file, preview, error, or overwrite flag
  views.renderWizard();
  const renderedHtml = getEl("panel-wizard").innerHTML;
  assert.doesNotMatch(renderedHtml, /stale-leaked-srv|old-user-srv|user-a\.ini|wiz-migrate-preview-out/);

  // Clicking preview without selecting a file fails locally with no API call (wizardMigratePendingFile is null)
  fileInput.files = [];
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.length, 2);
  assert.match(getEl("panel-wizard").innerHTML, /Select a configuration file\./);

  // Subsequent clearAllSensitiveState clears the error too
  app.clearAllSensitiveState();
  views.renderWizard();
  assert.doesNotMatch(getEl("panel-wizard").innerHTML, /Select a configuration file\./);

  // New identity selects a new file and previews: overwrite_existing must be reset to false (unchecked)
  const fileB = { name: "user-b.ini", size: 80 };
  fileInput.files = [fileB];
  fileInput.dispatch("change");
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.length, 3);
  const htmlB = getEl("panel-wizard").innerHTML;
  assert.match(htmlB, /id="wiz-mig-overwrite"/);
  assert.doesNotMatch(htmlB, /id="wiz-mig-overwrite"[^>]*checked/);

  // Stale in-flight applyWizardMigration is also discarded across identity switch
  let applyResolve = null;
  let metaReloads = 0;
  app.loadSharedMetadata = async () => {
    metaReloads += 1;
  };
  app.apiRequest = () =>
    new Promise((resolve) => {
      applyResolve = resolve;
    });
  getEl("wiz-migrate-apply-btn").dispatch("click");
  assert.ok(applyResolve);
  app.clearAllSensitiveState();
  applyResolve({
    ok: true,
    data: { imported: { servers: 1, categories: 0, sorting: 0, switches: 0 } },
  });
  await new Promise((r) => setImmediate(r));
  assert.equal(metaReloads, 0);
  assert.equal(getEl("panel-wizard").innerHTML, "");
  assert.equal(toasts.length, 0);
});

test("addSelectedSearchItems stops immediately on identity change mid-batch and resets searchBatchAdding", async () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const toasts = [];
  const addurlCalls = [];
  let refreshCalls = 0;
  app.showToast = (...args) => toasts.push(args);
  app.refreshActiveView = async () => {
    refreshCalls += 1;
  };
  app.renderPager = () => {};

  const itemsA = [
    { download_token: "tok-1", title: "Release One", indexer: "idx1", size_bytes: 1000, category: "tv", pub_date: 1 },
    { download_token: "tok-2", title: "Release Two", indexer: "idx1", size_bytes: 2000, category: "tv", pub_date: 2 },
    { download_token: "tok-3", title: "Release Three", indexer: "idx1", size_bytes: 3000, category: "tv", pub_date: 3 },
  ];

  app.state.authStatus = "authenticated";
  app.state.searchData = { items: itemsA, errors: [], queried_indexers: 1, enabled_indexers: 1, search_enabled: true };
  views.renderSearch();

  // Select all 3 items
  const selectAll = getEl("search-select-all");
  selectAll.checked = true;
  selectAll.dispatch("change");
  assert.equal(getEl("btn-search-add-selected").disabled, false);

  // Mid-batch on 1st addurl call, trigger identity switch via clearAllSensitiveState()
  app.apiRequest = async (mode, params) => {
    if (mode === "addurl") {
      addurlCalls.push(params.download_token);
      if (params.download_token === "tok-1") {
        app.clearAllSensitiveState();
      }
      return { ok: true, data: { nzo_ids: ["nzo_1"] } };
    }
    return { ok: true, data: {} };
  };

  getEl("btn-search-add-selected").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  // Only tok-1 should have been sent; tok-2 and tok-3 must make 0 addurl calls
  assert.deepEqual(addurlCalls, ["tok-1"]);
  assert.equal(toasts.length, 0);
  assert.equal(refreshCalls, 0);

  // Verify searchBatchAdding was reset to false and new identity can immediately batch-add
  const itemsB = [
    { download_token: "tok-new", title: "New Release", indexer: "idx2", size_bytes: 5000, category: "movies", pub_date: 4 },
  ];
  app.state.authStatus = "authenticated";
  app.state.searchData = { items: itemsB, errors: [], queried_indexers: 1, enabled_indexers: 1, search_enabled: true };
  views.renderSearch();
  selectAll.checked = true;
  selectAll.dispatch("change");
  assert.equal(getEl("btn-search-add-selected").disabled, false);

  getEl("btn-search-add-selected").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  assert.deepEqual(addurlCalls, ["tok-1", "tok-new"]);
  assert.equal(toasts.length, 1);

  // Also stops immediately when a batch item returns HTTP 401
  const itemsC = [
    { download_token: "tok-401-a", title: "Alpha", indexer: "idx3", size_bytes: 1000, category: "tv", pub_date: 5 },
    { download_token: "tok-401-b", title: "Beta", indexer: "idx3", size_bytes: 2000, category: "tv", pub_date: 6 },
  ];
  app.state.searchData = { items: itemsC, errors: [], queried_indexers: 1, enabled_indexers: 1, search_enabled: true };
  views.renderSearch();
  selectAll.checked = true;
  selectAll.dispatch("change");
  app.apiRequest = async (mode, params) => {
    if (mode === "addurl") {
      addurlCalls.push(params.download_token);
      return { ok: false, status: 401, httpStatus: 401, error: "Unauthorized" };
    }
    return { ok: true, data: {} };
  };
  getEl("btn-search-add-selected").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(addurlCalls, ["tok-1", "tok-new", "tok-401-a"]);
  assert.equal(getEl("btn-search-add-selected").disabled, false);
  assert.equal(toasts.length, 1);
});

test("interface preferences live in Config and reflect local edits, shared defaults and reset", async () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const prefs = window.NZB_PREFS;
  const host = getEl("config-content");
  assert.ok(app.CONFIG_SECTIONS.includes("preferences"));
  assert.match(html, /href="__BASE__\/config\/preferences" data-section="preferences"/);
  assert.doesNotMatch(read("views-status.js"), /pref-refresh|pref-save-global/);
  app.state.route.configSection = "preferences";
  app.state.config = { misc: {} };
  app.showToast = () => {};
  app.onPrefsChanged = window.NZB_VIEWS_CONFIG.renderConfig;
  let actions;
  app.bindActionButtons = (_, bindings) => { actions = Object.fromEntries(bindings.map(b => [b.selector, b])); };
  app.onPrefsChanged();
  assert.equal((host.innerHTML.match(/id="pref-/g) || []).length, 17);
  assert.match(host.innerHTML, /Download ETA display<\/span><select id="pref-eta"><option value="duration" selected/);
  const eta = getEl("pref-eta");
  eta.value = "clock24";
  eta.dispatch("change");
  assert.equal(prefs.get().etaFormat, "clock24");
  const page = getEl("pref-hpage");
  page.value = "50";
  page.dispatch("change");
  assert.equal(prefs.get().historyPageSize, 50);
  const save = actions["#pref-save-global"];
  assert.equal(save.mode, "set_ui_prefs");
  assert.equal(JSON.parse(save.params().prefs).historyPageSize, 50);
  assert.equal(JSON.parse(save.params().prefs).etaFormat, "clock24");
  app.apiRequest = async (mode) => {
    assert.equal(mode, "get_ui_prefs");
    return { ok: true, data: { prefs: { historyPageSize: 100 } } };
  };
  await actions["#pref-load-global"].onClick();
  assert.match(host.innerHTML, /id="pref-hpage">[^]*?value="100" selected/);
  actions["#pref-reset"].onClick();
  assert.equal(prefs.get().historyPageSize, prefs.defaults.historyPageSize);
  assert.equal(prefs.get().etaFormat, "duration");
  app.state.config.misc.config_lock = true;
  app.onPrefsChanged();
  assert.match(host.innerHTML, /id="pref-save-global" disabled/);
  assert.doesNotMatch(host.innerHTML, /id="pref-reset" disabled/);
});

test("a language switch re-renders cached views once the on-demand catalog arrives", async () => {
  const { window, document, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const i18n = window.NZB_I18N;
  const host = getEl("config-content");
  const intro = "Changes apply immediately in this browser. You can also save or load shared preferences on the server.";
  // Every catalog but Japanese is present; Japanese loads through a script tag on demand.
  window.NZB_LOCALES = Object.fromEntries(Object.entries(catalogs).filter(([lang]) => lang !== "ja"));
  window.NZB_LOCALE_URLS = { ja: "/ui/locales/ja.js?v=test" };
  const scripts = [];
  document.head = { appendChild: (el) => scripts.push(el) };
  app.state.route.configSection = "preferences";
  app.state.config = { misc: {} };
  app.bindActionButtons = () => {};
  app.onPrefsChanged = window.NZB_VIEWS_CONFIG.renderConfig;

  window.NZB_PREFS.set({ lang: "ja" });
  assert.equal(i18n.getLang(), "ja");
  assert.equal(i18n.renderKey(), "ja~pending");
  assert.equal(scripts.length, 1);
  assert.ok(host.innerHTML.includes(intro), "English fallback while the catalog loads");

  window.NZB_LOCALES.ja = catalogs.ja;
  scripts[0].onload();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(i18n.renderKey(), "ja");
  assert.ok(host.innerHTML.includes(catalogs.ja[intro]), "the cached config view is rebuilt in Japanese");
  assert.ok(!host.innerHTML.includes(intro));
});

test("config general view exposes CLI/env overridden listener fields as disabled and non-submittable", () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const cfgViews = window.NZB_VIEWS_CONFIG;

  app.state.route.configSection = "general";
  app.state.sessions = [];
  app.state.config = {
    misc: {
      host: "0.0.0.0",
      port: 9090,
      url_base: "",
      inet_exposure: 5,
      language: "en",
      cli_overridden_fields: ["host", "port"],
      pending_restart: false,
      pending_restart_fields: [],
    },
  };

  cfgViews.renderConfig();
  const htmlOverridden = getEl("config-content").innerHTML;
  assert.match(htmlOverridden, /Listen Host \(CLI\/env override\)/);
  assert.match(htmlOverridden, /Listen Port \(CLI\/env override\)/);
  assert.match(htmlOverridden, /id="g-host"[^>]*disabled/);
  assert.match(htmlOverridden, /id="g-port"[^>]*disabled/);
  assert.doesNotMatch(htmlOverridden, /id="g-host"[^>]*data-param="host"/);
  assert.doesNotMatch(htmlOverridden, /id="g-port"[^>]*data-param="port"/);
  assert.match(htmlOverridden, /id="g-cli-override-note"[^>]*>CLI\/environment override active for: host, port\./);

  // When no CLI overrides are active, fields remain editable with Restart required labels.
  app.state.config = {
    misc: {
      host: "127.0.0.1",
      port: 8080,
      url_base: "",
      inet_exposure: 5,
      language: "en",
      cli_overridden_fields: [],
      pending_restart: false,
      pending_restart_fields: [],
    },
  };
  cfgViews.renderConfig();
  const htmlNormal = getEl("config-content").innerHTML;
  assert.match(htmlNormal, /Listen address <span class="pill setting-timing warn">Restart required<\/span>/);
  assert.match(htmlNormal, /Listen port <span class="pill setting-timing warn">Restart required<\/span>/);
  assert.match(htmlNormal, /id="g-host"[^>]*data-param="host"/);
  assert.match(htmlNormal, /id="g-port"[^>]*data-param="port"/);
  assert.doesNotMatch(htmlNormal, /id="g-host"[^>]*disabled/);
  assert.doesNotMatch(htmlNormal, /id="g-cli-override-note"/);
});

test("switching migration INI file resets overwrite_existing and import flags across change and fallback preview paths", async () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const calls = [];
  app.loadSharedMetadata = async () => {};
  app.showToast = () => {};
  app.apiRequest = async (mode, params, opts) => {
    calls.push({ mode, params, opts });
    if (mode === "migrate_preview") {
      const f = opts.body.getEntry("ini_file").value;
      return {
        ok: true,
        data: {
          servers: [
            {
              name: `srv-${f.name}`,
              host: "news.example.com",
              port: 563,
              connections: 4,
              priority: 0,
              enabled: true,
              ssl: true,
              has_password: false,
              exists: true,
            },
          ],
          categories: [],
          sorting: [],
          warnings: [],
        },
      };
    }
    return { ok: true, data: { imported: { servers: 1, categories: 0, sorting: 0, switches: 0 } } };
  };

  const fileA = { name: "a.ini", size: 100 };
  const fileB = { name: "b.ini", size: 120 };
  const fileC = { name: "c.ini", size: 140 };

  views.renderWizard();
  const fileInput = getEl("wiz-migrate-file");
  fileInput.files = [fileA];
  fileInput.dispatch("change");
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));

  // Tick overwrite_existing for A.ini
  const overwriteCb = getEl("wiz-mig-overwrite");
  overwriteCb.checked = true;
  overwriteCb.dispatch("change");

  // Switch to B.ini via normal change event without applying A.ini
  fileInput.files = [fileB];
  fileInput.dispatch("change");
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));

  const htmlB = getEl("panel-wizard").innerHTML;
  assert.match(htmlB, /srv-b\.ini/);
  assert.doesNotMatch(htmlB, /id="wiz-mig-overwrite"[^>]*checked/);

  // Re-tick overwrite_existing on B.ini, then switch to C.ini directly via fallback preview path (without change event)
  const overwriteCbB = getEl("wiz-mig-overwrite");
  overwriteCbB.checked = true;
  overwriteCbB.dispatch("change");
  fileInput.files = [fileC];
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));

  const htmlC = getEl("panel-wizard").innerHTML;
  assert.match(htmlC, /srv-c\.ini/);
  assert.doesNotMatch(htmlC, /id="wiz-mig-overwrite"[^>]*checked/);

  // Apply C.ini and confirm overwrite_existing is sent as "0"
  getEl("wiz-migrate-apply-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));
  const applyCall = calls.find((c) => c.mode === "migrate_apply");
  assert.ok(applyCall);
  assert.equal(applyCall.opts.body.getEntry("ini_file").value, fileC);
  assert.equal(applyCall.opts.body.getEntry("overwrite_existing").value, "0");
});

test("wizard migration locks file input and options during apply while keeping preview cancellable by file change", async () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const calls = [];
  const toasts = [];
  let metadataReloads = 0;
  let deferredPreviewResolve = null;
  let deferredApplyResolve = null;

  app.loadSharedMetadata = async () => {
    metadataReloads += 1;
  };
  app.showToast = (...args) => toasts.push(args);
  app.apiRequest = (mode, params, opts) => {
    const file = opts && opts.body ? opts.body.getEntry("ini_file").value : null;
    calls.push({ mode, fileName: file && file.name, opts });
    if (mode === "migrate_preview" && file && file.name === "slow-a.ini") {
      return new Promise((resolve) => {
        deferredPreviewResolve = resolve;
      });
    }
    if (mode === "migrate_preview") {
      return Promise.resolve({
        ok: true,
        data: {
          servers: [
            {
              name: `srv-${file.name}`,
              host: "news.example.com",
              port: 563,
              connections: 4,
              priority: 0,
              enabled: true,
              ssl: true,
              has_password: false,
              exists: false,
            },
          ],
          categories: [],
          sorting: [],
          warnings: [],
        },
      });
    }
    if (mode === "migrate_apply") {
      return new Promise((resolve) => {
        deferredApplyResolve = resolve;
      });
    }
    return Promise.resolve({ ok: true, data: {} });
  };

  const fileSlowA = { name: "slow-a.ini", size: 100 };
  const fileB = { name: "b.ini", size: 120 };
  const fileC = { name: "c.ini", size: 140 };

  views.renderWizard();
  const fileInput = getEl("wiz-migrate-file");

  // 1. During preview, file input remains enabled and switching to B.ini invalidates stale slow-a.ini preview.
  fileInput.files = [fileSlowA];
  fileInput.dispatch("change");
  getEl("wiz-migrate-preview-btn").dispatch("click");
  assert.doesNotMatch(getEl("panel-wizard").innerHTML, /id="wiz-migrate-file"[^>]*disabled/);

  fileInput.files = [fileB];
  fileInput.dispatch("change");
  deferredPreviewResolve({
    ok: true,
    data: { servers: [{ name: "stale-a", host: "a", port: 563, connections: 1, priority: 0, enabled: true, ssl: true, has_password: false, exists: false }], categories: [], sorting: [], warnings: [] },
  });
  await new Promise((r) => setImmediate(r));
  assert.doesNotMatch(getEl("panel-wizard").innerHTML, /stale-a/);

  // 2. Preview B.ini, then start apply (remains in-flight).
  getEl("wiz-migrate-preview-btn").dispatch("click");
  await new Promise((r) => setImmediate(r));
  assert.match(getEl("panel-wizard").innerHTML, /srv-b\.ini/);

  getEl("wiz-migrate-apply-btn").dispatch("click");
  assert.ok(deferredApplyResolve);

  const lockedHtml = getEl("panel-wizard").innerHTML;
  assert.match(lockedHtml, /id="wiz-migrate-file"[^>]*disabled/);
  assert.match(lockedHtml, /id="wiz-mig-overwrite"[^>]*disabled/);
  assert.match(lockedHtml, /id="wiz-migrate-preview-btn"[^>]*disabled/);
  assert.match(lockedHtml, /id="wiz-migrate-apply-btn"[^>]*disabled/);

  // Attempting to switch to C.ini, toggle overwrite, or preview during apply is ignored.
  fileInput.files = [fileC];
  fileInput.dispatch("change");
  const ovCb = getEl("wiz-mig-overwrite");
  ovCb.checked = true;
  ovCb.dispatch("change");
  assert.equal(ovCb.checked, false);
  getEl("wiz-migrate-preview-btn").dispatch("click");
  assert.deepEqual(
    calls.map((c) => `${c.mode}:${c.fileName}`),
    ["migrate_preview:slow-a.ini", "migrate_preview:b.ini", "migrate_apply:b.ini"]
  );

  // 3. When B.ini's apply resolves, completion is NOT discarded: metadata reloads, toast fires, wizard advances to step 3.
  deferredApplyResolve({
    ok: true,
    data: { imported: { servers: 1, categories: 0, sorting: 0, switches: 0 } },
  });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  assert.equal(metadataReloads, 1);
  assert.equal(toasts.length, 1);
  assert.match(getEl("panel-wizard").innerHTML, /Setup wizard \(step 3 of 3\)/);
});

test("SSE bursts refresh only affected views and throttle expensive status requests", async () => {
  let now = 0;
  let stream;
  let poll;
  let held;
  const timers = new Set();
  const modes = [];
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  const { window, document } = createWebUiHarness({
    performance: { now: () => now },
    TextDecoder,
    setTimeout(fn) { timers.add(fn); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
    setInterval(fn, delay) { poll = { fn, delay }; return fn; },
    clearInterval() { poll = null; },
    async fetch(url) {
      if (url.endsWith("/ui/events")) {
        return { ok: true, body: new ReadableStream({ start(controller) { stream = controller; } }) };
      }
      const mode = new URL(url, "http://localhost").searchParams.get("mode");
      modes.push(mode);
      if (held) await held;
      const body = { queue: { slots: [] }, history: { slots: [] }, status: {} };
      return { ok: true, status: 200, text: async () => JSON.stringify(body) };
    },
  });
  const app = window.NZB_APP;
  window.NZB_VIEWS_MAIN = { renderHeaderAndAuth() {}, renderHistory() {}, renderQueue() {} };
  app.state.authStatus = "authenticated";
  app.state.route.tab = "status";
  await app.refreshActiveView(true);
  const all = ["queue", "fullstatus", "server_stats", "telemetry_history", "orphans", "get_logs"];
  assert.deepEqual(modes.splice(0), all);
  app.startPolling();
  await tick();
  const snapshot = { speed_bps: 0, history_seq: 0, state_seq: 0 };
  const send = (patch) => {
    Object.assign(snapshot, patch);
    stream.enqueue(Buffer.from("event: state\ndata: " + JSON.stringify(snapshot) + "\n\n"));
  };
  async function flush() {
    await tick();
    for (const fn of [...timers]) {
      timers.delete(fn);
      fn();
    }
    await tick();
    return modes.splice(0);
  }
  send({});
  send({ speed_bps: 1024 });
  assert.deepEqual(await flush(), []);
  assert.equal(app.state.queue.bytespersec, 1024);
  now = 5000;
  send({ speed_bps: 2048 });
  assert.deepEqual(await flush(), all.filter((m) => m !== "orphans"));
  now = 60000;
  send({ speed_bps: 4096 });
  assert.deepEqual(await flush(), all);
  await app.refreshActiveView(true);
  assert.deepEqual(modes.splice(0), all);
  app.state.route.tab = "history";
  send({ state_seq: 1 });
  assert.deepEqual(await flush(), ["queue"]);
  send({ history_seq: 1 });
  send({ speed_bps: 8192 });
  assert.deepEqual(await flush(), ["queue", "history"]);
  // A revision arriving after a request began must be handled once it completes.
  let release;
  held = new Promise((resolve) => { release = resolve; });
  send({ state_seq: 2 });
  assert.deepEqual(await flush(), ["queue"]);
  send({ history_seq: 2 });
  assert.deepEqual(await flush(), []);
  release();
  held = null;
  assert.deepEqual(await flush(), ["queue", "history"]);
  document.activeElement = { tagName: "INPUT", closest: () => true };
  send({ history_seq: 3 });
  assert.deepEqual(await flush(), []);
  document.activeElement = null;
  app.state.route.tab = "queue";
  send({ speed_bps: 16384 });
  assert.deepEqual(await flush(), ["queue"]);
  stream.close();
  await tick();
  assert.equal(app.state.sseConnected, false);
  assert.equal(poll.delay, window.NZB_PREFS.get().refreshSecs * 1000);
  poll.fn();
  await tick();
  assert.deepEqual(modes, ["queue"]);
  app.stopPolling();
});

/* ==================== WORKSTREAM 2: QUEUE & HISTORY BATCH / REPOSTPROC TESTS ==================== */

test("queue batch category and priority actions send comma-separated IDs and discard stale completions on identity change", async () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const calls = [];
  const toasts = [];
  let refreshCalls = 0;
  app.showToast = (...args) => toasts.push(args);
  app.refreshActiveView = async () => {
    refreshCalls += 1;
  };
  app.apiRequest = async (mode, params, opts) => {
    calls.push({ mode, params, opts });
    return { ok: true, data: { status: true, updated: 2, total: 2 } };
  };

  app.state.authStatus = "authenticated";
  app.state.cats = ["*", "tv", "movies"];
  app.state.queue = {
    noofslots: 2,
    noofslots_total: 2,
    bytes_total: 4096,
    slots: [
      { nzo_id: "q-1", filename: "Job One", status: "Queued", cat: "*", priority: "Normal", bytes_total: 2048, bytes_downloaded: 0, bytes_left: 2048 },
      { nzo_id: "q-2", filename: "Job Two", status: "Paused", cat: "tv", priority: "Low", bytes_total: 2048, bytes_downloaded: 0, bytes_left: 2048 },
    ],
  };
  app.state.selectedQueueIds.add("q-1");
  app.state.selectedQueueIds.add("q-2");
  getEl("panel-queue").hidden = false;
  views.renderQueue();

  assert.equal(getEl("queue-selection-bar").hidden, false);
  assert.match(getEl("q-batch-cat").innerHTML, /value="movies"/);
  assert.match(getEl("q-batch-prio").innerHTML, /value="1"/);

  // Batch Set Category
  getEl("q-batch-cat").value = "movies";
  getEl("btn-q-batch-cat").dispatch("click");
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].mode, "queue");
  assert.deepEqual({ ...calls[0].params }, { name: "change_cat", value: "q-1,q-2", value2: "movies" });
  assert.equal(toasts.length, 1);
  assert.equal(refreshCalls, 1);

  // Batch Set Priority
  getEl("q-batch-prio").value = "1";
  getEl("btn-q-batch-prio").dispatch("click");
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.length, 2);
  assert.deepEqual({ ...calls[1].params }, { name: "priority", value: "q-1,q-2", value2: "1" });
  assert.equal(toasts.length, 2);
  assert.equal(refreshCalls, 2);

  // Stale mid-flight batch mutation must be discarded on identity change
  let deferredResolve = null;
  app.apiRequest = (mode, params, opts) => {
    calls.push({ mode, params, opts });
    return new Promise((resolve) => {
      deferredResolve = resolve;
    });
  };
  getEl("q-batch-prio").value = "2";
  getEl("btn-q-batch-prio").dispatch("click");
  assert.ok(deferredResolve);
  app.clearAllSensitiveState();
  assert.equal(app.state.selectedQueueIds.size, 0);
  deferredResolve({ ok: true, data: { status: true, updated: 2, total: 2 } });
  await new Promise((r) => setImmediate(r));
  assert.equal(toasts.length, 2);
  assert.equal(refreshCalls, 2);
});

test("history category filter stays visible and batch retry stops on identity change or HTTP 401", async () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const toasts = [];
  const retryCalls = [];
  let refreshCalls = 0;
  app.showToast = (...args) => toasts.push(args);
  app.refreshActiveView = async () => {
    refreshCalls += 1;
  };

  getEl("panel-history").hidden = false;
  app.state.authStatus = "authenticated";
  app.state.cats = ["*"];
  app.state.history = {
    noofslots: 3,
    noofslots_total: 3,
    slots: [
      { nzo_id: "h-done", name: "Done Job", status: "Completed", retry: false, can_repostprocess: false, category: "*", bytes: 100, completed: 1 },
      { nzo_id: "h-fail-1", name: "Fail One", status: "Failed", retry: true, can_repostprocess: true, category: "tv", bytes: 200, completed: 2 },
      { nzo_id: "h-fail-2", name: "Fail Two", status: "Failed", retry: true, can_repostprocess: false, category: "tv", bytes: 300, completed: 3 },
    ],
  };

  // Only completed entry selected -> Retry Selected is disabled, and category filter stays visible.
  app.state.selectedHistoryIds.add("h-done");
  views.renderHistory();
  assert.equal(getEl("history-cat-filter").hidden, false);
  assert.equal(getEl("btn-h-batch-retry").disabled, true);

  // Add retryable failed entries -> Retry Selected becomes enabled and retries failed ones while skipping completed.
  app.state.cats = ["*", "tv"];
  app.state.selectedHistoryIds.add("h-fail-1");
  app.state.selectedHistoryIds.add("h-fail-2");
  views.renderHistory();
  assert.equal(getEl("history-cat-filter").hidden, false);
  assert.equal(getEl("btn-h-batch-retry").disabled, false);

  app.apiRequest = async (mode, params) => {
    if (mode === "retry") {
      retryCalls.push(params.value);
      if (params.value === "h-fail-2") return { ok: false, status: 200, error: "Refused" };
      return { ok: true, data: { status: true, nzo_id: `${params.value}-new` } };
    }
    return { ok: true, data: {} };
  };

  getEl("btn-h-batch-retry").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(retryCalls, ["h-fail-1", "h-fail-2"]);
  assert.equal(app.state.selectedHistoryIds.has("h-fail-1"), false);
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /1.*1.*1/);
  assert.equal(refreshCalls, 1);

  // Mid-batch identity change stops immediately without retrying remaining items or toasting.
  retryCalls.length = 0;
  app.state.selectedHistoryIds.clear();
  app.state.selectedHistoryIds.add("h-fail-1");
  app.state.selectedHistoryIds.add("h-fail-2");
  views.renderHistory();
  app.apiRequest = async (mode, params) => {
    if (mode === "retry") {
      retryCalls.push(params.value);
      if (params.value === "h-fail-1") app.clearAllSensitiveState();
      return { ok: true, data: { status: true, nzo_id: "new" } };
    }
    return { ok: true, data: {} };
  };
  getEl("btn-h-batch-retry").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(retryCalls, ["h-fail-1"]);
  assert.equal(toasts.length, 1);
  assert.equal(refreshCalls, 1);

  // Mid-batch HTTP 401 also stops immediately without retrying remaining items or toasting.
  retryCalls.length = 0;
  app.state.authStatus = "authenticated";
  app.state.history = {
    noofslots: 2,
    noofslots_total: 2,
    slots: [
      { nzo_id: "h-401-a", name: "Auth A", status: "Failed", retry: true, category: "tv", bytes: 100, completed: 1 },
      { nzo_id: "h-401-b", name: "Auth B", status: "Failed", retry: true, category: "tv", bytes: 100, completed: 2 },
    ],
  };
  app.state.selectedHistoryIds.add("h-401-a");
  app.state.selectedHistoryIds.add("h-401-b");
  views.renderHistory();
  app.apiRequest = async (mode, params) => {
    if (mode === "retry") {
      retryCalls.push(params.value);
      return { ok: false, status: 401, httpStatus: 401, error: "Unauthorized" };
    }
    return { ok: true, data: {} };
  };
  getEl("btn-h-batch-retry").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(retryCalls, ["h-401-a"]);
  assert.equal(getEl("btn-h-batch-retry").disabled, false);
  assert.equal(toasts.length, 1);
});

test("postproc-only retry menu action and modal checkbox disable NZB upload and send postproc_only=1", async () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const apiCalls = [];
  const toasts = [];
  let openedMenuItems = null;
  let openedModalOpts = null;

  app.showToast = (...args) => toasts.push(args);
  app.refreshActiveView = async () => {};
  app.openMenu = (_trigger, items) => {
    openedMenuItems = items.filter(Boolean);
  };
  app.openModal = (opts) => {
    openedModalOpts = opts;
  };
  app.apiRequest = async (mode, params, opts) => {
    apiCalls.push({ mode, params, opts });
    return { ok: true, data: { status: true, nzo_id: "new-pp-id" } };
  };

  getEl("panel-history").hidden = false;
  app.state.authStatus = "authenticated";
  app.state.history = {
    noofslots: 2,
    noofslots_total: 2,
    slots: [
      { nzo_id: "h-repp", name: "Archive Job", status: "Failed", retry: true, can_repostprocess: true, category: "*", bytes: 500, completed: 10 },
      { nzo_id: "h-norepp", name: "Gone Files Job", status: "Failed", retry: true, can_repostprocess: false, category: "*", bytes: 500, completed: 5 },
    ],
  };
  views.renderHistory();

  // Clicking row menu button on can_repostprocess=true exposes "Run post-processing again".
  const triggerRePP = {
    dataset: { hAct: "menu", id: "h-repp" },
    closest(sel) {
      return sel === "button[data-h-act]" ? this : null;
    },
  };
  getEl("history-body").dispatch("click", { target: triggerRePP });
  const reppMenuItem = openedMenuItems.find((m) => m.label === "Run post-processing again");
  assert.ok(reppMenuItem, "expected Re-run Post-Processing menu action");
  await reppMenuItem.onSelect(triggerRePP);
  assert.equal(apiCalls.length, 1);
  assert.equal(apiCalls[0].mode, "retry");
  assert.deepEqual({ ...apiCalls[0].params }, { value: "h-repp", postproc_only: 1 });

  // Open Retry with options modal via menu -> checkbox exists, disables NZB file input, sends postproc_only=1 + password.
  const optsMenuItem = openedMenuItems.find((m) => String(m.label || "").includes("Retry with password"));
  assert.ok(optsMenuItem);
  optsMenuItem.onSelect(triggerRePP);
  assert.ok(openedModalOpts);
  assert.equal(optsMenuItem.label, openedModalOpts.title + "…");
  assert.match(openedModalOpts.bodyEl.innerHTML, /id="retry-postproc-only"/);

  const ppCheck = getEl("retry-postproc-only");
  const nzbFile = getEl("retry-nzb-file");
  const pwInput = getEl("retry-pw-input");
  nzbFile.files = [{ name: "should-be-ignored.nzb", size: 12 }];
  ppCheck.checked = true;
  ppCheck.dispatch("change");
  assert.equal(nzbFile.disabled, true);
  assert.deepEqual([...nzbFile.files], []);

  pwInput.value = "SecretPass";
  const confirmAction = openedModalOpts.actions.find((a) => a.id === "modal-confirm-retry");
  await confirmAction.onClick();
  assert.equal(apiCalls.length, 2);
  assert.equal(apiCalls[1].mode, "retry");
  assert.deepEqual({ ...apiCalls[1].params }, { value: "h-repp", password: "SecretPass", postproc_only: 1 });
  assert.equal(apiCalls[1].opts.body, undefined);

  // Clicking row menu on can_repostprocess=false omits "Run post-processing again" and omits modal checkbox.
  const triggerNoRePP = {
    dataset: { hAct: "menu", id: "h-norepp" },
    closest(sel) {
      return sel === "button[data-h-act]" ? this : null;
    },
  };
  getEl("history-body").dispatch("click", { target: triggerNoRePP });
  assert.equal(
    openedMenuItems.some((m) => m.label === "Run post-processing again"),
    false
  );
  const optsNoRePP = openedMenuItems.find((m) => String(m.label || "").includes("Retry with password"));
  optsNoRePP.onSelect(triggerNoRePP);
  assert.doesNotMatch(openedModalOpts.bodyEl.innerHTML, /id="retry-postproc-only"/);
});

test("failed indexer search clears stale results, pager, toolbar, and selections and disables actions while loading", async () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const addCalls = [];
  let deferredSearchResolve = null;
  app.showToast = () => {};
  app.apiRequest = (mode, params) => {
    if (mode === "indexer_caps") {
      return Promise.resolve({
        ok: true,
        data: { caps: { enabled: true, enabled_indexers: 1, categories: [], modes: { search: true, tvsearch: true, movie: true } } },
      });
    }
    if (mode === "search_indexers") {
      return new Promise((resolve) => {
        deferredSearchResolve = resolve;
      });
    }
    if (mode === "addurl") {
      addCalls.push(params.download_token);
      return Promise.resolve({ ok: true, data: { nzo_ids: ["nzo_x"] } });
    }
    return Promise.resolve({ ok: true, data: {} });
  };

  getEl("panel-search").hidden = false;
  app.state.authStatus = "authenticated";
  app.state.searchCapsLoaded = true;
  app.state.searchData = {
    enabled: true,
    enabled_indexers: 1,
    cached: false,
    items: [
      { download_token: "tok-movie-a", title: "Movie A", indexer: "idx1", size_bytes: 1024, category: "Movies", pub_date: 100 },
    ],
    errors: [],
    quota_skipped: [],
  };
  views.renderSearch();
  assert.match(getEl("search-body").innerHTML, /Movie A/);
  assert.equal(getEl("search-toolbar").hidden, false);

  // Select Movie A, then submit an invalid structured Movie search.
  getEl("search-select-all").checked = true;
  getEl("search-select-all").dispatch("change");
  assert.equal(getEl("btn-search-add-selected").disabled, false);

  getEl("search-type").value = "movie";
  getEl("search-type").dispatch("change");
  getEl("search-q").value = "";
  getEl("search-imdbid").value = "not-an-imdb-id";
  getEl("search-form").dispatch("submit");

  // While loading, actions are disabled and stale clicks are ignored.
  assert.equal(app.state.searchLoading, true);
  assert.equal(getEl("btn-search-add-selected").disabled, true);
  assert.equal(getEl("search-select-all").disabled, true);
  getEl("btn-search-add-selected").dispatch("click");
  assert.deepEqual(addCalls, []);

  // Resolve with HTTP 400 validation error -> stale Movie A DOM, pager, toolbar, and selections must be cleared.
  deferredSearchResolve({ ok: false, httpStatus: 400, error: "Invalid imdbid" });
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  assert.match(getEl("search-status-box").innerHTML, /Invalid imdbid/);
  assert.equal(getEl("search-body").innerHTML, "");
  assert.equal(getEl("search-pager").innerHTML, "");
  assert.equal(getEl("search-toolbar").hidden, true);
  assert.equal(getEl("search-select-all").disabled, true);
  assert.equal(getEl("search-select-all").checked, false);
  assert.equal(getEl("btn-search-add-selected").disabled, true);
});

test("queue batch mutations report partial success counts instead of generic failure", async () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;

  const toasts = [];
  let refreshes = 0;
  app.showToast = (...args) => toasts.push(args);
  app.refreshActiveView = async () => {
    refreshes += 1;
  };
  app.state.authStatus = "authenticated";
  app.state.cats = ["*", "tv"];
  app.state.queue = {
    slots: [
      { nzo_id: "q-dl", filename: "Downloading.nzb", status: "Downloading", cat: "*", priority: "Normal", mb: "10", mbleft: "5", percentage: "50" },
      { nzo_id: "q-pp", filename: "Unpacking.nzb", status: "Extracting", cat: "*", priority: "Normal", mb: "10", mbleft: "0", percentage: "100" },
    ],
  };
  app.state.selectedQueueIds.add("q-dl");
  app.state.selectedQueueIds.add("q-pp");
  views.renderQueue();

  // Simulate HTTP 200 partial update (status: false, updated: 1, total: 2, failed_ids: ["q-pp"]).
  app.apiRequest = async () => ({
    ok: false,
    httpStatus: 200,
    error: "Request failed",
    data: { status: false, updated: 1, total: 2, failed_ids: ["q-pp"] },
  });
  getEl("q-batch-prio").value = "-2";
  getEl("btn-q-batch-prio").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  assert.equal(toasts.length, 1);
  assert.equal(toasts[0][1], "warn");
  assert.match(toasts[0][0], /Updated 1 of 2 job\(s\); 1 could not be updated\./);
  assert.equal(refreshes, 1);

  // Simulate HTTP 200 0/2 updated with realistic apiRequest() fallback error -> localized count toast still wins.
  app.apiRequest = async () => ({
    ok: false,
    httpStatus: 200,
    error: "API error (status=false)",
    data: { status: false, updated: 0, total: 2, failed_ids: ["q-dl", "q-pp"] },
  });
  getEl("btn-q-batch-pause").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  assert.equal(toasts.length, 2);
  assert.equal(toasts[1][1], "danger");
  assert.match(toasts[1][0], /None of the 2 selected job\(s\) could be updated\./);
  assert.equal(refreshes, 2);
});

test("history menu confirms reruns, exports a named NZB and disables missing payloads", async () => {
  let download;
  const { window, document, getEl, fireDomReady } = createWebUiHarness({
    URL: { createObjectURL: () => "blob:test", revokeObjectURL() {} },
    setTimeout() {},
  });
  fireDomReady();
  const app = window.NZB_APP;
  let menu, modal;
  const calls = [];
  app.openMenu = (_, items) => { menu = items.filter(Boolean); };
  app.openModal = (opts) => { modal = opts; };
  app.showToast = () => {};
  app.refreshActiveView = async () => {};
  document.body.appendChild = (link) => {
    link.click = () => { download = link.download; };
    link.remove = () => {};
  };
  app.apiRequest = async (mode, params, opts) => {
    calls.push([mode, params.value, opts.method]);
    return { ok: true, data: { nzo_id: "new" }, blob: {} };
  };
  const job = { nzo_id: "old", status: "Completed", name: "Test/Name.nzb", has_saved_nzb: true };
  app.state.history = { slots: [job] };
  const target = { dataset: { hAct: "menu", id: "old" }, closest: (sel) => sel === "button[data-h-act]" ? target : null };
  const open = () => getEl("history-body").dispatch("click", { target });
  const find = (label) => menu.find((m) => m.label === label);
  open();
  await find("Download again").onSelect(target);
  assert.equal(calls.length, 0);
  await modal.actions[1].onClick();
  await find("Export NZB").onSelect(target);
  assert.deepEqual(calls, [["history_rerun", "old", "POST"], ["history_export_nzb", "old", "POST"]]);
  assert.equal(download, "Test_Name.nzb");
  const notices = [];
  let refreshes = 0;
  app.showToast = (msg, level) => notices.push([msg, level]);
  app.refreshActiveView = async () => { refreshes++; };
  for (const code of ["pre_queue_rejected", "pre_queue_failed"]) {
    app.apiRequest = async () => ({ ok: false, httpStatus: 422, data: { code } });
    await find("Download again").onSelect(target);
    await modal.actions[1].onClick();
  }
  assert.deepEqual(notices, [
    ["The pre-queue script rejected this job.", "danger"],
    ["The pre-queue script marked this job as failed. See History.", "danger"],
  ]);
  assert.equal(refreshes, 1);
  job.has_saved_nzb = false;
  open();
  assert.ok(find("Download again").disabled && find("Export NZB").disabled);
  job.status = "Verifying";
  open();
  assert.ok(!find("Download again") && !find("Export NZB"));
});

test("history export recognizes NZB media types with mixed case and parameters", async () => {
  const blob = {};
  const { window } = createWebUiHarness({
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: { get: () => "Application/X-NZB  ; charset=utf-8" },
      blob: async () => blob,
    }),
  });
  const response = await window.NZB_APP.apiRequest("history_export_nzb", { value: "old" }, { method: "POST", nzb: true });
  assert.equal(response.blob, blob);
});

test("queue smooths speed and ETA separately and discards obsolete baselines", async () => {
  let now = 0, queue;
  const { window } = createWebUiHarness({
    performance: { now: () => now },
    async fetch() {
      return { ok: true, status: 200, text: async () => JSON.stringify({ queue }) };
    },
  });
  const app = window.NZB_APP;
  window.NZB_VIEWS_MAIN = { renderHeaderAndAuth() {}, renderHistory() {}, renderQueue() {} };
  app.state.authStatus = "authenticated";
  app.state.route.tab = "history";
  async function sample(ms, bytes, key = "a", paused = false) {
    now = ms;
    const activity = "Downloading";
    queue = { activity, paused, bytespersec: 12345, download_counter: bytes, transfer_key: key,
      slots: [{ activity, nzo_id: key, bytes_downloaded: bytes }] };
    await app.refreshActiveView(true, new Set(["speed", "queue"]));
    return app.state.queue;
  }
  await sample(0, 0);
  await sample(2000, 2000);
  const q = await sample(4000, 6000);
  assert.equal(q.rate.bps, 5000 / 3);
  assert.equal(q.rate.etaBps, 1500);
  assert.equal(q.slots[0].rate.bps, q.rate.bps);
  assert.equal(q.bytespersec, 12345);
  assert.equal((await sample(4010, 6200)).rate.bps, q.rate.bps);
  await sample(6000, 6200);
  const slowing = await sample(8000, 6200);
  // The five-second window starts at 3s, interpolated to 4000 bytes.
  assert.equal(slowing.rate.etaBps, 440);
  assert.equal(slowing.slots[0].rate.etaBps, 440);
  assert.equal((await sample(9000, 6200)).rate.bps, 0);
  assert.equal((await sample(11000, 6200)).rate.etaBps, 0);
  assert.equal((await sample(26000, 8200, "b")).rate.bps, undefined);
  assert.equal((await sample(28000, 10200, "b", true)).rate, undefined);
  assert.equal((await sample(30000, 11200, "b")).slots[0].rate.bps, undefined);
  assert.equal((await sample(32000, 500, "b")).rate.bps, undefined);
  for (const ms of [35500, 50500, 65500]) {
    const stalled = await sample(ms, 500, "b");
    assert.equal(stalled.rate.bps, 0);
    assert.equal(stalled.slots[0].rate.etaBps, 0);
  }
  assert.equal((await sample(86000, 500, "b")).rate.bps, undefined);
});

test("queue rates near the limit keep its unit without clamping measured speed", () => {
  const { window } = createWebUiHarness();
  window.NZB_APP.onPrefsChanged = () => {};
  const fmt = (n, limit) => window.NZB_I18N.formatSpeed(n, limit);
  const mib = 1024 * 1024;
  assert.equal(fmt(mib * 0.99, mib), "0.99 MiB/s");
  assert.equal(fmt(mib * 1.01, mib), "1.01 MiB/s");
  assert.equal(fmt(mib / 2, mib), "512 KiB/s");
  assert.equal(fmt(mib - 1024), "1023 KiB/s");
  assert.equal(fmt(0, mib), "0 B/s");
  window.NZB_PREFS.set({ sizeUnit: "decimal" });
  assert.equal(fmt(990000, 1000000), "0.99 MB/s");
  window.NZB_PREFS.set({ speedUnit: "bits" });
  assert.equal(fmt(123750, 125000), "0.99 Mbit/s");
});

test("queue samples live stream bytes through delayed disk flushes and resets on source changes", async () => {
  const mib = 1024 * 1024;
  let now = 0, queue;
  const { window, getEl } = createWebUiHarness({
    performance: { now: () => now },
    async fetch() {
      return { ok: true, status: 200, text: async () => JSON.stringify({ queue }) };
    },
  });
  const app = window.NZB_APP;
  app.state.authStatus = "authenticated";
  app.state.route.tab = "queue";
  window.NZB_VIEWS_MAIN.renderHeaderAndAuth = () => {};
  async function sample(sec, stream, counter, done = 50) {
    now = sec * 1000;
    const activity = "Downloading";
    queue = { activity, speedlimit_abs: mib, download_counter: sec * mib, transfer_key: "movie",
      slots: [{ activity, nzo_id: "movie", filename: "Movie", bytes_total: 100 * mib,
        bytes_downloaded: done * mib, bytes_left: (100 - done) * mib,
        download_stream_id: stream, download_counter: counter == null ? undefined : counter * mib }] };
    await app.refreshActiveView(true, new Set(["speed"]));
    return app.state.queue.slots[0].rate;
  }
  await sample(0, "first", 0);
  for (let sec = 1; sec <= 12; ++sec) {
    const rate = await sample(sec, "first", sec);
    assert.equal(rate.bps, mib);
    assert.equal(rate.etaBps, mib);
  }
  const html = getEl("queue-body").innerHTML;
  assert.match(html, /style="width:50%"/);
  assert.match(html, /data-label="ETA">50s<\/td>/);
  assert.ok(html.includes(window.NZB_I18N.formatSpeed(mib)));

  // All counters increase, so a reset cannot rely on detecting a byte rollback.
  assert.equal((await sample(13, "second", 20)).bps, undefined);
  assert.equal((await sample(14, "second", 20.5)).bps, mib / 2);
  assert.equal(app.state.queue.rate.bps, mib);
  assert.equal((await sample(15)).bps, undefined);
  assert.equal((await sample(16, undefined, undefined, 50.25)).bps, mib / 4);
  assert.equal((await sample(17, "third", 60)).bps, undefined);
  assert.equal((await sample(18, "third", 61)).bps, mib);
});

test("live tooltips survive refresh and respect dismissal, identity changes and title removal", () => {
  let current, refresh, deadline, bubble;
  const events = {};
  const node = textContent => ({
    textContent, id: "q-title-movie", isConnected: true, dataset: {}, style: {},
    hasAttribute(key) { return key === "data-live-hint" ? !!this.id : Object.hasOwn(this, key); },
    getAttribute(key) { return this[key] ?? null; },
    setAttribute(key, value) { this[key] = value; },
    removeAttribute(key) { delete this[key]; },
    closest() { return this; },
    contains(target) { return target === this; },
    getClientRects: () => [{}],
    getBoundingClientRect: () => ({ left: 0, top: 100, width: 80, height: 20 }),
    remove() { bubble = null; },
  });
  const core = read("core.js");
  vm.runInNewContext(core.slice(core.indexOf("function installTooltips()"), core.indexOf("const BASE =")) + "\ninstallTooltips()", {
    document: {
      addEventListener(type, fn) { events[type] = fn; },
      body: { append(el) { bubble = el; } },
      createElement: () => node(""),
      elementFromPoint: () => current,
    },
    window: { addEventListener() {} }, innerWidth: 800, innerHeight: 600,
    MutationObserver: class { constructor(fn) { refresh = fn; } observe() {} disconnect() {} },
    setTimeout(fn) { deadline = fn; },
    clearTimeout() { deadline = null; },
  });
  current = node("Movie");
  events.pointerover({ target: current, pointerType: "mouse", clientX: 40, clientY: 110 });
  current.isConnected = false;
  current = node("Movie");
  refresh();
  deadline();
  const original = bubble;
  assert.equal(original.textContent, "Movie");
  current.isConnected = false;
  current = node("Movie renamed");
  refresh();
  assert.equal(bubble, original);
  assert.equal(bubble.textContent, current.textContent);
  assert.equal(current["aria-describedby"], bubble.id);
  current.isConnected = false;
  current = null;
  refresh();
  assert.equal(bubble, null);

  const button = (id, title) => ({
    ...node(""), id: "", dataset: { qAct: "pause", id }, title, "aria-describedby": "help",
  });
  const hover = () => events.pointerover({ target: current, pointerType: "mouse", clientX: 40, clientY: 110 });
  current = button("movie", "Pause");
  hover();
  deadline();
  const actionHint = bubble;
  current.isConnected = false;
  current = button("movie", "Pause download");
  refresh();
  assert.equal(bubble, actionHint);
  assert.equal(bubble.textContent, "Pause download");
  assert.equal(current["aria-describedby"], "help nzbrush-hint");
  events.keydown({ key: "Escape", stopImmediatePropagation() {} });
  assert.equal(current["aria-describedby"], "help");
  current.isConnected = false;
  current = button("movie", "Pause");
  refresh();
  hover();
  assert.equal(deadline, null);
  assert.equal(bubble, null);
  current.isConnected = false;
  current = button("tv", "Pause");
  refresh();
  hover();
  deadline();
  assert.equal(bubble.textContent, "Pause");
  current.removeAttribute("title");
  refresh([{ type: "attributes" }]);
  assert.equal(bubble, null);
  assert.equal(current.hasAttribute("title"), false);
});

test("queue progress keeps speed inline and groups optional diagnostics in the meter hint", () => {
  const { window, getEl } = createWebUiHarness();
  const { state } = window.NZB_APP;
  state.authStatus = "authenticated";
  getEl("panel-queue").hidden = false;
  const slot = {
    filename: "Movie", nzo_id: "movie", status: "Downloading", rate: { bps: 1024 },
    bytes_total: 100, bytes_left: 50, bytes_downloaded: 50,
    download_health: { health_percent: 100, missing_articles: 0, estimated_critical_percent: 89.97 },
    direct_unpack: "16/51",
  };
  state.queue = { sampledAtMs: 1, slots: [slot] };
  function render() {
    window.NZB_VIEWS_MAIN.renderQueue();
    return getEl("queue-body").innerHTML;
  }
  const html = render();
  assert.match(html, /id="q-title-movie" data-live-hint>Movie<\/div>/);
  assert.match(html, /data-cursor-hint="Health 100\.00% · missing articles: 0\nEstimated critical level: 89\.97%\nDirect Unpack 16\/51"/);
  assert.match(html, /role="progressbar" aria-valuenow="50"/);
  assert.match(html, /<div class="muted queue-speed">Speed [^<]+<\/div>/);
  assert.doesNotMatch(html.replace(/<[^>]*>/g, ""), /Health|missing articles|critical level|Direct Unpack/);
  delete slot.download_health;
  slot.direct_unpack = '17/51"><img>';
  assert.match(render(), /data-cursor-hint="Direct Unpack 17\/51&quot;&gt;&lt;img&gt;"/);
  delete slot.direct_unpack;
  assert.doesNotMatch(render(), /data-cursor-hint/);
});

test("queue ETA distinguishes a baseline from measured zero throughput", () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;
  app.state.authStatus = "authenticated";
  getEl("panel-queue").hidden = false;
  getEl("topbar-alerts").children = [];
  for (const key of ["disk", "quota", "pp", "eta"]) {
    getEl("stat-" + key).closest = () => getEl("tile-" + key);
  }
  for (const [rate, eta] of [[{}, "—"], [{ bps: 0, etaBps: 0 }, "Unknown"]]) {
    const transfer = { rate, status: "Downloading", bytes_total: 100, bytes_left: 90, bytes_downloaded: 10 };
    app.state.queue = { ...transfer, sampledAtMs: 1, slots: [{ ...transfer, filename: "test", nzo_id: "a" }] };
    views.renderHeaderAndAuth();
    views.renderQueue();
    assert.equal(getEl("tile-eta").hidden, false);
    assert.equal(getEl("stat-eta").textContent, eta);
    assert.ok(getEl("queue-body").innerHTML.includes('data-label="ETA">' + eta + '</td>') ||
      (eta === "—" && getEl("queue-body").innerHTML.includes('data-label="ETA" class="cell-empty">')));
  }
});

test("queue quick reordering supports menu/keyboard/batch moves, multi-drag, SSE deferral and tier protection", async () => {
  const { window, document, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;
  app.state.authStatus = "authenticated";
  getEl("panel-queue").hidden = false;

  const calls = [];
  const toasts = [];
  let menu = [];
  let refreshes = 0;
  app.openMenu = (_, items) => { menu = items.filter(Boolean); };
  app.showToast = (msg, tone) => toasts.push([msg, tone]);
  app.refreshActiveView = async () => { refreshes++; };
  app.apiRequest = async (mode, params, opts) => {
    calls.push(JSON.parse(JSON.stringify([mode, params, opts && opts.method])));
    const total = (params.value || "").split(",").filter(Boolean).length;
    return { ok: true, httpStatus: 200, data: { status: true, updated: total, moved: total, total, failed_ids: [] } };
  };

  app.state.queue = {
    noofslots: 4,
    noofslots_total: 4,
    bytes_total: 4000,
    slots: [
      { nzo_id: "j-high", index: 0, filename: "HighJob", status: "Queued", priority: "High", can_move_up: false, can_move_down: false, bytes_total: 1000, bytes_downloaded: 0, bytes_left: 1000 },
      { nzo_id: "j-1", index: 1, filename: "NormOne", status: "Queued", priority: "Normal", can_move_up: false, can_move_down: true, bytes_total: 1000, bytes_downloaded: 0, bytes_left: 1000 },
      { nzo_id: "j-2", index: 2, filename: "NormTwo", status: "Paused", priority: "Normal", can_move_up: true, can_move_down: true, bytes_total: 1000, bytes_downloaded: 0, bytes_left: 1000 },
      { nzo_id: "j-fetch", index: 3, filename: "ParFetch", status: "Fetching", priority: "Normal", can_move_up: false, can_move_down: false, bytes_total: 1000, bytes_downloaded: 200, bytes_left: 800 },
    ],
  };
  views.renderQueue();
  const qHtml = getEl("queue-body").innerHTML;
  // Direct child `> input.q-select` and `> .job-title` invariant preserved alongside `.q-drag-handle`.
  assert.match(qHtml, /data-drag-id="j-1" draggable="true"/);
  assert.match(qHtml, /data-drag-id="j-high" draggable="false" disabled/);
  assert.match(qHtml, /data-drag-id="j-fetch" draggable="false" disabled/);

  // Row menu respects server `can_move_up` / `can_move_down` tier bounds (j-1 is at index 1 behind High, so Move Up/Top disabled!).
  const openMenuFor = (id) => {
    const btn = { dataset: { qAct: "menu", id }, closest: (s) => (s === "button[data-q-act]" ? btn : null) };
    return getEl("queue-body").dispatch("click", { target: btn });
  };
  openMenuFor("j-1");
  assert.equal(menu.find((m) => m.label === "Move to top").disabled, true);
  assert.equal(menu.find((m) => m.label === "Move up").disabled, true);
  assert.equal(menu.find((m) => m.label === "Move down").disabled, false);
  await menu.find((m) => m.label === "Move down").onSelect({});
  assert.deepEqual(calls.pop(), ["queue", { name: "move", value: "j-1", value2: "down" }, "POST"]);

  // Keyboard ArrowUp / Home on `.q-drag-handle` dispatches queue move, survives SSE re-renders,
  // and never steals focus if user moved focus to another input while the move request was in flight.
  let focusedHandleOpts = null;
  const qBody = getEl("queue-body");
  const handleJ2 = {
    disabled: false,
    isConnected: true,
    dataset: { dragId: "j-2" },
    focus(opts) { focusedHandleOpts = opts ? JSON.parse(JSON.stringify(opts)) : true; },
    classList: { add() {}, remove() {} },
    closest: (sel) => (sel === ".q-drag-handle" ? handleJ2 : null),
  };
  qBody.querySelector = (sel) => (sel.includes('data-drag-id="j-2"') ? handleJ2 : null);
  window.NZB_APP; // ensure reference
  await qBody.dispatch("keydown", { key: "Home", target: handleJ2 });
  assert.deepEqual(calls.pop(), ["queue", { name: "move", value: "j-2", value2: "top" }, "POST"]);
  assert.deepEqual(focusedHandleOpts, { preventScroll: true });

  // Background SSE tick while `.q-drag-handle` holds focus preserves handle focus across tbody replacement.
  focusedHandleOpts = null;
  qBody.contains = (el) => el === handleJ2;
  document.activeElement = handleJ2;
  app.state.queue.slots[0].bytes_downloaded = 250;
  app.state.queue.slots[0].bytes_left = 750;
  views.renderQueue();
  assert.deepEqual(focusedHandleOpts, { preventScroll: true });

  // If user moves focus to `#queue-search-input` while `runQueueAction` is awaiting network,
  // completion must NOT steal focus back to `.q-drag-handle`.
  focusedHandleOpts = null;
  const searchBox = getEl("queue-search-input");
  searchBox.isConnected = true;
  const origApi = app.apiRequest;
  app.apiRequest = async (mode, params, opts) => {
    document.activeElement = searchBox;
    return origApi(mode, params, opts);
  };
  await qBody.dispatch("keydown", { key: "ArrowUp", target: handleJ2 });
  assert.equal(focusedHandleOpts, null);
  app.apiRequest = origApi;
  document.activeElement = null;

  // Batch selection bar Move to Top / Up / Down / Bottom uses `d.moved` and reports already-in-position when `moved === 0`.
  app.state.selectedQueueIds.add("j-1");
  app.state.selectedQueueIds.add("j-2");
  views.renderQueue();
  for (const [btnId, dir, expectedToast] of [
    ["btn-q-batch-top", "top", "Moved 2 job(s) to top."],
    ["btn-q-batch-up", "up", "Moved 2 job(s) up."],
    ["btn-q-batch-down", "down", "Moved 2 job(s) down."],
    ["btn-q-batch-bottom", "bottom", "Moved 2 job(s) to bottom."],
  ]) {
    getEl(btnId).dispatch("click");
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(calls.pop(), ["queue", { name: "move", value: "j-1,j-2", value2: dir }, "POST"]);
    assert.equal(toasts.pop()[0], expectedToast);
  }
  // P3-01 regression: `updated=2, moved=1` reports 1 moved; `updated=2, moved=0` reports already in position.
  app.apiRequest = async (mode, params, opts) => {
    calls.push(JSON.parse(JSON.stringify([mode, params, opts && opts.method])));
    return { ok: true, httpStatus: 200, data: { status: true, updated: 2, moved: 1, total: 2, failed_ids: [] } };
  };
  getEl("btn-q-batch-top").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(toasts.pop()[0], "Moved 1 job(s) to top.");
  app.apiRequest = async (mode, params, opts) => {
    calls.push(JSON.parse(JSON.stringify([mode, params, opts && opts.method])));
    return { ok: true, httpStatus: 200, data: { status: true, updated: 2, moved: 0, total: 2, failed_ids: [] } };
  };
  getEl("btn-q-batch-top").dispatch("click");
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(toasts.pop()[0], "Selected job(s) are already in position.");
  app.apiRequest = origApi;

  // Multi-selected drag-and-drop defers live SSE DOM replacement mid-drag and drops relative to target ID.
  const makeRow = (id, prio, movable = "1") => ({
    dataset: { nzoId: id, prio, movable },
    classList: { add() {}, remove() {} },
    getBoundingClientRect: () => ({ top: 100, height: 40 }),
    closest(sel) { return sel === "tr[data-nzo-id]" ? this : null; },
  });
  const rowJ1 = makeRow("j-1", "Normal");
  const rowJ2 = makeRow("j-2", "Normal");
  const rowHigh = makeRow("j-high", "High");
  const dragHandleJ2 = {
    disabled: false,
    dataset: { dragId: "j-2" },
    closest: (sel) => (sel === ".q-drag-handle" ? dragHandleJ2 : sel === "tr[data-nzo-id]" ? rowJ2 : null),
  };
  const dt = { types: [], setData(k) { this.types.push(k); } };
  qBody.dispatch("dragstart", { target: dragHandleJ2, dataTransfer: dt });
  assert.ok(!dt.types.includes("Files"), "row drag must never advertise Files to global NZB dropzone");

  // Mutate queue state while drag is active -> tbody HTML must NOT be replaced until drag finishes!
  const htmlBeforeSse = qBody.innerHTML;
  app.state.queue.slots[1].filename = "MutatedMidDragTitle";
  views.renderQueue();
  assert.equal(qBody.innerHTML, htmlBeforeSse);

  // Cross-priority drop warns localized message without mutating server order, and flushes deferred SSE render.
  await qBody.dispatch("drop", { target: rowHigh, clientY: 105 });
  assert.equal(toasts.pop()[0], "Cannot reorder across different priority tiers; change priority first.");
  assert.ok(qBody.innerHTML.includes("MutatedMidDragTitle"));

  // Same-priority multi-selected drop before `j-1` moves selected Normal jobs in queue order (`j-1,j-2` -> `before:j-1`).
  app.state.selectedQueueIds.clear();
  app.state.selectedQueueIds.add("j-2");
  app.state.queue.slots.push({ nzo_id: "j-3", index: 4, filename: "NormThree", status: "Queued", priority: "Normal", can_move_up: true, can_move_down: false, bytes_total: 1000, bytes_downloaded: 0, bytes_left: 1000 });
  app.state.selectedQueueIds.add("j-3");
  views.renderQueue();
  qBody.dispatch("dragstart", { target: dragHandleJ2, dataTransfer: dt });
  qBody.dispatch("dragover", { target: rowJ1, clientY: 105, dataTransfer: dt });
  await qBody.dispatch("drop", { target: rowJ1, clientY: 105 });
  assert.deepEqual(calls.pop(), ["queue", { name: "move", value: "j-2,j-3", value2: "before:j-1" }, "POST"]);
  assert.ok(refreshes > 0);

  // P2-01 regression: dropping a contiguous (`j-2,j-3`) or non-contiguous (`j-1,j-3`) selection
  // onto ANY member of the selected set itself (before or after) is a pure no-op (0 API calls, 0 drop class).
  const rowJ3 = makeRow("j-3", "Normal");
  const addedDropClasses = [];
  rowJ1.classList.add = (c) => addedDropClasses.push(["j-1", c]);
  rowJ3.classList.add = (c) => addedDropClasses.push(["j-3", c]);
  const callsBeforeSelfDrop = calls.length;
  // Contiguous `[j-2, j-3]`: drag from `j-2`, drop onto `j-3` (top & bottom half).
  qBody.dispatch("dragstart", { target: dragHandleJ2, dataTransfer: dt });
  qBody.dispatch("dragover", { target: rowJ3, clientY: 105, dataTransfer: dt });
  await qBody.dispatch("drop", { target: rowJ3, clientY: 105 });
  // Non-contiguous `[j-1, j-3]`: drag from `j-3`, drop onto `j-1` top half (`before:j-1`).
  app.state.selectedQueueIds.clear();
  app.state.selectedQueueIds.add("j-1");
  app.state.selectedQueueIds.add("j-3");
  views.renderQueue();
  const dragHandleJ3 = {
    disabled: false,
    dataset: { dragId: "j-3" },
    closest: (sel) => (sel === ".q-drag-handle" ? dragHandleJ3 : sel === "tr[data-nzo-id]" ? rowJ3 : null),
  };
  qBody.dispatch("dragstart", { target: dragHandleJ3, dataTransfer: dt });
  qBody.dispatch("dragover", { target: rowJ1, clientY: 105, dataTransfer: dt });
  await qBody.dispatch("drop", { target: rowJ1, clientY: 105 });
  assert.equal(calls.length, callsBeforeSelfDrop);
  assert.deepEqual(addedDropClasses.filter(([, c]) => c.startsWith("q-drop-")), []);
});

test("inline password remediation unlocks paused queue and failed history jobs while preserving space-padded drafts across SSE", async () => {
  const { window, document, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;
  app.state.authStatus = "authenticated";
  getEl("panel-queue").hidden = false;
  getEl("panel-history").hidden = false;

  const calls = [];
  const toasts = [];
  app.showToast = (msg, tone) => toasts.push([msg, tone]);
  app.refreshActiveView = async () => {};
  app.apiRequest = async (mode, params, opts) => {
    calls.push(JSON.parse(JSON.stringify([mode, params, opts && opts.method])));
    return { ok: true, httpStatus: 200, data: { status: true, nzo_id: params.value + "-new" } };
  };

  // 1. Queue password-paused row renders inline trigger, preserves focus/selection & untrimmed spaces on submit.
  app.state.queue = {
    noofslots: 2,
    noofslots_total: 2,
    bytes_total: 2000,
    slots: [
      { nzo_id: "q-pw", index: 0, filename: "Encrypted.Show", status: "Paused", needs_password: true, fail_message: "Unpacking failed, archive requires a password", bytes_total: 1000, bytes_downloaded: 1000, bytes_left: 0 },
      { nzo_id: "q-norm", index: 1, filename: "NormalPaused", status: "Paused", needs_password: false, fail_message: "", bytes_total: 1000, bytes_downloaded: 200, bytes_left: 800 },
    ],
  };
  views.renderQueue();
  const qBody = getEl("queue-body");
  assert.ok(qBody.innerHTML.includes('data-q-act="inline-pw" data-id="q-pw"'));
  assert.ok(!qBody.innerHTML.includes('data-q-act="inline-pw" data-id="q-norm"'));

  const openQBtn = { dataset: { qAct: "inline-pw", id: "q-pw" }, closest: (s) => (s === "button[data-q-act]" ? openQBtn : null) };
  await qBody.dispatch("click", { target: openQBtn });
  assert.ok(qBody.innerHTML.includes('data-pw-input="q:q-pw"'));

  // Empty/whitespace submit shows inline validation error without calling API.
  let activeInput = {
    value: "   ",
    selectionStart: 2,
    selectionEnd: 2,
    dataset: { pwInput: "q:q-pw" },
    closest: (s) => (s === ".inline-pw-input" ? activeInput : null),
    focus() { this.focused = true; },
    setSelectionRange(a, b) { this.restoredRange = [a, b]; },
  };
  qBody.querySelector = (sel) => (sel.includes('data-pw-input="q:q-pw"') ? activeInput : null);
  qBody.dispatch("input", { target: activeInput });
  await qBody.dispatch("keydown", { key: "Enter", target: activeInput });
  assert.equal(calls.length, 0);
  assert.ok(qBody.innerHTML.includes("Please enter an archive password."));

  // Type a space-padded password, simulate another job ticking via SSE -> draft, focus & selection range survive!
  activeInput.value = "  SpaceSecret#1  ";
  activeInput.selectionStart = 4;
  activeInput.selectionEnd = 9;
  document.activeElement = activeInput;
  qBody.dispatch("input", { target: activeInput });
  app.state.queue.slots[1].bytes_downloaded = 500;
  app.state.queue.slots[1].bytes_left = 500;
  views.renderQueue();
  assert.ok(qBody.innerHTML.includes('value="  SpaceSecret#1  "'));
  assert.deepEqual(activeInput.restoredRange, [4, 9]);

  // Submit via Enter -> sends UNTRIMMED password to POST mode=retry.
  await qBody.dispatch("keydown", { key: "Enter", target: activeInput });
  assert.deepEqual(calls.pop(), ["retry", { value: "q-pw", password: "  SpaceSecret#1  " }, "POST"]);
  assert.equal(toasts.pop()[0], "Password saved; resuming “Encrypted.Show”");

  // 2. History password-failed rows distinguish `can_repostprocess` (`postproc_only: 1`) vs full `retry`.
  app.state.history = {
    noofslots: 2,
    noofslots_total: 2,
    slots: [
      { nzo_id: "h-pp", name: "Movie.7z", status: "Failed", retry: true, can_repostprocess: true, needs_password: true, fail_message: "Unpacking failed, archive requires a password", bytes: 1000, completed: 1700000000 },
      { nzo_id: "h-full", name: "Album.rar", status: "Failed", retry: true, can_repostprocess: false, needs_password: true, fail_message: "Unpacking failed: decryption or integrity check failed (tried password sources: manual)", bytes: 500, completed: 1700000000 },
    ],
  };
  views.renderHistory();
  const hBody = getEl("history-body");
  assert.ok(hBody.innerHTML.includes("Enter Password &amp; Unpack"));
  assert.ok(hBody.innerHTML.includes("Enter Password &amp; Retry"));

  app.state.selectedHistoryIds.add("h-pp");
  app.state.selectedHistoryIds.add("h-full");
  views.renderHistory();
  assert.equal(getEl("history-comparison").hidden, false);
  const openH1 = { dataset: { hAct: "inline-pw", id: "h-pp" }, closest: (s) => (s === "button[data-h-act]" ? openH1 : null) };
  await hBody.dispatch("click", { target: openH1 });
  const hInput1 = {
    value: " ArchivePw1 ",
    dataset: { pwInput: "h:h-pp" },
    closest: (s) => (s === ".inline-pw-input" ? hInput1 : null),
    focus() {},
  };
  hBody.querySelector = (sel) => (sel.includes('data-pw-input="h:h-pp"') ? hInput1 : null);
  hBody.dispatch("input", { target: hInput1 });
  const submitH1 = { dataset: { pwAct: "submit", pwScope: "h", id: "h-pp" }, closest: (s) => (s === "button[data-pw-act]" ? submitH1 : null) };
  await hBody.dispatch("click", { target: submitH1 });
  assert.deepEqual(calls.pop(), ["retry", { value: "h-pp", password: " ArchivePw1 ", postproc_only: 1 }, "POST"]);

  assert.deepEqual(Array.from(app.state.selectedHistoryIds), ["h-full"]);
  assert.equal(getEl("history-comparison").hidden, true);

  // Open h-full draft and verify `resetSensitiveViewState()` wipes draft passwords immediately.
  const openH2 = { dataset: { hAct: "inline-pw", id: "h-full" }, closest: (s) => (s === "button[data-h-act]" ? openH2 : null) };
  await hBody.dispatch("click", { target: openH2 });
  const hInput2 = { value: "TopSecretDraft", dataset: { pwInput: "h:h-full" }, closest: (s) => (s === ".inline-pw-input" ? hInput2 : null) };
  hBody.dispatch("input", { target: hInput2 });
  views.resetSensitiveViewState();
  views.renderHistory();
  assert.ok(!hBody.innerHTML.includes("TopSecretDraft"));
  assert.ok(!hBody.innerHTML.includes('data-pw-input="h:h-full"'));
});

test("timeline loads on demand, opens the pressure interval, and supports keyboard selection", async () => {
  const { window, document, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  app.state.authStatus = "authenticated";
  app.state.history = { slots: [{ nzo_id: "a", name: "<img>", has_timeline: true }] };
  let modal;
  app.openModal = m => { modal = m; };
  const el = getEl("trace");
  el.querySelector = tag => getEl("trace-" + tag);
  document.createElement = () => el;
  const btn = getEl("trace-action");
  btn.dataset = { hAct: "timeline", id: "a" };
  btn.closest = sel => sel === "button[data-h-act]" ? btn : null;
  app.apiRequest = async (mode, params) => {
    assert.equal(mode, "history_inspect");
    assert.equal(params.timeline, 1);
    const point = { ms: 2500, connections: 5, inflight: 8, memory: 512, queued: 100 };
    return { ok: true, data: { pressure: { signal: "disk", ms: 2500 }, timeline: [
      { ...point, bytes: 10000, signal: "" }, { ...point, bytes: 0, signal: "disk" }
    ] } };
  };
  await getEl("history-body").dispatch("click", { target: btn });
  assert.equal(modal.bodyEl, el);
  assert.equal(btn.disabled, false);
  assert.match(el.innerHTML, /Likely bottleneck/);
  assert.doesNotMatch(el.innerHTML, /<img>/);
  const slider = getEl("trace-input");
  assert.equal(slider.value, "1");
  assert.match(getEl("trace-dl").innerHTML, /Waiting for disk writes/);
  slider.value = "0";
  slider.dispatch("input");
  assert.doesNotMatch(getEl("trace-dl").innerHTML, /Waiting for disk writes/);
});

test("history shows exact or estimated enqueue times and only compares multiple stages", () => {
  const { window, getEl } = createWebUiHarness();
  window.NZB_PREFS.get = () => ({ lang: "zh" });
  const st = window.NZB_APP.state;
  st.authStatus = "authenticated";
  getEl("panel-history").hidden = false;
  const item = { nzo_id: "a", status: "Completed", completed: 1797503820, time_added: 1797503733,
    time_added_estimated: false, download_time: 39, postproc_time: 0, stage_timings: { download_secs: 39, verify_secs: 0 } };
  st.history = { slots: [item] };
  st.expandedHistoryIds.add("a");
  const render = () => {
    window.NZB_VIEWS_MAIN.renderHistory();
    return getEl("history-body").innerHTML;
  };
  const single = render();
  assert.ok(single.includes('data-label="完成"'));
  assert.ok(single.includes("<dt>平均速度</dt><dd>—</dd>"));
  assert.match(single, /<dt>添加于<\/dt>/);
  assert.match(single, /<dt>完成于<\/dt>/);
  assert.doesNotMatch(single, /history-stages|估算/);
  assert.equal(single.match(/39s/g).length, 1);
  item.bytes = 39 * 1024 * 1024;
  assert.ok(render().includes(window.NZB_I18N.formatSpeed(1024 * 1024)));
  item.perf_telemetry = { tail: { session_bytes: 1024 * 1024, session_ms: 500 } };
  const measured = render().split('class="history-reports"')[0];
  assert.ok(measured.includes(window.NZB_I18N.formatSpeed(2 * 1024 * 1024)));
  item.time_added_estimated = true;
  item.stage_timings.verify_secs = 3;
  const multiple = render();
  assert.match(multiple, /添加于（估算）/);
  assert.match(multiple, /history-stages/);
  assert.equal(multiple.match(/39s/g).length, 1);
});

test("history keeps actions visible outside independent reports and escapes detail text", () => {
  const { window, getEl } = createWebUiHarness();
  const st = window.NZB_APP.state;
  st.authStatus = "authenticated";
  getEl("panel-history").hidden = false;
  st.history = { slots: [{ nzo_id: "a", status: "Completed", has_timeline: true,
    storage: "/tv/<series>", stage_timings: { download_secs: 30, verify_secs: 15, repair_secs: 0 },
    stage_log: [{ name: "Verify", actions: ["<test>"] }], perf_telemetry: { unpack_ms: 250 } }] };
  st.scriptLogCache.set("a", { entries: [{ script_name: "test", exit_code: 0, output: "<output>" }] });
  const toggle = /<button\b[^>]*data-h-act="toggle"[^>]*>/;
  const tbody = getEl("history-body");
  window.NZB_VIEWS_MAIN.renderHistory();
  const collapsedButton = tbody.innerHTML.match(toggle)[0];
  assert.match(collapsedButton, /aria-expanded="false"/);
  assert.doesNotMatch(collapsedButton, /\s(?:title|data-(?:live|cursor)-hint)(?:[\s=>])/);

  st.expandedHistoryIds.add("a");
  window.NZB_VIEWS_MAIN.renderHistory();
  const html = tbody.innerHTML;
  const expandedButton = html.match(toggle)[0];
  assert.match(expandedButton, /aria-expanded="true"/);
  assert.doesNotMatch(expandedButton, /\s(?:title|data-(?:live|cursor)-hint)(?:[\s=>])/);
  const beforeReports = html.split("<details")[0];
  assert.doesNotMatch(beforeReports, /data-h-act="inspect"/);
  assert.match(beforeReports, /history-overview[\s\S]*data-h-act="timeline"[\s\S]*history-reports/);
  assert.equal(html.match(/data-h-act="timeline"/g).length, 1);
  assert.ok(html.includes("<summary>Stage Log</summary>"));
  assert.match(html, /<rect width="50%"/);
  assert.doesNotMatch(html, /<rect width="0%"/);
  for (const key of ["perf", "stages", "script"]) assert.ok(html.includes(`data-history-section="${key}:a"`));
  for (const text of ["series", "test", "output"]) assert.ok(html.includes(`&lt;${text}&gt;`));
});

test("failed history with only a trace has an independent timeline button and cannot be compared", () => {
  const { window, getEl } = createWebUiHarness();
  const st = window.NZB_APP.state;
  st.authStatus = "authenticated";
  getEl("panel-history").hidden = false;
  const render = window.NZB_VIEWS_MAIN.renderHistory;
  const report = getEl("history-comparison");
  const body = getEl("history-body");
  const completed = { nzo_id: "a", name: "A", status: "Completed", perf_telemetry: { unpack_ms: 0 } };
  st.history = { slots: [completed] };
  st.expandedHistoryIds.add("a");
  st.selectedHistoryIds.add("a");
  render();
  assert.match(body.innerHTML, /<dd>0 ms/);
  st.history.slots = [{ nzo_id: "b", name: "B", status: "Failed", has_timeline: true }];
  st.selectedHistoryIds.add("b");
  st.expandedHistoryIds.add("b");
  render();
  assert.match(body.innerHTML, /data-h-act="inspect" data-id="b"/);
  assert.match(body.innerHTML, /data-h-act="timeline" data-id="b"/);
  assert.doesNotMatch(body.innerHTML, /history-perf|<dd>0 ms/);
  assert.equal(report.hidden, true);
  st.history.slots = [completed];
  render();
  assert.equal(report.hidden, true);
  assert.equal(report.innerHTML, "");
});

test("history performance shows optional tail metrics and compares two selections across pages", () => {
  const { window, getEl } = createWebUiHarness();
  const st = window.NZB_APP.state;
  st.authStatus = "authenticated";
  const render = window.NZB_VIEWS_MAIN.renderHistory;
  const report = getEl("history-comparison");
  getEl("panel-history").hidden = false;
  st.history = { slots: [{ nzo_id: "a", name: "A <img>", has_timeline: true, status: "Completed", bytes: 500, completed: 100,
    perf_telemetry: { publish_method: "cross_fs_copy", tail: { session_ms: 500, session_bytes: 1024, last_1pct_ms: 987, article_latency_samples: 0, hedges_sent: 3, hedges_won: 2 } } }] };
  st.expandedHistoryIds.add("a");
  st.selectedHistoryIds.add("a");
  render();
  assert.match(getEl("history-body").innerHTML, /987 ms/);
  assert.match(getEl("history-body").innerHTML, /data-h-act="timeline"/);
  assert.doesNotMatch(getEl("history-body").innerHTML, /Article latency/);
  assert.equal(report.hidden, true);
  st.history.slots = [{ nzo_id: "b", name: "B", status: "Completed", bytes: 600, completed: 200 }];
  const details = { open: false };
  report.querySelector = () => details;
  st.selectedHistoryIds.add("b");
  render();
  assert.equal(details.open, true);
  details.open = false;
  st.history.slots[0].name = "Updated";
  render();
  assert.equal(details.open, false);
  assert.equal(report.hidden, false);
  assert.match(report.innerHTML, /A &lt;img&gt;/);
  assert.match(report.innerHTML, /<dd>987 ms<\/dd><dd>—<\/dd>/);
  assert.match(report.innerHTML, /2 \/ 3/);
  assert.match(report.innerHTML, /Cross-filesystem copy/);
  assert.ok(report.innerHTML.includes(window.NZB_I18N.formatSpeed(2048)));
  assert.match(report.innerHTML, /width="83.33"/);
  st.selectedHistoryIds.delete("a");
  render();
  assert.equal(report.innerHTML, "");
  assert.equal(report.hidden, true);
});

test("split main view modules stay under 1800 lines and expose full NZB_VIEWS_MAIN API", () => {
  const splitModules = [
    "views-main.js",
    "views-queue.js",
    "views-history.js",
    "views-search.js",
    "views-wizard.js",
    "views-status.js",
  ];
  for (const file of splitModules) {
    const lines = read(file).split("\n").length;
    assert.ok(lines < 1800, `${file} has ${lines} lines (must stay < 1800)`);
  }

  const expectedOrder = [
    "i18n", "core", "views-main", "views-queue", "views-history",
    "views-search", "views-wizard", "views-config-fields", "views-config", "views-config-providers",
    "views-config-automation", "views-status",
  ].map((name) => `/ui/js/${name}.js?v=__V:${name}.js__`);
  let prevIdx = -1;
  for (const token of expectedOrder) {
    const idx = html.indexOf(token);
    assert.ok(idx > prevIdx, `index.html missing or misordered script tag: ${token}`);
    prevIdx = idx;
  }
  assert.ok(!html.includes("/*__"), "index.html must not contain inline script placeholders");

  const { window } = createWebUiHarness();
  const views = window.NZB_VIEWS_MAIN;
  assert.ok(views && typeof views === "object");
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
    assert.equal(typeof views[method], "function", `NZB_VIEWS_MAIN.${method} must be a function`);
  }
});

test("split config view modules stay under 1500 lines and expose full NZB_VIEWS_CONFIG API", () => {
  const splitConfigModules = [
    "views-config.js",
    "views-config-providers.js",
    "views-config-automation.js",
  ];
  for (const file of splitConfigModules) {
    const lines = read(file).split("\n").length;
    assert.ok(lines < 1500, `${file} has ${lines} lines (must stay < 1500)`);
  }

  const configOrder = splitConfigModules.map((name) => `/ui/js/${name}?v=__V:${name}__`);
  let prevIdx = -1;
  for (const token of configOrder) {
    const idx = html.indexOf(token);
    assert.ok(idx > prevIdx, `index.html missing or misordered config script tag: ${token}`);
    prevIdx = idx;
  }

  const { window } = createWebUiHarness();
  const cfgViews = window.NZB_VIEWS_CONFIG;
  const cfgShared = window.NZB_VIEWS_CONFIG_SHARED;
  assert.ok(cfgViews && typeof cfgViews === "object");
  assert.equal(typeof cfgViews.renderConfig, "function");
  assert.equal(typeof cfgViews.resetEditors, "function");
  assert.ok(cfgShared && typeof cfgShared.registerSection === "function");
  const sections = new Set(cfgShared.registeredSections());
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
    "special",
    "proxy",
  ]) {
    assert.ok(sections.has(section), `missing registered config section: ${section}`);
  }
});

test("identity reset discards the Add draft and stops a multi-file drop", async () => {
  const { window, getEl, fireDomReady, fireWindow } = createWebUiHarness();
  const app = window.NZB_APP;
  fireDomReady();
  app.state.authStatus = "authenticated";
  const panel = getEl("panel-add");
  panel.dataset.init = "en";
  panel.innerHTML = "private draft";
  panel.replaceChildren = () => { panel.innerHTML = ""; };
  let calls = 0;
  app.apiRequest = async () => {
    calls++;
    app.state.identitySeq++;
    window.NZB_VIEWS_MAIN.resetSensitiveViewState();
    return { ok: true, data: { nzo_ids: ["first"] } };
  };
  fireWindow("drop", { preventDefault() {}, dataTransfer: {
    types: ["Files"], files: [{ name: "one.nzb" }, { name: "two.nzb" }],
  } });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls, 1);
  assert.equal(panel.innerHTML, "");
  assert.equal(panel.dataset.init, undefined);
});

test("queue onboarding is only offered when truly empty", () => {
  const { window, getEl } = createWebUiHarness();
  const state = window.NZB_APP.state;
  state.authStatus = "authenticated";
  const render = () => {
    window.NZB_VIEWS_MAIN.renderQueue();
    return getEl("queue-body").innerHTML;
  };
  state.queue = null;
  assert.doesNotMatch(render(), /queue-empty/);
  state.queue = { slots: [], noofslots: 0 };
  assert.match(render(), /data-q-act="add".*data-q-act="search"/s);
  state.queueSearch = "movies";
  assert.doesNotMatch(render(), /queue-empty/);
  state.queueSearch = "";
  state.queue.pp_running = 1;
  assert.match(render(), /Post-processing 1/);
});

test("list fields share the localized delimiter hint in every language", () => {
  const config = [
    "views-config.js",
    "views-config-providers.js",
    "views-config-automation.js",
  ].map(read).join("\n");
  assert.doesNotMatch(config, /\bCSV\b/);
  for (const field of ["g-xff", "g-host_whitelist", "f-roots", "c-groups", "sw-unwext", "sw-cleanup", "sw-qcignore", "n-smtp-to", "px-noproxy"]) {
    const line = config.split("\n").find(l => l.includes('id: "' + field + '"'));
    assert.match(line, /\.\.\.listField\(/, field);
  }
  assert.equal(config.split("Categories (comma-separated, blank for all)").length - 1, 2);
  for (const [lang, catalog] of Object.entries(catalogs)) {
    const label = catalog["{label} (comma-separated)"];
    assert.ok(label.includes("{label}"), lang);
    assert.doesNotMatch(label, /csv/i, lang);
    const hint = label.replace("{label}", "").replace(/[()（）]/g, "").trim();
    assert.ok(catalog["Categories (comma-separated, blank for all)"].includes(hint), lang);
  }
});

test("equivalent form and action labels agree across catalogs", () => {
  for (const [lang, catalog] of Object.entries(catalogs)) {
    for (const [a, b] of [
      ["Job Name", "Job name"], ["Archive Password", "Archive password"],
      ["Pause Post-Processing", "Pause post-processing"],
      ["Resume Post-Processing", "Resume post-processing"],
      ["Add-only NZB key", "Add-Only NZB Key"],
    ]) {
      assert.equal(catalog[a], catalog[b], lang + " " + a);
    }
    for (const key of ["Admin API Key", "Add-Only NZB Key"]) {
      assert.equal(catalog[key + ":"].replace(/\s*[:：]$/, ""), catalog[key], lang + " " + key);
    }
  }
});

test("catalogs preserve all keys, nonempty labels and interpolation arguments", () => {
  const keys = Object.keys(catalogs.zh).sort();
  const args = (text) => (text.match(/\{\w+\}/g) || []).sort();
  for (const [lang, catalog] of Object.entries(catalogs)) {
    assert.deepEqual(Object.keys(catalog).sort(), keys, lang);
    for (const [key, value] of Object.entries(catalog)) {
      assert.ok(value.trim(), lang + " " + key);
      assert.deepEqual(args(value), args(key), lang + " " + key);
    }
  }
});

test("translated labels do not accidentally mix unrelated writing systems", () => {
  const rules = [
    [/\p{Script=Han}/u, ["zh", "zh-TW", "ja"]],
    [/[\p{Script=Hiragana}\p{Script=Katakana}]/u, ["ja"]],
    [/\p{Script=Hangul}/u, ["ko"]],
    [/\p{Script=Thai}/u, ["th"]],
    [/\p{Script=Cyrillic}/u, ["ru"]],
  ];
  for (const [lang, catalog] of Object.entries(catalogs)) {
    for (const [pattern, allowed] of rules) {
      if (allowed.includes(lang)) continue;
      for (const [key, value] of Object.entries(catalog)) {
        assert.doesNotMatch(value, pattern, lang + " " + key);
      }
    }
  }
});

test("queue and search share size sort labels and use consistent terminology", () => {
  for (const key of ["sortSizeAsc", "sortSizeDesc"]) {
    assert.ok(html.includes('data-i18n="' + key + '"'));
    assert.ok(read("views-queue.js").includes('I18N.t("' + key + '")'));
  }
  assert.equal(catalogs.zh.Schedules, "定时任务");
  assert.equal(catalogs.ja.Indexer, "インデクサー");
  for (const key of ["Resume", "Resume Category", "Resume Download", "Resume Post-Processing"]) {
    assert.match(catalogs.es[key], /reanudar/i, key);
    assert.match(catalogs.ko[key], /재개/, key);
  }
});

test("view templates localize visible English sentences", () => {
  // Catch literal prose between tags without treating protocol names or units as sentences.
  const prose = /<(?:span|p|button|label|option|strong|div|th|td|li|h[1-6])\b[^<>]*>\s*([A-Za-z][a-z]{2,}\s+[A-Za-z]{2,})/g;
  assert.match("<span>Probe HTTP 200</span>", prose);
  for (const file of require("node:fs").readdirSync(ui).filter(f => /^(core|views-.+)\.js$/.test(f))) {
    const source = read(file).replace(/^\s*\/\/.*$/gm, "");
    assert.deepEqual(source.match(prose) || [], [], file);
  }
});

function trackDraft(harness, id) {
  const app = harness.window.NZB_APP;
  const form = harness.getEl(id);
  const field = harness.getEl(id + "-input");
  form.querySelectorAll = (selector) => selector === "input, select, textarea" ? [field] : [];
  app.trackConfigForms({ querySelectorAll: () => [form] });
  field.value = "draft";
  form.dispatch("input");
  return { app, form, field };
}

test("config edits survive a forced redraw, save independently and clear on identity change", async () => {
  const h = createWebUiHarness();
  const { app, form, field } = trackDraft(h, "cfg-general-form");
  const host = h.getEl("config-content");
  app.state.route = { tab: "config", configSection: "general" };
  app.state.config = { misc: { pending_restart: true, pending_restart_fields: ["ipv6_hosting"] } };
  let removed = false;
  h.getEl("cfg-pending-restart-banner").remove = () => { removed = true; };
  app.state.dirtyForms.clear();
  h.window.NZB_VIEWS_CONFIG.renderConfig();
  form.dispatch("input");
  assert.ok(app.state.dirtyForms.has(form));
  host.innerHTML = "draft";
  app.state.config.misc.port = 23123;
  h.window.NZB_VIEWS_CONFIG.renderConfig();
  assert.equal(removed, false);
  app.state.config.misc.pending_restart = false;
  h.window.NZB_VIEWS_CONFIG.renderConfig();
  assert.equal(removed, true);
  assert.equal(host.innerHTML, "draft");
  field.value = "";
  form.dispatch("change");
  assert.equal(app.state.dirtyForms.size, 0);
  field.value = "new value";
  form.dispatch("input");
  const other = trackDraft(h, "cfg-autobackup-form");
  const saving = app.runFormSave(form, async () => app.formSaved(form));
  assert.equal(form.inert, true);
  assert.equal(app.runFormSave(form, () => assert.fail("duplicate write")), saving);
  await saving;
  form.dispatch("change");
  assert.equal(app.state.dirtyForms.size, 1);
  assert.ok(app.state.dirtyForms.has(other.form));
  app.clearAllSensitiveState();
  assert.equal(app.state.dirtyForms.size, 0);
  assert.equal(host.innerHTML, "");
});

test("configuration errors are attached to fields and only the first invalid field gets focus", () => {
  let focused;
  const field = (id, param, value) => ({
    id, dataset: { param, trim: "1" }, value, required: true, willValidate: true,
    isConnected: true, validity: {}, validationMessage: "", attrs: { "aria-describedby": "hint" },
    closest: () => null, scrollIntoView() {}, focus() { focused = id; },
    getAttribute(key) { return this.attrs[key]; }, setAttribute(key, val) { this.attrs[key] = val; },
    removeAttribute(key) { delete this.attrs[key]; }, after(el) { this.message = el; },
    addEventListener(key, fn) { this[key] = fn; }, removeEventListener(key) { delete this[key]; },
  });
  const host = field("srv-host", "host", "   ");
  const port = field("srv-port", "port", "70000");
  port.validity.rangeOverflow = true;
  port.max = "65535";
  const proxy = field("px-http", "http_proxy", "htp://localhost:8080");
  const form = {
    isConnected: true, querySelectorAll: () => [host, port, proxy],
    addEventListener(key, fn, capture) { if (capture) this[key] = fn; },
  };
  const scope = {
    window: { NZB_APP: {}, NZB_I18N: i18n }, URL,
    document: { createElement: () => ({ remove() {} }) },
  };
  vm.runInNewContext(read("views-config-fields.js"), scope);
  scope.window.NZB_CONFIG_FIELDS().bindConfigValidation({ querySelectorAll: () => [form] });
  let blocked = false;
  form.submit({ preventDefault() {}, stopImmediatePropagation() { blocked = true; } });
  assert.equal(blocked, true);
  assert.equal(focused, "srv-host");
  assert.equal(host.attrs["aria-invalid"], "true");
  assert.match(port.message.textContent, /65535/);
  assert.match(proxy.message.textContent, /https:/);
  host.value = "news.example";
  host.input({ currentTarget: host });
  assert.deepEqual(host.attrs, { "aria-describedby": "hint" });
  port.validity.rangeOverflow = false;
  port.value = "563";
  proxy.value = "http://[::1]:8080";
  form.submit({});
  assert.equal(port.attrs["aria-invalid"], undefined);
  form.showSaveError({ data: { keyword: "port" }, error: "<invalid>" });
  assert.equal(focused, "srv-port");
  assert.equal(port.message.textContent, "<invalid>");
  form.showSaveError({ data: { keyword: "host" }, stale: true });
  assert.equal(focused, "srv-port");
});

test("config navigation protects drafts on unload and only leaves after valid, successful saves", async () => {
  const h = createWebUiHarness();
  const { app, form } = trackDraft(h, "cfg-server-form");
  h.window.NZB_VIEWS_MAIN = null;
  app.state.route = { tab: "config", configSection: "server" };
  let prevented = 0;
  const unload = { preventDefault() { prevented++; } };
  h.fireWindow("beforeunload", unload);
  assert.equal(prevented, 1);
  let choice = "stay", arrivals = 0;
  app.openModal = ({ actions, onClose }) => {
    if (choice === "stay") onClose();
    else actions.find(a => a.label === choice).onClick();
  };
  const go = () => app.navigate("config", "general", true, () => arrivals++);
  assert.equal(await go(), false);
  choice = "Save Changes";
  form.requestSubmit = () => {}; // invalid, no submit event
  assert.equal(await go(), false);
  form.requestSubmit = () => app.runFormSave(form, async () => {}); // failed
  assert.equal(await go(), false);
  assert.equal(app.state.route.configSection, "server");
  assert.equal(arrivals, 0);
  form.requestSubmit = () => app.runFormSave(form, async () => {
    await Promise.resolve();
    app.formSaved(form);
  });
  assert.equal(await go(), true);
  assert.equal(arrivals, 1);
  assert.equal(app.state.route.configSection, "general");
  h.fireWindow("beforeunload", unload);
  assert.equal(prevented, 1);
  trackDraft(h, "cfg-general-form");
  choice = "Discard changes";
  assert.equal(await app.navigate("queue"), true);
  assert.equal(app.state.dirtyForms.size, 0);
});

test("Back preserves the current config draft on cancellation and allows discard", async () => {
  const h = createWebUiHarness();
  const { app } = trackDraft(h, "cfg-server-form");
  h.window.NZB_VIEWS_MAIN = null;
  app.state.route = { tab: "config", configSection: "server" };
  h.window.location.pathname = "/queue";
  h.window.history.state = { nzPosition: -1 };
  let rolledBack;
  h.window.history.go = delta => { rolledBack = delta; };
  app.openModal = ({ onClose }) => onClose();
  h.fireWindow("popstate");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(rolledBack, 1);
  assert.equal(app.state.route.tab, "config");
  assert.equal(app.state.dirtyForms.size, 1);
  app.openModal = ({ actions }) => actions[1].onClick();
  h.fireWindow("popstate");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(app.state.route.tab, "queue");
  assert.equal(app.state.dirtyForms.size, 0);
});

test("invalid events suppress browser bubbles and focus only the first field per form", () => {
  const frames = [], focused = [], form = {};
  const scope = {
    window: { NZB_APP: {}, NZB_I18N: { t: k => catalogs.zh[k] || k } },
    document: { createElement: () => ({ remove() {} }) },
    requestAnimationFrame: fn => frames.push(fn),
  };
  vm.runInNewContext(read("views-config-fields.js"), scope);
  const { handleInvalid } = scope.window.NZB_CONFIG_FIELDS();
  function invalid(type, validity) {
    const attrs = { "aria-describedby": "hint" };
    const field = {
      type, form, validity, value: "", dataset: {}, isConnected: true, willValidate: true,
      validationMessage: "Browser language", closest: () => null, scrollIntoView() {},
      focus() { focused.push(type); }, after(el) { this.message = el; },
      getAttribute: k => attrs[k], setAttribute(k, v) { attrs[k] = v; },
      removeAttribute(k) { delete attrs[k]; }, addEventListener(k, f) { this[k] = f; },
      removeEventListener(k) { delete this[k]; },
    };
    let cancelled = false;
    handleInvalid({ target: field, preventDefault() { cancelled = true; } });
    assert.ok(cancelled);
    assert.equal(attrs["aria-invalid"], "true");
    assert.ok(attrs["aria-describedby"].startsWith("hint "));
    return field;
  }
  const domain = invalid("text", { valueMissing: true });
  assert.equal(domain.message.textContent, "必填");
  assert.equal(invalid("email", { typeMismatch: true }).message.textContent, catalogs.zh["Enter a valid email address."]);
  assert.equal(invalid("number", { stepMismatch: true }).message.textContent, catalogs.zh["Enter a whole number."]);
  assert.equal(frames.length, 1);
  frames[0]();
  assert.deepEqual(focused, ["text"]);
  domain.input({ currentTarget: domain });
  assert.equal(domain.getAttribute("aria-describedby"), "hint");
  assert.equal(domain.getAttribute("aria-invalid"), undefined);
  assert.match(read("views-config.js"), /addEventListener\("invalid", handleInvalid, true\)/);
  assert.match(read("views-config-fields.js"), /bindConfigValidation\(panel\)/);
});

test("live indexer search handles split UTF-8, read-only previews, cancellation and late frames", async () => {
  let signal;
  let stream;
  const { window, getEl, fireDomReady } = createWebUiHarness({
    TextDecoder,
    async fetch(url, opts) {
      if (!url.includes("search_indexers")) return new Response("{}");
      assert.match(url, /output=ndjson/);
      signal = opts.signal;
      return new Response(new ReadableStream({ start(c) { stream = c; } }), {
        headers: { "Content-Type": "application/x-ndjson" },
      });
    },
  });
  fireDomReady();
  const app = window.NZB_APP;
  getEl("panel-search").hidden = false;
  app.state.authStatus = "authenticated";
  app.state.searchCapsLoaded = true;
  const body = getEl("search-body");
  body.insertAdjacentHTML = (_, rows) => { body.innerHTML += rows; };
  getEl("search-q").value = "linux";
  getEl("search-form").dispatch("submit");
  const bytes = new TextEncoder().encode('{"sources":["快","B"]}\n{"index":0,"state":"success","elapsed_ms":87,"items":[{"title":"<test>"}]}\n');
  stream.enqueue(bytes.slice(0, 15));
  stream.enqueue(bytes.slice(15));
  await new Promise(resolve => setImmediate(resolve));
  assert.match(getEl("search-progress-label").textContent, /1 \/ 2/);
  assert.match(getEl("search-progress-sources").innerHTML, /快/);
  assert.match(body.innerHTML, /&lt;test&gt;/);
  assert.doesNotMatch(body.innerHTML, /<button|<input/);
  getEl("btn-search-cancel").dispatch("click");
  assert.equal(signal.aborted, true);
  stream.enqueue(new TextEncoder().encode('{"status":true,"search":{"items":[]}}\n'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(app.state.searchData, null);
  assert.equal(app.state.searchLoading, false);
  assert.equal(getEl("search-progress").hidden, true);
  assert.equal(body.innerHTML, "");
});

test("ETA preferences use the local clock and keep cross-day estimates unambiguous in every locale", () => {
  const { window, document } = createWebUiHarness();
  window.NZB_APP.onPrefsChanged = () => {};
  const i18n = window.NZB_I18N;
  const prefs = window.NZB_PREFS;
  const label = {};
  document.querySelectorAll = selector => selector === '[data-i18n="downloadEta"]' ? [label] : [];
  const start = new Date(2026, 11, 31, 11, 58).getTime();
  assert.equal(i18n.languages.length, 13);
  for (const [lang] of i18n.languages) {
    prefs.set({ lang, etaFormat: "duration" });
    assert.equal(label.textContent, i18n.t("downloadEta"));
    assert.equal(i18n.formatEta(120, start), "2m 00s");
    // Server and browser estimates share one format.
    assert.equal(i18n.formatEta("0:02:00", start), "2m 00s");
    assert.equal(i18n.formatEta("1:00:27", start), "1h 00m 27s");
    assert.equal(i18n.formatEta("?", start), "?");
    for (const [etaFormat, hourCycle] of [["clock12", "h12"], ["clock24", "h23"]]) {
      prefs.set({ etaFormat });
      assert.equal(label.textContent, i18n.t("Estimated finish"));
      const time = { hourCycle, hour: hourCycle === "h12" ? "numeric" : "2-digit", minute: "2-digit" };
      const noon = new Intl.DateTimeFormat(i18n.locale(), time).format(start + 120000);
      assert.equal(i18n.formatEta(120, start), noon, lang);
      assert.equal(i18n.formatEta("0:02:00", start), noon, lang);
      assert.equal(i18n.formatEta("?", start), "?");
      const tomorrow = new Intl.DateTimeFormat(i18n.locale(), {
        ...time, year: "numeric", month: "numeric", day: "numeric",
      }).format(start + 45120000);
      assert.equal(i18n.formatEta("12:32:00", start), tomorrow, lang);
    }
  }
});

test("queue rows and header share the sampled clock estimate across repaints and server fallback", () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  const views = window.NZB_VIEWS_MAIN;
  app.onPrefsChanged = () => {};
  app.state.authStatus = "authenticated";
  window.NZB_PREFS.set({ etaFormat: "clock24" });
  getEl("panel-queue").hidden = false;
  getEl("topbar-alerts").children = [];
  for (const key of ["disk", "quota", "pp", "eta"]) {
    getEl("stat-" + key).closest = () => getEl("tile-" + key);
  }
  for (const rate of [{ bps: 1, etaBps: 1 }, undefined]) {
    const transfer = { rate, status: "Downloading", bytes_total: 130, bytes_left: 120, bytes_downloaded: 10, timeleft: "0:02:00" };
    app.state.queue = { ...transfer, etaSampleMs: new Date(2026, 11, 31, 13, 10).getTime(), eta_known: true, bytespersec: 1,
      sampledAtMs: 1, slots: [{ ...transfer, filename: "test", nzo_id: "a" }] };
    views.renderHeaderAndAuth();
    views.renderQueue();
    assert.equal(getEl("stat-eta").textContent, "13:12");
    assert.ok(getEl("queue-body").innerHTML.includes('data-label="Estimated finish">13:12</td>'));
  }
});

test("archive-first history cleanup keeps waiting jobs out of archive requests", () => {
  let modal;
  const {window, fireDomReady, getEl} = createWebUiHarness({historyDeleteModal: m => { modal = m; }});
  fireDomReady();
  const state = window.NZB_APP.state;
  state.history = {disable_archive:false, slots:[
    {nzo_id:"pending", status:"Queued"}, {nzo_id:"done", status:"Completed"}
  ]};
  state.selectedHistoryIds.add("pending");
  getEl("btn-h-batch-delete").dispatch("click");
  assert.doesNotMatch(modal.optionsHtml, /h-del-soft/);
  state.selectedHistoryIds.add("done");
  getEl("btn-h-batch-delete").dispatch("click");
  assert.match(modal.optionsHtml, /h-del-soft/);
  getEl("h-del-soft").checked = true;
  const params = modal.buildParams();
  assert.equal(params.value, "done");
  assert.equal(params.permanent, "0");
  modal.onSuccess(params);
  assert.deepEqual([...state.selectedHistoryIds], ["pending"]);
  getEl("h-del-soft").checked = false;
  state.historyView = "archived";
  state.selectedHistoryIds.clear();
  state.selectedHistoryIds.add("old");
  getEl("btn-h-batch-delete").dispatch("click");
  assert.match(modal.optionsHtml, /permanently deleted/);
  assert.doesNotMatch(modal.optionsHtml, /h-del-soft/);
  assert.equal(modal.buildParams().archived_only, "1");
});

test("release metadata loads on demand without consuming the result or rendering HTML", async () => {
  const { window, document, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  app.state.searchData = { items: [{ title: "demo", download_token: "st_test", size_bytes: 8192, metadata_key:"result", metadata:{fields:[["language","English"]],nfo:true,mediainfo:true} }] };
  const sections = [], values = [], calls = [];
  const create = document.createElement;
  document.createElement = tag => {
    const el = create(tag);
    if (tag === "details") sections.push(el);
    if (tag === "dd") values.push(el);
    return el;
  };
  let viewer;
  app.openModal = opts => { viewer = opts.bodyEl; };
  app.apiRequest = async (mode, params, opts) => {
    calls.push([mode, params.kind, params.download_token, opts.method]);
    if (params.kind === "nfo") return { ok:true, data:{ nfo:"  <b>title</b>" } };
    return { ok: true, data: { fields: [["format", "<b>HEVC</b>"]] } };
  };
  await getEl("search-body").dispatch("click", { target: { closest: q => q.includes("data-search-details") && ({ dataset: { searchDetails: "st_test" } }) } });
  assert.equal(calls.length, 0);
  assert.equal(sections.length, 1);
  assert.equal(values[0].textContent, "English");
  for (const el of sections) {
    el.open = true;
    await Promise.all([el.dispatch("toggle"), el.dispatch("toggle")]);
  }
  assert.deepEqual(calls, [["release_metadata", "mediainfo", "st_test", "POST"]]);
  assert.equal(values[1].textContent, "<b>HEVC</b>");
  assert.equal(values[1].innerHTML, "");
  await getEl("search-body").dispatch("click",{ target:{closest: q => q.includes("data-search-nfo") && ({ dataset:{searchNfo:"st_test"} })} });
  assert.deepEqual(calls[1], ["release_metadata","nfo","st_test","POST"]);
  assert.equal(viewer.textContent, "  <b>title</b>");
  assert.equal(viewer.innerHTML, "");
  const item = app.state.searchData.items[0];
  const click = () => getEl("search-body").dispatch("click",{ target:{closest: q => q.includes("data-search-nfo") && ({ dataset:{searchNfo:item.download_token} })} });
  item.download_token = "reminted";
  await click();
  assert.equal(calls.length, 2);
  item.metadata_key = "fresh";
  item.metadata.nfo = false;
  await click();
  delete item.metadata.nfo;
  await click();
  assert.equal(calls.length, 2);
  item.metadata.nfo = true;
  let attempts = 0;
  app.apiRequest = async () => (++attempts === 1 ? {ok:false,httpStatus:502} : {ok:false,data:{error:"metadata_missing"}});
  await click();
  const failure = viewer.textContent;
  await click();
  assert.notEqual(failure, viewer.textContent);
  await click();
  assert.equal(attempts, 2);
});

test("queue file controls show verified parts and discard stale selections", () => {
  const { window, getEl } = createWebUiHarness();
  const st = window.NZB_APP.state;
  st.authStatus = "authenticated";
  getEl("panel-queue").hidden = false;
  st.queue = { slots: [] };
  const file = { editable: true, nzf_id: "j_1", filename: "<one>", segments_total: 7, segments_verified: 2, segments_missing: 1, segments_failed: 0, paused: true };
  st.openFilesJobId = "j";
  st.openFilesData = [file];
  st.selectedFileIds.add("j_1");
  st.selectedFileIds.add("old_2");
  const body = getEl("files-body");
  window.NZB_VIEWS_MAIN.renderQueue();
  assert.deepEqual([...st.selectedFileIds], ["j_1"]);
  assert.match(body.innerHTML, /Verified parts: 2\/7/);
  assert.match(body.innerHTML, /Missing: 1/);
  assert.match(body.innerHTML, /&lt;one&gt;/);
  assert.match(body.innerHTML, /data-f-act="resume"/);
  assert.match(body.innerHTML, /data-f-act="retry"/);
  assert.equal(getEl("btn-files-resume").disabled, false);
  assert.equal(getEl("btn-files-pause").disabled, true);
  assert.equal(getEl("btn-files-delete-sel").disabled, true);
  const cells = [{ firstElementChild: { checked: true } }, {}, {}, {}, { firstElementChild: {} }];
  body.rows = [{ cells }];
  const markup = body.innerHTML;
  file.segments_verified++;
  file.bytes_left = 123;
  window.NZB_VIEWS_MAIN.renderQueue();
  assert.equal(body.innerHTML, markup);
  assert.match(cells[4].firstElementChild.innerHTML, /Verified parts: 3\/7/);
  assert.match(cells[3].textContent, /123/);
  file.editable = false;
  window.NZB_VIEWS_MAIN.renderQueue();
  assert.doesNotMatch(body.innerHTML, /data-f-act=/);
  assert.equal(getEl("btn-files-resume").disabled, true);
});

test("post-processing reports measured work only and clears finished claims", () => {
  const { window, getEl } = createWebUiHarness();
  const st = window.NZB_APP.state;
  st.authStatus = "authenticated";
  getEl("panel-queue").hidden = false;
  const p = { stage: "Repairing", operation: "repair", done_bytes: 1024, total_bytes: 4096, percentage: 25, bytes_per_sec: 512, eta_secs: 6, elapsed_ms: 2000 };
  st.queue = { slots: [], pp_running: 1, postproc_progress: [{ filename: "test<one>", progress: p }] };
  const live = getEl("queue-postproc");
  window.NZB_VIEWS_MAIN.renderQueue();
  assert.match(live.innerHTML, /test&lt;one&gt;/);
  assert.match(live.innerHTML, /Repairing/);
  assert.match(live.innerHTML, /25%/);
  assert.match(live.innerHTML, /512 B\/s/);
  assert.match(live.innerHTML, /ETA 6s/);
  Object.assign(p, { bytes_per_sec: 0, eta_secs: null });
  window.NZB_VIEWS_MAIN.renderQueue();
  assert.doesNotMatch(live.innerHTML, /ETA/);
  Object.assign(p, { stage: "RunningScript", operation: null });
  window.NZB_VIEWS_MAIN.renderQueue();
  assert.doesNotMatch(live.innerHTML, /%|B\/s|ETA/);
  assert.match(live.innerHTML, /Stage elapsed: 2s/);
  st.queue = { slots: [] };
  window.NZB_VIEWS_MAIN.renderQueue();
  assert.equal(live.hidden, true);
  assert.equal(live.innerHTML, "");
});

test("queue explains when progress sorting can override manual moves", () => {
  const { window, getEl } = createWebUiHarness();
  const st = window.NZB_APP.state;
  st.authStatus = "authenticated";
  getEl("panel-queue").hidden = false;
  const hint = getEl("queue-auto-sort");
  st.queue = { slots: [], noofslots_total: 3 };
  for (const [mode, text] of [["remaining asc", "Most progress"], ["remaining_bytes asc", "Least remaining data"]]) {
    st.queue.auto_sort = mode;
    window.NZB_VIEWS_MAIN.renderQueue();
    assert.equal(hint.hidden, false);
    assert.ok(hint.textContent.startsWith(text));
    assert.match(hint.textContent, /30 s.*manual moves/);
  }
  for (const [mode, count] of [["name asc", 3], ["", 3], ["remaining asc", 1]]) {
    Object.assign(st.queue, { auto_sort: mode, noofslots_total: count });
    window.NZB_VIEWS_MAIN.renderQueue();
    assert.ok(hint.hidden);
    assert.equal(hint.textContent, "");
  }
});

test("queue recovery warning follows live state and clears on sign-out", () => {
  const { window, getEl } = createWebUiHarness();
  const app = window.NZB_APP;
  getEl("topbar-alerts").children = [];
  for (const key of ["disk", "quota", "pp", "eta"]) {
    getEl("stat-" + key).closest = () => getEl("tile-" + key);
  }
  for (const [auth, pending, hidden] of [["authenticated", true, false], ["authenticated", false, true], ["anonymous", true, true]]) {
    app.state.authStatus = auth;
    app.state.queue = { startup_repair_pending: pending, slots: [] };
    window.NZB_VIEWS_MAIN.renderHeaderAndAuth();
    assert.equal(getEl("queue-recovery-banner").hidden, hidden);
  }
});

test("paused priority uses the action label and retains its API name", () => {
  const { window } = createWebUiHarness();
  window.NZB_PREFS.get = () => ({ lang: "zh" });
  const options = window.NZB_APP.priorityOptions({ selected: "Paused", matchLabel: true });
  assert.ok(options.includes('<option value="-2" selected>暂停 (-2)</option>'));
  assert.equal(window.NZB_I18N.t("Paused"), "已暂停");
});

test("split pause keeps manual and timed requests separate in every language", async () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  let menu, modal;
  const calls = [];
  app.apiRequest = async (mode, params) => {
    calls.push([mode, params.value]);
    return { ok: true };
  };
  app.refreshActiveView = async () => {};
  app.showToast = () => {};
  app.openMenu = (_, items) => { menu = items.filter(Boolean); };
  app.openModal = opts => { modal = opts; };
  await getEl("btn-global-pause").dispatch("click");
  assert.deepEqual(calls, [["pause", undefined]]);
  const trigger = getEl("btn-pause-duration");
  for (const [lang] of window.NZB_I18N.languages) {
    window.NZB_PREFS.get = () => ({ lang });
    trigger.dispatch("click");
    assert.equal(menu.length, 6);
    assert.equal(menu[4].sep, true);
    menu[5].onSelect(trigger);
    assert.equal(menu[5].label, modal.title + "…", lang);
    assert.doesNotMatch(modal.bodyEl.innerHTML, /type="radio"/);
    if (lang === "zh") assert.equal(modal.title, "自定义时长");
  }
  assert.equal(calls.length, 1);
  for (const item of menu.slice(0, 4)) await item.onSelect();
  assert.deepEqual(calls.slice(1), ["5", "15", "30", "60"].map(m => ["pause", m]));
  getEl("btn-more-actions").dispatch("click");
  assert.equal(menu[0].label, window.NZB_I18N.t("pausePp"));
});

test("pausing hides both halves and preserves cancellation of automatic resume", () => {
  const { window, getEl, fireDomReady } = createWebUiHarness();
  fireDomReady();
  const app = window.NZB_APP;
  app.state.authStatus = "authenticated";
  getEl("topbar-alerts").children = [];
  for (const key of ["disk", "quota", "pp", "eta"]) {
    getEl("stat-" + key).closest = () => getEl("tile-" + key);
  }
  let menu;
  app.openMenu = (_, items) => { menu = items.filter(Boolean); };
  for (const paused of [false, true, false]) {
    app.state.queue = { paused, pp_paused: paused, pause_int: paused ? "0:15:00" : "0", slots: [] };
    window.NZB_VIEWS_MAIN.renderHeaderAndAuth();
    assert.equal(getEl("pause-split").hidden, paused);
    assert.equal(getEl("stat-state").textContent.includes("Resumes in 0:15:00"), paused);
    assert.equal(getEl("btn-global-resume").hidden, !paused);
    getEl("btn-more-actions").dispatch("click");
    assert.equal(menu.some(item => item.label === window.NZB_I18N.t("cancelTimer")), paused);
    assert.equal(getEl("btn-pp-resume").hidden, !paused);
    assert.equal(menu.some(item => item.label === window.NZB_I18N.t("resumePp")), false);
  }
});

test("job feedback omits internal identifiers while retaining release names in every language", () => {
  const { window } = createWebUiHarness();
  const t = window.NZB_I18N;
  const id = "NZBrush_nzo_" + "abcdef01".repeat(4);
  for (const [lang] of t.languages) {
    window.NZB_PREFS.get = () => ({ lang });
    assert.equal(t.jobText("nzo_id=" + id + "_12"), t.t("Job"));
    assert.equal(t.jobText("/tmp/" + id + "/part.rar", "…"), "/tmp/…/part.rar");
    assert.equal(t.jobText("Movie.2026.tt0944947"), "Movie.2026.tt0944947");
    for (const key of ["Added “{name}” to the queue", "Retrying “{name}”", "Re-running post-processing for “{name}”"]) {
      const msg = t.t(key, { name: "Movie.2026" });
      assert.match(msg, /Movie\.2026/);
      assert.doesNotMatch(msg, /\{id\}|\bID\b|NZBrush_nzo_/);
    }
  }
});

test("queue removal limits file deletion to jobs that needed a choice at preview", async () => {
  const js = read("views-queue.js");
  let modal;
  let preview = { ok: true, data: { pristine_ids: ["a"] } };
  const confirm = vm.runInNewContext(
    js.slice(js.indexOf("async function confirmQueueDelete"), js.indexOf("/* ==================== QUEUE ROW ACTIONS")) + "\nconfirmQueueDelete",
    {
      APP: { apiRequest: async () => preview }, I18N: i18n, document: { getElementById: () => null },
      esc: String, uiCheck: ({ name }) => name, openDeleteConfirmModal: opts => { modal = opts; },
    }
  );
  await confirm(["a"], ["movie"], null, ["/first"]);
  assert.equal(modal.optionsHtml, "");
  assert.equal(modal.paths.length, 0);
  assert.equal(modal.buildParams().del_files, "0");
  await confirm(["a", "b"], ["movie", "tv"], null, ["/first", "/second"]);
  assert.deepEqual([...modal.paths], ["/second"]);
  assert.equal(modal.buildParams({ querySelector: () => ({ value: "1" }) }).delete_file_ids, "b");
  preview = { ok: false };
  await confirm(["a"], ["movie"]);
  assert.match(modal.optionsHtml, /q-del-mode/);
  preview = { stale: true };
  modal = null;
  await confirm(["a"], ["movie"]);
  assert.equal(modal, null);
});

test("credential controls mask on leaving the page and clear even when revealed on save", () => {
  const h = createWebUiHarness();
  const app = h.window.NZB_APP;
  const html = app.uiField({ id: "key", type: "password", label: "API Key" });
  assert.match(html, /<label for="key">API Key<\/label>/);
  assert.match(html, /<button type="button" class="plain secret-toggle".*aria-pressed="false"/);
  assert.doesNotMatch(app.uiField({ id: "username" }), /secret-toggle/);
  const { form, field } = trackDraft(h, "secret-form");
  const attrs = {};
  field.type = "password";
  field.value = " a b ";
  field.nextElementSibling = {
    setAttribute(k, v) { attrs[k] = v; },
    querySelector() { return this; },
  };
  h.document.querySelectorAll = form.querySelectorAll = selector =>
    selector === "input, select, textarea" || selector.includes('type="' + field.type + '"') ? [field] : [];
  app.setSecretVisible(field, true);
  assert.equal(field.type, "text");
  assert.equal(attrs["aria-pressed"], "true");
  assert.equal(attrs.href, "#i-eye-off");
  h.fireWindow("pagehide");
  assert.equal(field.type, "password");
  assert.equal(field.value, " a b ");
  assert.equal(attrs["aria-pressed"], "false");
  app.setSecretVisible(field, true);
  app.formSaved(form);
  assert.equal(field.type, "password");
  assert.equal(field.value, "");
});

test("task failure summaries localize PAR2 counts and escape unrecognized diagnostics", () => {
  const { window } = createWebUiHarness();
  const render = window.NZB_VIEWS_SHARED.jobFailure;
  window.NZB_PREFS.get = () => ({ lang: "zh" });
  const msg = "PAR2 repair failed for set 299375ef: need 4 blocks, only 0 available";
  const html = render(msg);
  assert.match(html, /恢复块不足（0\/4）/);
  assert.doesNotMatch(html, /299375ef/);
  assert.match(render(msg + " <extra>"), /299375ef.*&lt;extra&gt;/);
  assert.doesNotMatch(render("NZBrush_nzo_" + "a".repeat(32)), /NZBrush_nzo_/);
  assert.equal(render(""), "");
});
