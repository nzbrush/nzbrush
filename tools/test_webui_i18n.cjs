// Run with node --test tools/test_webui_i18n.cjs. No browser or npm packages required.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const ui = join(__dirname, "../crates/nzbrush-api/ui");
const read = (path) => readFileSync(join(ui, path), "utf8");
const html = read("index.html");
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
  for (const file of ["core.js", "views-config.js", "views-main.js", "views-status.js", "i18n.js"]) {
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
  const elements = { "panel-config": {}, "config-content": {}, "sw-hret": input,
    "sw-hret-preview": preview, "cfg-switches-form": form };
  const field = ({ param, value, selected, checked }) => {
    fields.push([param, String(value ?? selected ?? Number(!!checked))]);
    return "";
  };
  const app = {
    state: { config: {}, route: { configSection: "switches" } },
    uiField: field, uiSelect: field, uiCheck: field, esc: String, ppOptions: () => "",
    collectFormEntries: () => fields,
    apiRequest: async (...args) => { calls.push(args); return { ok: true }; },
    showToast() {}, refreshActiveView() {},
  };
  const scope = {
    window: { NZB_APP: app, NZB_I18N: i18n },
    document: { getElementById: (id) => elements[id], querySelectorAll: () => [] },
  };
  vm.runInNewContext(read("views-config.js"), scope);
  scope.window.NZB_VIEWS_CONFIG.renderConfig();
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
