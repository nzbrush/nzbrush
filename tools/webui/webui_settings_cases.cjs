const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync, readdirSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");

const ui = join(__dirname, "../../crates/nzbrush-api/ui");
const read = file => readFileSync(join(ui, file), "utf8");
const catalogs = {};
for (const name of readdirSync(join(ui, "locales")).filter(n => n.endsWith(".json"))) {
  catalogs[name.slice(0, -5)] = JSON.parse(read("locales/" + name));
}
const script = read("views-config-fields.js");
const sections = [...read("index.html").matchAll(/src="[^"]*\/(views-config-[\w-]+\.js)/g)].map(([, name]) => read(name));
function setup(lang = "en") {
  const elements = { "settings-query": {}, "settings-search": { dataset: {} }, "settings-results": { replaceChildren() { this.innerHTML = ""; } } };
  const document = { documentElement: { lang }, getElementById: id => elements[id] };
  const app = {
    esc: String,
    state: { route: { tab: "config", configSection: "general" }, config: { misc: { api_key: "NEVER_INDEX_THIS" } } },
  };
  const window = { NZB_APP: app, NZB_LOCALES: catalogs };
  const ctx = vm.createContext({ document, window, Event, setTimeout() {} });
  vm.runInContext(read("i18n.js"), ctx);
  vm.runInContext(script.replace("return { bindConfigValidation,", "return { SEARCH_FIELDS, findSettings, revealSetting, bindConfigValidation,"), ctx);
  return { app, document, elements, i18n: window.NZB_I18N, ...window.NZB_CONFIG_FIELDS() };
}

test("settings are searchable by section, localized label, English and raw key without reading values", () => {
  const { findSettings, SEARCH_FIELDS, i18n, queueChecks, ppChecks, duplicateChecks } = setup("ja");
  const meta = [{ key: "special_test", description: "Special description", current: "NEVER_INDEX_THIS" }];
  const find = query => findSettings(query, meta);
  assert.equal(find("direct_write")[0].id, "sw-directwrite");
  assert.equal(find("switches Direct Write")[0].id, "sw-directwrite");
  assert.equal(find("服务器 TLS")[0].section, "server");
  assert.equal(find("servers optional")[0].id, "srv-optional");
  assert.equal(find("indexers enabled")[0].id, "idx-en");
  assert.equal(find("special_test")[0].section, "special");
  assert.equal(find("NEVER_INDEX_THIS").length, 0);
  assert.equal(Object.keys(SEARCH_FIELDS).length, 12);
  const template = [read("views-config.js"), ...sections.filter(source => source !== script)].join("\n");
  const sharedChecks = new Set([...queueChecks, ...ppChecks, ...duplicateChecks].map(([id]) => id));
  for (const fields of Object.values(SEARCH_FIELDS)) {
    for (const [id, , label] of fields) {
      assert.ok(template.includes('"' + id + '"') || sharedChecks.has(id), id);
      const source = i18n.settingLabel(label, "en");
      for (const [lang, catalog] of Object.entries(catalogs)) {
        if (!label.includes("{column}")) assert.ok(catalog[source], lang + " " + source);
      }
      assert.ok(find(i18n.settingLabel(label, "ja")).some(item => item.id === id), id);
    }
  }
});

test("legacy sequential mode resolves to the visible strategy only once", () => {
  const { findSettings } = setup();
  const legacy = { key: "sequential_postproc" };
  const strategy = { key: "postproc_strategy" };
  assert.equal(findSettings(legacy.key, [legacy])[0].key, legacy.key);
  assert.equal(findSettings(legacy.key, [legacy, strategy])[0].key, strategy.key);
  assert.equal(findSettings("postproc", [legacy, strategy]).filter(x => x.section === "special").length, 1);
});

test("CA search only links to the local advanced editor and never indexes PEM contents", () => {
  const { app, findSettings } = setup();
  assert.equal(findSettings("https_ca_pem", []).length, 0);
  app.state.config.misc.https_ca_pem = "SECRET_FIXTURE";
  const [match] = findSettings("https_ca_pem", []);
  assert.equal(match.section, "special");
  assert.equal(match.id, "spec-ca-pem");
  assert.equal(findSettings("SECRET_FIXTURE", []).length, 0);
});

test("keyboard selection waits for navigation, highlights a target and clears the query", () => {
  const { elements, app, bindSettingsSearch, resetSettingsSearch } = setup();
  const input = elements["settings-query"], list = elements["settings-results"];
  let arrive, highlighted;
  app.state.specialMeta = [];
  app.navigate = (tab, configSection, push, done) => {
    assert.equal(configSection, "proxy");
    app.state.route = { tab, configSection };
    arrive = done;
  };
  elements["px-socks5"] = {
    closest: () => null, tabIndex: 0, focus() {}, scrollIntoView() {},
    classList: { add(name) { highlighted = name; } },
  };
  bindSettingsSearch();
  input.value = "socks5_url";
  input.oninput();
  assert.match(list.innerHTML, /SOCKS5 Proxy URL/);
  assert.doesNotMatch(list.innerHTML, /socks5_url/);
  const button = { dataset: { result: 0 }, closest: () => button, click: () => list.onclick({ target: button }) };
  list.querySelectorAll = () => [button];
  elements["settings-search"].onkeydown({ key: "Enter", target: input, preventDefault() {}, stopPropagation() {} });
  assert.equal(highlighted, undefined);
  arrive();
  assert.equal(highlighted, "setting-highlight");
  assert.equal(input.value, "");
  input.value = "test";
  resetSettingsSearch();
  assert.equal(input.value, "");
  assert.equal(list.hidden, true);
});

test("notification search only switches an untouched channel template", () => {
  const { elements, app, revealSetting } = setup();
  app.state.route.configSection = "notify";
  const form = elements["cfg-notify-form"] = {};
  app.state.dirtyForms = new Set([form]);
  let focused;
  const target = id => ({
    closest: () => null, tabIndex: 0, focus() { focused = id; }, scrollIntoView() {},
    classList: { add() {} },
  });
  const kind = elements["n-kind"] = target("n-kind");
  kind.value = "webhook";
  kind.dispatchEvent = () => { elements["n-smtp-host"] = target("n-smtp-host"); };
  const match = { section: "notify", id: "n-smtp-host" };
  revealSetting(match);
  assert.equal(kind.value, "webhook");
  assert.equal(focused, "n-kind");
  app.state.dirtyForms.clear();
  app.formSaved = editor => assert.equal(editor, form);
  revealSetting(match);
  assert.equal(kind.value, "smtp");
  assert.equal(focused, match.id);
});
