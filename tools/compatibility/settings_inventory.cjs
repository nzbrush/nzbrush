#!/usr/bin/env node
// Run against a disposable, English-language SABnzbd instance on loopback.
// Requires Chrome and playwright-core. Only control names are emitted.
// Usage: node tools/compatibility/settings_inventory.cjs http://127.0.0.1:18752
"use strict";
const { chromium } = require("playwright-core");
const base = new URL(process.argv[2]);
if (base.protocol !== "http:" || !["127.0.0.1", "[::1]"].includes(base.hostname) ||
    base.username || base.password || base.href !== base.origin + "/") {
  throw new Error("Expected a disposable HTTP server at a loopback origin");
}

async function inventory(page) {
  await page.route("**/*", route => new URL(route.request().url()).origin === base.origin
    ? route.continue() : route.abort());
  const visit = path => page.goto(new URL(path, base).href);
  await visit("/config/general");
  const sections = await page.locator("a:visible").evaluateAll(links =>
    links.filter(a => a.pathname.startsWith("/config") && a.innerText.trim())
      .map(a => [a.innerText.trim(), a.pathname]));
  const result = {};
  const scan = () => page.locator("input:visible,textarea:visible,select:visible").evaluateAll(xs =>
    [...new Set(xs.map(x => (x.name || x.id).replace(/^\d+_/, "generated_"))
      .filter(k => k && k !== "advanced-settings-button"))]);
  for (const [section, path] of sections) {
    const advanced = page.locator("#advanced-settings-button");
    const editor = { Servers: "Add Server", Sorting: "Add Sorter", RSS: "Add Feed" }[section];
    async function show(enabled) {
      await visit(path);
      if (await advanced.count() && await advanced.isChecked() !== enabled) {
        await page.getByText("Advanced Settings", { exact: true }).click();
        if (await advanced.isChecked() !== enabled) throw Error("Cannot toggle " + section);
      }
      if (editor) await page.locator("button:visible").filter({ hasText: editor }).first().click();
      await page.waitForTimeout(400); // wait for animated form sections
    }
    await show(false);
    const basic = await scan();
    const hasAdvanced = !!await advanced.count();
    if (hasAdvanced) await show(true);
    if (section === "Notifications") {
      for (const channel of ["apprise", "nscript", "prowl", "pushover", "pushbullet"]) {
        const input = page.locator("#" + channel + "_enable");
        if (await input.count()) await input.check();
      }
      await page.waitForTimeout(400);
    }
    const shown = await scan();
    result[section] = { advanced: hasAdvanced, shown, extra: shown.filter(k => !basic.includes(k)) };
  }
  if (!result.Special || !result.General || !result.Switches) throw Error("Check locale and setup wizard");
  return result;
}

(async () => {
  const browser = await chromium.launch({ channel: "chrome" });
  try {
    const page = await browser.newPage({ serviceWorkers: "block" });
    page.setDefaultTimeout(5000);
    console.log(JSON.stringify(await inventory(page), null, 2));
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error.message); process.exitCode = 1; });
