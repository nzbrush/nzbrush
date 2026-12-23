(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const SHARED = window.NZB_VIEWS_SHARED;
  const { esc, uiSelect, uiCheck, uiOptions } = APP;

  /* ==================== ADD NZB ==================== */
  const pickedFiles = new WeakMap();

  function renderAdd() {
    const panel = document.getElementById("panel-add");
    if (!panel || panel.hidden) return;
    if (panel.querySelector("form[aria-busy=true]") || panel.dataset.init === I18N.renderKey()) {
      // Refresh dynamic category & script dropdowns without clobbering user input!
      syncAddDropdowns();
      return;
    }
    // A language change rebuilds the labels. Preserve the pending draft, including dropped files.
    const draft = Array.from(panel.querySelectorAll("input:not([type=file]), select"), (el) => [el.id, el.value]);
    const files = pickedFiles.get(panel.querySelector("#add-files-input"));
    const expanded = Array.from(panel.querySelectorAll("details"), (el) => el.open);
    panel.dataset.init = I18N.renderKey();
    // One card, ordered by how often each path is used: drop/pick files, paste a URL,
    // then the rarely-touched job options and server-path import folded away.
    panel.innerHTML = `
      <div class="card add-card stack">
        <h2>${esc(I18N.t("navAdd"))}</h2>
        <form id="add-file-form" class="stack">
          <input id="add-files-input" class="sr-only" type="file" multiple accept=".nzb,.gz,.bz2,.zip,.rar" tabindex="-1" aria-hidden="true" />
          <div id="add-dropzone" class="dropzone" tabindex="0" role="button" aria-describedby="dropzone-summary">
            <div><strong>${esc(I18N.t("Drop NZB files here"))}</strong> ${esc(I18N.t("or click to choose"))}</div>
            <div class="muted" id="dropzone-summary">${esc(I18N.t(".nzb, .nzb.gz, .nzb.bz2, .zip or .rar"))}</div>
          </div>
          <div class="row" id="add-file-actions" hidden>
            <button type="submit" id="btn-upload-submit">${esc(I18N.t("Add files"))}</button>
            <button type="button" class="ghost" id="btn-upload-clear">${esc(I18N.t("Clear"))}</button>
          </div>
        </form>
        <div id="add-file-results" class="stack" aria-live="polite"></div>

        <form id="add-url-form" class="add-url-row" autocomplete="off">
          <label class="sr-only" for="add-url-input">${esc(I18N.t("NZB URL"))}</label>
          <input id="add-url-input" type="url" placeholder="${esc(I18N.t("…or paste an NZB URL"))}" required />
          <button type="submit" id="btn-url-submit" class="secondary">${esc(I18N.t("Add URL"))}</button>
        </form>
        <div id="add-url-result" aria-live="polite"></div>

        <details class="disclosure" id="add-options">
          <summary><span>${esc(I18N.t("Job options"))}</span> <span class="muted" id="add-options-summary"></span></summary>
          <div class="grid-3">
            <label class="field"><span>${esc(I18N.t("Job name"))}</span><input id="add-name" type="text" placeholder="${esc(I18N.t("From the file name"))}" /></label>
            <label class="field"><span>${esc(I18N.t("Archive password"))}</span><input id="add-pw" type="password" placeholder="${esc(I18N.t("Optional"))}" autocomplete="new-password" /></label>
            <label class="field"><span>${esc(I18N.t("Category"))}</span><select id="add-cat"></select></label>
            ${uiSelect({ id: "add-prio", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: 0, prefix: [-100, I18N.t("Default")] }) })}
            ${uiSelect({ id: "add-pp", label: I18N.t("postProcessing"), optionsHtml: APP.ppOptions({ selected: -1, prefix: [-1, I18N.t("Default (inherit)")] }) })}
            <label class="field"><span>${esc(I18N.t("Script"))}</span><select id="add-script"></select></label>
            ${uiSelect({ id: "add-dupe-mode", label: I18N.t("Duplicate mode"), optionsHtml: uiOptions([["score", "SCORE · " + I18N.t("Default")], ["all", "ALL · " + I18N.t("Allow different releases")], ["force", "FORCE · " + I18N.t("Skip duplicate checks")]]) })}
            <label class="field"><span>${esc(I18N.t("Alternative group (optional, one NZB at a time)"))}</span><input id="add-dupe-key" type="text" maxlength="256" autocomplete="off"></label>
            <label class="field"><span>${esc(I18N.t("Candidate score"))}</span><input id="add-dupe-score" disabled aria-describedby="add-dupe-help" type="number" min="-2147483648" max="2147483647" step="1" placeholder="${esc(I18N.t("e.g. {example}", { example: "0" }))}"></label>
          </div>
          <p class="muted" id="add-dupe-help">${esc(I18N.t("Within a group, higher-scoring versions download first. If a download fails, other versions are tried automatically."))}</p>
        </details>

        <details class="disclosure">
          <summary><span>${esc(I18N.t("Add a file already on the server"))}</span></summary>
          <form id="add-local-form" class="stack">
            <label class="field">
              <span>${esc(I18N.t("Path on the NZBrush host"))}</span>
              <input id="add-local-input" type="text" placeholder="${esc(I18N.t("e.g. {example}", { example: "/path/on/server/release.nzb" }))}" required />
            </label>
            <div class="row">
              <button type="submit" id="btn-local-submit" class="secondary">${esc(I18N.t("Add server file"))}</button>
            </div>
          </form>
          <div id="add-local-result" aria-live="polite"></div>
        </details>
      </div>
    `;
    syncAddDropdowns();

    for (const [id, value] of draft) {
      const el = document.getElementById(id);
      if (el) el.value = value;
    }
    panel.querySelectorAll("details").forEach((el, i) => { el.open = !!expanded[i]; });
    let queuedLocalFiles = [];
    const fileInput = document.getElementById("add-files-input");
    const dropzone = document.getElementById("add-dropzone");
    const dzSummary = document.getElementById("dropzone-summary");
    const fileActions = document.getElementById("add-file-actions");
    const uploadBtn = document.getElementById("btn-upload-submit");

    function updatePickedFiles(list) {
      queuedLocalFiles = Array.from(list || []);
      pickedFiles.set(fileInput, queuedLocalFiles);
      const n = queuedLocalFiles.length;
      dzSummary.textContent = n
        ? queuedLocalFiles.map((f) => f.name).join(", ")
        : I18N.t(".nzb, .nzb.gz, .nzb.bz2, .zip or .rar");
      dropzone.classList.toggle("has-files", n > 0);
      fileActions.hidden = n === 0;
      uploadBtn.textContent = n === 1 ? I18N.t("Add 1 file") : I18N.t("Add {n} files", { n });
    }

    if (files?.length) updatePickedFiles(files);

    const optionsSummary = document.getElementById("add-options-summary");
    const dupeMode = document.getElementById("add-dupe-mode");
    const dupeKey = document.getElementById("add-dupe-key");
    const dupeScore = document.getElementById("add-dupe-score");
    function candidateParams() {
      const params = {};
      if (dupeMode.value !== "score") params.dupemode = dupeMode.value;
      const key = dupeKey.value.trim();
      if (key) {
        params.dupekey = key;
        if (dupeMode.value === "score") params.dupescore = dupeScore.value || "0";
      }
      return params;
    }
    function updateOptionsSummary() {
      const pick = (id) => document.getElementById(id);
      const selText = (el) => el.options[el.selectedIndex] ? el.options[el.selectedIndex].textContent : "";
      const parts = [];
      const { dupemode, dupekey, dupescore } = candidateParams();
      dupeScore.disabled = dupescore == null;
      document.getElementById("add-dupe-help").hidden = !!dupemode;
      if (dupemode) parts.push(selText(dupeMode));
      if (dupekey) parts.push(dupescore == null ? dupekey : dupekey + " · " + dupescore);
      if (pick("add-name").value.trim()) parts.push(I18N.t("Job name"));
      if (pick("add-pw").value) parts.push(I18N.t("Password"));
      if (pick("add-cat").value) parts.push(selText(pick("add-cat")));
      if (pick("add-prio").value !== "0") parts.push(`${I18N.t("Priority")}: ${selText(pick("add-prio"))}`);
      if (pick("add-pp").value !== "-1") parts.push(selText(pick("add-pp")));
      if (pick("add-script").value && pick("add-script").value !== "Default") parts.push(selText(pick("add-script")));
      optionsSummary.textContent = parts.length ? `· ${parts.join(", ")}` : `· ${I18N.t("Default")}`;
    }
    panel.querySelector("#add-options").addEventListener("input", updateOptionsSummary);
    panel.querySelector("#add-options").addEventListener("change", updateOptionsSummary);
    updateOptionsSummary();

    fileInput.addEventListener("change", () => {
      if (!fileInput.disabled) updatePickedFiles(fileInput.files);
    });
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        fileInput.click();
      }
    });
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      const acceptsFiles = !fileInput.disabled && Array.from(ev.dataTransfer?.types || []).includes("Files");
      dropzone.classList.toggle("drag-over", acceptsFiles);
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = acceptsFiles ? "copy" : "none";
    });
    dropzone.addEventListener("dragleave", (ev) => {
      if (!dropzone.contains(ev.relatedTarget)) dropzone.classList.remove("drag-over");
    });
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("drag-over");
      if (!fileInput.disabled && ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length) {
        updatePickedFiles(ev.dataTransfer.files);
      }
    });

    document.getElementById("btn-upload-clear").addEventListener("click", () => {
      fileInput.value = "";
      updatePickedFiles([]);
      document.getElementById("add-file-results").innerHTML = "";
      dropzone.focus();
    });

    function collectSharedAddParams() {
      const p = {};
      const name = document.getElementById("add-name").value.trim();
      const pw = document.getElementById("add-pw").value;
      const cat = document.getElementById("add-cat").value;
      const prio = document.getElementById("add-prio").value;
      const pp = document.getElementById("add-pp").value;
      const script = document.getElementById("add-script").value;
      if (name) p.nzbname = name;
      Object.assign(p, candidateParams());
      if (pw) p.password = pw;
      if (cat) p.cat = cat;
      if (prio && prio !== "-100") p.priority = prio;
      if (pp && pp !== "-1") p.pp = pp;
      if (script && script !== "Default") p.script = script;
      return p;
    }

    // Keep ownership of the draft until the request settles, including during locale loads.
    function bindSubmit(id, submit) {
      const form = document.getElementById(id);
      const current = () => APP.getIdentitySeq() === identity && form.isConnected;
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        if (!current() || form.hasAttribute("aria-busy")) return;
        const setBusy = (busy) => {
          if (busy) form.setAttribute("aria-busy", "true");
          else form.removeAttribute("aria-busy");
          for (const el of form.elements) el.disabled = busy;
          if (form.contains(dropzone)) {
            dropzone.setAttribute("aria-disabled", String(busy));
            if (busy) dropzone.classList.remove("drag-over");
            dropzone.tabIndex = busy ? -1 : 0;
          }
        };
        setBusy(true);
        try {
          await submit(current);
        } finally {
          if (current()) {
            setBusy(false);
            if (panel.dataset.init !== I18N.renderKey()) renderAdd();
          }
        }
      });
    }
    const identity = APP.getIdentitySeq();
    bindSubmit("add-file-form", async (current) => {
      const files = queuedLocalFiles.length ? queuedLocalFiles : Array.from(fileInput.files || []);
      if (!files.length) {
        APP.showToast(I18N.t("Please select at least one NZB or archive file."), "warn");
        return;
      }
      const resultsHost = document.getElementById("add-file-results");
      resultsHost.innerHTML = `<div class="muted">${esc(I18N.t("Uploading {n} files…", { n: files.length }))}</div>`;
      const shared = collectSharedAddParams();
      const cards = [];
      const failedFiles = [];
      for (const f of files) {
        const fd = new FormData();
        fd.append("nzbfile", f, f.name);
        for (const [k, v] of Object.entries(shared)) {
          // Only apply nzbname override when single file uploaded
          if (["nzbname", "dupekey", "dupescore"].includes(k) && files.length > 1) continue;
          fd.append(k, v);
        }
        const res = await APP.apiRequest("addfile", {}, { method: "POST", body: fd });
        if (!current() || res.stale || res.httpStatus === 401) return;
        const ids = (res.data && res.data.nzo_ids) || [];
        if (res.ok && ids.length) {
          cards.push(`<div class="banner ok"><span><strong>${esc(f.name)}</strong>: ${esc(I18N.stageLabel("Queued"))}</span>${APP.state.authStatus === "authenticated" ? `<button type="button" class="sm secondary" data-jump-queue>${esc(I18N.t("View in Queue"))}</button>` : ""}</div>`);
        } else {
          failedFiles.push(f);
          cards.push(`<div class="banner danger" role="alert"><span><strong>${esc(f.name)}</strong>: ${esc(I18N.t("Rejected"))} — ${esc(res.error || I18N.t("Invalid NZB"))}</span></div>`);
        }
      }
      resultsHost.innerHTML = cards.join("");
      resultsHost.querySelectorAll("[data-jump-queue]").forEach((b) => {
        b.addEventListener("click", () => APP.navigate("queue"));
      });
      fileInput.value = "";
      updatePickedFiles(failedFiles);
      if (APP.state.authStatus === "authenticated") await APP.refreshActiveView(true);
    });

    bindSubmit("add-url-form", async (current) => {
      const urlInput = document.getElementById("add-url-input");
      const rawUrl = urlInput.value.trim();
      if (!rawUrl) return;
      const out = document.getElementById("add-url-result");
      out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Submitting URL to daemon..."))}</span></div>`;
      const params = Object.assign({ name: rawUrl }, collectSharedAddParams());
      const res = await APP.apiRequest("addurl", params, { method: "POST" });
      if (!current() || res.stale || res.httpStatus === 401) return;
      if (!res.ok) {
        out.innerHTML = `<div class="banner danger" role="alert"><span>${esc(I18N.t("URL rejected"))}: ${esc(res.error)}</span></div>`;
        return;
      }
      const ids = (res.data && res.data.nzo_ids) || [];
      const firstId = ids[0] || "";
      out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Fetching NZB…"))}</span>${APP.state.authStatus === "authenticated" ? `<button type="button" class="sm secondary" id="url-jump-q">${esc(I18N.t("View in Queue"))}</button>` : ""}</div>`;
      const jmp = document.getElementById("url-jump-q");
      if (jmp) jmp.addEventListener("click", () => APP.navigate("queue"));

      // Poll briefly to show Grabbing -> Queued or Failed outcome
      if (firstId && APP.state.authStatus === "authenticated") {
        for (let i = 0; i < 6; i++) {
          await new Promise((r) => setTimeout(r, 450));
          if (!current()) return;
          const qCheck = await APP.apiRequest("queue", { nzo_ids: firstId });
          if (!current() || qCheck.stale || qCheck.httpStatus === 401) return;
          if (qCheck.ok && qCheck.data && qCheck.data.queue && qCheck.data.queue.slots.length) {
            const slot = qCheck.data.queue.slots[0];
            if (slot.status !== "Grabbing") {
              out.innerHTML = `<div class="banner ok"><span>${esc(I18N.t("Enqueued as"))} <strong>${esc(I18N.jobText(slot.filename))}</strong> (${esc(I18N.stageLabel(slot.status))})</span><button type="button" class="sm secondary" id="url-jump-q2">${esc(I18N.t("View in Queue"))}</button></div>`;
              document.getElementById("url-jump-q2").addEventListener("click", () => APP.navigate("queue"));
              urlInput.value = "";
              break;
            }
          } else {
            const hCheck = await APP.apiRequest("history", { limit: 10 });
            if (!current() || hCheck.stale || hCheck.httpStatus === 401) return;
            const histMatch =
              hCheck.ok && hCheck.data && hCheck.data.history &&
              (hCheck.data.history.slots || []).find((h) => h.nzo_id === firstId);
            if (histMatch) {
              const cls = histMatch.status === "Failed" ? "danger" : "ok";
              out.innerHTML = `<div class="banner ${cls}" role="${cls === "danger" ? "alert" : "status"}"><span>${esc(I18N.t("URL fetch"))} ${esc(I18N.stageLabel(histMatch.status))}: ${esc(I18N.jobText(histMatch.fail_message || histMatch.name))}</span></div>`;
              break;
            }
          }
        }
        await APP.refreshActiveView(true);
      }
    });

    bindSubmit("add-local-form", async (current) => {
      const input = document.getElementById("add-local-input");
      const p = input.value.trim();
      if (!p) return;
      const out = document.getElementById("add-local-result");
      const params = Object.assign({ name: p }, collectSharedAddParams());
      const res = await APP.apiRequest("addlocalfile", params, { method: "POST" });
      if (!current() || res.stale || res.httpStatus === 401) return;
      if (!res.ok) {
        out.innerHTML = `<div class="banner danger" role="alert"><span>${esc(I18N.t("Failed"))}: ${esc(res.error)}</span></div>`;
      } else {
        out.innerHTML = `<div class="banner ok"><span>${esc(I18N.t("File added to the queue"))}</span></div>`;
        input.value = "";
        if (APP.state.authStatus === "authenticated") await APP.refreshActiveView(true);
      }
    });
  }

  function syncAddDropdowns() {
    const st = APP.state;
    const catSel = document.getElementById("add-cat");
    if (catSel) {
      const prev = catSel.value;
      const namedCats = st.cats.filter((c) => c !== "*");
      const nextHtml =
        `<option value="">${esc(I18N.t("Auto (detect)"))}</option>` +
        `<option value="*">${esc(I18N.t("Default (*)"))}</option>` +
        namedCats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
      if (catSel.dataset.optSig !== nextHtml) {
        catSel.dataset.optSig = nextHtml;
        catSel.innerHTML = nextHtml;
        if (prev === "" || prev === "*" || namedCats.includes(prev)) catSel.value = prev;
      }
    }
    const scSel = document.getElementById("add-script");
    if (scSel) {
      const prev = scSel.value;
      const nextHtml = `<option value="Default">${esc(I18N.t("Default (inherit)"))}</option>` + uiOptions(I18N.scriptOptions(st.scripts));
      if (scSel.dataset.optSig !== nextHtml) {
        scSel.dataset.optSig = nextHtml;
        scSel.innerHTML = nextHtml;
        if (prev) scSel.value = prev;
      }
    }
  }

  /* ==================== FIRST-RUN WIZARD ==================== */
  function defaultWizardMigrateFlags() {
    return {
      import_servers: true,
      import_categories: true,
      import_sorting: true,
      import_switches: false,
      import_rss: false,
      import_schedules: false,
      overwrite_existing: false,
    };
  }

  let lastWizardRenderKey = null;
  let wizardStep = 1;
  let wizardMigrateOpen = false;
  let wizardMigratePendingFile = null;
  let wizardMigrateFileSeq = 0;
  let wizardMigratePreview = null;
  let wizardMigrateError = "";
  let wizardMigrateBusyMode = "";
  let wizardMigrateResult = null;
  let wizardMigrateFlags = defaultWizardMigrateFlags();
  // Folders and free space shown on the last step, loaded once it opens.
  let wizardStorage = null;

  function resetWizardMigrationState() {
    wizardMigrateOpen = false;
    wizardMigratePendingFile = null;
    wizardMigratePreview = null;
    wizardMigrateResult = null;
    wizardMigrateError = "";
    wizardMigrateBusyMode = "";
    wizardMigrateFlags = defaultWizardMigrateFlags();
    wizardMigrateFileSeq += 1;
    const fileInput = document.getElementById("wiz-migrate-file") || document.getElementById("wiz-mig-file");
    if (fileInput) fileInput.value = "";
    lastWizardRenderKey = null;
  }

  function automationSummary(imported) {
    if (!imported.rss_feeds && !imported.schedules) return "";
    return ` ${I18N.t("RSS Feeds")} (${Number(imported.rss_feeds || 0)}) · ${I18N.t("Schedules")} (${Number(imported.schedules || 0)})`;
  }

  function renderWizardMigrateCard() {
    const isApplying = wizardMigrateBusyMode === "apply";
    const isBusy = wizardMigrateBusyMode !== "";
    const pv = wizardMigratePreview;
    const srvs = (pv && pv.servers) || [];
    const cats = (pv && pv.categories) || [];
    const sortRules = (pv && pv.sorting) || [];
    const switches = Array.isArray(pv && pv.switches) ? pv.switches : [];
    const fmtSwitchVal = (val) => {
      if (typeof val === "boolean") return val ? I18N.t("Yes") : I18N.t("No");
      return String(val ?? "");
    };
    const warns = (pv && pv.warnings) || [];
    const previewHtml = pv
      ? `<div class="stack" id="wiz-migrate-preview-out">
           <div class="banner ok">
             <span>${esc(I18N.t("Dry-run preview: {servers} servers, {categories} categories, {sorting} sorting rules", { servers: srvs.length, categories: cats.length, sorting: sortRules.length }))}</span>
           </div>
           ${
             srvs.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Servers"))} (${srvs.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${srvs
                        .map((s) => {
                          const flags = [
                            s.ssl ? "TLS" : I18N.t("Plain"),
                            `${s.connections} ${I18N.t("Connections")}`,
                            `${I18N.t("Priority")} ${s.priority}`,
                            s.enabled ? I18N.t("Enabled") : I18N.t("Disabled"),
                            s.has_password ? I18N.t("Password set") : "",
                            s.exists ? I18N.t("Existing") : "",
                          ]
                            .filter(Boolean)
                            .join(" · ");
                          return `<li><strong>${esc(s.name)}</strong> — ${esc(s.host)}:${esc(s.port)} (${esc(flags)})</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             cats.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Categories"))} (${cats.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${cats
                        .map((c) => {
                          const extra = [c.dir || "", c.exists ? I18N.t("Existing") : ""]
                            .filter(Boolean)
                            .join(" · ");
                          return `<li><strong>${esc(c.name)}</strong>${extra ? ` — ${esc(extra)}` : ""}</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             sortRules.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Sorting"))} (${sortRules.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${sortRules
                        .map((r) => {
                          const extra = [
                            r.sort_type || "generic",
                            r.is_active ? I18N.t("Enabled") : I18N.t("Disabled"),
                            r.exists ? I18N.t("Existing") : "",
                          ]
                            .filter(Boolean)
                            .join(" · ");
                          return `<li><strong>${esc(r.name)}</strong> (${esc(extra)})</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             switches.length
               ? `<div class="stack">
                    <strong>${esc(I18N.t("Switches"))} (${switches.length})</strong>
                    <ul class="muted" style="margin:0;padding-left:18px;">
                      ${switches
                        .map((item) => {
                          const cur = fmtSwitchVal(item.current);
                          const inc = fmtSwitchVal(item.incoming);
                          return `<li><strong>${esc(item.name)}</strong>: ${esc(cur)} → ${esc(inc)}</li>`;
                        })
                        .join("")}
                    </ul>
                  </div>`
               : ""
           }
           ${
             warns.length
               ? `<div class="banner warn">
                    <div class="stack">
                      <strong>${esc(I18N.t("Warnings"))}</strong>
                      <ul style="margin:0;padding-left:18px;">
                        ${warns.map((w) => `<li>${esc(w)}</li>`).join("")}
                      </ul>
                    </div>
                  </div>`
               : ""
           }
           <div class="stack">
             ${uiCheck({ id: "wiz-mig-servers", label: I18N.t("Import Servers"), checked: wizardMigrateFlags.import_servers, disabled: isApplying })}
             ${uiCheck({ id: "wiz-mig-categories", label: I18N.t("Import Categories"), checked: wizardMigrateFlags.import_categories, disabled: isApplying })}
             ${pv.format === "nzbget" ? "" : uiCheck({ id: "wiz-mig-sorting", label: I18N.t("Import Sorting Rules"), checked: wizardMigrateFlags.import_sorting, disabled: isApplying })}
             ${uiCheck({ id: "wiz-mig-switches", label: I18N.t("Import Switches"), checked: wizardMigrateFlags.import_switches, disabled: isApplying })}
             ${pv.rss_feeds > 0 ? uiCheck({ id: "wiz-mig-rss", label: I18N.t("RSS Feeds") + " (" + Number(pv.rss_feeds) + ")", checked: wizardMigrateFlags.import_rss, disabled: isApplying }) : ""}
             ${pv.schedules > 0 ? uiCheck({ id: "wiz-mig-schedules", label: I18N.t("Schedules") + " (" + Number(pv.schedules) + ")", checked: wizardMigrateFlags.import_schedules, disabled: isApplying }) : ""}
             ${uiCheck({ id: "wiz-mig-overwrite", label: I18N.t("Overwrite existing entries with same name"), checked: wizardMigrateFlags.overwrite_existing, disabled: isApplying })}
           </div>
           <div class="row">
             <button type="button" class="primary" id="wiz-migrate-apply-btn" ${isBusy || !wizardMigratePendingFile ? "disabled" : ""}>${esc(I18N.t("Apply Migration"))}</button>
           </div>
         </div>`
      : "";

    const migFileName = (wizardMigratePendingFile && wizardMigratePendingFile.name) || "";
    return `
      <details id="wiz-migrate-card" class="card" style="margin-top:12px;" ${wizardMigrateOpen ? "open" : ""}>
        <summary style="cursor:pointer;font-weight:600;">${esc(I18N.t("Import from SABnzbd or NZBGet"))}</summary>
        <div class="stack" style="margin-top:12px;">
          <p class="muted">${esc(I18N.t("Preview settings and choose what to import. Passwords and keys stay hidden. Existing download directories are preserved. Imported RSS feeds and schedules start disabled."))}</p>
          <p class="muted">${textWithCode("Queue and history are not imported here. To move them, stop NZBrush and run {command} with queue and history JSON from the SABnzbd API.", { command: "nzbrush migrate --queue queue.json --history history.json" })}</p>
          <label class="field">
            <span>sabnzbd.ini / nzbget.conf</span>
            <input id="wiz-migrate-file" type="file" accept=".ini,.conf,.txt" ${isApplying ? "disabled" : ""} />
          </label>
          ${migFileName ? `<div class="muted">${esc(I18N.t("Selected file: {name}", { name: migFileName }))}</div>` : ""}
          <div class="row">
            <button type="button" class="secondary" id="wiz-migrate-preview-btn" ${isBusy ? "disabled" : ""}>${esc(I18N.t("Preview Import"))}</button>
          </div>
          ${wizardMigrateError ? `<div class="banner danger" role="alert"><span>${esc(wizardMigrateError)}</span></div>` : ""}
          ${previewHtml}
        </div>
      </details>
    `;
  }

  async function previewWizardMigration() {
    if (wizardMigrateBusyMode) return;
    const fileInput = document.getElementById("wiz-migrate-file");
    const picked = (fileInput && fileInput.files && fileInput.files[0]) || null;
    if (picked && picked !== wizardMigratePendingFile) {
      wizardMigratePendingFile = picked;
      wizardMigrateFileSeq += 1;
      wizardMigratePreview = null;
      wizardMigrateResult = null;
      wizardMigrateFlags = defaultWizardMigrateFlags();
    }
    const file = wizardMigratePendingFile;
    if (!file) {
      wizardMigrateError = I18N.t("Select a configuration file.");
      wizardMigrateOpen = true;
      renderWizard();
      return;
    }
    if (file.size > 512 * 1024) {
      wizardMigrateError = I18N.t("The file exceeds the 512 KiB limit.");
      wizardMigratePreview = null;
      wizardMigrateOpen = true;
      renderWizard();
      return;
    }
    const startIdentity = APP.getIdentitySeq();
    const startFileSeq = wizardMigrateFileSeq;
    wizardMigrateBusyMode = "preview";
    wizardMigrateError = "";
    wizardMigrateOpen = true;
    renderWizard();
    try {
      const fd = new FormData();
      fd.append("ini_file", file, file.name || "sabnzbd.ini");
      const res = await APP.apiRequest("migrate_preview", {}, { method: "POST", body: fd });
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      if (res.stale) return;
      if (!res.ok) {
        wizardMigratePreview = null;
        wizardMigrateError = res.error || I18N.t("Failed to preview migration");
      } else {
        wizardMigratePreview = res.data;
        wizardMigrateError = "";
      }
    } catch (err) {
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      wizardMigratePreview = null;
      wizardMigrateError = (err && err.message) || I18N.t("Failed to preview migration");
    } finally {
      if (APP.getIdentitySeq() === startIdentity && wizardMigrateFileSeq === startFileSeq) {
        wizardMigrateBusyMode = "";
        renderWizard();
      }
    }
  }

  async function applyWizardMigration() {
    if (wizardMigrateBusyMode || !wizardMigratePendingFile) return;
    const file = wizardMigratePendingFile;
    if (file.size > 512 * 1024) {
      wizardMigrateError = I18N.t("The file exceeds the 512 KiB limit.");
      wizardMigrateOpen = true;
      renderWizard();
      return;
    }
    const startIdentity = APP.getIdentitySeq();
    const startFileSeq = wizardMigrateFileSeq;
    wizardMigrateBusyMode = "apply";
    wizardMigrateError = "";
    renderWizard();
    try {
      const fd = new FormData();
      fd.append("ini_file", file, file.name || "sabnzbd.ini");
      fd.append("import_servers", wizardMigrateFlags.import_servers ? "1" : "0");
      fd.append("import_categories", wizardMigrateFlags.import_categories ? "1" : "0");
      fd.append("import_sorting", wizardMigrateFlags.import_sorting ? "1" : "0");
      fd.append("import_switches", wizardMigrateFlags.import_switches ? "1" : "0");
      fd.append("import_rss", wizardMigrateFlags.import_rss ? "1" : "0");
      fd.append("import_schedules", wizardMigrateFlags.import_schedules ? "1" : "0");
      fd.append("overwrite_existing", wizardMigrateFlags.overwrite_existing ? "1" : "0");
      const res = await APP.apiRequest("migrate_apply", {}, { method: "POST", body: fd });
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      if (res.stale) return;
      if (!res.ok) {
        wizardMigrateError = res.error || I18N.t("Failed to apply migration");
        APP.showToast(wizardMigrateError, "danger", true);
        return;
      }
      const imp = (res.data && res.data.imported) || {};
      wizardMigrateResult = imp;
      wizardMigratePendingFile = null;
      wizardMigratePreview = null;
      wizardMigrateError = "";
      wizardMigrateFlags = defaultWizardMigrateFlags();
      const fileInput = document.getElementById("wiz-migrate-file");
      if (fileInput) fileInput.value = "";
      await APP.loadSharedMetadata();
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      if (APP.state.authInfo && Number(imp.servers || 0) > 0) {
        APP.state.authInfo.needs_setup = false;
      }
      APP.showToast(
        I18N.t("Migration applied: {servers} servers, {categories} categories, {sorting} sorting rules, {switches} switches imported.", {
          servers: imp.servers || 0,
          categories: imp.categories || 0,
          sorting: imp.sorting || 0,
          switches: imp.switches || 0,
        }) + automationSummary(imp),
        "ok"
      );
      wizardStep = 3;
    } catch (err) {
      if (APP.getIdentitySeq() !== startIdentity || wizardMigrateFileSeq !== startFileSeq) return;
      wizardMigrateError = (err && err.message) || I18N.t("Failed to apply migration");
      APP.showToast(wizardMigrateError, "danger", true);
    } finally {
      if (APP.getIdentitySeq() === startIdentity && wizardMigrateFileSeq === startFileSeq) {
        wizardMigrateBusyMode = "";
        renderWizard();
      }
    }
  }

  function bindWizardMigrateEvents() {
    const details = document.getElementById("wiz-migrate-card");
    if (!details) return;
    details.addEventListener("toggle", () => {
      wizardMigrateOpen = details.open;
    });

    const fileInput = document.getElementById("wiz-migrate-file");
    if (fileInput) {
      fileInput.addEventListener("change", () => {
        if (wizardMigrateBusyMode === "apply") return;
        const picked = fileInput.files && fileInput.files[0];
        if (!picked) return;
        wizardMigratePendingFile = picked;
        wizardMigrateFileSeq += 1;
        wizardMigrateBusyMode = "";
        wizardMigratePreview = null;
        wizardMigrateResult = null;
        wizardMigrateError = "";
        wizardMigrateFlags = defaultWizardMigrateFlags();
        wizardMigrateOpen = true;
        renderWizard();
      });
    }

    const previewBtn = document.getElementById("wiz-migrate-preview-btn");
    if (previewBtn) {
      previewBtn.addEventListener("click", () => {
        previewWizardMigration();
      });
    }

    const flagMap = [
      ["wiz-mig-servers", "import_servers"],
      ["wiz-mig-categories", "import_categories"],
      ["wiz-mig-sorting", "import_sorting"],
      ["wiz-mig-switches", "import_switches"],
      ["wiz-mig-rss", "import_rss"],
      ["wiz-mig-schedules", "import_schedules"],
      ["wiz-mig-overwrite", "overwrite_existing"],
    ];
    for (const [elId, key] of flagMap) {
      const cb = document.getElementById(elId);
      if (cb) {
        cb.addEventListener("change", () => {
          if (wizardMigrateBusyMode === "apply") {
            cb.checked = !!wizardMigrateFlags[key];
            return;
          }
          wizardMigrateFlags = { ...wizardMigrateFlags, [key]: !!cb.checked };
        });
      }
    }

    const applyBtn = document.getElementById("wiz-migrate-apply-btn");
    if (applyBtn) {
      applyBtn.addEventListener("click", () => {
        applyWizardMigration();
      });
    }
  }

  // Translate `key`, escape it, and show the `code` values as code so commands and addresses stay copyable.
  function textWithCode(key, code, plain = {}) {
    const marks = {};
    Object.keys(code).forEach((name, i) => { marks[name] = `\u0000${i}\u0000`; });
    let html = esc(I18N.t(key, { ...plain, ...marks }));
    Object.entries(code).forEach(([name, value], i) => {
      html = html.replace(`\u0000${i}\u0000`, `<code>${esc(value)}</code>`);
    });
    return html;
  }

  async function loadWizardStorage() {
    const startIdentity = APP.getIdentitySeq();
    const res = await APP.apiRequest("queue", { start: 0, limit: 1 }).catch(() => null);
    if (APP.getIdentitySeq() !== startIdentity || wizardStep !== 3) return;
    const q = res?.ok ? res.data?.queue : null;
    wizardStorage = q
      ? [
          ["Temporary folder", q.download_dir, q.diskspace1_norm || `${q.diskspace1} GB`],
          ["Completed folder", q.complete_dir, q.diskspace2_norm || `${q.diskspace2} GB`],
        ]
      : [];
    // The user may already be editing or saving a choice. Only patch the list.
    const list = document.getElementById("wiz-storage");
    if (list) {
      list.innerHTML = wizardStorageRows();
      list.hidden = !wizardStorage.length;
    }
  }

  function wizardStorageRows() {
    return (wizardStorage || [])
      .map(([label, dir, free]) => `<li>${esc(I18N.t(label))}: <code class="mono">${esc(dir || "—")}</code> · ${esc(I18N.t("Free space"))} ${esc(free)}</li>`)
      .join("");
  }

  function renderWizardFinish() {
    const misc = APP.state.config?.misc || {};
    const backupInterval = misc.auto_backup_interval === "weekly" ? I18N.t("Weekly") : I18N.t("Daily");
    const base = String(misc.url_base || "").replace(/^\/+|\/+$/g, "");
    const address = `${window.location?.origin || ""}${base ? `/${base}` : ""}`;
    return `
      <section class="stack" aria-labelledby="wiz-folders-h">
        <h3 id="wiz-folders-h">${esc(I18N.configLabel("folders"))}</h3>
        <ul id="wiz-storage" class="muted" style="margin:0;padding-inline-start:18px;" ${wizardStorage?.length ? "" : "hidden"}>${wizardStorageRows()}</ul>
        <p class="muted">${esc(I18N.t("Keep free space of at least twice the size of your largest download. Archives and the files extracted from them exist side by side until cleanup."))}</p>
      </section>
      <section class="stack" aria-labelledby="wiz-options-h">
        <h3 id="wiz-options-h">${esc(I18N.t("Optional"))}</h3>
        ${uiCheck({ id: "wiz-check-rel", label: I18N.t("Tell me when a new NZBrush release is out (checks api.github.com once a day)"), checked: !!misc.check_new_rel })}
        ${uiCheck({ id: "wiz-auto-backup", label: I18N.t("Enable automatic backups ({interval})", { interval: backupInterval }), checked: !!misc.auto_backup_enabled })}
      </section>
      <section class="stack" aria-labelledby="wiz-arr-h">
        <h3 id="wiz-arr-h">${esc(I18N.t("Connect Sonarr, Radarr or Prowlarr"))}</h3>
        <p class="muted">${textWithCode("Add NZBrush as a SABnzbd download client with the address {address} and the Admin API key from {path}.", { address }, { path: `${I18N.t("navConfig")} → ${I18N.configLabel("general")}` })}</p>
      </section>`;
  }

  function bindWizardFinishOption(id, keyword) {
    const box = document.getElementById(id);
    box.addEventListener("change", async () => {
      const wanted = box.checked;
      box.disabled = true;
      const res = await APP.apiRequest("set_config", { section: "misc", keyword, value: wanted ? "1" : "0" }, { method: "POST" });
      if (!box.isConnected) return;
      box.disabled = false;
      if (res.ok) {
        if (APP.state.config?.misc) APP.state.config.misc[keyword] = wanted;
      } else {
        box.checked = !wanted;
        APP.showToast(I18N.t("Could not save settings: {error}", { error: res.error || "" }), "danger", true);
      }
    });
  }

  function renderWizard() {
    const panel = document.getElementById("panel-wizard");
    if (!panel || panel.hidden) return;
    const prefs = window.NZB_PREFS.get();
    const wizKey = JSON.stringify({
      step: wizardStep,
      lang: I18N.renderKey(),
      theme: prefs.theme,
      skin: prefs.skin,
      migOpen: wizardMigrateOpen,
      migFile: (wizardMigratePendingFile && wizardMigratePendingFile.name) || "",
      migFileSeq: wizardMigrateFileSeq,
      migPreview: wizardMigratePreview,
      migErr: wizardMigrateError,
      migBusyMode: wizardMigrateBusyMode,
      migFlags: wizardMigrateFlags,
      migRes: wizardMigrateResult,
    });
    if (wizKey === lastWizardRenderKey) return;
    lastWizardRenderKey = wizKey;
    panel.innerHTML = `
      <div class="card" style="max-width:680px;margin:0 auto;">
        <div class="row-between">
          <h2>${esc(I18N.t("Setup wizard (step {step} of 3)", { step: wizardStep }))}</h2>
          <button type="button" class="secondary sm" id="wiz-skip">${esc(I18N.t("Skip to Queue"))}</button>
        </div>
        ${
          wizardStep === 1
            ? `<div class="stack">
                 <p>${esc(I18N.t("Choose your preferred interface language and theme. You can change these anytime under {path}.", { path: `${I18N.t("navConfig")} → ${I18N.configLabel("preferences")}` }))}</p>
                 <label class="field"><span>${esc(I18N.t("Language"))}</span>
                   <select id="wiz-lang">
                     ${uiOptions(APP.LANG_OPTIONS, I18N.getLang())}
                   </select>
                 </label>
                 <label class="field"><span>${esc(I18N.t("designTheme"))}</span>
                   <select id="wiz-skin">
                     ${APP.uiThemes
                       .map((t) => `<option value="${esc(t.id)}" ${APP.currentUiTheme().id === t.id ? "selected" : ""}>${esc(t.name)} — ${esc(t.lineage || "")}</option>`)
                       .join("")}
                   </select>
                 </label>
                 <label class="field"><span>${esc(I18N.t("colorMode"))}</span>
                   <select id="wiz-theme">
                     <option value="auto" ${prefs.theme === "auto" ? "selected" : ""}>${esc(I18N.t("System Auto"))}</option>
                     <option value="dark" ${prefs.theme === "dark" ? "selected" : ""}>${esc(I18N.t("modeDark"))}</option>
                     <option value="light" ${prefs.theme === "light" ? "selected" : ""}>${esc(I18N.t("modeLight"))}</option>
                   </select>
                 </label>
                 <div class="row"><button type="button" id="wiz-next-1">${esc(I18N.t("Next: Configure News Server"))}</button></div>
                 ${renderWizardMigrateCard()}
               </div>`
            : wizardStep === 2
            ? `<div class="stack">
                 <form id="wiz-srv-form" class="stack">
                   <p>${esc(I18N.t("Enter your Usenet server details and test the connection before saving."))}</p>
                   <div class="grid-2">
                     <label class="field"><span>${esc(I18N.t("Name"))}</span><input id="wiz-name" type="text" /></label>
                     <label class="field"><span>${esc(I18N.t("Host (domain or IP)"))}</span><input id="wiz-host" type="text" placeholder="${esc(I18N.t("e.g. {example}", { example: "news.example.com" }))}" required /></label>
                     <label class="field"><span>${esc(I18N.t("Port"))}</span><input id="wiz-port" type="number" value="563" min="1" max="65535" required /></label>
                     <label class="field"><span>${esc(I18N.t("Connections"))}</span><input id="wiz-conns" type="number" value="8" min="1" max="100" required /></label>
                     <label class="field"><span>${esc(I18N.t("Username"))}</span><input id="wiz-user" type="text" /></label>
                     <label class="field"><span>${esc(I18N.t("Password"))}</span><input id="wiz-pass" type="password" /></label>
                     <label class="field"><span>TLS</span><select id="wiz-ssl"><option value="1">${esc(I18N.t("Enabled (TLS)"))}</option><option value="0">${esc(I18N.t("Plain"))}</option></select></label>
                     <label class="field"><span>${esc(I18N.t("Cert Verification"))}</span><select id="wiz-verify"><option value="2">${esc(I18N.t("Medium (Chain + Hostname)"))}</option><option value="3">${esc(I18N.t("Strict"))}</option><option value="1">${esc(I18N.t("Minimal"))}</option><option value="0">${esc(I18N.t("Disabled"))}</option></select></label>
                   </div>
                   <div id="wiz-test-out" aria-live="polite"></div>
                   <div class="row form-actions">
                     <button type="button" data-aux class="secondary" id="wiz-test-btn">${esc(I18N.t("Test Connection"))}</button>
                     <button type="button" class="secondary" id="wiz-back-2">${esc(I18N.t("Back"))}</button>
                     <button type="submit" class="primary" id="wiz-save-btn">${esc(I18N.t("Save Server & Finish"))}</button>
                   </div>
                 </form>
                 ${renderWizardMigrateCard()}
               </div>`
            : `<div class="stack">
                 <div class="banner ok"><span>${esc(
                   wizardMigrateResult
                     ? I18N.t("Setup complete! Imported {servers} servers, {categories} categories, {sorting} sorting rules, and {switches} switches.", {
                         servers: wizardMigrateResult.servers || 0,
                         categories: wizardMigrateResult.categories || 0,
                         sorting: wizardMigrateResult.sorting || 0,
                         switches: wizardMigrateResult.switches || 0,
                       }) + automationSummary(wizardMigrateResult)
                     : I18N.t("Setup complete. Server settings saved.")
                 )}</span></div>
                 ${renderWizardFinish()}
                 <div class="row">
                   <button type="button" class="primary" id="wiz-go-queue">${esc(I18N.t("Open Queue"))}</button>
                   <button type="button" class="secondary" id="wiz-go-servers">${esc(I18N.t("Manage Servers"))}</button>
                 </div>
               </div>`
        }
      </div>
    `;
    document.getElementById("wiz-skip").addEventListener("click", () => APP.navigate("queue"));
    if (wizardStep === 1) {
      // Live preview of the design theme without persisting it yet.
      document.getElementById("wiz-skin").addEventListener("change", (ev) => {
        const t = APP.findUiTheme(ev.target.value);
        if (!t) return;
        document.documentElement.dataset.ui = t.id;
        document.documentElement.dataset.layout = t.layout;
      });
      document.getElementById("wiz-next-1").addEventListener("click", async () => {
        const lang = document.getElementById("wiz-lang").value;
        const theme = document.getElementById("wiz-theme").value;
        const skin = document.getElementById("wiz-skin").value;
        const langRes = await APP.apiRequest("set_config", { section: "misc", keyword: "language", value: lang }, { method: "POST" });
        await APP.apiRequest("set_config", { section: "misc", keyword: "ui_color_scheme", value: theme }, { method: "POST" });
        const themeRes = await APP.apiRequest("set_config", { section: "misc", keyword: "ui_theme", value: skin }, { method: "POST" });
        // Saved as the server default: drop any per-browser override. If the
        // server refused (e.g. config_lock), keep the pick for this browser.
        if (themeRes.ok) APP.setServerUiDefaults({ theme: skin, mode: theme });
        if (langRes.ok) APP.setServerUiDefaults({ language: lang });
        window.NZB_PREFS.set({ lang: langRes.ok ? "" : lang, theme, skin: themeRes.ok ? "" : skin });
        wizardStep = 2;
        renderWizard();
      });
      bindWizardMigrateEvents();
    } else if (wizardStep === 2) {
      document.getElementById("wiz-back-2").addEventListener("click", () => { wizardStep = 1; renderWizard(); });
      let serverId;
      const readWizParams = () => ({
        name: serverId ??= APP.newServerId(),
        display_name: document.getElementById("wiz-name").value.trim() || document.getElementById("wiz-host").value.trim(),
        host: document.getElementById("wiz-host").value.trim(),
        port: document.getElementById("wiz-port").value,
        connections: document.getElementById("wiz-conns").value,
        username: document.getElementById("wiz-user").value,
        password: document.getElementById("wiz-pass").value,
        ssl: document.getElementById("wiz-ssl").value,
        ssl_verify: document.getElementById("wiz-verify").value,
      });
      const form = document.getElementById("wiz-srv-form");
      const out = document.getElementById("wiz-test-out");
      let revision = 0;
      const invalidateTest = () => {
        revision++;
        out.textContent = "";
      };
      form.addEventListener("input", invalidateTest);
      form.addEventListener("change", invalidateTest);
      document.getElementById("wiz-test-btn").addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        invalidateTest();
        const testedRevision = revision;
        try {
          const res = await APP.apiRequest("test_server", readWizParams(), { method: "POST" });
          if (res.stale || revision !== testedRevision || !out.isConnected) return;
          const result = res.data?.result || { ok: false, category: "error", message: res.error };
          out.innerHTML = `<div class="banner ${result.ok ? "ok" : "danger"}"><span>[${esc(result.category)}] ${esc(result.message)}</span></div>`;
        } finally {
          btn.disabled = false;
        }
      });
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const res = await APP.apiRequest("set_server", readWizParams(), { method: "POST" });
        if (!res.ok) {
          APP.showToast(res.error || I18N.t("Failed to save server"), "danger", true);
          return;
        }
        wizardMigrateResult = null;
        await APP.loadSharedMetadata();
        if (APP.state.authInfo) APP.state.authInfo.needs_setup = false;
        wizardStep = 3;
        renderWizard();
      });
      bindWizardMigrateEvents();
    } else {
      document.getElementById("wiz-go-queue").addEventListener("click", () => APP.navigate("queue"));
      bindWizardFinishOption("wiz-check-rel", "check_new_rel");
      bindWizardFinishOption("wiz-auto-backup", "auto_backup_enabled");
      if (wizardStorage === null) {
        wizardStorage = [];
        loadWizardStorage();
      }
      document.getElementById("wiz-go-servers").addEventListener("click", () => APP.navigate("config", "server"));
    }
  }

  SHARED.registerReset(() => {
    const panel = document.getElementById("panel-add");
    if (panel) {
      pickedFiles.delete(panel.querySelector("#add-files-input"));
      panel.replaceChildren();
      delete panel.dataset.init;
    }
    resetWizardMigrationState();
    wizardStep = 1;
    wizardStorage = null;
  });

  SHARED.registerView({
    renderAdd,
    renderWizard,
    resetWizardMigrationState,
  });
})();
