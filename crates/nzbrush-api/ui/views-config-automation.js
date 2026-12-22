(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const CFG = window.NZB_VIEWS_CONFIG_SHARED;
  const { esc, uiField, uiSelect, uiCheck, uiOptions, uiTable, bindPostForm } = APP;
  const {
    listField,
    optionLabel,
    revealEditor,
    invalidateAndRender,
    getCreatingSection,
    setCreatingSection,
    confirmClear,
    delBinding,
    timingNote,
  } = CFG;

  const optionId = (i, j) => `ext-option-${i}-${j}`;
  function extensionCard(ext, i) {
    const fields = ext.options.map((field, j) => {
      const id = optionId(i, j);
      const label = field.label;
      const input = field.choices.length
        ? uiSelect({ id, label, options: field.choices.map(v => [v, v]), selected: field.value })
        : uiField({ id, label, value: field.value || "", type: field.secret ? "password" : field.range ? "number" : "text",
            min: field.range?.[0], max: field.range?.[1], required: !!field.range,
            autocomplete: field.secret ? "new-password" : "off",
            placeholder: field.secret && field.configured ? I18N.t("Saved — leave blank to keep") : "" });
      return `<div class="stack">${input}${field.description ? `<small class="muted">${esc(field.description)}</small>` : ""}
        ${field.secret && field.configured ? uiCheck({ id: id + "-reset", label: I18N.t("Reset") }) : ""}</div>`;
    }).join("");
    return `<form id="cfg-extension-${i}" class="card stack">
      <h3>${esc(ext.label)} <span class="pill">${esc(ext.kind)}</span></h3>
      <div class="muted"><code>${esc(ext.script)}</code> ${esc(ext.description)}</div>
      ${fields ? `<div class="grid-2">${fields}</div><div class="row"><button type="submit">${esc(I18N.t("save"))}</button></div>` : ""}
    </form>`;
  }

  CFG.extensionCard = extensionCard;
  CFG.bindExtensions = extensions => {
    const { bindSave, saveMiscPair, invalidateHash } = CFG;
    extensions.forEach((ext, i) => {
      bindSave(document.getElementById(`cfg-extension-${i}`), async form => {
        const changes = Object.create(null);
        ext.options.forEach((field, j) => {
          const id = optionId(i, j);
          const value = document.getElementById(id).value;
          if (document.getElementById(id + "-reset")?.checked) changes[field.name] = null;
          else if (!field.secret || value) changes[field.name] = value;
        });
        const res = await saveMiscPair("extension_options", JSON.stringify([ext.script, changes]));
        if (!res.ok) return form.showSaveError(res);
        APP.formSaved(form);
        APP.showToast(I18N.t("Saved"), "ok");
        invalidateHash();
        await APP.refreshActiveView(true);
      });
    });
  };

  let editingCatName = null;
  let editingRssName = null;
  let editingRssFilters = [];
  let rssPreviewData = null;

  const scheduleActions = () => [
    ["pause_download", I18N.t("Pause Download")],
    ["resume_download", I18N.t("Resume Download")],
    ["pause_post_proc", I18N.t("Pause Post-Processing")],
    ["resume_post_proc", I18N.t("Resume Post-Processing")],
    ["speed_limit", I18N.t("Set Speed Limit (bytes/s)")],
    ["enable_server", I18N.t("Enable Server")],
    ["disable_server", I18N.t("Disable Server")],
    ["pause_category", I18N.t("Pause Category")],
    ["resume_category", I18N.t("Resume Category")],
    ["set_priority", I18N.t("Set Category Priority")],
    ["scan_watch_dir", I18N.t("Scan Watch Dir")],
    ["read_rss", I18N.t("Read RSS")],
    ["backup", I18N.t("Backup State DB")],
    ["purge_history", I18N.t("Purge History")],
    ["process", I18N.t("Run a program from the scripts directory")],
    ["reset_quota", I18N.t("Reset Quota")],
  ];

  const rssRuleActions = () => [
    ["accept", I18N.t("Accept")],
    ["accept_expression", I18N.t("Accept by expression")],
    ["reject_expression", I18N.t("Reject by expression")],
    ["requires_expression", I18N.t("Require expression match")],
    ["options_expression", I18N.t("Apply options on match and continue")],
    ["reject", I18N.t("Reject")],
    ["requires", I18N.t("Requires")],
    ["requires_cat", I18N.t("Requires Category")],
    ["min_size", I18N.t("Min Size")],
    ["max_size", I18N.t("Max Size")],
    ["max_age", I18N.t("Max Age (days)")],
    ["from_season_episode", I18N.t("From Season/Episode")],
  ];

  function moveInArray(arr, idx, dir) {
    const target = dir === "up" ? idx - 1 : idx + 1;
    if (target < 0 || target >= arr.length) return false;
    const [item] = arr.splice(idx, 1);
    arr.splice(target, 0, item);
    return true;
  }

  /* ==================== 4. CATEGORIES ==================== */
  function renderCategories(host, cfg, lockBanner) {
    const cats = cfg.categories || [];
    const m = cfg.misc || {};
    const scripts = APP.state.scripts || ["None"];
    const prefixes = (m.script_env_prefixes || ["NZBRUSH_"]).join(", ");
    const editCat = editingCatName ? cats.find((c) => c.name === editingCatName) || null : null;

    function effectiveDirPreview(dirStr) {
      const base = m.complete_dir || "/complete";
      if (!dirStr) return `${base}/<job_name>/`;
      const omitSubdir = dirStr.endsWith("*");
      const cleaned = dirStr.replace(/\*+$/, "");
      const root = cleaned.startsWith("/") ? cleaned : `${base}/${cleaned}`;
      return omitSubdir ? `${root}/ (no job subdir — trailing *)` : `${root}/<job_name>/`;
    }

    const scriptOpts = [["inherit", I18N.t("Inherit global default")], ...scripts.map((s) => [s, s === "None" ? I18N.t("None (explicitly disable script)") : s])];
    const showCatForm = getCreatingSection() === "categories" || Boolean(editCat);

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Categories"))} (${cats.length})</h2>
          <button type="button" class="primary sm" id="btn-cat-new">${esc(I18N.t("Add Category"))}</button>
        </div>
        <p class="muted">${esc(I18N.t("End the category path with * to extract directly into that folder without creating a job subfolder."))}
          ${esc(I18N.t("Script environment variable prefixes"))}: <code>${esc(prefixes)}</code></p>
        ${uiTable({
          headers: [I18N.t("Name"), I18N.t("Priority"), I18N.t("postProcessing"), I18N.t("Script"), I18N.t("Effective Target Path"), I18N.t("Groups / Tags"), I18N.t("Actions")],
          rows: cats.map(
            (c) => `
            <tr>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${esc(c.name)}</td>
              <td data-label="${esc(I18N.t("Priority"))}">${c.priority == null ? `<span class="pill">${esc(I18N.t("Inherit default"))}</span>` : `<span class="pill info">${esc(c.priority)}</span>`}</td>
              <td data-label="${esc(I18N.t("postProcessing"))}">${c.pp == null ? `<span class="pill">${esc(I18N.t("Inherit"))} (${esc(m.default_pp ?? 3)})</span>` : `<span class="pill info">${esc(I18N.t(optionLabel(APP.PP_LEVELS, c.pp)))}</span>`}</td>
              <td data-label="${esc(I18N.t("Script"))}">${c.script == null ? `<span class="pill">${esc(I18N.t("Inherit"))}</span>` : c.script === "None" ? `<span class="pill">${esc(I18N.t("Explicitly Disabled (None)"))}</span>` : `<span class="pill">${esc(c.script)}</span>`}</td>
              <td data-label="${esc(I18N.t("Target Path"))}" class="mono">${esc(effectiveDirPreview(c.dir))}</td>
              <td data-label="${esc(I18N.t("Groups"))}">${esc((c.groups || []).join(", ") || "—")}</td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-cat-edit="${esc(c.name)}">${esc(I18N.t("editJob"))}</button>
                  ${c.name === "*" ? "" : `<button type="button" class="secondary danger sm" data-cat-del="${esc(c.name)}">${esc(I18N.t("delete"))}</button>`}
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      ${
        showCatForm
          ? `<div class="card">
        <h2>${editCat ? esc(I18N.t("Edit category: {name}", { name: editCat.name })) : esc(I18N.t("Add Category"))}</h2>
        <form id="cfg-cat-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "c-name", param: "name", trim: true, label: I18N.t("Category Name"), value: editCat ? editCat.name : "", required: true })}
            ${uiField({ id: "c-dir", param: "dir", label: I18N.t("Folder / Path"), help: I18N.t("Folder / Path (append * to omit job subdir)"), value: editCat ? editCat.dir || "" : "", placeholder: I18N.t("e.g. tv or /media/tv*") })}
            ${uiField({ id: "c-order", param: "order", type: "number", label: I18N.t("Order"), value: editCat ? editCat.order || 0 : 10 })}
            ${uiSelect({ id: "c-prio", param: "priority", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: editCat && editCat.priority != null ? editCat.priority : "inherit", prefix: ["inherit", I18N.t("Inherit global default")] }) })}
            ${uiSelect({ id: "c-pp", param: "pp", label: I18N.t("postProcessing"), optionsHtml: APP.ppOptions({ selected: editCat && editCat.pp != null ? editCat.pp : "inherit", prefix: ["inherit", `${I18N.t("Inherit global default")} (${m.default_pp ?? 3})`] }) })}
            ${uiSelect({ id: "c-script", param: "script", label: I18N.t("Script"), options: scriptOpts, selected: editCat && editCat.script != null ? editCat.script : "inherit" })}
          </div>
          ${uiField({ id: "c-aliases", param: "aliases", ...listField(I18N.t("Category aliases (* and ?)")), value: (editCat?.aliases || []).join(", "), example: "TV - HD, Series*" })}
          ${uiField({ id: "c-groups", param: "groups", ...listField(I18N.t("Indexer categories and newsgroups")), value: editCat ? (editCat.groups || []).join(", ") : "", example: "tv, alt.binaries.tv*" })}
          <div class="muted">${esc(I18N.t("Effective path preview:"))} <code class="mono" id="c-dir-preview">${esc(effectiveDirPreview(editCat ? editCat.dir : ""))}</code></div>
          ${timingNote("next_use")}
          <div class="row form-actions">
            <button type="button" class="secondary" id="c-cancel-edit">${esc(editCat ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
            <button type="submit">${esc(I18N.t("Save Category"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    document.getElementById("c-dir")?.addEventListener("input", (ev) => {
      document.getElementById("c-dir-preview").textContent = effectiveDirPreview(ev.target.value);
    });
    APP.bindActionButtons(host, [
      {
        selector: "#btn-cat-new",
        onClick: () => {
          editingCatName = null;
          setCreatingSection("categories");
          revealEditor("cfg-cat-form", "c-name");
        },
      },
      {
        selector: "#c-cancel-edit",
        onClick: () => {
          setCreatingSection(null);
          editingCatName = null;
          invalidateAndRender();
        },
      },
      {
        selector: "[data-cat-edit]",
        onClick: (b) => {
          setCreatingSection(null);
          editingCatName = b.dataset.catEdit;
          revealEditor("cfg-cat-form");
        },
      },
      delBinding("[data-cat-del]", "catDel", I18N.t("category"), "del_category", {
        onDeleted: async (name) => {
          if (editingCatName === name) editingCatName = null;
          await APP.loadSharedMetadata();
        },
      }),
    ]);

    if (document.getElementById("cfg-cat-form")) {
      bindPostForm("cfg-cat-form", "set_category", {
        refreshOnError: false,
        onSuccess: async () => {
          setCreatingSection(null);
          editingCatName = null;
          await APP.loadSharedMetadata();
        },
        okMsg: (_r, p) => I18N.t("Saved category “{name}”.", { name: p.name }),
      });
    }
  }

  /* ==================== 6. SORTING ==================== */
  function renderSorting(host, cfg, lockBanner) {
    const mediaTypes = [["tv", I18N.t("TV")], ["movie", I18N.t("Movie")], ["date", I18N.t("Date")], ["generic", I18N.t("Generic")]];
    const rules = cfg.sorting || [];
    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Sorting & Renaming Rules"))} (${rules.length})</h2>
          <button type="button" class="primary sm" id="btn-sort-new">${esc(I18N.t("Add Sorting Rule"))}</button>
        </div>
        <p class="muted">${esc(I18N.t("The first enabled rule matching the category and media type is used."))}
          <code>%sn</code> (${esc(I18N.t("Show name"))}), <code>%s/%0s</code> (${esc(I18N.t("Season"))}),
          <code>%e/%0e</code> (${esc(I18N.t("Episode"))}), <code>%en</code> (${esc(I18N.t("Episode title"))}),
          <code>%title</code> (${esc(I18N.t("Title"))}), <code>%r</code> (${esc(I18N.t("Resolution"))}),
          <code>%y</code> (${esc(I18N.t("Year"))}), <code>%0m/%0d</code> (${esc(I18N.t("Date"))}),
          <code>%decade/%0decade</code> (${esc(I18N.t("Decade"))}),
          <code>%fn</code> (${esc(I18N.t("Filename"))}), <code>%dn</code> (${esc(I18N.t("Job Name"))}),
          <code>.%ext</code> (${esc(I18N.t("Extension"))}).<br>
          Hunch · <code>%GI&lt;source&gt;</code> · <code>%GI&lt;video_codec&gt;</code> ·
          <code>%GI&lt;audio_codec&gt;</code> · <code>%GI&lt;release_group&gt;</code> ·
          <code>%G.I&lt;title&gt;</code> · <code>%G_I&lt;title&gt;</code></p>
        ${uiTable({
          headers: ["#", I18N.t("Name"), I18N.t("Type"), I18N.t("Categories"), I18N.t("Template"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No sorting rules configured."),
          rows: rules.map(
            (r, i) => `
            <tr>
              <td data-label="#">${i + 1}</td>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${esc(r.name)}</td>
              <td data-label="${esc(I18N.t("Type"))}"><span class="pill">${esc(optionLabel(mediaTypes, r.sort_type))}</span></td>
              <td data-label="${esc(I18N.t("Categories"))}">${esc((r.categories || []).join(", ") || I18N.t("All (*)"))}</td>
              <td data-label="${esc(I18N.t("Template"))}" class="mono">${esc(r.template)}</td>
              <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${r.enabled ? "ok" : ""}">${r.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span></td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-sort-move="up" data-idx="${i}" ${i === 0 ? "disabled" : ""}>↑</button>
                  <button type="button" class="secondary sm" data-sort-move="down" data-idx="${i}" ${i === rules.length - 1 ? "disabled" : ""}>↓</button>
                  <button type="button" class="secondary danger sm" data-sort-del="${esc(r.name)}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      ${
        getCreatingSection() === "sorting"
          ? `<div class="card">
        <h2>${esc(I18N.t("Add Sorting Rule"))}</h2>
        <form id="cfg-sort-form" class="stack">
          <div class="grid-2">
            ${uiField({ id: "so-name", param: "name", trim: true, label: I18N.t("Rule Name"), placeholder: I18N.t("e.g. TV Standard"), required: true })}
            ${uiSelect({ id: "so-type", param: "sort_type", label: I18N.t("Media Type"), options: mediaTypes })}
          </div>
          ${uiField({ id: "so-tpl", param: "template", trim: true, label: I18N.t("Template"), value: "%sn/Season %0s/%sn - S%0sE%0e.%ext", required: true })}
          <div class="row">
            <button type="button" class="secondary sm" data-preset="%sn/Season %0s/%sn - S%0sE%0e.%ext" data-ptype="tv">${esc(I18N.t("Preset: TV"))}</button>
            <button type="button" class="secondary sm" data-preset="%title (%y)/%title (%y).%ext" data-ptype="movie">${esc(I18N.t("Preset: Movie"))}</button>
            <button type="button" class="secondary sm" data-preset="%sn/%y/%sn - %y-%0m-%0d.%ext" data-ptype="date">${esc(I18N.t("Preset: Date"))}</button>
          </div>
          ${uiField({ id: "so-cats", param: "categories", trim: true, label: I18N.t("Categories"), help: I18N.t("Categories (comma-separated, blank for all)"), example: "tv, anime" })}
          ${uiField({ id: "so-label", param: "multipart_label", trim: true, label: I18N.t("Multipart label"), help: I18N.t("Multipart label (%1 = part number)"), example: "CD%1" })}
          ${uiField({ id: "so-min", param: "min_size_bytes", type: "number", min: 0, label: I18N.t("Minimum size to rename (bytes)"), value: 0 })}
          <p class="muted">${esc(I18N.t("Smaller files and samples are moved without renaming."))}</p>
          ${uiCheck({ id: "so-en", param: "enabled", checked: true, label: I18N.t("Enabled") })}
          ${timingNote("next_use")}
          <div class="row form-actions">
            <button type="button" class="secondary" id="btn-sort-cancel">${esc(I18N.t("cancel"))}</button>
            <button type="submit">${esc(I18N.t("Save Sorting Rule"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }

      <div class="card">
        <h2>${esc(I18N.t("Live Sorting Preview"))}</h2>
        <p class="muted">${esc(I18N.t("Evaluates the current ordered saved rules against a sample release name."))}</p>
        <form id="cfg-sort-preview-form" class="stack">
          ${uiField({ id: "sp-sample", param: "sample", trim: true, label: I18N.t("Sample Release Name"), value: "Example.Show.S02E05.Pilot.1080p", required: true })}
          <div class="grid-2">
            ${uiField({ id: "sp-cat", param: "category", trim: true, label: I18N.t("Category"), value: "tv" })}
            ${uiField({ id: "sp-ext", param: "ext", trim: true, label: I18N.t("Extension"), value: "mkv" })}
          </div>
          ${uiField({ id: "sp-size", param: "size_bytes", type: "number", min: 0, label: I18N.t("Preview file size (bytes)"), value: 1500000000 })}
          <div class="row"><button type="submit" class="secondary">${esc(I18N.t("Run Preview"))}</button></div>
        </form>
        <div id="sp-result" style="margin-top:0.75rem;" aria-live="polite"></div>
      </div>
    `;

    APP.bindActionButtons(host, [
      {
        selector: "#btn-sort-new",
        onClick: () => {
          setCreatingSection("sorting");
          revealEditor("cfg-sort-form", "so-name");
        },
      },
      {
        selector: "#btn-sort-cancel",
        onClick: () => {
          setCreatingSection(null);
          invalidateAndRender();
        },
      },
      {
        selector: "[data-preset]",
        onClick: (b) => {
          document.getElementById("so-tpl").value = b.dataset.preset;
          document.getElementById("so-type").value = b.dataset.ptype;
        },
      },
      {
        selector: "[data-sort-move]",
        mode: "reorder_sorting",
        params: (b) => {
          const names = rules.map((r) => r.name);
          return moveInArray(names, Number(b.dataset.idx), b.dataset.sortMove) ? { order: names.join(",") } : null;
        },
      },
      delBinding("[data-sort-del]", "sortDel", I18N.t("sorting rule"), "del_sorting"),
    ]);

    if (document.getElementById("cfg-sort-form")) {
      bindPostForm("cfg-sort-form", "set_sorting", {
        onSuccess: () => { setCreatingSection(null); },
        okMsg: I18N.t("Sorting rule saved."),
      });
    }

    document.getElementById("cfg-sort-preview-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const r = await APP.apiRequest("preview_sorting", APP.collectFormParams(ev.currentTarget));
      const out = document.getElementById("sp-result");
      if (!r.ok) {
        out.innerHTML = `<div class="banner danger"><span>${esc(r.error)}</span></div>`;
        return;
      }
      const d = r.data;
      out.innerHTML = d.matched
        ? `<div class="banner ok"><span>${esc(I18N.t("Matched rule"))} <strong>${esc(d.matched_rule)}</strong> → <code class="mono">${esc(d.preview_path)}</code></span></div>`
        : `<div class="banner warn"><span>${esc(I18N.t("No rule matched"))}: ${esc(d.reason)} (fallback: <code class="mono">${esc(d.preview_path || "")}</code>)</span></div>`;
    });
  }

  /* ==================== 7. NOTIFICATIONS ==================== */
  function renderNotifications(host, cfg, lockBanner) {
    const channels = cfg.notifications || [];
    const recs = APP.state.notificationsLog || [];
    const events = new Map([
      ["startup", I18N.t("Service started")], ["shutdown", I18N.t("Service stopped")],
      ["pause_resume", I18N.t("Paused or resumed")], ["download", I18N.t("NZB added")],
      ["pp", I18N.t("Post-processing started")], ["complete", I18N.t("Completed")],
      ["failed", I18N.t("Failed")], ["queue_done", I18N.t("Queue finished")],
      ["warning", I18N.t("Warnings")], ["error", I18N.t("Error")],
      ["disk_full", I18N.t("Disk full")], ["quota", I18N.t("Quota reached")],
    ]);
    // Saved channels use serialized enum names while delivery records use API tokens.
    const aliases = new Map([["nzb_added", "download"], ["post_process_start", "pp"], ["quota_reached", "quota"]]);
    const eventLabel = (value) => {
      if (value === "login_failed" || value === "new_login") return I18N.t("Login failed");
      return events.get(aliases.get(value) || value) ?? value;
    };
    const kindOptions = [
      ["webhook", I18N.t("Webhook (HTTP POST)")],
      ["smtp", I18N.t("SMTP Email")],
      ["apprise", I18N.t("Apprise URLs")],
      ["script", I18N.t("Notification Script")],
      ["desktop", I18N.t("OS Desktop Notification")],
    ];

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("Notification Channels"))} (${channels.length})</h2>
          <button type="button" class="primary sm" id="btn-notify-new">${esc(I18N.t("Add Notification Channel"))}</button>
        </div>
        <p class="muted">${esc(I18N.t("Supports Webhook, SMTP Email, Apprise, Notification Script, and OS Desktop notifications (OS permissions apply for local Desktop alerts)."))}</p>
        ${uiTable({
          headers: [I18N.t("Name"), I18N.t("Type"), I18N.t("Events"), I18N.t("Categories"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No notification channels configured."),
          rows: channels.map(
            (c) => `
            <tr>
              <td data-label="${esc(I18N.t("Name"))}" class="col-job job-title">${esc(c.name)}</td>
              <td data-label="${esc(I18N.t("Type"))}"><span class="pill">${esc(optionLabel(kindOptions, c.kind?.type) || "—")}</span></td>
              <td data-label="${esc(I18N.t("Events"))}">${esc((c.events || []).map(eventLabel).join(", ") || I18N.t("All events"))}</td>
              <td data-label="${esc(I18N.t("Categories"))}">${esc((c.categories || []).join(", ") || I18N.t("All (*)"))}</td>
              <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${c.enabled ? "ok" : ""}">${c.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span></td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-n-test="${esc(c.name)}">${esc(I18N.t("Test saved channel"))}</button>
                  <button type="button" class="secondary danger sm" data-n-del="${esc(c.name)}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`
          ),
        })}
      </div>

      ${
        getCreatingSection() === "notify"
          ? `<div class="card">
        <h2>${esc(I18N.t("Add Notification Channel"))}</h2>
        <form id="cfg-notify-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "n-name", param: "name", trim: true, label: I18N.t("Channel Name"), placeholder: I18N.t("e.g. local-webhook"), required: true })}
            ${uiSelect({ id: "n-kind", param: "kind", label: I18N.t("Type"), options: kindOptions })}
            ${uiField({ id: "n-cats", param: "categories", trim: true, label: I18N.t("Categories"), help: I18N.t("Categories (comma-separated, blank for all)"), example: "tv, movies" })}
          </div>
          <div id="n-kind-fields" class="grid-2">
            ${uiField({ id: "n-url", param: "url", type: "url", label: I18N.t("Webhook URL"), example: "http://127.0.0.1:9999/hook" })}
          </div>
          <div>
            <div class="muted" style="margin-bottom:0.35rem;">${esc(I18N.t("Trigger Events (leave all unchecked for ALL events):"))}</div>
            <div class="row" id="n-events">${Array.from(events, ([value, label]) => uiCheck({ className: "n-ev-chk", value, label })).join("")}</div>
          </div>
          ${uiCheck({ id: "n-enabled", param: "enabled", checked: true, label: I18N.t("Enabled") })}
          <div id="n-test-out" aria-live="polite"></div>
          ${timingNote("notification")}
          <div class="row form-actions">
            <button type="button" data-aux class="secondary" id="btn-n-test-draft">${esc(I18N.t("Test Draft (Unsaved)"))}</button>
            <button type="button" class="secondary" id="btn-notify-cancel">${esc(I18N.t("cancel"))}</button>
            <button type="submit">${esc(I18N.t("Save Channel"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }

      <div class="card">
        <h2>${esc(I18N.t("Recent Notification Deliveries"))} (${recs.length})</h2>
        ${uiTable({
          headers: [I18N.t("Time"), I18N.t("Channel"), I18N.t("Event"), I18N.t("Result"), I18N.t("Details")],
          emptyText: I18N.t("No notifications dispatched in this session yet."),
          rows: recs
            .slice(-20)
            .reverse()
            .map(
              (r) => `<tr><td data-label="${esc(I18N.t("Time"))}" class="mono">${esc(I18N.formatTimestamp(r.timestamp))}</td><td data-label="${esc(I18N.t("Channel"))}">${esc(r.channel)}</td><td data-label="${esc(I18N.t("Event"))}">${esc(eventLabel(r.event))}</td><td data-label="${esc(I18N.t("Result"))}"><span class="pill ${r.success ? "ok" : "danger"}">${r.success ? I18N.t("Delivered") : I18N.t("Failed")}</span></td><td data-label="${esc(I18N.t("Details"))}">${esc(r.error || r.title)}</td></tr>`
            ),
        })}
      </div>
    `;

    document.getElementById("n-kind")?.addEventListener("change", (ev) => {
      const k = ev.target.value;
      const box = document.getElementById("n-kind-fields");
      box.innerHTML =
        k === "smtp"
          ? [
              uiField({ id: "n-smtp-host", param: "host", trim: true, label: I18N.t("SMTP Host"), example: "127.0.0.1" }),
              uiField({ id: "n-smtp-port", param: "port", type: "number", label: I18N.t("SMTP Port"), value: 25 }),
              uiField({ id: "n-smtp-from", param: "from", trim: true, label: I18N.t("From"), value: "nzbrush@localhost" }),
              uiField({ id: "n-smtp-to", param: "to", trim: true, ...listField(I18N.t("Recipients")), example: "admin@example.test" }),
              uiField({ id: "n-smtp-user", param: "username", label: I18N.t("Username (optional)") }),
              uiField({ id: "n-smtp-pass", param: "password", type: "password", label: I18N.t("Password (optional)") }),
            ].join("")
          : k === "apprise"
          ? uiField({ id: "n-apprise-urls", param: "urls", type: "textarea", label: I18N.t("Apprise URLs (one per line)"), help: I18N.t("Apprise API or direct services"), example: "apprises://notify.example.org/config-id?tag=media", style: "grid-column:1/-1;" })
          : k === "script"
          ? uiSelect({ id: "n-script-name", param: "script_name", label: I18N.t("Script"), options: I18N.scriptOptions(APP.state.scripts) })
          : k === "desktop"
          ? `<div class="muted">${esc(I18N.t("Uses native OS desktop notification mechanism when available on the daemon host."))}</div>`
          : uiField({ id: "n-url", param: "url", type: "url", label: I18N.t("Webhook URL"), example: "http://127.0.0.1:9999/hook", style: "grid-column:1/-1;" });
    });

    const notifyForm = document.getElementById("cfg-notify-form");
    const collectNotifyParams = () =>
      Object.assign(APP.collectFormParams(notifyForm), {
        events: Array.from(host.querySelectorAll(".n-ev-chk:checked")).map((c) => c.value).join(","),
      });

    if (notifyForm) {
      bindPostForm(notifyForm, "set_notification", {
        params: collectNotifyParams,
        onSuccess: () => { setCreatingSection(null); },
        okMsg: I18N.t("Notification channel saved."),
      });
    }

    APP.bindActionButtons(host, [
      {
        selector: "#btn-notify-new",
        onClick: () => {
          setCreatingSection("notify");
          revealEditor("cfg-notify-form", "n-name");
        },
      },
      {
        selector: "#btn-notify-cancel",
        onClick: () => {
          setCreatingSection(null);
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-n-test-draft",
        onClick: async () => {
          const out = document.getElementById("n-test-out");
          out.innerHTML = `<div class="banner info"><span>${esc(I18N.t("Testing unsaved draft configuration..."))}</span></div>`;
          const r = await APP.apiRequest("test_notification", collectNotifyParams(), { method: "POST" });
          const rec = r.data && r.data.record;
          out.innerHTML = r.ok
            ? `<div class="banner ok"><span>${esc(I18N.t("Test notification sent to “{name}”", { name: rec.channel }))} · ${esc(I18N.t("Configuration unchanged"))}</span></div>`
            : `<div class="banner danger"><span>${esc(I18N.t("Test (draft) failed"))}: ${esc((rec && rec.error) || r.error)}</span></div>`;
        },
      },
      {
        selector: "[data-n-test]",
        mode: "test_notification",
        params: (b) => ({ name: b.dataset.nTest, use_saved: "1" }),
        okMsg: (_r, b) => I18N.t("Test notification sent to “{name}”", { name: b.dataset.nTest }),
        errMsg: (r) => `${I18N.t("Test failed")}: ${(r.data && r.data.record && r.data.record.error) || r.error}`,
      },
      delBinding("[data-n-del]", "nDel", I18N.t("notification channel"), "del_notification"),
    ]);
  }

  /* ==================== 8. SCHEDULING ==================== */
  function renderScheduling(host, cfg, lockBanner) {
    const list = cfg.scheduling || [];
    const actions = scheduleActions();
    const serverNames = new Map((cfg.servers || []).map(s => [s.name, s.displayname || s.name]));
    const tz = (APP.state.status && APP.state.status.timezone) || Intl.DateTimeFormat().resolvedOptions().timeZone || "Local";
    const weekday = new Intl.DateTimeFormat(I18N.locale(), { weekday: "short", timeZone: "UTC" });
    const dayNames = Array.from({ length: 7 }, (_, i) => weekday.format(Date.UTC(2024, 0, i + 1)));

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.configLabel("scheduling"))} (${list.length})</h2>
          <button type="button" class="primary sm" id="btn-sch-new">${esc(I18N.t("Add Schedule"))}</button>
        </div>
        <p class="muted">${esc(I18N.t("Schedules use the server time zone ({zone}).", { zone: tz }))}</p>
        ${uiTable({
          headers: [I18N.t("Time"), I18N.t("Days of the week"), I18N.t("Action"), I18N.t("metricStatus"), I18N.t("Actions")],
          emptyText: I18N.t("No schedules configured."),
          rows: list.map((s) => {
            const act = s.action || {};
            const targetSrv = act.server;
            const missingSrv = targetSrv && !serverNames.has(targetSrv);
            const daysTxt = !s.days || !s.days.length ? I18N.t("Every day") : s.days.map((d) => dayNames[d - 1] || d).join(", ");
            return `
              <tr>
                <td data-label="${esc(I18N.t("Time"))}" class="mono">${String(s.hour).padStart(2, "0")}:${String(s.minute).padStart(2, "0")}</td>
                <td data-label="${esc(I18N.t("Days of the week"))}">${esc(daysTxt)}</td>
                <td data-label="${esc(I18N.t("Action"))}">
                  <code>${esc(optionLabel(actions, act.action) || JSON.stringify(act))}</code>
                  ${act.program ? ` [${esc(act.program)}]` : ""}${act.bps != null ? ` (${esc(I18N.formatSpeed(act.bps))})` : ""}${act.server ? ` [${esc(serverNames.get(act.server) || act.server)}]` : ""}${act.category ? ` [${esc(act.category)}]` : ""}
                  ${missingSrv ? `<div class="field-error">${esc(I18N.t("Server “{name}” does not exist.", { name: targetSrv }))}</div>` : ""}
                </td>
                <td data-label="${esc(I18N.t("metricStatus"))}"><span class="pill ${s.enabled ? "ok" : ""}">${s.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span></td>
                <td data-label="${esc(I18N.t("Actions"))}" class="col-actions"><button type="button" class="secondary danger sm" data-sch-del="${esc(s.id)}">${esc(I18N.t("delete"))}</button></td>
              </tr>`;
          }),
        })}
      </div>

      ${
        getCreatingSection() === "scheduling"
          ? `<div class="card">
        <h2>${esc(I18N.t("Add Schedule"))}</h2>
        <form id="cfg-sch-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "sch-h", param: "hour", type: "number", min: 0, max: 23, label: I18N.t("Hour (0-23)"), value: 2, required: true })}
            ${uiField({ id: "sch-m", param: "minute", type: "number", min: 0, max: 59, label: I18N.t("Minute (0-59)"), value: 0, required: true })}
            ${uiSelect({ id: "sch-act", param: "action", label: I18N.t("Action"), options: actions })}
            <div id="sch-args" style="display:contents"></div>
          </div>
          <div class="row" id="sch-days">${dayNames.map((dn, idx) => uiCheck({ className: "sch-day", value: idx + 1, label: dn })).join("")}</div>
          ${uiCheck({ id: "sch-en", param: "enabled", checked: true, label: I18N.t("Enabled") })}
          ${timingNote("next_cycle")}
          <div class="row form-actions">
            <button type="button" class="secondary" id="btn-sch-cancel">${esc(I18N.t("cancel"))}</button>
            <button type="submit">${esc(I18N.t("Save Schedule"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }
    `;

    APP.bindActionButtons(host, [
      {
        selector: "#btn-sch-new",
        onClick: () => {
          setCreatingSection("scheduling");
          revealEditor("cfg-sch-form", "sch-h");
        },
      },
      {
        selector: "#btn-sch-cancel",
        onClick: () => {
          setCreatingSection(null);
          invalidateAndRender();
        },
      },
      delBinding("[data-sch-del]", "schDel", I18N.t("schedule"), "del_schedule", { paramKey: "id" }),
    ]);
    if (document.getElementById("cfg-sch-form")) {
      const action = document.getElementById("sch-act");
      const args = document.getElementById("sch-args");
      const renderScheduleArgs = () => {
        const kind = action.value;
        const field = { id: "sch-arg", param: "arg", trim: true, required: true };
        if (kind === "process") {
          args.innerHTML = uiSelect({ ...field, label: I18N.t("Script"), options: (APP.state.scripts || []).filter(s => !["None","Default"].includes(s)).map(s => [s,s]) });
        } else if (kind === "speed_limit") {
          args.innerHTML = uiField({ ...field, label: I18N.t("Set Speed Limit (bytes/s)"), type: "number", min: 0, example: "10485760" });
        } else if (kind === "enable_server" || kind === "disable_server") {
          if (!serverNames.size) {
            args.innerHTML = `<span class="field-error">${esc(I18N.t("No servers configured."))}</span>`;
          } else {
            const options = (cfg.servers || []).map(s => [s.name, (s.displayname || s.name) + " · " + s.host + ":" + s.port]);
            args.innerHTML = uiSelect({ ...field, label: I18N.t("Server"), options });
          }
        } else if (["pause_category", "resume_category", "set_priority"].includes(kind)) {
          args.innerHTML = uiField({ ...field, label: I18N.t("Category Name") }) +
            (kind === "set_priority" ? uiSelect({ id: "sch-arg2", param: "arg2", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: 0 }) }) : "");
        } else {
          args.innerHTML = "";
        }
      };
      action.addEventListener("change", renderScheduleArgs);
      renderScheduleArgs();
      bindPostForm("cfg-sch-form", "set_schedule", {
        params: (form) => {
          if (["enable_server", "disable_server"].includes(action.value) && !serverNames.size) {
            APP.showToast(I18N.t("No servers configured."), "warn");
            return null;
          }
          return { ...APP.collectFormParams(form), days: Array.from(host.querySelectorAll(".sch-day:checked")).map(c => c.value).join(",") };
        },
        onSuccess: () => { setCreatingSection(null); },
        okMsg: I18N.t("Schedule saved."),
      });
    }
  }

  /* ==================== 9. RSS ==================== */
  function renderRss(host, cfg, lockBanner) {
    const feeds = cfg.rss || [];
    const m = cfg.misc || {};
    const hasReadRssSchedule = (cfg.scheduling || []).some((s) => s.enabled && s.action && s.action.action === "read_rss");
    const seconds = Math.max(1, m.rss_rate_secs ?? (m.rss_rate ?? 30) * 60);
    const minutes = seconds % 60 === 0;
    const interval = new Intl.NumberFormat(I18N.locale(), {
      style: "unit", unit: minutes ? "minute" : "second", unitDisplay: "long",
    }).format(minutes ? seconds / 60 : seconds);
    const cadence = hasReadRssSchedule
      ? I18N.t("Scheduled tasks control when feeds are checked.")
      : I18N.t("Feeds are checked every {interval} by default.", { interval });
    const editFeed = editingRssName ? feeds.find((f) => f.name === editingRssName) || null : null;
    const showRssForm = getCreatingSection() === "rss" || Boolean(editFeed);

    host.innerHTML = `
      ${lockBanner}
      <div class="card">
        <div class="row-between">
          <h2>${esc(I18N.t("RSS Feeds"))} (${feeds.length})</h2>
          <button type="button" class="primary sm" id="btn-rss-new">${esc(I18N.t("Add RSS Feed"))}</button>
        </div>
        <p class="muted">${esc(cadence)}</p>
        ${uiTable({
          headers: [I18N.t("Feed"), I18N.t("URLs"), I18N.t("Rules"), I18N.t("Options"), I18N.t("Actions")],
          emptyText: I18N.t("No RSS feeds configured."),
          rows: feeds.map((f) => {
            const fn = esc(f.name);
            return `
            <tr>
              <td data-label="${esc(I18N.t("Feed"))}" class="col-job job-title">${fn}</td>
              <td data-label="${esc(I18N.t("URLs"))}" class="mono">${(f.uri || []).map(esc).join("<br>")}</td>
              <td data-label="${esc(I18N.t("Rules"))}">${(f.filters || []).length}</td>
              <td data-label="${esc(I18N.t("Options"))}">
                <span class="pill ${f.enabled ? "ok" : ""}">${f.enabled ? I18N.t("Enabled") : I18N.t("Disabled")}</span>
                ${f.is_cart ? `<span class="pill info">${esc(I18N.t("Cart"))}</span>` : ""}${f.allow_duplicates ? `<span class="pill">${esc(I18N.t("Allow Dupes"))}</span>` : ""}
              </td>
              <td data-label="${esc(I18N.t("Actions"))}" class="col-actions">
                <div class="action-group">
                  <button type="button" class="secondary sm" data-rss-edit="${fn}">${esc(I18N.t("Edit / Rules"))}</button>
                  <button type="button" class="secondary sm" data-rss-preview="${fn}">${esc(I18N.t("Preview"))}</button>
                  <button type="button" class="secondary sm" data-rss-read="${fn}">${esc(I18N.t("Read Now"))}</button>
                  <button type="button" class="primary sm" data-rss-force="${fn}">${esc(I18N.t("Download matching items"))}</button>
                  <button type="button" class="secondary caution sm" data-rss-clear="${fn}">${esc(I18N.t("Clear RSS item history"))}</button>
                  <button type="button" class="secondary danger sm" data-rss-del="${fn}">${esc(I18N.t("delete"))}</button>
                </div>
              </td>
            </tr>`;
          }),
        })}
      </div>

      ${
        showRssForm
          ? `<div class="card">
        <h2>${editFeed ? esc(I18N.t("Edit feed and rules: {name}", { name: editFeed.name })) : esc(I18N.t("Add RSS Feed"))}</h2>
        <form id="cfg-rss-form" class="stack">
          <div class="grid-3">
            ${uiField({ id: "rss-name", param: "name", trim: true, label: I18N.t("Feed Name"), value: editFeed ? editFeed.name : "", required: true })}
            ${uiField({ id: "rss-cat", param: "category", trim: true, label: I18N.t("Default Category"), value: editFeed ? editFeed.cat || "" : "", placeholder: I18N.t("Optional") })}
            ${uiField({ id: "rss-prio", param: "priority", trim: true, type: "number", label: I18N.t("Default Priority"), value: editFeed && editFeed.priority !== -100 ? editFeed.priority : "", placeholder: I18N.t("Inherit default") })}
          </div>
          <div class="grid-3">
            ${uiField({ id: "rss-minutes", param: "poll_minutes", type: "number", min: 0, max: 65535, value: editFeed?.poll_minutes ?? 0, label: I18N.t("Poll interval (minutes)"), help: I18N.t("Poll interval (minutes, 0 = inherit, minimum 15)") })}
            ${uiSelect({ id: "rss-category-source", param: "category_source", label: I18N.t("Category source"), help: I18N.t("Rule categories take precedence"), selected: editFeed?.category_source || "feed_first", options: [["feed_first","RSS → NZB"],["nzb_first","NZB → RSS"],["feed_only","RSS"],["nzb_only","NZB"]] })}
            ${uiCheck({id: "rss-initial", param: "download_initial", checked: !!editFeed?.download_initial, label: I18N.t("Download matching items on first poll")})}
          </div>
          <div class="grid-2">
            ${uiCheck({ id: "rss-media", param: "dupe_by_media", checked: !!editFeed?.dupe_by_media, label: I18N.t("Group candidates by movie or episode") })}
            ${uiField({ id: "rss-score", param: "dupe_score", type: "number", min: -2147483648, max: 2147483647, required: true, label: I18N.t("Candidate score (higher wins)"), value: editFeed?.dupe_score ?? 0 })}
          </div>
          ${uiSelect({ id: "rss-transform", param: "feed_script", label: I18N.t("Feed script"), help: I18N.t("Feed script (before filtering, including preview)"), options: I18N.scriptOptions(Array.from(new Set(["None", ...(APP.state.scripts || []), ...(editFeed?.feed_script ? [editFeed.feed_script] : [])]))), selected: editFeed?.feed_script || "None" })}
          ${uiField({ id: "rss-uris", param: "uris", type: "textarea", label: I18N.t("Feed URLs"), help: I18N.t("Feed URL(s) — one URL per line (multi-URL supported; one failing URL does not block others)"), value: editFeed ? (editFeed.uri || []).join("\n") : "", example: "https://indexer.example/rss?t=5000&apikey=..." })}
          <div class="row">
            ${uiCheck({ id: "rss-en", param: "enabled", checked: !editFeed || editFeed.enabled, label: I18N.t("Enabled") })}
            ${uiCheck({ id: "rss-cert", param: "cert_verification", checked: editFeed?.cert_verification !== false, label: I18N.t("Verify feed TLS certificate (recommended)") })}
            ${uiCheck({ id: "rss-cart", param: "is_cart", checked: !!(editFeed && editFeed.is_cart), label: I18N.t("Indexer Cart Feed") })}
            ${uiCheck({ id: "rss-dupes", param: "allow_duplicates", checked: !!(editFeed && editFeed.allow_duplicates), label: I18N.t("Allow Duplicate / Re-fetch Cart Entries") })}
          </div>

          <p class="muted">${esc(I18N.t("Disabling verification only affects the feed itself. NZB downloads and redirects to other sites still verify certificates."))}</p>
          <h3>${esc(I18N.t("Ordered Filter Rules ("))}<span id="rss-rules-count">${editingRssFilters.length}</span>)</h3>
          <p class="muted">${esc(I18N.t("Accept by expression"))}: <code>category:TV &amp;&amp; title:1080p &amp;&amp; !title:CAM || min_size:1G &amp;&amp; max_size:4G &amp;&amp; max_age:7d</code></p>
          <p class="muted">NZBGet · <code>nzbget:series ( 1080p | 2160p ) -sample age:&lt;7d size:&gt;1GB</code></p>
          <div id="rss-rules-list" class="stack"></div>
          <div class="row">
            <select id="rf-action">${uiOptions(rssRuleActions())}</select>
            <input id="rf-pattern" type="text" placeholder="${esc(I18N.t("Pattern (e.g. *1080p* or re:S02E)"))}" style="flex:1;min-width:180px;" />
            <select id="rf-dupe-mode" aria-label="${esc(I18N.t("Duplicate mode"))}">${uiOptions([["", I18N.t("Duplicate mode")], ["score","SCORE"], ["all","ALL"], ["force","FORCE"]])}</select>
            <input id="rf-score" type="number" min="-2147483648" max="2147483647" aria-label="${esc(I18N.t("Rule score (optional)"))}" placeholder="${esc(I18N.t("Rule score (optional)"))}" />
            <input id="rf-cat" type="text" placeholder="${esc(I18N.t("Map cat (opt)"))}" style="width:120px;" />
            <button type="button" class="secondary" id="btn-rf-add">${esc(I18N.t("Add Rule"))}</button>
          </div>

          ${timingNote("next_cycle")}
          <div class="row form-actions">
            <button type="button" data-aux class="secondary" id="btn-rss-preview-draft">${esc(I18N.t("Preview Current Rules (No Enqueue)"))}</button>
            <button type="button" class="secondary" id="btn-rss-cancel-edit">${esc(editFeed ? I18N.t("Cancel Edit") : I18N.t("cancel"))}</button>
            <button type="submit">${esc(I18N.t("Save RSS Feed"))}</button>
          </div>
        </form>
      </div>`
          : ""
      }

      <div id="rss-preview-host">${renderRssPreviewHtml(rssPreviewData)}</div>
    `;

    function renderRssRulesList() {
      rssForm?.dispatchEvent?.(new Event("ruleschanged"));
      const listEl = document.getElementById("rss-rules-list");
      const cntEl = document.getElementById("rss-rules-count");
      if (cntEl) cntEl.textContent = String(editingRssFilters.length);
      if (!listEl) return;
      listEl.innerHTML = editingRssFilters.length
        ? editingRssFilters
            .map(
              (rl, idx) => `
          <div class="row detail-box" style="justify-content:space-between;">
            <span><strong>#${idx + 1}</strong> <span class="pill">${esc(optionLabel(rssRuleActions(), rl.action))}</span> <code>${esc(rl.pattern)}</code> ${rl.dupe_mode ? esc(rl.dupe_mode.toUpperCase()) : ""} ${rl.dupe_score != null ? esc(I18N.t("Candidate score (higher wins)")) + " · " + esc(rl.dupe_score) : ""} ${rl.category ? `→ ${esc(I18N.t("Category"))} · ${esc(rl.category)}` : ""}</span>
            <div class="action-group">
              <button type="button" class="secondary sm" data-rf-move="up" data-idx="${idx}" ${idx === 0 ? "disabled" : ""}>↑</button>
              <button type="button" class="secondary sm" data-rf-move="down" data-idx="${idx}" ${idx === editingRssFilters.length - 1 ? "disabled" : ""}>↓</button>
              <button type="button" class="secondary danger sm" data-rf-del="${idx}">${esc(I18N.t("Remove"))}</button>
            </div>
          </div>`
            )
            .join("")
        : `<div class="muted">${esc(I18N.t("No filter rules added yet."))}</div>`;
      APP.bindActionButtons(listEl, [
        { selector: "[data-rf-move]", onClick: (b) => { if (moveInArray(editingRssFilters, Number(b.dataset.idx), b.dataset.rfMove)) renderRssRulesList(); } },
        { selector: "[data-rf-del]", onClick: (b) => { editingRssFilters.splice(Number(b.dataset.rfDel), 1); renderRssRulesList(); } },
      ]);
    }
    const rssForm = document.getElementById("cfg-rss-form");
    if (showRssForm) {
      renderRssRulesList();
      const media = document.getElementById("rss-media");
      const action = document.getElementById("rf-action");
      const ruleScore = document.getElementById("rf-score");
      const updateScore = () => {
        document.getElementById("rss-score").disabled = !media.checked;
        const supportsOptions = ["accept", "accept_expression", "options_expression"].includes(action.value);
        ruleScore.disabled = !media.checked || !supportsOptions;
        document.getElementById("rf-dupe-mode").disabled = !supportsOptions;
      };
      media.addEventListener("change", updateScore);
      action.addEventListener("change", updateScore);
      updateScore();
    }
    const collectRssParams = () => Object.assign(APP.collectFormParams(rssForm), { filters_json: JSON.stringify(editingRssFilters) });

    const runRssPreview = async (params) => {
      const r = await APP.apiRequest("rss_preview", params, { method: "POST" });
      if (!r.ok) APP.showToast(r.error, "danger", true);
      else {
        rssPreviewData = r.data.preview;
        const ph = document.getElementById("rss-preview-host");
        if (ph) ph.innerHTML = renderRssPreviewHtml(rssPreviewData);
      }
    };

    if (rssForm) {
      bindPostForm(rssForm, "set_rss", {
        params: collectRssParams,
        refreshOnError: false,
        onSuccess: () => {
          setCreatingSection(null);
          editingRssName = null;
          editingRssFilters = [];
        },
        okMsg: (_r, p) => I18N.t("Saved RSS feed “{name}”.", { name: p.name }),
      });
    }

    APP.bindActionButtons(host, [
      {
        selector: "#btn-rss-new",
        onClick: () => {
          editingRssName = null;
          editingRssFilters = [];
          rssPreviewData = null;
          setCreatingSection("rss");
          revealEditor("cfg-rss-form", "rss-name");
        },
      },
      {
        selector: "#btn-rss-cancel-edit",
        onClick: () => {
          setCreatingSection(null);
          editingRssName = null;
          editingRssFilters = [];
          invalidateAndRender();
        },
      },
      {
        selector: "#btn-rf-add",
        onClick: () => {
          const patEl = document.getElementById("rf-pattern");
          const pattern = patEl.value.trim();
          if (!pattern) return;
          const score = document.getElementById("rf-score");
          if (!score.disabled && !score.checkValidity()) { score.focus(); return; }
          const dupe_score = score.disabled || !score.value ? null : Number(score.value);
          score.value = "";
          const mode = document.getElementById("rf-dupe-mode");
          const dupe_mode = mode.disabled || !mode.value ? null : mode.value;
          mode.value = "";
          editingRssFilters.push({ dupe_mode, dupe_score, action: document.getElementById("rf-action").value, pattern, category: document.getElementById("rf-cat").value.trim() || null, enabled: true });
          patEl.value = "";
          renderRssRulesList();
        },
      },
      { selector: "#btn-rss-preview-draft", onClick: () => runRssPreview(collectRssParams()) },
      {
        selector: "[data-rss-edit]",
        onClick: (b) => {
          const f = feeds.find((x) => x.name === b.dataset.rssEdit);
          setCreatingSection(null);
          editingRssName = b.dataset.rssEdit;
          editingRssFilters = f ? JSON.parse(JSON.stringify(f.filters || [])) : [];
          revealEditor("cfg-rss-form");
        },
      },
      { selector: "[data-rss-preview]", onClick: (b) => runRssPreview({ name: b.dataset.rssPreview }) },
      { selector: "[data-rss-read]", mode: "rss_read", params: (b) => ({ name: b.dataset.rssRead }), refresh: false, okMsg: (r, b) => I18N.t("“{name}” — RSS items seen: {seen}, queued: {queued}", { name: b.dataset.rssRead, seen: r.data.report.items_seen, queued: (r.data.report.items_enqueued || []).length }) },
      { selector: "[data-rss-force]", mode: "rss_force_download", params: (b) => ({ name: b.dataset.rssForce }), refresh: false, okMsg: (r, b) => I18N.t("“{name}” — matching items queued: {n}", { name: b.dataset.rssForce, n: (r.data.report.items_enqueued || []).length }) },
      { selector: "[data-rss-clear]", confirm: btn => confirmClear(btn, btn.dataset.rssClear), mode: "rss_clear_downloaded", params: (b) => ({ name: b.dataset.rssClear }), refresh: false, okMsg: (r, b) => I18N.t("“{name}” — RSS history entries cleared: {n}", { name: b.dataset.rssClear, n: r.data.cleared }) },
      delBinding("[data-rss-del]", "rssDel", I18N.t("RSS feed"), "del_rss", {
        onDeleted: (name) => { if (editingRssName === name) editingRssName = null; },
      }),
    ]);
  }

  function renderRssPreviewHtml(data) {
    if (!data) return "";
    const decisions = new Map([
      ["downloaded", I18N.t("Already downloaded")],
      ["seen", I18N.t("Previously seen")],
      ["matched", I18N.t("Matches filters")],
      ["rejected", I18N.t("Filtered out")],
      ["initial_skip_matched", I18N.t("Matches, skipped on first check")],
      ["initial_skip_rejected", I18N.t("Filtered out on first check")],
    ]);
    return `<div class="card">
      <div class="row-between">
        <h2>${esc(I18N.t("RSS Rule Preview"))}: ${esc(data.feed_name)} (${data.items.length})</h2>
        <span class="pill">${data.is_first_poll ? I18N.t("First check") : I18N.t("Subsequent check")}</span>
      </div>
      ${(data.url_errors || []).length ? `<div class="banner warn"><span>${esc(I18N.t("URL error(s)"))}: ${data.url_errors.map(([u, e]) => `${esc(u)}: ${esc(e)}`).join(" | ")}</span></div>` : ""}
      ${uiTable({
        headers: [I18N.t("Title"), I18N.t("Decision"), I18N.t("Rule #"), I18N.t("Size"), I18N.t("Effective Cat")],
        rows: data.items.map(
          (it) => `<tr><td data-label="${esc(I18N.t("Title"))}" class="col-job job-title">${esc(it.title)}</td><td data-label="${esc(I18N.t("Decision"))}"><span class="pill ${it.decision === "matched" ? "ok" : it.decision === "initial_skip_matched" ? "info" : ""}">${esc(decisions.get(it.decision) ?? it.decision)}</span></td><td data-label="${esc(I18N.t("Rule #"))}">${it.matched_rule_index != null ? "#" + (it.matched_rule_index + 1) : "—"}</td><td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(it.size_bytes))}</td><td data-label="${esc(I18N.t("Effective Cat"))}">${esc(it.effective_category || I18N.t("Auto (*)"))}</td></tr>`
        ),
      })}
    </div>`;
  }

  CFG.registerSection("categories", renderCategories, {
    extraHash: (_st, creatingFlag) => `${creatingFlag}|${editingCatName}`,
    onReset: () => {
      editingCatName = null;
    },
  });

  CFG.registerSection("sorting", renderSorting, {
    extraHash: (_st, creatingFlag) => creatingFlag,
  });

  CFG.registerSection("notify", renderNotifications, {
    extraHash: (st, creatingFlag) => `${creatingFlag}|${String((st.notificationsLog || []).length)}`,
  });

  CFG.registerSection("scheduling", renderScheduling, {
    extraHash: (_st, creatingFlag) => creatingFlag,
  });

  CFG.registerSection("rss", renderRss, {
    extraHash: (_st, creatingFlag) =>
      `${creatingFlag}|${editingRssName}|${JSON.stringify(editingRssFilters)}|${rssPreviewData ? JSON.stringify(rssPreviewData) : ""}`,
    onReset: () => {
      editingRssName = null;
      editingRssFilters = [];
      rssPreviewData = null;
    },
    getDraftState: () => editingRssFilters,
  });
})();
