(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const SHARED = window.NZB_VIEWS_SHARED;
  const { esc, uiField, uiSelect, uiCheck, uiOptions, openDeleteConfirmModal, createSelectionController } = APP;
  const { postAndRefresh, syncCatFilter, openCatFilterMenu, cssEsc, isPasswordFailure } = SHARED;

  let lastQueueBodyHtml = null;
  let lastFilesLayout = null;
  let lastFileProgress = [];
  const selectedQueueMeta = new Map();
  let activeQueueDrag = null;
  let pendingQueueRenderAfterDrag = false;

  const inlinePw = SHARED.createInlinePasswordController({
    scope: "q",
    tbodyId: "queue-body",
    render: renderQueue,
    onClearError: () => {
      lastQueueBodyHtml = null;
    },
    onSubmit: submitQueueInlinePassword,
  });

  function progressHint(slot) {
    const health = slot.download_health;
    const parts = [];
    if (Number.isFinite(health?.health_percent)) {
      const data = { pct: health.health_percent.toFixed(2), n: health.missing_articles };
      parts.push(I18N.t("Health {pct}% · missing articles: {n}", data));
      if (Number.isFinite(health.estimated_critical_percent)) {
        parts.push(I18N.t("Estimated critical level: {pct}%", { pct: health.estimated_critical_percent.toFixed(2) }));
      }
    }
    if (slot.direct_unpack) parts.push(I18N.t("directUnpackProgress", { progress: slot.direct_unpack }));
    return parts.join("\n");
  }

  function canSlotMoveUp(slot, totalCount, fallbackIdx = -1) {
    if (!slot || slot.status === "Fetching") return false;
    if (typeof slot.can_move_up === "boolean") return slot.can_move_up;
    void totalCount;
    const idx = slot.index != null ? Number(slot.index) : fallbackIdx >= 0 ? fallbackIdx : 0;
    return idx > 0;
  }

  function canSlotMoveDown(slot, totalCount, fallbackIdx = -1) {
    if (!slot || slot.status === "Fetching") return false;
    if (typeof slot.can_move_down === "boolean") return slot.can_move_down;
    const idx = slot.index != null ? Number(slot.index) : fallbackIdx >= 0 ? fallbackIdx : 0;
    return idx < Math.max(0, Number(totalCount || 0) - 1);
  }

  function queueSlotNeedsPassword(slot) {
    if (!slot) return false;
    if (typeof slot.needs_password === "boolean") return slot.needs_password;
    return slot.status === "Paused" && isPasswordFailure(slot.fail_message);
  }

  function captureActiveDragHandle(tbody) {
    const ae = document.activeElement;
    if (!ae || !ae.dataset || !ae.dataset.dragId) return null;
    if (tbody && typeof tbody.contains === "function" && !tbody.contains(ae)) return null;
    return String(ae.dataset.dragId);
  }

  function focusQueueDragHandle(tbody, id) {
    if (!id) return;
    const scoped =
      tbody && typeof tbody.querySelector === "function"
        ? tbody.querySelector(`.q-drag-handle[data-drag-id="${cssEsc(id)}"]`)
        : null;
    const el =
      (scoped && scoped.dataset && scoped.dataset.dragId === id ? scoped : null) ||
      document.querySelector(`.q-drag-handle[data-drag-id="${cssEsc(id)}"]`);
    if (!el || el.disabled || typeof el.focus !== "function") return;
    try {
      el.focus({ preventScroll: true });
    } catch {
      try {
        el.focus();
      } catch {}
    }
  }

  function localizeQueueMoveError(raw) {
    const s = typeof raw === "string" ? raw.trim() : "";
    if (!s) return "";
    if (/priority tier/i.test(s)) {
      return I18N.t("Cannot reorder across different priority tiers; change priority first.");
    }
    return I18N.message(s);
  }

  function clearQueueDropIndicators(tbody) {
    if (!tbody || typeof tbody.querySelectorAll !== "function") return;
    tbody.querySelectorAll(".q-drop-before, .q-drop-after, .q-drop-invalid").forEach((el) => {
      el.classList.remove("q-drop-before", "q-drop-after", "q-drop-invalid");
    });
  }

  function finishQueueDrag(tbody, flushDeferred = true) {
    if (tbody && typeof tbody.querySelectorAll === "function") {
      tbody.querySelectorAll(".q-dragging, .q-drop-before, .q-drop-after, .q-drop-invalid").forEach((el) => {
        el.classList.remove("q-dragging", "q-drop-before", "q-drop-after", "q-drop-invalid");
      });
    }
    activeQueueDrag = null;
    if (flushDeferred && pendingQueueRenderAfterDrag) {
      pendingQueueRenderAfterDrag = false;
      renderQueue();
    }
  }

  async function submitQueueInlinePassword(id, rawPw, reqIdentitySeq, { fail, clear }) {
    const slots = (APP.state.queue && APP.state.queue.slots) || [];
    const slot = slots.find((s) => s.nzo_id === id);
    const res = await APP.apiRequest("retry", { value: id, password: rawPw }, { method: "POST" });
    if (res.stale || APP.getIdentitySeq() !== reqIdentitySeq || res.httpStatus === 401 || res.status === 401) return;
    if (!res.ok) {
      fail(res.error);
      return;
    }
    clear();
    APP.showToast(
      I18N.t("Password saved; resuming “{name}”", { name: slot?.filename || I18N.t("Job") }),
      "ok"
    );
    if (APP.getIdentitySeq() !== reqIdentitySeq) return;
    await APP.refreshActiveView(true);
  }

  function syncQueueBatchControls(cats) {
    const catSel = document.getElementById("q-batch-cat");
    if (catSel) {
      const catList = Array.isArray(cats) && cats.length ? cats : ["*"];
      const lang = I18N.renderKey();
      const sig = `${lang}|${catList.join("\0")}`;
      if (catSel.dataset.sig !== sig) {
        const prev = catSel.value;
        const selected = catList.includes(prev) ? prev : catList[0];
        catSel.dataset.sig = sig;
        catSel.innerHTML = uiOptions(
          catList.map((c) => [c, c === "*" ? I18N.t("Default (*)") : c]),
          selected
        );
        catSel.value = selected;
      }
    }
    const prioSel = document.getElementById("q-batch-prio");
    if (prioSel) {
      const lang = I18N.renderKey();
      if (prioSel.dataset.sig !== lang) {
        const prev = prioSel.value !== "" && prioSel.value != null ? String(prioSel.value) : "0";
        prioSel.dataset.sig = lang;
        prioSel.innerHTML = APP.priorityOptions({ selected: prev, withCode: false });
        prioSel.value = prev;
      }
    }
  }

  function renderQueue() {
    const st = APP.state;
    const panel = document.getElementById("panel-queue");
    if (!panel || panel.hidden) return;
    if (st.authStatus === "scoped_nzb_only") return;

    const q = st.queue;
    const prefs = window.NZB_PREFS.get();
    const tbody = document.getElementById("queue-body");
    const summaryEl = document.getElementById("queue-summary");
    const sortHint = document.getElementById("queue-auto-sort");
    if (sortHint) {
      const mode = q?.auto_sort;
      const order = mode === "remaining asc" ? I18N.t("Most progress first (every 30 s)")
        : mode === "remaining_bytes asc" ? I18N.t("Least remaining data first (every 30 s)") : "";
      const show = order && (q.noofslots_total ?? q.slots?.length ?? 0) > 1;
      sortHint.hidden = !show;
      const text = show ? I18N.t("{order} · Automatic sorting may override manual moves.", { order }) : "";
      if (sortHint.textContent !== text) sortHint.textContent = text;
    }
    const live = document.getElementById("queue-postproc");
    if (live) {
      const rows = q?.postproc_progress || [];
      live.hidden = !rows.length;
      live.innerHTML = rows.map(({ nzo_id, filename, progress }) => `
        <div class="pp-live-item">
          <div class="pp-job"><span class="pill info">${esc(I18N.stageLabel(progress.stage))}</span>
            <strong dir="auto">${esc(I18N.jobText(filename))}</strong>
          </div>
          <div class="pp-readout">${SHARED.postprocReadout(progress, "queue-pp:" + nzo_id)}</div>
        </div>`).join("");
    }
    const pagerEl = document.getElementById("queue-pager");
    const selBar = document.getElementById("queue-selection-bar");

    syncCatFilter(document.getElementById("queue-cat-filter"), st.cats, st.queueCat, () => {
      st.queueCat = "*";
      st.queuePage = 0;
      APP.refreshActiveView(true);
    });

    if (!q) {
      const loadingHtml = `<tr><td colspan="8" class="muted">${esc(I18N.t("Loading queue..."))}</td></tr>`;
      if (tbody && lastQueueBodyHtml !== loadingHtml) {
        lastQueueBodyHtml = loadingHtml;
        tbody.innerHTML = loadingHtml;
      }
      return;
    }

    const slots = q.slots || [];
    const filteredCount = Number(q.noofslots ?? slots.length);
    const totalCount = Number(q.noofslots_total ?? filteredCount);
    const pageSize = Math.max(1, Number(prefs.queuePageSize || 20));
    const totalPages = Math.max(1, Math.ceil(filteredCount / pageSize));
    if (st.queuePage >= totalPages) {
      st.queuePage = Math.max(0, totalPages - 1);
    }

    const qSlotById = new Map(slots.map((s) => [s.nzo_id, s]));
    for (const id of Array.from(selectedQueueMeta.keys())) {
      if (!st.selectedQueueIds.has(id)) selectedQueueMeta.delete(id);
    }
    slots.forEach((s, idx) => {
      if (st.selectedQueueIds.has(s.nzo_id)) {
        selectedQueueMeta.set(s.nzo_id, {
          priority: String(s.priority || "Normal"),
          status: s.status,
          index: Number(s.index ?? idx),
        });
      }
    });
    inlinePw.prune(qSlotById, totalCount, queueSlotNeedsPassword);

    if (summaryEl) {
      const count = filteredCount !== totalCount
        ? I18N.t("filteredQueueCount", { matched: filteredCount, total: totalCount })
        : slots.length < totalCount
        ? I18N.t("queueCount", { shown: slots.length, total: totalCount })
        : I18N.t("jobCount", { n: totalCount });
      summaryEl.textContent = totalCount > 0 ? `${count} · ${I18N.formatBytes(q.bytes_total)}` : "";
    }

    if (selBar) {
      const n = st.selectedQueueIds.size;
      selBar.hidden = n === 0;
      const merge = document.getElementById("btn-q-merge");
      if (merge) merge.disabled = n < 2 || n > 32;
      const cnt = document.getElementById("queue-sel-count");
      if (cnt) cnt.textContent = I18N.t("{n} jobs selected", { n });
      syncQueueBatchControls(st.cats);
    }

    // Update table header extra columns
    document.querySelectorAll(".q-extra-col").forEach((el) => {
      el.classList.toggle("hide-col", !prefs.extraColumns);
    });

    if (tbody) {
      const nextQueueHtml = !slots.length
        ? (() => {
            const ppJobs = Number(q.pp_waiting || 0) + Number(q.pp_running || 0);
            const filtered = totalCount > 0 || !!st.queueSearch || (st.queueCat && st.queueCat !== "*");
            if (!filtered && !ppJobs) {
              return `<tr><td colspan="8" class="queue-empty">
                <strong>${esc(I18N.t("Queue is empty."))}</strong>
                <p class="muted">${esc(I18N.t("Drop NZB files here or add a download from Search."))}</p>
                <div class="row">
                  <button type="button" data-q-act="add">${esc(I18N.t("navAdd"))}</button>
                  <button type="button" class="secondary" data-q-act="search">${esc(I18N.t("navSearch"))}</button>
                </div>
              </td></tr>`;
            }
            const msg = filtered
                ? I18N.t("No queue jobs match the current search/category filter.")
                : I18N.t("Queue empty. Post-processing {n} jobs (see History).", { n: ppJobs });
            return `<tr><td colspan="8" class="muted">${esc(msg)}</td></tr>`;
          })()
        : slots
            .map((s, rowIdx) => {
              const checked = st.selectedQueueIds.has(s.nzo_id);
              const activity = s.activity || s.status;
              const stage = s.standby ? I18N.t("Standby") : I18N.stageLabel(activity);
              const showTransferProgress = ["Downloading", "Queued", "Paused", "Grabbing", "Fetching"].includes(activity);
              const pillClass =
                s.status === "Paused"
                  ? "warn"
                  : s.status === "Downloading" || s.status === "Fetching" || s.status === "Extracting" || s.status === "Verifying" || s.status === "Repairing"
                  ? "info"
                  : s.status === "Failed"
                  ? "danger"
                  : "";
              const total = s.bytes_total;
              const done = s.bytes_downloaded;
              const left = s.bytes_left;
              const unknownTotal = !(total > 0);
              const pct = unknownTotal ? 0 : Math.min(100, Math.floor(done / total * 1000) / 10);
              const speed = q.sampledAtMs != null && Number.isFinite(s.rate?.bps)
                ? I18N.formatSpeed(s.rate.bps, Number(q.speedlimit_abs || 0)) : "—";
              let progressText = I18N.t("downloadedSize", { size: I18N.formatBytes(done) });
              // An ETA only means something for a job that will actually move; paused and
              // waiting rows leave the estimate blank.
              let etaText = "";
              if (showTransferProgress) {
                progressText = unknownTotal ? I18N.t("unknownSize") : I18N.t("downloadProgress", {
                  pct, done: I18N.formatBytes(done), total: I18N.formatBytes(total),
                });
                if (!unknownTotal && left <= 0) etaText = I18N.formatEta("0:00:00", q.etaSampleMs);
                else if (!unknownTotal && s.rate?.etaBps >= 1) etaText = I18N.formatEta(Math.ceil(left / s.rate.etaBps), q.etaSampleMs);
                else if (!unknownTotal && !s.rate && !q.paused && !q.quota_paused && q.eta_known && s.status !== "Paused" && s.timeleft) etaText = I18N.formatEta(s.timeleft, q.etaSampleMs);
                else if (activity === "Downloading" && (!s.rate || s.rate.etaBps != null)) etaText = I18N.t("etaUnknown");
              }
              if (s.postproc_progress) {
                // Recovery-volume fetching is a post-processing batch. The
                // ordinary queue's ETA would include unrelated reserve volumes.
                etaText = Number.isFinite(s.postproc_progress.eta_secs)
                  ? I18N.formatEta(s.postproc_progress.eta_secs, q.etaSampleMs) : "";
              }
              const prio = String(s.priority || "Normal");
              const prioHtml = prio !== "Normal" && prio !== "Paused" ? ` <span class="pill">${esc(I18N.priority(prio))}</span>` : "";
              const labelsHtml = (s.labels || []).map((l) => `<span class="pill warn">${esc(l)}</span>`).join(" ");
              const pwBadge = s.password ? `<span class="pill">PW</span>` : "";
              const isPaused = s.status === "Paused";
              // A PAR2 volume fetch belongs to post-processing: it can be aborted, not paused,
              // moved or deleted from the queue.
              const isFetching = s.status === "Fetching";
              const name = esc(I18N.jobText(s.filename));
              const hint = progressHint(s);
              const hintAttrs = hint
                ? `id="q-progress-${esc(s.nzo_id)}" data-cursor-hint="${esc(hint)}" tabindex="0" aria-label="${esc(I18N.t("Progress"))} · ${name}"`
                : "";
              const barAttrs = hint
                ? `${hintAttrs} role="progressbar"${unknownTotal ? "" : ` aria-valuenow="${pct}"`}`
                : 'aria-hidden="true"';
              const menuKey = `q:${s.nzo_id}`;
              const menuBtn = `<button type="button" class="ghost icon-btn sm" data-q-act="menu" data-id="${esc(s.nzo_id)}" data-menu-key="${esc(menuKey)}" aria-haspopup="menu" aria-expanded="${APP.isMenuOpen(menuKey) ? "true" : "false"}" aria-label="${esc(I18N.t("More actions"))} ${name}" title="${esc(I18N.t("More actions"))}"><svg class="icon" aria-hidden="true"><use href="#i-more"/></svg></button>`;
              const actionsHtml = isFetching
                ? menuBtn
                : `${
                    isPaused
                      ? `<button type="button" class="ghost icon-btn sm" data-q-act="resume" data-id="${esc(s.nzo_id)}" aria-label="${esc(I18N.t("resumeDownloads"))} ${name}" title="${esc(I18N.t("resumeDownloads"))}"><svg class="icon" aria-hidden="true"><use href="#i-play"/></svg></button>`
                      : `<button type="button" class="ghost icon-btn sm" data-q-act="pause" data-id="${esc(s.nzo_id)}" aria-label="${esc(I18N.t("pauseDownloads"))} ${name}" title="${esc(I18N.t("pauseDownloads"))}"><svg class="icon" aria-hidden="true"><use href="#i-pause"/></svg></button>`
                  }${menuBtn}`;
              const cat = s.cat && s.cat !== "*" ? esc(s.cat) : "";
              const meta = [labelsHtml, pwBadge].filter(Boolean).join(" ");
              const script = s.script && s.script !== "None" && s.script !== "Default" ? s.script : "";
              const canUp = canSlotMoveUp(s, totalCount, rowIdx);
              const canDown = canSlotMoveDown(s, totalCount, rowIdx);
              const canReorderRow = !isFetching && (canUp || canDown);
              const needsPw = queueSlotNeedsPassword(s);
              const inlinePwHtml = needsPw
                ? inlinePw.renderHtml(s.nzo_id, I18N.t("Enter Password & Resume"), I18N.t("resumeDownloads"))
                : "";
              const dragTitle = esc(I18N.t("Drag to reorder (or use Arrow keys)"));
              return `
                <tr data-nzo-id="${esc(s.nzo_id)}" data-prio="${esc(prio)}" data-movable="${!isFetching ? "1" : "0"}" class="${checked ? "selected-row" : ""}">
                  <td data-label="${esc(I18N.t("Select"))}">
                    <button type="button" class="plain q-drag-handle" data-drag-id="${esc(s.nzo_id)}" draggable="${canReorderRow ? "true" : "false"}" ${canReorderRow ? "" : "disabled"} aria-label="${dragTitle} ${name}" title="${dragTitle}"><svg class="icon" aria-hidden="true"><use href="#i-grip"/></svg></button>
                    <input type="checkbox" class="q-select" data-nzo-id="${esc(s.nzo_id)}" aria-label="${esc(I18N.t("Select"))} ${name}" ${checked ? "checked" : ""} />
                  </td>
                  <td data-label="${esc(I18N.t("Job"))}">
                    <div class="job-title" id="q-title-${esc(s.nzo_id)}" data-live-hint>${name}</div>
                    ${meta ? `<div class="job-meta">${meta}</div>` : ""}
                    ${s.fail_message ? `<div class="field-error">${esc(I18N.jobText(s.fail_message))}</div>` : ""}
                    ${inlinePwHtml}
                  </td>
                  <td data-label="${esc(I18N.t("Stage"))}"><span class="pill ${pillClass}">${esc(stage)}</span>${prioHtml}</td>
                  <td data-label="${esc(I18N.t("Category"))}"${s.cat && s.cat !== "*" ? "" : ` class="cell-empty"`}>${cat}</td>
                  <td data-label="${esc(I18N.t("Progress"))}">
                    <div${!showTransferProgress && hint ? ` role="group" ${hintAttrs}` : ""}>${esc(progressText)}</div>
                    ${Number.isFinite(s.postproc_progress?.bytes_per_sec) ? `<div class="muted">${esc(I18N.formatSpeed(s.postproc_progress.bytes_per_sec))}</div>` : ""}
                    ${showTransferProgress ? `<div class="progress-bar" ${barAttrs}><div class="progress-fill ${unknownTotal ? "indeterminate" : ""}" style="width:${unknownTotal ? 40 : pct}%"></div></div>` : ""}
                    ${activity === "Downloading" && speed !== "—" ? `<div class="muted queue-speed">${esc(I18N.t("downloadSpeed", { speed }))}</div>` : ""}
                  </td>
                  <td data-label="${esc(I18N.etaLabel())}"${etaText ? "" : ` class="cell-empty"`}>${esc(etaText)}</td>
                  <td data-label="${esc(I18N.t("Age / Script"))}" class="q-extra-col ${prefs.extraColumns ? "" : "hide-col"} col-hide-sm">
                    <div>${esc(s.avg_age || "")}</div>
                    ${script ? `<div class="muted">${esc(script)}</div>` : ""}
                  </td>
                  <td data-label="" class="col-actions">
                    <div class="row-actions">
                      ${actionsHtml}
                    </div>
                  </td>
                </tr>
              `;
            })
            .join("");
      if (activeQueueDrag) {
        pendingQueueRenderAfterDrag = true;
      } else if (inlinePw.deferRenderIfComposing(tbody)) {
        // Defer DOM replacement until IME composition ends.
      } else if (nextQueueHtml !== lastQueueBodyHtml) {
        const savedPwSel = inlinePw.captureSelection(tbody);
        const savedDragId = savedPwSel ? null : captureActiveDragHandle(tbody);
        const focused = document.activeElement;
        const progressId = focused?.dataset?.cursorHint && tbody.contains(focused) ? focused.id : null;
        lastQueueBodyHtml = nextQueueHtml;
        tbody.innerHTML = nextQueueHtml;
        inlinePw.restoreSelection(tbody, savedPwSel);
        if (savedDragId) focusQueueDragHandle(tbody, savedDragId);
        if (progressId) document.getElementById(progressId)?.focus({ preventScroll: true });
      }
    }

    if (pagerEl) {
      pagerEl.hidden = totalPages <= 1;
      if (pagerEl.hidden) pagerEl.replaceChildren();
      else APP.renderPagePager(pagerEl, "q", "queuePage", totalPages);
    }

    renderFilesDrawer();
  }

  let pendingFileEdit = null;

  function supportsFileAction(f, action) {
    if (!f.editable) return false;
    if (action === "retry") return !f.is_par2_recovery && (f.status === "finished" || f.segments_verified || f.segments_failed || f.segments_missing);
    if (f.status === "finished") return false;
    if (action === "pause") return !f.paused && !f.is_par2_recovery;
    if (action === "resume") return f.paused;
    return true;
  }

  function syncSplitAction() {
    const files = APP.state.openFilesData || [];
    const selected = files.filter(f => APP.state.selectedFileIds.has(f.nzf_id));
    const disable = (name, condition) => {
      const btn = document.getElementById("btn-files-" + name);
      if (btn) btn.disabled = !!pendingFileEdit || !selected.length || condition;
    };
    disable("split", selected.length >= files.length || selected.some(f => !f.editable || f.status === "finished"));
    disable("move-top", selected.some(f => !supportsFileAction(f, "top")));
    disable("delete-sel", selected.length >= files.length || selected.some(f => !supportsFileAction(f, "del")));
    for (const act of ["pause", "resume"]) disable(act, !selected.some(f => supportsFileAction(f, act)));
  }

  async function editFiles(jobId, ids, action) {
    if (!jobId || jobId !== APP.state.openFilesJobId || pendingFileEdit || !ids.length) return;
    const token = {};
    pendingFileEdit = token;
    renderFilesDrawer();
    try {
      const moving = ["top", "up", "down"].includes(action);
      const r = moving
        ? await APP.apiRequest("move_nzf_bulk", { value: jobId, nzf_ids: ids.join(","), dir: action, size: 1 }, { method: "POST" })
        : await APP.apiRequest("queue", { name: action + "_nzf", value: jobId, value2: ids.join(",") }, { method: "POST" });
      if (pendingFileEdit !== token || r.stale || APP.state.openFilesJobId !== jobId) return;
      if (!r.ok) APP.showToast(r.data?.code === "file_edit_conflict" ? I18N.t("The job or selection changed. Check the file list and try again.") : r.error, "danger", true);
      else ids.forEach(id => APP.state.selectedFileIds.delete(id));
      await APP.refreshActiveView(true);
    } finally {
      if (pendingFileEdit === token) {
        pendingFileEdit = null;
        renderFilesDrawer();
      }
    }
  }

  function fileStatus(f) {
    const label = f.status === "finished" ? "Completed" : f.paused ? "Paused" : f.on_demand ? "On demand" : "";
    const status = label ? `<span class="pill">${esc(I18N.t(label))}</span>` : "";
    const parts = f.segments_total ? `<div class="muted">${esc(I18N.t("Verified parts: {done}/{total}", { done: f.segments_verified, total: f.segments_total }))}</div>` : "";
    const errors = f.segments_missing || f.segments_failed
      ? `<div class="warn">${esc(I18N.t("Missing: {missing} · Failed: {failed}", { missing: f.segments_missing, failed: f.segments_failed }))}</div>` : "";
    return status + parts + errors || "—";
  }

  function renderFilesDrawer() {
    const st = APP.state;
    const drawer = document.getElementById("files-drawer");
    if (!drawer) return;
    if (!st.openFilesJobId) {
      drawer.hidden = true;
      return;
    }
    drawer.hidden = false;
    const valid = new Set((st.openFilesData || []).map(f => f.nzf_id));
    for (const id of st.selectedFileIds) if (!valid.has(id)) st.selectedFileIds.delete(id);
    drawer.setAttribute("aria-busy", String(!!pendingFileEdit || !st.openFilesData));
    syncSplitAction();
    const titleEl = document.getElementById("files-job-id");
    if (titleEl) titleEl.textContent = I18N.jobText(st.queue?.slots?.find(item => item.nzo_id === st.openFilesJobId)?.filename || I18N.t("Job"));
    const skipSel = document.getElementById("btn-files-delete-sel");
    if (skipSel) skipSel.title = I18N.t("fileSkipHint");
    const tbody = document.getElementById("files-body");
    const files = st.openFilesData || [];
    if (!tbody) return;
    // Preserve row controls, selected filenames and keyboard focus on progress
    // ticks. Rebuild only if the order, labels or available actions changed.
    const layout = JSON.stringify([I18N.renderKey(), !!pendingFileEdit, !!st.openFilesData,
      files.map(f => [f.nzf_id, f.filename, f.bytes, f.editable, f.status, f.paused,
        f.is_par2_recovery, !!supportsFileAction(f, "retry")])]);
    const progress = files.map(f => [I18N.formatBytes(f.bytes_left), fileStatus(f)]);
    if (layout === lastFilesLayout && tbody.rows?.length === files.length) {
      files.forEach((f, idx) => {
        const cells = tbody.rows[idx].cells;
        const select = cells[0].firstElementChild;
        const checked = st.selectedFileIds.has(f.nzf_id);
        if (select.checked !== checked) select.checked = checked;
        if (lastFileProgress[idx][0] !== progress[idx][0]) cells[3].textContent = progress[idx][0];
        if (lastFileProgress[idx][1] !== progress[idx][1]) cells[4].firstElementChild.innerHTML = progress[idx][1];
      });
      lastFileProgress = progress;
      return;
    }
    const focused = document.activeElement;
    const focus = focused && tbody.contains?.(focused) ? focused.dataset : null;
    const nextFilesHtml = !files.length
      ? `<tr><td colspan="6" class="muted">${esc(I18N.t(st.openFilesData ? "No active files for this job." : "loading"))}</td></tr>`
      : files
          .map((f, idx) => {
            const checked = st.selectedFileIds.has(f.nzf_id);
            const action = (key, label, disabled = false, icon = "") => {
              if (!supportsFileAction(f, key)) return "";
              const title = esc(I18N.t(label));
              const hint = key === "del" ? esc(I18N.t("fileSkipHint")) : title;
              return `<button type="button" class="secondary sm${key === "del" ? " danger" : ""}" data-f-act="${key}" data-nzf="${esc(f.nzf_id)}" title="${hint}" aria-label="${title} · ${esc(f.filename)}" ${disabled || pendingFileEdit ? "disabled" : ""}>${icon || title}</button>`;
            };
            return `
              <tr>
                <td data-label="${esc(I18N.t("Select"))}"><input type="checkbox" class="f-select" ${!f.editable || pendingFileEdit ? "disabled" : ""} data-nzf-id="${esc(f.nzf_id)}" aria-label="${esc(I18N.t("Select"))} ${esc(f.filename)}" ${checked ? "checked" : ""} /></td>
                <td data-label="${esc(I18N.t("Filename"))}" class="mono">${esc(f.filename)}</td>
                <td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(f.bytes))}</td>
                <td data-label="${esc(I18N.t("transferRemaining"))}">${esc(progress[idx][0])}</td>
                <td data-label="${esc(I18N.t("metricStatus"))}"><div class="file-progress">${progress[idx][1]}</div></td>
                <td data-label="${esc(I18N.t("Actions"))}">
                  <div class="action-group">
                    ${action("pause", "Pause")}${action("resume", "Resume")}
                    ${action("top", "Top", !idx)}${action("up", "Move up", !idx, "↑")}${action("down", "Move down", idx === files.length - 1, "↓")}
                    ${action("retry", "Download again")}
                    ${action("del", "fileSkip", files.length < 2)}
                  </div>
                </td>
              </tr>
            `;
          })
          .join("");
    tbody.innerHTML = nextFilesHtml;
    lastFilesLayout = layout;
    lastFileProgress = progress;
    // A sibling finishing can change the action set. Follow the same file
    // and action only if focus was already inside this table.
    if (focus?.nzfId || focus?.nzf) {
      const selector = focus.nzfId
        ? `input[data-nzf-id="${cssEsc(focus.nzfId)}"]`
        : `button[data-f-act="${cssEsc(focus.fAct)}"][data-nzf="${cssEsc(focus.nzf)}"]`;
      tbody.querySelector(selector)?.focus({ preventScroll: true });
    }
  }

  function openEditJobModal(slot, triggerEl) {
    const st = APP.state;
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      ${uiField({ id: "edit-job-name", label: I18N.t("Job Name"), value: slot.filename })}
      ${uiField({ id: "edit-job-pw", type: "password", autocomplete: "new-password", label: I18N.t("Archive Password"), value: slot.password || "", placeholder: I18N.t("Leave empty for none") })}
      <div class="grid-2">
        ${uiSelect({ id: "edit-job-cat", label: I18N.t("Category"), options: st.cats, selected: slot.cat })}
        ${uiSelect({ id: "edit-job-prio", label: I18N.t("Priority"), optionsHtml: APP.priorityOptions({ selected: slot.priority, withCode: false, matchLabel: true }) })}
        ${uiSelect({ id: "edit-job-pp", label: I18N.t("postProcessing"), optionsHtml: APP.ppOptions({ selected: Number(slot.pp) }) })}
        ${uiSelect({ id: "edit-job-script", label: I18N.t("Script"), options: I18N.scriptOptions(st.scripts), selected: slot.script || "None" })}
      </div>
    `;
    APP.openModal({
      title: I18N.t("Edit job: {name}", { name: slot.filename }),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        {
          label: I18N.t("Save Changes"),
          className: "primary",
          id: "modal-save-job",
          onClick: async () => {
            const newName = document.getElementById("edit-job-name").value.trim();
            const newPw = document.getElementById("edit-job-pw").value;
            const newCat = document.getElementById("edit-job-cat").value;
            const calls = [];
            if (newName && (newName !== slot.filename || newPw !== (slot.password || ""))) {
              calls.push({ name: "rename", value: slot.nzo_id, value2: newName, value3: newPw });
            }
            if (newCat !== slot.cat) calls.push({ name: "change_cat", value: slot.nzo_id, value2: newCat });
            calls.push(
              { name: "priority", value: slot.nzo_id, value2: document.getElementById("edit-job-prio").value },
              { name: "change_opts", value: slot.nzo_id, value2: document.getElementById("edit-job-pp").value },
              { name: "change_script", value: slot.nzo_id, value2: document.getElementById("edit-job-script").value }
            );
            const errs = [];
            for (const params of calls) {
              const r = await APP.apiRequest("queue", params, { method: "POST" });
              if (!r.ok) errs.push(r.error);
            }
            if (errs.length) {
              APP.showToast(I18N.t("Job update failed: {error}", { error: errs.join("; ") }), "danger", true);
              return true;
            }
            APP.showToast(I18N.t("Updated {name}", { name: newName || slot.filename }), "ok");
            await APP.refreshActiveView(true);
          },
        },
      ],
    });
  }

  /* Queue Delete Confirmation Modal */
  async function confirmQueueDelete(ids, names, triggerEl, paths = []) {
    const idList = Array.from(ids);
    if (!idList.length) return;
    const value = idList.join(",");
    const preview = await APP.apiRequest("queue", { name: "delete_preview", value },
      { method: "POST", channel: "queue-delete-preview" });
    if (preview.stale || document.getElementById("panel-queue")?.hidden ||
        document.getElementById("active-modal-backdrop")) return;
    // Unknown jobs and older servers keep the full confirmation.
    const pristine = new Set(preview.ok && Array.isArray(preview.data?.pristine_ids) ? preview.data.pristine_ids : []);
    const fileIds = idList.filter(id => !pristine.has(id));
    const simple = !fileIds.length;
    const mixed = !simple && fileIds.length < idList.length;
    openDeleteConfirmModal({
      title: I18N.t("Confirm deletion ({n})", { n: idList.length }),
      headerHtml: `<p>${esc(I18N.t("Remove {n} jobs from the active queue?", { n: idList.length }))}</p>`,
      names,
      paths: paths.filter((_, i) => !pristine.has(idList[i])),
      pathHeadingHtml: `${esc(I18N.t("Working folders deleted if selected"))}`,
      optionsHtml: simple ? "" :
        (mixed ? `<p>${esc(I18N.t("File options apply to {n} jobs.", { n: fileIds.length }))}</p>` : "") +
        uiCheck({ type: "radio", name: "q-del-mode", value: "0", checked: true, labelHtml: `<strong>${esc(I18N.t("Remove from queue only"))}</strong> ${esc(I18N.t("— keep downloaded working files on disk"))}` }) +
        uiCheck({ type: "radio", name: "q-del-mode", value: "1", labelHtml: `<strong>${esc(I18N.t("Remove from queue AND delete working files on disk"))}</strong>` }),
      feedbackId: "q-del-feedback",
      cancelId: "modal-cancel-delete",
      confirmId: "modal-confirm-delete",
      confirmLabel: I18N.t("Confirm Delete"),
      triggerEl,
      mode: "queue",
      buildParams: (wrap) => ({
        name: "delete", value,
        del_files: simple ? "0" : wrap.querySelector('input[name="q-del-mode"]:checked').value,
        ...(mixed ? { delete_file_ids: fileIds.join(",") } : {}),
      }),
      partialRecordLabel: I18N.t("queue record removed, but disk files NOT deleted"),
      defaultErrMsg: I18N.t("Delete failed"),
      onError: (res) => {
        const failedSet = new Set((res.data && res.data.failed_ids) || idList);
        for (const id of idList) if (!failedSet.has(id)) APP.state.selectedQueueIds.delete(id);
      },
      onSuccess: () => {
        for (const id of idList) APP.state.selectedQueueIds.delete(id);
        if (APP.state.openFilesJobId && idList.includes(APP.state.openFilesJobId)) {
          APP.state.openFilesJobId = null;
          APP.state.openFilesData = null;
        }
      },
      okMsg: (delFiles) => simple || mixed ? I18N.t("Removed {n} jobs.", { n: idList.length }) :
        delFiles === "1"
          ? I18N.t("Deleted {n} jobs and their working files.", { n: idList.length })
          : I18N.t("Removed {n} jobs. Working files kept.", { n: idList.length }),
    });
  }

  /* ==================== QUEUE ROW ACTIONS ==================== */
  async function runQueueAction(act, id, trigger) {
    const slots = (APP.state.queue && APP.state.queue.slots) || [];
    const slot = slots.find((s) => s.nzo_id === id);
    if (act === "pause" || act === "resume") {
      await postAndRefresh("queue", { name: act, value: id });
    } else if (act === "edit" && slot) {
      openEditJobModal(slot, trigger);
    } else if (act === "files") {
      APP.state.openFilesJobId = id;
      APP.state.selectedFileIds.clear();
      APP.state.openFilesData = null;
      renderFilesDrawer();
      const r = await APP.apiRequest("get_files", { value: id }, { channel: "files" });
      if (r.stale || APP.state.openFilesJobId !== id) return;
      if (r.ok) {
        APP.state.openFilesData = r.data.files || [];
        renderFilesDrawer();
        const drawer = document.getElementById("files-drawer");
        if (drawer) drawer.scrollIntoView({ block: "start", behavior: "smooth" });
      } else {
        APP.state.openFilesJobId = null;
        renderFilesDrawer();
        APP.showToast(r.error, "danger", true);
      }
    } else if (act === "up" || act === "down" || act === "top" || act === "bottom") {
      await postAndRefresh("queue", { name: "move", value: id, value2: act });
    } else if (act === "inline-pw") {
      inlinePw.open(id);
    } else if (act === "cancel-pp") {
      await postAndRefresh("cancel_pp", { value: id }, I18N.t("abortPostProcSent"));
    } else if (act === "delete") {
      confirmQueueDelete([id], [slot?.filename || I18N.t("Job")], trigger, [slot ? slot.work_dir || "" : ""]);
    }
  }

  function openQueueRowMenu(trigger, id) {
    const q = APP.state.queue || {};
    const slots = q.slots || [];
    const slotIdx = slots.findIndex((s) => s.nzo_id === id);
    const slot = slotIdx >= 0 ? slots[slotIdx] : null;
    if (!slot) return;
    const run = (act) => (t) => runQueueAction(act, id, t);
    if (slot.status === "Fetching") {
      APP.openMenu(trigger, [
        { label: I18N.t("showFiles"), onSelect: run("files") },
        { sep: true },
        { label: I18N.t("abortPostProc"), hint: "", tone: "danger", onSelect: run("cancel-pp") },
      ], { label: slot.filename });
      return;
    }
    const totalCount = Number(q.noofslots_total ?? q.noofslots ?? slots.length);
    const canUp = canSlotMoveUp(slot, totalCount, slotIdx);
    const canDown = canSlotMoveDown(slot, totalCount, slotIdx);
    const needsPw = queueSlotNeedsPassword(slot);
    APP.openMenu(trigger, [
      needsPw && { label: I18N.t("Enter Password & Resume"), onSelect: run("inline-pw") },
      needsPw && { sep: true },
      { label: `${I18N.t("editJob")}…`, onSelect: run("edit") },
      { label: I18N.t("showFiles"), onSelect: run("files") },
      { sep: true },
      { label: I18N.t("moveTop"), disabled: !canUp, onSelect: run("top") },
      { label: I18N.t("moveUp"), disabled: !canUp, onSelect: run("up") },
      { label: I18N.t("moveDown"), disabled: !canDown, onSelect: run("down") },
      { label: I18N.t("moveBottom"), disabled: !canDown, onSelect: run("bottom") },
      { sep: true },
      { label: `${I18N.t("delete")}…`, tone: "danger", onSelect: run("delete") },
    ], { label: slot.filename });
  }

  function bindQueueControls() {
    APP.bindSearchInput("queue-search-input", "queueSearch", "queuePage");
    // Escape on an empty search lets go of it so it folds back to the magnifier. With
    // text in it, the browser's own Escape clears the field first.
    document.getElementById("queue-search-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !ev.target.value) ev.target.blur();
    });
    document.getElementById("queue-cat-filter").addEventListener("click", (ev) => {
      openCatFilterMenu(ev.currentTarget, APP.state.queueCat, (cat) => {
        if (cat === APP.state.queueCat) return;
        APP.state.queueCat = cat;
        APP.state.queuePage = 0;
        APP.refreshActiveView(true);
      });
    });
    // Sorting rewrites the server's queue order, so it is a one-off command in a menu
    // rather than a persistent sort control.
    document.getElementById("btn-sort-queue").addEventListener("click", (ev) => {
      const sortBy = (sort, dir) => () => postAndRefresh("queue", { name: "sort", sort, dir });
      APP.openMenu(ev.currentTarget, [
        { heading: I18N.t("reorderHeading") },
        { label: I18N.t("sortNameAsc"), onSelect: sortBy("name", "asc") },
        { label: I18N.t("sortNameDesc"), onSelect: sortBy("name", "desc") },
        { sep: true },
        { label: I18N.t("sortSizeAsc"), onSelect: sortBy("size", "asc") },
        { label: I18N.t("sortSizeDesc"), onSelect: sortBy("size", "desc") },
        { sep: true },
        { label: I18N.t("sortAgeAsc"), onSelect: sortBy("avg_age", "asc") },
        { label: I18N.t("sortAgeDesc"), onSelect: sortBy("avg_age", "desc") },
        { sep: true },
        { label: I18N.t("sortPriority"), onSelect: sortBy("priority", "desc") },
        { label: I18N.t("sortCategory"), onSelect: sortBy("cat", "asc") },
      ]);
    });
    const qSel = createSelectionController({
      selectAllId: "queue-select-all-page",
      clearBtnId: "btn-q-clear-sel",
      rowSelector: "input.q-select",
      idDataKey: "nzoId",
      getSlots: () => (APP.state.queue && APP.state.queue.slots) || [],
      selectedSet: APP.state.selectedQueueIds,
      anchorKey: "lastQueueAnchorId",
      rerender: renderQueue,
    });
    async function runQueueBatchMutation(params, okToastFn) {
      const ids = Array.from(APP.state.selectedQueueIds);
      if (!ids.length) return;
      const reqIdentitySeq = APP.getIdentitySeq();
      const r = await APP.apiRequest("queue", { ...params, value: ids.join(",") }, { method: "POST" });
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      if (r.httpStatus === 401 || r.status === 401) return;
      const d = r.data && typeof r.data === "object" ? r.data : null;
      const hasCounts =
        d &&
        typeof d.updated === "number" &&
        typeof d.total === "number" &&
        (r.ok || r.httpStatus === 200 || (r.httpStatus == null && d.status === false));
      if (hasCounts) {
        const updated = d.updated;
        const total = d.total;
        const failed = Math.max(0, total - updated);
        if (updated === total && total > 0) {
          if (okToastFn) APP.showToast(okToastFn(updated, total, d), "ok");
        } else if (updated > 0) {
          APP.showToast(
            I18N.t("Updated {updated} of {total} job(s); {failed} could not be updated.", {
              updated,
              total,
              failed,
            }),
            "warn",
            true
          );
        } else {
          const explicitErr = localizeQueueMoveError(d.error);
          APP.showToast(
            explicitErr || I18N.t("None of the {total} selected job(s) could be updated.", { total }),
            "danger",
            true
          );
        }
      } else if (!r.ok) {
        APP.showToast(r.error, "danger", true);
      } else if (okToastFn) {
        APP.showToast(okToastFn(ids.length, ids.length, d), "ok");
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    }
    document.getElementById("btn-q-batch-pause").addEventListener("click", () =>
      runQueueBatchMutation({ name: "pause" }, (updated) =>
        I18N.t("Paused {n} job(s).", { n: updated })
      )
    );
    document.getElementById("btn-q-batch-resume").addEventListener("click", () =>
      runQueueBatchMutation({ name: "resume" }, (updated) =>
        I18N.t("Resumed {n} job(s).", { n: updated })
      )
    );
    function formatBatchMoveToast(d, updated, movedKey) {
      const moved = d && typeof d.moved === "number" ? d.moved : updated;
      if (moved <= 0) return I18N.t("Selected job(s) are already in position.");
      return I18N.t(movedKey, { n: moved });
    }
    const btnQBatchTop = document.getElementById("btn-q-batch-top");
    if (btnQBatchTop) {
      btnQBatchTop.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "top" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) to top.")
        )
      );
    }
    const btnQBatchUp = document.getElementById("btn-q-batch-up");
    if (btnQBatchUp) {
      btnQBatchUp.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "up" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) up.")
        )
      );
    }
    const btnQBatchDown = document.getElementById("btn-q-batch-down");
    if (btnQBatchDown) {
      btnQBatchDown.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "down" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) down.")
        )
      );
    }
    const btnQBatchBottom = document.getElementById("btn-q-batch-bottom");
    if (btnQBatchBottom) {
      btnQBatchBottom.addEventListener("click", () =>
        runQueueBatchMutation({ name: "move", value2: "bottom" }, (updated, _total, d) =>
          formatBatchMoveToast(d, updated, "Moved {n} job(s) to bottom.")
        )
      );
    }
    const btnQBatchCat = document.getElementById("btn-q-batch-cat");
    if (btnQBatchCat) {
      btnQBatchCat.addEventListener("click", () => {
        const catSel = document.getElementById("q-batch-cat");
        const cat = catSel ? catSel.value : "*";
        return runQueueBatchMutation({ name: "change_cat", value2: cat }, (updated) =>
          I18N.t("Updated category for {n} job(s).", { n: updated })
        );
      });
    }
    const btnQBatchPrio = document.getElementById("btn-q-batch-prio");
    if (btnQBatchPrio) {
      btnQBatchPrio.addEventListener("click", () => {
        const prioSel = document.getElementById("q-batch-prio");
        const prio = prioSel && prioSel.value !== "" ? prioSel.value : "0";
        return runQueueBatchMutation({ name: "priority", value2: prio }, (updated) =>
          I18N.t("Updated priority for {n} job(s).", { n: updated })
        );
      });
    }
    document.getElementById("btn-q-batch-delete").addEventListener("click", (ev) => {
      const ids = Array.from(APP.state.selectedQueueIds);
      const slots = (APP.state.queue && APP.state.queue.slots) || [];
      const names = ids.map((id) => {
        const s = slots.find((x) => x.nzo_id === id);
        return s?.filename || I18N.t("Job");
      });
      const paths = ids.map((id) => {
        const s = slots.find((x) => x.nzo_id === id);
        return s ? s.work_dir || "" : "";
      });
      confirmQueueDelete(ids, names, ev.currentTarget, paths);
    });
    const qBody = document.getElementById("queue-body");
    inlinePw.bindEvents(qBody);
    qBody.addEventListener("click", async (ev) => {
      if (qSel.handleRowClick(ev)) return;
      const pwBtn = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("button[data-pw-act]") : null;
      if (pwBtn) {
        const pwAct = pwBtn.dataset.pwAct;
        const pwId = pwBtn.dataset.id;
        if (pwAct === "submit") await inlinePw.submit(pwId);
        else if (pwAct === "cancel") inlinePw.close(pwId);
        return;
      }
      const btn = ev.target.closest("button[data-q-act]");
      if (!btn) return;
      const act = btn.dataset.qAct;
      const id = btn.dataset.id;
      if (act === "add" || act === "search") return APP.navigate(act);
      if (act === "menu") openQueueRowMenu(btn, id);
      else await runQueueAction(act, id, btn);
    });
    qBody.addEventListener("keydown", async (ev) => {
      const keyDirMap = { ArrowUp: "up", ArrowDown: "down", Home: "top", End: "bottom" };
      if (!Object.hasOwn(keyDirMap, ev.key)) return;
      const handle = ev.target && typeof ev.target.closest === "function" ? ev.target.closest(".q-drag-handle") : null;
      if (!handle) return;
      ev.preventDefault();
      if (handle.disabled) return;
      const id = handle.dataset.dragId;
      const q = APP.state.queue || {};
      const slots = q.slots || [];
      const idx = slots.findIndex((s) => s.nzo_id === id);
      const slot = idx >= 0 ? slots[idx] : null;
      if (!slot) return;
      const totalCount = Number(q.noofslots_total ?? q.noofslots ?? slots.length);
      const dir = keyDirMap[ev.key];
      const allowed =
        dir === "up" || dir === "top"
          ? canSlotMoveUp(slot, totalCount, idx)
          : canSlotMoveDown(slot, totalCount, idx);
      if (!allowed) return;
      await runQueueAction(dir, id, handle);
      const ae = document.activeElement;
      const focusMovedElsewhere =
        ae &&
        ae !== document.body &&
        ae !== handle &&
        (!ae.dataset || ae.dataset.dragId !== id) &&
        ae.isConnected !== false;
      if (!focusMovedElsewhere) {
        focusQueueDragHandle(qBody, id);
      }
    });
    qBody.addEventListener("dragstart", (ev) => {
      const handle = ev.target && typeof ev.target.closest === "function" ? ev.target.closest(".q-drag-handle") : null;
      if (!handle || handle.disabled) {
        ev.preventDefault();
        return;
      }
      const id = handle.dataset.dragId;
      const q = APP.state.queue || {};
      const slots = q.slots || [];
      const slot = slots.find((s) => s.nzo_id === id);
      if (!slot || slot.status === "Fetching") {
        ev.preventDefault();
        return;
      }
      const prio = String(slot.priority || "Normal");
      const visibleMeta = new Map(
        slots.map((s, i) => [s.nzo_id, { priority: String(s.priority || "Normal"), status: s.status, index: Number(s.index ?? i) }])
      );
      let ids = [id];
      if (APP.state.selectedQueueIds.has(id) && APP.state.selectedQueueIds.size > 1) {
        const candidates = [];
        for (const selId of APP.state.selectedQueueIds) {
          const meta = visibleMeta.get(selId) || selectedQueueMeta.get(selId);
          if (meta && meta.status !== "Fetching" && meta.priority === prio) {
            candidates.push({ id: selId, index: Number(meta.index ?? 0) });
          }
        }
        candidates.sort((a, b) => a.index - b.index);
        if (candidates.length) ids = candidates.map((c) => c.id);
      }
      activeQueueDrag = { ids, primaryId: id, priority: prio, overId: null, pos: null };
      pendingQueueRenderAfterDrag = false;
      if (ev.dataTransfer) {
        ev.dataTransfer.effectAllowed = "move";
        if (typeof ev.dataTransfer.setData === "function") {
          try {
            ev.dataTransfer.setData("application/x-nzbrush-queue", "move");
          } catch {}
        }
        const tr = typeof handle.closest === "function" ? handle.closest("tr[data-nzo-id]") : null;
        if (tr && typeof ev.dataTransfer.setDragImage === "function") {
          try {
            ev.dataTransfer.setDragImage(tr, 16, Math.min(24, (tr.offsetHeight || 32) / 2));
          } catch {}
        }
      }
      for (const dragId of ids) {
        const row = typeof qBody.querySelector === "function" ? qBody.querySelector(`tr[data-nzo-id="${cssEsc(dragId)}"]`) : null;
        if (row && row.classList) row.classList.add("q-dragging");
      }
    });
    qBody.addEventListener("dragover", (ev) => {
      if (!activeQueueDrag) return;
      const tr = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("tr[data-nzo-id]") : null;
      if (!tr) return;
      const targetId = tr.dataset.nzoId;
      if (tr.dataset.movable !== "1") {
        clearQueueDropIndicators(qBody);
        activeQueueDrag.overId = null;
        activeQueueDrag.pos = null;
        if (ev.dataTransfer) ev.dataTransfer.dropEffect = "none";
        return;
      }
      if (tr.dataset.prio !== activeQueueDrag.priority) {
        ev.preventDefault();
        clearQueueDropIndicators(qBody);
        if (tr.classList) tr.classList.add("q-drop-invalid");
        activeQueueDrag.overId = targetId;
        activeQueueDrag.pos = null;
        if (ev.dataTransfer) ev.dataTransfer.dropEffect = "move";
        return;
      }
      ev.preventDefault();
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = "move";
      let pos = "after";
      if (typeof tr.getBoundingClientRect === "function" && Number.isFinite(ev.clientY)) {
        const rect = tr.getBoundingClientRect();
        if (rect && rect.height > 0 && ev.clientY < rect.top + rect.height / 2) {
          pos = "before";
        }
      }
      clearQueueDropIndicators(qBody);
      const isSelfNoop =
        activeQueueDrag.ids.includes(targetId) || targetId === activeQueueDrag.primaryId;
      if (!isSelfNoop && tr.classList) {
        tr.classList.add(pos === "before" ? "q-drop-before" : "q-drop-after");
      }
      activeQueueDrag.overId = targetId;
      activeQueueDrag.pos = pos;
    });
    qBody.addEventListener("dragleave", (ev) => {
      if (!activeQueueDrag) return;
      if (!ev.relatedTarget || (typeof qBody.contains === "function" && !qBody.contains(ev.relatedTarget))) {
        clearQueueDropIndicators(qBody);
        activeQueueDrag.overId = null;
        activeQueueDrag.pos = null;
      }
    });
    qBody.addEventListener("dragend", () => {
      if (!activeQueueDrag) return;
      finishQueueDrag(qBody, true);
    });
    qBody.addEventListener("drop", async (ev) => {
      if (!activeQueueDrag) return;
      ev.preventDefault();
      const drag = activeQueueDrag;
      const tr = ev.target && typeof ev.target.closest === "function" ? ev.target.closest("tr[data-nzo-id]") : null;
      if (!tr || tr.dataset.movable !== "1") {
        finishQueueDrag(qBody, true);
        return;
      }
      const targetId = tr.dataset.nzoId;
      if (tr.dataset.prio !== drag.priority) {
        finishQueueDrag(qBody, true);
        APP.showToast(I18N.t("Cannot reorder across different priority tiers; change priority first."), "warn");
        return;
      }
      let pos = drag.overId === targetId && drag.pos ? drag.pos : "after";
      if (typeof tr.getBoundingClientRect === "function" && Number.isFinite(ev.clientY)) {
        const rect = tr.getBoundingClientRect();
        if (rect && rect.height > 0) {
          pos = ev.clientY < rect.top + rect.height / 2 ? "before" : "after";
        }
      }
      finishQueueDrag(qBody, true);
      if (drag.ids.includes(targetId) || targetId === drag.primaryId) {
        return;
      }
      const reqIdentitySeq = APP.getIdentitySeq();
      const r = await APP.apiRequest(
        "queue",
        { name: "move", value: drag.ids.join(","), value2: `${pos}:${targetId}` },
        { method: "POST" }
      );
      if (r.stale || APP.getIdentitySeq() !== reqIdentitySeq || r.httpStatus === 401 || r.status === 401) return;
      if (!r.ok) {
        const d = r.data && typeof r.data === "object" ? r.data : null;
        if (d && typeof d.updated === "number" && typeof d.total === "number" && d.updated > 0 && d.updated < d.total) {
          APP.showToast(
            I18N.t("Updated {updated} of {total} job(s); {failed} could not be updated.", {
              updated: d.updated,
              total: d.total,
              failed: Math.max(0, d.total - d.updated),
            }),
            "warn",
            true
          );
        } else if (d && typeof d.error === "string" && d.error.trim()) {
          APP.showToast(localizeQueueMoveError(d.error), "danger", true);
        } else if (d && typeof d.updated === "number" && typeof d.total === "number" && d.total > 1 && d.updated === 0) {
          APP.showToast(I18N.t("None of the {total} selected job(s) could be updated.", { total: d.total }), "danger", true);
        } else if (r.error) {
          APP.showToast(r.error, "danger", true);
        }
      }
      if (APP.getIdentitySeq() !== reqIdentitySeq) return;
      await APP.refreshActiveView(true);
    });

    function reshapeQueue(split, triggerEl) {
      const st = APP.state;
      const ids = split ? [st.openFilesJobId] : Array.from(st.selectedQueueIds);
      const files = Array.from(st.selectedFileIds);
      if (split ? !ids[0] || !files.length : ids.length < 2) {
        APP.showToast(I18N.t("reshapeConflict"), "warn");
        return;
      }
      const identity = APP.getIdentitySeq();
      const title = split ? I18N.t("queueSplit") : I18N.t("queueMerge");
      const body = document.createElement("p");
      body.textContent = I18N.t("reshapeConfirm");
      APP.openModal({
        title,
        triggerEl,
        bodyEl: body,
        actions: [
          { label: I18N.t("cancel"), className: "secondary" },
          { label: title, className: "primary", onClick: async () => {
            if (identity !== APP.getIdentitySeq()) return;
            const params = { name: split ? "split" : "merge", value: ids.join(",") };
            if (split) params.nzf_ids = files.join(",");
            const r = await APP.apiRequest("reshape_queue", params, { method: "POST" });
            if (identity !== APP.getIdentitySeq()) return;
            if (!r.ok) {
              APP.showToast(r.data?.error_code === "reshape_conflict" ? I18N.t("reshapeConflict") : r.error, "danger", true);
            } else {
              ids.forEach((id) => st.selectedQueueIds.delete(id));
              if (ids.includes(st.openFilesJobId)) {
                st.selectedFileIds.clear();
                st.openFilesJobId = null;
                st.openFilesData = null;
                renderFilesDrawer();
              }
            }
            await APP.refreshActiveView(true);
          } },
        ],
      });
    }
    document.getElementById("btn-q-merge")?.addEventListener("click", (ev) => reshapeQueue(false, ev.currentTarget));
    document.getElementById("btn-files-split")?.addEventListener("click", (ev) => reshapeQueue(true, ev.currentTarget));

    // Files drawer controls
    document.getElementById("btn-close-files").addEventListener("click", () => {
      APP.state.openFilesJobId = null;
      APP.state.openFilesData = null;
      renderFilesDrawer();
    });
    for (const action of ["top", "pause", "resume"]) {
      document.getElementById("btn-files-" + (action === "top" ? "move-top" : action))?.addEventListener("click", () => {
        const st = APP.state;
        const ids = (st.openFilesData || []).filter(f => st.selectedFileIds.has(f.nzf_id) && supportsFileAction(f, action)).map(f => f.nzf_id);
        return editFiles(st.openFilesJobId, ids, action);
      });
    }
    // "Skip" is delete_nzf: the file leaves the job, is never downloaded, and any
    // part already fetched is discarded. Not undoable, so it asks first.
    function confirmSkipFiles(ids, triggerEl) {
      const jobId = APP.state.openFilesJobId;
      if (!ids.length || !jobId) return;
      const body = document.createElement("p");
      body.className = "muted";
      body.textContent = I18N.t("fileSkipConfirmBody");
      APP.openModal({
        title: I18N.t("fileSkipConfirmTitle", { n: ids.length }),
        bodyEl: body,
        triggerEl,
        actions: [
          { label: I18N.t("cancel"), className: "secondary" },
          {
            label: I18N.t("fileSkip"),
            className: "secondary danger",
            onClick: () => editFiles(jobId, ids, "delete"),
          },
        ],
      });
    }
    document.getElementById("btn-files-delete-sel").addEventListener("click", (ev) => {
      confirmSkipFiles(Array.from(APP.state.selectedFileIds), ev.currentTarget);
    });
    document.getElementById("files-body").addEventListener("click", async (ev) => {
      const chk = ev.target.closest("input.f-select");
      if (chk) {
        if (chk.checked) APP.state.selectedFileIds.add(chk.dataset.nzfId);
        else APP.state.selectedFileIds.delete(chk.dataset.nzfId);
        syncSplitAction();
        return;
      }
      const btn = ev.target.closest("button[data-f-act]");
      if (!btn || !APP.state.openFilesJobId) return;
      const act = btn.dataset.fAct;
      const nzf = btn.dataset.nzf;
      const id = APP.state.openFilesJobId;
      if (act === "del") return confirmSkipFiles([nzf], btn);
      if (act === "retry") {
        const file = APP.state.openFilesData?.find(f => f.nzf_id === nzf);
        if (!file) return;
        const body = document.createElement("p");
        body.textContent = I18N.t("Discard the downloaded parts of {file} and download just this file again?", { file: file.filename });
        APP.openModal({
          title: I18N.t("Download again"), bodyEl: body, triggerEl: btn,
          actions: [
            { label: I18N.t("cancel"), className: "secondary" },
            { label: I18N.t("Download again"), className: "secondary danger", onClick: () => editFiles(id, [nzf], act) },
          ],
        });
        return;
      }
      await editFiles(id, [nzf], act);
    });
  }

  SHARED.registerReset(() => {
    pendingFileEdit = null;
    lastQueueBodyHtml = null;
    lastFilesLayout = null;
    lastFileProgress = [];
    activeQueueDrag = null;
    pendingQueueRenderAfterDrag = false;
    selectedQueueMeta.clear();
    inlinePw.reset();
    if (APP.state && APP.state.selectedQueueIds) APP.state.selectedQueueIds.clear();
    for (const id of ["q-batch-cat", "q-batch-prio", "queue-cat-filter"]) {
      const el = document.getElementById(id);
      if (el && el.dataset) delete el.dataset.sig;
    }
  });

  window.addEventListener("DOMContentLoaded", bindQueueControls);
  SHARED.registerView({ renderQueue });
})();
