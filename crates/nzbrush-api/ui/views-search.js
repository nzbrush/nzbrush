(function () {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const SHARED = window.NZB_VIEWS_SHARED;
  const { esc } = APP;

  let searchRun = null;
  let cancelled = false;

  function searchDuration(ms) {
    return new Intl.NumberFormat(I18N.locale(), {
      style: "unit", unit: ms < 1000 ? "millisecond" : "second", maximumFractionDigits: 1,
    }).format(ms < 1000 ? ms : ms / 1000);
  }

  function paintProgress(run) {
    const box = document.getElementById("search-progress");
    if (!box) return;
    box.hidden = !run || (!run.pending && !run.sources.length);
    if (box.hidden) return;
    const labels = {
      pending: I18N.t("Searching…"), success: I18N.t("Successful"),
      failed: I18N.t("Failed"), timeout: I18N.t("Timeout"), skipped: I18N.t("Skipped (quota)"),
    };
    const total = run.sources.length;
    const done = run.sources.filter(s => s.state !== "pending").length;
    const summary = document.getElementById("search-progress-label");
    if (run.pending) {
      summary.textContent = total ? I18N.t("Searching · {done} / {total} indexers finished", { done, total }) : labels.pending;
    } else {
      const stats = [];
      if (run.sources.some(s => s.state === "success")) {
        stats.push(I18N.t("Results found: {count}", { count: run.count }));
      }
      for (const state of ["success", "failed", "timeout", "skipped"]) {
        const n = run.sources.filter(s => s.state === state).length;
        if (n) stats.push(`${labels[state]} ${n}`);
      }
      stats.push(searchDuration(run.elapsed));
      summary.textContent = stats.join(" · ");
    }
    document.getElementById("btn-search-cancel").hidden = !run.pending;
    document.getElementById("search-progress-track").hidden = !run.pending || !total;
    const fill = document.getElementById("search-progress-fill");
    if (fill.style) fill.style.width = (total ? done * 100 / total : 0) + "%";
    const wait = document.getElementById("search-progress-wait");
    wait.hidden = !run.pending || !run.slow || total === done;
    wait.textContent = wait.hidden ? "" : I18N.t("Waiting for indexers: {count}", { count: total - done });
    document.getElementById("search-progress-sources").innerHTML = run.sources.map(s => {
      const timing = s.state === "pending" || s.state === "skipped" ? "" : " · " + searchDuration(s.elapsed);
      return `<li><span>${esc(s.name)}</span><span>${esc(labels[s.state] + timing)}</span></li>`;
    }).join("");
  }

  function appendPreview(tbody, source) {
    if (!source.items?.length) return;
    const rows = source.items.map(item => `<tr>
      <td class="col-check" data-label="${esc(I18N.t("Select"))}"></td>
      <td class="job-title" data-label="${esc(I18N.t("Title"))}"><span class="search-title-text">${esc(item.title)}</span></td>
      <td data-label="${esc(I18N.t("Indexer"))}"><span class="pill">${esc(source.name)}</span></td>
      <td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(item.size_bytes))}</td>
      <td data-label="${esc(I18N.t("Category"))}">${esc(item.category || "—")}</td>
      <td data-label="${esc(I18N.t("Published"))}" class="col-hide-sm">${esc(I18N.formatTimestamp(item.pub_date))}</td>
      <td data-label="${esc(I18N.t("Action"))}" class="muted">${esc(I18N.t("Preview"))}</td>
    </tr>`).join("");
    tbody.insertAdjacentHTML("beforeend", rows);
  }

  function receiveProgress(run, frame) {
    if (run !== searchRun || !run.pending || run.identity !== APP.getIdentitySeq()) return;
    if (Array.isArray(frame.sources)) {
      run.sources = frame.sources.map(name => ({ name, state: "pending" }));
    } else {
      const source = run.sources[frame.index];
      if (!source || source.state !== "pending") return;
      Object.assign(source, { state: frame.state, elapsed: frame.elapsed_ms, items: frame.items });
      run.arrivals.push(source);
      appendPreview(document.getElementById("search-body"), source);
    }
    paintProgress(run);
  }

  function stopSearch() {
    if (!searchRun?.pending) return;
    clearTimeout(searchRun.timer);
    searchRun.pending = false;
    APP.state.channelAbort.indexer_search?.abort();
    searchRun = null;
    APP.state.searchLoading = false;
    APP.state.searchData = null;
    APP.state.searchError = "";
    lastSearchRender = null;
  }

  let lastSearchRender = null;
  let lastSearchDataRef = null;
  let lastSearchCapsRef = null;
  let lastSearchCapsLang = "";
  let searchSort = "default";
  let searchIndexerFilter = "";
  let searchMinSize = 0;
  let searchBatchAdding = false;
  const selectedSearchTokens = new Set();
  const queuedSearchTokens = new Set();

  // Newznab parameter names, shared by the search request and the page URL.
  const STRUCTURED_FIELDS = [
    { param: "season", key: "searchSeason", input: "search-season", types: ["tvsearch"] },
    { param: "ep", key: "searchEp", input: "search-ep", types: ["tvsearch"] },
    { param: "tvdbid", key: "searchTvdbId", input: "search-tvdbid", types: ["tvsearch"] },
    { param: "rid", key: "searchRageId", input: "search-rid", types: ["tvsearch"] },
    { param: "traktid", key: "searchTraktId", input: "search-traktid", types: ["tvsearch"] },
    { param: "tvmazeid", key: "searchMazeId", input: "search-tvmazeid", types: ["tvsearch"] },
    { param: "imdbid", key: "searchImdbId", input: "search-imdbid", types: ["tvsearch", "movie"] },
    { param: "tmdbid", key: "searchTmdbId", input: "search-tmdbid", types: ["tvsearch", "movie"] },
  ];
  const SEARCH_TYPES = ["search", "tvsearch", "movie"];

  function structuredParams(st) {
    const params = {};
    for (const f of STRUCTURED_FIELDS) {
      const value = String(st[f.key] || "").trim();
      if (value && f.types.includes(st.searchType)) params[f.param] = value;
    }
    return params;
  }

  // The URL describes the last submitted search, so reload, bookmarks and shared
  // links repeat it. Paging and result filters stay out of it.
  function searchUrlQuery(st) {
    const qs = new URLSearchParams();
    const q = String(st.searchQuery || "").trim();
    if (q) qs.set("q", q);
    if (st.searchType && st.searchType !== "search") qs.set("t", st.searchType);
    const cat = String(st.searchCat || "").trim();
    if (cat) qs.set("cat", cat);
    for (const [k, v] of Object.entries(structuredParams(st))) qs.set(k, v);
    const text = qs.toString();
    return text ? `?${text}` : "";
  }

  function syncSearchUrl(st) {
    st.searchUrlQuery = searchUrlQuery(st);
    if (st.route.tab !== "search") return;
    const target = window.location.pathname + st.searchUrlQuery;
    if (target !== window.location.pathname + window.location.search) {
      window.history.replaceState(window.history.state, "", target);
    }
  }

  // Read once at page load and kept until the session is authenticated, so a link
  // opened before signing in still runs after sign-in.
  let pendingUrlSearch = null;

  function readUrlSearch() {
    const qs = new URLSearchParams(window.location.search);
    if (![...qs.keys()].length) return null;
    const t = qs.get("t") || "search";
    const pending = {
      searchQuery: qs.get("q") || "",
      searchType: SEARCH_TYPES.includes(t) ? t : "search",
      searchCat: qs.get("cat") || "",
    };
    for (const f of STRUCTURED_FIELDS) pending[f.key] = qs.get(f.param) || "";
    return pending;
  }

  function fillSearchForm(st) {
    const qEl = document.getElementById("search-q");
    if (qEl) qEl.value = st.searchQuery || "";
    for (const f of STRUCTURED_FIELDS) {
      const el = document.getElementById(f.input);
      if (el) el.value = st[f.key] || "";
    }
    syncSearchFormControls(st, I18N.renderKey());
  }

  function runPendingUrlSearch(st) {
    if (!pendingUrlSearch || st.authStatus !== "authenticated") return false;
    Object.assign(st, pendingUrlSearch);
    pendingUrlSearch = null;
    st.searchOffset = 0;
    fillSearchForm(st);
    if (!hasRunnableSearch(st)) return false;
    executeIndexerSearch();
    return true;
  }

  function hasActiveStructuredId(st) {
    if (st.searchType === "tvsearch") {
      return Boolean(
        String(st.searchTvdbId || "").trim() ||
        String(st.searchRageId || "").trim() ||
        String(st.searchTraktId || "").trim() ||
        String(st.searchMazeId || "").trim() ||
        String(st.searchImdbId || "").trim() ||
        String(st.searchTmdbId || "").trim()
      );
    }
    if (st.searchType === "movie") {
      return Boolean(
        String(st.searchImdbId || "").trim() ||
        String(st.searchTmdbId || "").trim()
      );
    }
    return false;
  }

  function hasRunnableSearch(st) {
    return Boolean(String(st.searchQuery || "").trim() || hasActiveStructuredId(st));
  }

  function syncSearchFormControls(st, lang) {
    const mode = st.searchType || "search";
    const typeEl = document.getElementById("search-type");
    if (typeEl && typeEl.value !== mode) typeEl.value = mode;

    const structuredRow = document.getElementById("search-structured-row");
    const isTv = mode === "tvsearch";
    const isMovie = mode === "movie";
    if (structuredRow) structuredRow.hidden = !(isTv || isMovie);

    const seasonEl = document.getElementById("search-season");
    const epEl = document.getElementById("search-ep");
    const tvdbEl = document.getElementById("search-tvdbid");
    const rageEl = document.getElementById("search-rid");
    const traktEl = document.getElementById("search-traktid");
    const mazeEl = document.getElementById("search-tvmazeid");
    const imdbEl = document.getElementById("search-imdbid");
    const tmdbEl = document.getElementById("search-tmdbid");
    if (seasonEl) seasonEl.hidden = !isTv;
    if (epEl) epEl.hidden = !isTv;
    if (tvdbEl) tvdbEl.hidden = !isTv;
    if (rageEl) rageEl.hidden = !isTv;
    if (traktEl) traktEl.hidden = !isTv;
    if (mazeEl) mazeEl.hidden = !isTv;
    if (imdbEl) imdbEl.hidden = !(isTv || isMovie);
    if (tmdbEl) tmdbEl.hidden = !(isTv || isMovie);

    const qEl = document.getElementById("search-q");
    if (qEl) {
      qEl.required = !hasActiveStructuredId(st);
    }

    const catEl = document.getElementById("search-cat");
    if (catEl && (st.searchCaps !== lastSearchCapsRef || lang !== lastSearchCapsLang)) {
      lastSearchCapsRef = st.searchCaps;
      lastSearchCapsLang = lang;
      const cats = (st.searchCaps && Array.isArray(st.searchCaps.categories) && st.searchCaps.categories) || [];
      const curCat = String(st.searchCat || "");
      const opts = [`<option value="">${esc(I18N.t("All categories"))}</option>`];
      let hasCur = curCat === "";
      for (const c of cats) {
        if (!c || !c.id || !c.name) continue;
        const id = String(c.id);
        if (id === curCat) hasCur = true;
        const prefix = c.parent_id ? "\u00A0\u00A0" : "";
        opts.push(`<option value="${esc(id)}">${esc(`${prefix}${id} — ${c.name}`)}</option>`);
      }
      if (!hasCur && curCat) {
        opts.push(`<option value="${esc(curCat)}">${esc(curCat)}</option>`);
      }
      catEl.innerHTML = opts.join("");
      catEl.value = curCat;
    } else if (catEl && catEl.value !== String(st.searchCat || "")) {
      catEl.value = String(st.searchCat || "");
    }
  }

  async function loadIndexerCaps(opts = {}) {
    const st = APP.state;
    if (st.searchCapsLoading && !opts.refresh) return;
    const startIdentity = APP.getIdentitySeq();
    st.searchCapsLoading = true;
    const params = opts && opts.refresh ? { refresh: "1" } : {};
    const res = await APP.apiRequest("indexer_caps", params, { channel: "indexer_caps" });
    if (APP.getIdentitySeq() !== startIdentity) return;
    st.searchCapsLoading = false;
    if (res.stale) return;
    st.searchCapsLoaded = true;
    if (res.ok && res.data) {
      st.searchCaps = res.data;
    }
    renderSearch();
  }

  function normalizeReleaseTitle(raw) {
    return String(raw || "")
      .toLowerCase()
      .replace(/\.nzb$/i, "")
      .replace(/[._\-\[\]()]+/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function buildPresenceLookup(st) {
    const inQueue = new Set();
    const inHistory = new Set();
    const qSlots = (st.queue && Array.isArray(st.queue.slots) && st.queue.slots) || [];
    for (const s of qSlots) {
      const k = normalizeReleaseTitle(s && (s.filename || s.name));
      if (k) inQueue.add(k);
    }
    const hSlots = (st.history && Array.isArray(st.history.slots) && st.history.slots) || [];
    for (const s of hSlots) {
      const k = normalizeReleaseTitle(s && (s.name || s.filename));
      if (k) inHistory.add(k);
    }
    return { inQueue, inHistory };
  }

  function filterAndSortSearchItems(items) {
    const indexed = items.map((item, idx) => ({ item, idx }));
    const filtered = indexed.filter(({ item }) => {
      if (searchIndexerFilter && item.indexer !== searchIndexerFilter) return false;
      if (searchMinSize > 0 && Number(item.size_bytes || 0) < searchMinSize) return false;
      return true;
    });
    if (searchSort !== "default") {
      filtered.sort((a, b) => {
        const ia = a.item;
        const ib = b.item;
        let cmp = 0;
        if (searchSort === "pub_desc") cmp = Number(ib.pub_date || 0) - Number(ia.pub_date || 0);
        else if (searchSort === "pub_asc") cmp = Number(ia.pub_date || 0) - Number(ib.pub_date || 0);
        else if (searchSort === "size_desc") cmp = Number(ib.size_bytes || 0) - Number(ia.size_bytes || 0);
        else if (searchSort === "size_asc") cmp = Number(ia.size_bytes || 0) - Number(ib.size_bytes || 0);
        else if (searchSort === "indexer_asc") cmp = String(ia.indexer || "").localeCompare(String(ib.indexer || ""));
        else if (searchSort === "title_asc") cmp = String(ia.title || "").localeCompare(String(ib.title || ""));
        return cmp !== 0 ? cmp : a.idx - b.idx;
      });
    }
    return filtered.map((x) => x.item);
  }

  function viewSearchImage(thumb) {
    const stage = document.createElement("div");
    stage.className = "image-stage";
    const image = new Image();
    image.draggable = false;
    image.referrerPolicy = "no-referrer";
    image.alt = thumb.alt;
    const bar = document.createElement("div");
    bar.className = "image-controls";
    const size = document.createElement("span");
    size.textContent = "…";
    bar.append(size);
    const pointers = new Map();
    let fit = 1, fullWidth = 1, zoom = 1, x = 0, y = 0, tap = null;
    const clamp = (n, bound) => Math.max(-bound, Math.min(bound, n));
    function paint() {
      const w = image.naturalWidth * zoom, h = image.naturalHeight * zoom;
      x = clamp(x, Math.max(0, (w - stage.clientWidth) / 2));
      y = clamp(y, Math.max(0, (h - stage.clientHeight) / 2));
      image.style.width = w + "px";
      image.style.height = h + "px";
      image.style.transform = `translate(-50%, -50%) translate(${x}px, ${y}px)`;
      image.style.cursor = zoom > fit ? "grab" : zoom < 1 ? "zoom-in" : "zoom-out";
      size.textContent = `${image.naturalWidth} × ${image.naturalHeight} · ${Math.round(zoom * 100)}%`;
    }
    function scaleTo(value, px = 0, py = 0) {
      if (!image.naturalWidth) return;
      const next = Math.min(Math.max(4, fullWidth * 2), Math.max(Math.min(1, fit), value));
      x = px - (px - x) * next / zoom;
      y = py - (py - y) * next / zoom;
      zoom = next;
      paint();
    }
    function reset() {
      if (!image.naturalWidth || !stage.clientWidth) return;
      fullWidth = stage.clientWidth / image.naturalWidth;
      fit = Math.min(fullWidth, stage.clientHeight / image.naturalHeight);
      zoom = fullWidth;
      x = 0;
      y = Math.max(0, (image.naturalHeight * zoom - stage.clientHeight) / 2);
      paint();
    }
    function fitScreen() {
      x = y = 0;
      scaleTo(fit);
    }
    function control(text, label, fn) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary sm";
      button.textContent = text;
      button.setAttribute("aria-label", label);
      button.addEventListener("click", fn);
      bar.append(button);
    }
    control("−", I18N.t("Zoom out"), () => scaleTo(zoom / 1.25));
    control("1:1", I18N.t("Actual size"), () => scaleTo(1));
    control("+", I18N.t("Zoom in"), () => scaleTo(zoom * 1.25));
    control("⛶", I18N.t("Fit to screen"), fitScreen);
    stage.append(image, bar);
    const observer = new ResizeObserver(reset);
    const dialog = APP.openModal({
      title: I18N.t("View image"), bodyEl: stage, triggerEl: thumb,
      onClose: () => observer.disconnect(),
    });
    dialog.classList.add("image-viewer");
    dialog.parentElement.classList.add("image-overlay");
    dialog.addEventListener("keydown", e => {
      if (e.key === "+" || e.key === "=") scaleTo(zoom * 1.25);
      else if (e.key === "-") scaleTo(zoom / 1.25);
      else if (e.key === "0") reset();
      else return;
      e.preventDefault();
    });
    dialog.addEventListener("wheel", e => {
      e.preventDefault();
      if (!image.naturalWidth) return;
      const unit = e.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16
        : e.deltaMode === WheelEvent.DOM_DELTA_PAGE ? stage.clientHeight : 1;
      x -= e.deltaX * unit;
      y -= e.deltaY * unit;
      paint();
    }, { passive: false });
    stage.addEventListener("pointerdown", e => {
      if (e.button !== 0 || bar.contains(e.target) || pointers.size >= 2) return;
      e.preventDefault();
      stage.setPointerCapture(e.pointerId);
      pointers.set(e.pointerId, e);
      tap = pointers.size === 1 ? e : null;
    });
    stage.addEventListener("pointermove", e => {
      const prev = pointers.get(e.pointerId);
      if (!prev || !image.naturalWidth) return;
      if (tap && Math.hypot(e.clientX - tap.clientX, e.clientY - tap.clientY) < 5) return;
      tap = null;
      pointers.set(e.pointerId, e);
      if (pointers.size === 2) {
        const other = [...pointers.values()].find(p => p !== e);
        const distance = p => Math.hypot(p.clientX - other.clientX, p.clientY - other.clientY);
        scaleTo(zoom * distance(e) / Math.max(1, distance(prev)),
          (other.clientX + prev.clientX - stage.clientWidth) / 2,
          (other.clientY + prev.clientY - stage.clientHeight) / 2);
      }
      x += (e.clientX - prev.clientX) / pointers.size;
      y += (e.clientY - prev.clientY) / pointers.size;
      paint();
    });
    stage.addEventListener("pointerup", e => {
      if (!pointers.delete(e.pointerId) || !tap) return;
      if (tap.target === stage) APP.closeModal(true);
      else if (zoom === fullWidth) scaleTo(fullWidth === 1 ? 2 : 1, e.clientX - stage.clientWidth / 2, e.clientY - stage.clientHeight / 2);
      else reset();
      tap = null;
    });
    stage.addEventListener("lostpointercapture", e => {
      if (pointers.delete(e.pointerId)) tap = null;
    });
    image.onload = reset;
    image.onerror = () => { bar.textContent = I18N.t("Unable to load image"); };
    observer.observe(stage);
    image.src = thumb.currentSrc || thumb.src;
  }

  function renderSearch() {
    const st = APP.state;
    const panel = document.getElementById("panel-search");
    if (!panel || panel.hidden || st.authStatus === "scoped_nzb_only") return;
    if (runPendingUrlSearch(st)) return;
    const statusBox = document.getElementById("search-status-box");
    const toolbar = document.getElementById("search-toolbar");
    const tbody = document.getElementById("search-body");
    const pager = document.getElementById("search-pager");
    if (!tbody || !statusBox) return;

    if (st.searchData !== lastSearchDataRef) {
      lastSearchDataRef = st.searchData;
      selectedSearchTokens.clear();
      queuedSearchTokens.clear();
      const newItems = (st.searchData && Array.isArray(st.searchData.items) && st.searchData.items) || [];
      if (searchIndexerFilter && !newItems.some((it) => it.indexer === searchIndexerFilter)) {
        searchIndexerFilter = "";
      }
    }

    // With no indexer there is nothing to search: point at the setup instead of a box
    // that can only fail. An unloaded config keeps the search box (never guess "none").
    const indexers = st.config && Array.isArray(st.config.indexers) ? st.config.indexers : null;
    const noIndexer = !!indexers && indexers.length === 0;
    const isHttpsPage = !!(window.location && window.location.protocol === "https:");
    const lang = I18N.renderKey();
    const rawItems = (st.searchData && Array.isArray(st.searchData.items) && st.searchData.items) || [];
    const presence = buildPresenceLookup(st);
    const dupKey = rawItems
      .map((it) => {
        const norm = normalizeReleaseTitle(it.title);
        if (!norm) return "";
        if (presence.inQueue.has(norm)) return "q";
        if (presence.inHistory.has(norm)) return "h";
        return "";
      })
      .join(",");
    const selectionKey = Array.from(selectedSearchTokens).sort().join("|");
    const queuedKey = Array.from(queuedSearchTokens).sort().join("|");

    if (
      lastSearchRender &&
      lastSearchRender.noIndexer === noIndexer &&
      lastSearchRender.loading === st.searchLoading &&
      lastSearchRender.error === st.searchError &&
      lastSearchRender.data === st.searchData &&
      lastSearchRender.searchType === st.searchType &&
      lastSearchRender.searchCat === st.searchCat &&
      lastSearchRender.capsRef === st.searchCaps &&
      lastSearchRender.capsLoaded === st.searchCapsLoaded &&
      lastSearchRender.offset === st.searchOffset &&
      lastSearchRender.limit === st.searchLimit &&
      lastSearchRender.lang === lang &&
      lastSearchRender.isHttpsPage === isHttpsPage &&
      lastSearchRender.sort === searchSort &&
      lastSearchRender.indexerFilter === searchIndexerFilter &&
      lastSearchRender.minSize === searchMinSize &&
      lastSearchRender.selectionKey === selectionKey &&
      lastSearchRender.queuedKey === queuedKey &&
      lastSearchRender.batchAdding === searchBatchAdding &&
      lastSearchRender.dupKey === dupKey
    ) {
      return;
    }
    lastSearchRender = {
      noIndexer,
      loading: st.searchLoading,
      error: st.searchError,
      data: st.searchData,
      searchType: st.searchType,
      searchCat: st.searchCat,
      capsRef: st.searchCaps,
      capsLoaded: st.searchCapsLoaded,
      offset: st.searchOffset,
      limit: st.searchLimit,
      lang,
      isHttpsPage,
      sort: searchSort,
      indexerFilter: searchIndexerFilter,
      minSize: searchMinSize,
      selectionKey,
      queuedKey,
      batchAdding: searchBatchAdding,
      dupKey,
    };

    const emptyEl = document.getElementById("search-empty");
    const mainEl = document.getElementById("search-main");
    if (emptyEl) emptyEl.hidden = !noIndexer;
    if (mainEl) mainEl.hidden = noIndexer;
    if (noIndexer) return;

    if (!st.searchCapsLoaded && !st.searchCapsLoading) {
      loadIndexerCaps();
    }
    syncSearchFormControls(st, lang);

    const selectAllEl = document.getElementById("search-select-all");
    const limitEl = document.getElementById("search-limit");
    if (limitEl && String(limitEl.value) !== String(st.searchLimit)) {
      limitEl.value = String(st.searchLimit);
    }

    const batchAddBtn = document.getElementById("btn-search-add-selected");
    const filterCountEl = document.getElementById("search-filter-count");

    paintProgress(searchRun);
    if (st.searchLoading) {
      statusBox.innerHTML = "";
      if (toolbar) toolbar.hidden = true;
      tbody.innerHTML = "";
      if (pager) pager.innerHTML = "";
      for (const source of searchRun?.arrivals || []) appendPreview(tbody, source);
      if (selectAllEl) selectAllEl.disabled = true;
      if (batchAddBtn) batchAddBtn.disabled = true;
      return;
    }
    if (st.searchError) {
      selectedSearchTokens.clear();
      queuedSearchTokens.clear();
      lastSearchDataRef = null;
      if (toolbar) toolbar.hidden = true;
      if (selectAllEl) {
        selectAllEl.checked = false;
        selectAllEl.indeterminate = false;
        selectAllEl.disabled = true;
      }
      if (batchAddBtn) {
        batchAddBtn.textContent = I18N.t("Add Selected ({n})", { n: 0 });
        batchAddBtn.disabled = true;
      }
      if (filterCountEl) {
        filterCountEl.hidden = true;
        filterCountEl.textContent = "";
      }
      statusBox.innerHTML = `<div class="banner danger" role="alert"><span>${esc(st.searchError)}</span></div>`;
      tbody.innerHTML = "";
      if (pager) pager.innerHTML = "";
      return;
    }
    if (!st.searchData) {
      selectedSearchTokens.clear();
      queuedSearchTokens.clear();
      lastSearchDataRef = null;
      if (toolbar) toolbar.hidden = true;
      if (selectAllEl) {
        selectAllEl.checked = false;
        selectAllEl.indeterminate = false;
        selectAllEl.disabled = true;
      }
      if (batchAddBtn) {
        batchAddBtn.textContent = I18N.t("Add Selected ({n})", { n: 0 });
        batchAddBtn.disabled = true;
      }
      if (filterCountEl) {
        filterCountEl.hidden = true;
        filterCountEl.textContent = "";
      }
      if (cancelled) {
        statusBox.textContent = I18N.t("Search cancelled");
        tbody.innerHTML = "";
        if (pager) pager.innerHTML = "";
        return;
      }
      statusBox.innerHTML = `<div class="muted">${esc(I18N.t("Enter a search query to search all enabled indexers concurrently. Download links use opaque server-side tokens so indexer API keys are never exposed in the browser."))}</div>`;
      tbody.innerHTML = `<tr><td colspan="7" class="muted">${esc(I18N.t("No search executed yet."))}</td></tr>`;
      if (pager) pager.innerHTML = "";
      return;
    }

    const d = st.searchData;
    const items = rawItems;
    const errors = d.errors || [];
    const quotaSkipped = Array.isArray(d.quota_skipped) ? d.quota_skipped : [];
    const enabledCount = Number(d.enabled_indexers || 0);
    const queriedCount = Math.max(0, enabledCount - quotaSkipped.length);
    const errText = errors.map(([n, e]) => `${esc(n)}: ${esc(e)}`).join(" | ");
    const cacheAgeSecs = Number(d.cache_age_secs || 0);
    const cacheBadge = !queriedCount && !d.cached ? "" : d.cached
      ? `<span class="pill info" id="search-cached-hint" title="${esc(I18N.t("Served from cache ({secs}s ago)", { secs: cacheAgeSecs }))}">${esc(I18N.t("Cached ({secs}s ago)", { secs: cacheAgeSecs }))}</span>`
      : `<span class="pill ok" id="search-live-hint" title="${esc(I18N.t("Live results from indexers"))}">${esc(I18N.t("Live"))}</span>`;
    const cachedControls = `<span class="search-cache-meta">${cacheBadge}<button type="button" class="secondary sm" id="btn-search-refresh" title="${esc(I18N.t("Bypass cache and re-query indexers"))}">${esc(I18N.t("Refresh"))}</button></span>`;
    const banners = [];
    if (d.enabled === false) {
      banners.push(
        `<div class="banner warn"><span>${esc(I18N.t("Global indexer search is disabled (enable under Config → Indexers)."))}</span></div>`
      );
    } else if (enabledCount === 0) {
      banners.push(
        `<div class="banner warn"><span>${esc(I18N.t("No enabled indexers configured. Add and enable an indexer under Config → Indexers."))}</span></div>`
      );
    } else {
      if (searchRun?.sources.length && !errors.length && queriedCount > 0) {
        banners.push(`<div class="search-status-row">${cachedControls}</div>`);
      } else if (errors.length && errors.length === queriedCount) {
        banners.push(
          `<div class="banner danger search-status-row" role="alert"><span>${esc(I18N.t("All queried indexers failed"))}: ${errText}</span>${cachedControls}</div>`
        );
      } else if (errors.length) {
        banners.push(
          `<div class="banner warn search-status-row"><span>${esc(I18N.t("Some indexers failed"))}: ${errText}</span>${cachedControls}</div>`
        );
      } else if (queriedCount === 0 && quotaSkipped.length > 0 && !items.length) {
        // All enabled indexers were skipped due to quota; the dedicated quota banner below is shown alone.
      } else if (d.cached) {
        banners.push(`<div class="banner info search-status-row"><span>${esc(I18N.t("Results found: {count}", { count: items.length }))}</span>${cachedControls}</div>`);
      } else if (!items.length) {
        banners.push(
          `<div class="banner info search-status-row"><span>${esc(I18N.t("No results. Indexers queried: {n}.", { n: queriedCount }))}</span>${cachedControls}</div>`
        );
      } else {
        banners.push(
          `<div class="banner ok search-status-row"><span>${esc(I18N.t("Results: {count}. Indexers queried: {n}.", { count: items.length, n: queriedCount }))}</span>${cachedControls}</div>`
        );
      }
      if (quotaSkipped.length > 0) {
        const skippedList = quotaSkipped
          .map((s) =>
            I18N.t("{name} ({used}/{limit} in {hours}h, next request in {wait})", {
              name: s.indexer,
              used: s.used,
              limit: s.limit,
              hours: s.window_hours,
              wait: I18N.formatQuotaWait(s.retry_after_secs),
            })
          )
          .join(" | ");
        banners.push(
          `<div class="banner warn" role="status"><span>${esc(I18N.t("Skipped due to API call limit (not searched): {list}", { list: skippedList }))}</span></div>`
        );
      }
    }
    statusBox.innerHTML =
      banners.length > 1 ? `<div class="search-status-stack">${banners.join("")}</div>` : banners.join("");

    // Sync toolbar controls
    if (toolbar) toolbar.hidden = items.length === 0;
    const sortEl = document.getElementById("search-sort");
    if (sortEl) sortEl.value = searchSort;
    const minSizeEl = document.getElementById("search-filter-min-size");
    if (minSizeEl) minSizeEl.value = String(searchMinSize);
    const idxFilterEl = document.getElementById("search-filter-indexer");
    if (idxFilterEl) {
      const uniqueIndexers = Array.from(new Set(items.map((it) => it.indexer).filter(Boolean))).sort((a, b) =>
        a.localeCompare(b)
      );
      idxFilterEl.innerHTML =
        `<option value="">${esc(I18N.t("All indexers"))}</option>` +
        uniqueIndexers.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("");
      idxFilterEl.value = uniqueIndexers.includes(searchIndexerFilter) ? searchIndexerFilter : "";
    }

    const visibleItems = filterAndSortSearchItems(items);
    if (filterCountEl) {
      const isFiltered = Boolean(searchIndexerFilter || searchMinSize > 0);
      filterCountEl.hidden = !isFiltered;
      if (isFiltered) {
        filterCountEl.textContent = I18N.t("Showing {shown} of {total}", {
          shown: visibleItems.length,
          total: items.length,
        });
      }
    }

    const selectableVisible = visibleItems.filter((it) => !queuedSearchTokens.has(it.download_token));
    const selectedVisibleCount = selectableVisible.filter((it) => selectedSearchTokens.has(it.download_token)).length;
    if (selectAllEl) {
      selectAllEl.disabled = selectableVisible.length === 0 || searchBatchAdding;
      selectAllEl.checked = selectableVisible.length > 0 && selectedVisibleCount === selectableVisible.length;
      selectAllEl.indeterminate = selectedVisibleCount > 0 && selectedVisibleCount < selectableVisible.length;
    }
    if (batchAddBtn) {
      batchAddBtn.textContent = I18N.t("Add Selected ({n})", { n: selectedVisibleCount });
      batchAddBtn.disabled = selectedVisibleCount === 0 || searchBatchAdding;
    }

    const thumbSchemeRe = isHttpsPage ? /^https:\/\//i : /^https?:\/\//i;
    tbody.innerHTML = visibleItems.length
      ? visibleItems
          .map((it) => {
            const tok = it.download_token;
            const isQueued = queuedSearchTokens.has(tok);
            const isSelected = !isQueued && selectedSearchTokens.has(tok);
            const normTitle = normalizeReleaseTitle(it.title);
            const dupBadge =
              normTitle && presence.inQueue.has(normTitle)
                ? `<span class="pill ok search-dup-pill">${esc(I18N.t("In Queue"))}</span>`
                : normTitle && presence.inHistory.has(normTitle)
                  ? `<span class="pill search-dup-pill">${esc(I18N.t("In History"))}</span>`
                  : "";
            const thumb =
              typeof it.thumbnail_url === "string" && thumbSchemeRe.test(it.thumbnail_url)
                ? it.thumbnail_url
                : "";
            const details = isQueued || !hasDetails(it) ? "" : `<button type="button" class="secondary sm" data-search-details="${esc(tok)}" aria-label="${esc(I18N.t("Details"))} · ${esc(it.title)}">${esc(I18N.t("Details"))}</button>`;
            const nfo = isQueued || !canLookup(it, "nfo") ? "" : `<button type="button" class="secondary sm" data-search-nfo="${esc(tok)}" aria-label="NFO · ${esc(it.title)}">NFO</button>`;
            const actions = details || nfo ? `<span class="search-title-actions">${details}${nfo}</span>` : "";
            const titleBody = `<span class="search-title-wrap"><span class="search-title-label"><span class="search-title-text">${esc(it.title)}</span>${dupBadge}</span>${actions}</span>`;
            const titleCell = thumb
              ? `<div class="search-title-cell"><img class="search-thumb" src="${esc(thumb)}" draggable="false" referrerpolicy="no-referrer" loading="lazy" decoding="async" role="button" tabindex="0" alt="${esc(it.title)}" aria-label="${esc(I18N.t("View image"))} · ${esc(it.title)}" />${titleBody}</div>`
              : titleBody;
            const actionBtn = isQueued
              ? `<button type="button" class="sm ok" disabled>${esc(I18N.stageLabel("Queued"))}</button>`
              : `<button type="button" class="sm ok" data-search-add="${esc(tok)}" data-search-title="${esc(it.title)}" data-search-cat="${esc(it.category || "")}" ${searchBatchAdding ? "disabled" : ""}>${esc(I18N.t("Add to Queue"))}</button>`;
            return `
          <tr>
            <td data-label="${esc(I18N.t("Select"))}" class="col-check"><input type="checkbox" class="search-sel" data-search-sel="${esc(tok)}" aria-label="${esc(I18N.t("Select"))} ${esc(it.title)}" ${isSelected ? "checked" : ""} ${isQueued || searchBatchAdding ? "disabled" : ""} /></td>
            <td data-label="${esc(I18N.t("Title"))}" class="job-title">${titleCell}</td>
            <td data-label="${esc(I18N.t("Indexer"))}"><span class="pill">${esc(it.indexer)}</span></td>
            <td data-label="${esc(I18N.t("Size"))}">${esc(I18N.formatBytes(it.size_bytes))}</td>
            <td data-label="${esc(I18N.t("Category"))}">${esc(it.category || "—")}</td>
            <td data-label="${esc(I18N.t("Published"))}" class="col-hide-sm">${esc(I18N.formatTimestamp(it.pub_date))}</td>
            <td data-label="${esc(I18N.t("Action"))}">${actionBtn}</td>
          </tr>`;
          })
          .join("")
      : `<tr><td colspan="7" class="muted">${esc(items.length ? I18N.t("No results match the active filters.") : I18N.t("No items to display."))}</td></tr>`;

    tbody.querySelectorAll("img.search-thumb").forEach((img) => {
      img.addEventListener("click", () => viewSearchImage(img));
      img.addEventListener("keydown", e => {
        if (e.key !== "Enter" && e.key !== " ") return;
        e.preventDefault();
        if (!e.repeat) viewSearchImage(img);
      });
      img.addEventListener(
        "error",
        () => {
          img.hidden = true;
        },
        { once: true }
      );
    });

    APP.renderPager(pager, {
      prevId: "s-prev",
      nextId: "s-next",
      label: I18N.t("Offset {start} (limit {limit})", { start: st.searchOffset, limit: st.searchLimit }),
      hasPrev: st.searchOffset > 0,
      hasNext: items.length >= st.searchLimit,
      onPrev: () => { st.searchOffset = Math.max(0, st.searchOffset - st.searchLimit); executeIndexerSearch(); },
      onNext: () => { st.searchOffset += st.searchLimit; executeIndexerSearch(); },
    });
  }

  async function executeIndexerSearch(opts = {}) {
    const st = APP.state;
    const q = String(st.searchQuery || "").trim();
    stopSearch();
    cancelled = false;
    searchRun = null;
    if (!hasRunnableSearch(st)) {
      st.searchLoading = false;
      st.searchData = null;
      st.searchError = I18N.t("Enter a search query or structured ID.");
      renderSearch();
      return;
    }
    const startIdentity = APP.getIdentitySeq();
    const run = { identity: startIdentity, pending: true, sources: [], arrivals: [] };
    searchRun = run;
    run.timer = setTimeout(() => {
      if (searchRun === run && run.pending) { run.slow = true; paintProgress(run); }
    }, 2000);
    st.searchData = null;
    st.searchLoading = true;
    st.searchError = "";
    renderSearch();
    syncSearchUrl(st);
    const params = {
      q,
      search_type: st.searchType || "search",
      cat: String(st.searchCat || "").trim(),
      offset: st.searchOffset,
      limit: st.searchLimit,
      ...structuredParams(st),
    };
    if (opts && opts.nocache) params.nocache = "1";
    const res = await APP.apiRequest(
      "search_indexers",
      { ...params, output: "ndjson" },
      { channel: "indexer_search", onSearchFrame: frame => receiveProgress(run, frame) }
    );
    clearTimeout(run.timer);
    if (searchRun !== run || res.stale || APP.getIdentitySeq() !== startIdentity) return;
    run.pending = false;
    run.elapsed = res.data?.elapsed_ms || 0;
    run.count = res.data?.search?.items?.length || 0;
    run.arrivals = [];
    for (const source of run.sources) delete source.items;
    if (!res.ok || !run.sources.length) searchRun = null;
    st.searchLoading = false;
    st.searchError = res.ok ? "" : res.error || I18N.t("Search failed");
    st.searchData = res.ok ? (res.data && res.data.search) || { items: [], errors: [] } : null;
    renderSearch();
  }

  async function addSelectedSearchItems() {
    if (searchBatchAdding || APP.state.searchLoading || APP.state.searchError) return;
    const st = APP.state;
    const rawItems = (st.searchData && Array.isArray(st.searchData.items) && st.searchData.items) || [];
    const visible = filterAndSortSearchItems(rawItems);
    const targets = visible.filter(
      (it) => selectedSearchTokens.has(it.download_token) && !queuedSearchTokens.has(it.download_token)
    );
    if (!targets.length) return;
    const startIdentity = APP.getIdentitySeq();
    searchBatchAdding = true;
    renderSearch();
    let added = 0;
    let failed = 0;
    let stopped = false;
    try {
      for (const it of targets) {
        if (APP.getIdentitySeq() !== startIdentity) {
          stopped = true;
          break;
        }
        const res = await APP.apiRequest(
          "addurl",
          { download_token: it.download_token, nzbname: it.title, search_category: it.category || "" },
          { method: "POST" }
        );
        if (res.stale || res.status === 401 || res.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) {
          stopped = true;
          break;
        }
        if (res.ok) {
          queuedSearchTokens.add(it.download_token);
          selectedSearchTokens.delete(it.download_token);
          added++;
        } else {
          failed++;
        }
      }
    } finally {
      searchBatchAdding = false;
      if (APP.getIdentitySeq() === startIdentity) {
        renderSearch();
      }
    }
    if (stopped || APP.getIdentitySeq() !== startIdentity) return;
    if (failed === 0 && added > 0) {
      APP.showToast(I18N.t("Added {added} item(s) to the queue.", { added }), "ok");
    } else if (added > 0 && failed > 0) {
      APP.showToast(I18N.t("Added {added} item(s); {failed} failed.", { added, failed }), "warn", true);
    } else if (failed > 0) {
      APP.showToast(I18N.t("Failed to add {failed} selected item(s).", { failed }), "danger", true);
    }
  }

  // Keep the search summary available without spending quota. Only explicit
  // requests load metadata. Reopening a loaded section costs nothing.
  let releasePanel = null;
  // Keep pending lookups, successful responses and explicit misses in memory only.
  const releaseCache = new Map();
  function lookupKey(item, kind) {
    return [APP.getIdentitySeq(), item.metadata_key || item.download_token, kind].join(":");
  }
  function canLookup(item, kind) {
    return item.metadata?.[kind] === true && !releaseCache.get(lookupKey(item, kind))?.missing;
  }
  function hasDetails(item) {
    return item.metadata?.fields?.length > 0 || canLookup(item, "mediainfo");
  }
  function lookup(item, kind) {
    const key = lookupKey(item, kind);
    const cached = releaseCache.get(key);
    if (cached) return cached.promise;
    const entry = {};
    entry.promise = APP.apiRequest("release_metadata", { download_token: item.download_token, kind }, { method: "POST" }).then(res => {
      if (releaseCache.get(key) !== entry) return res;
      if (!res.stale && res.data?.error === "metadata_missing") {
        entry.missing = true;
        const current = APP.state.searchData?.items?.find(row => lookupKey(row, kind) === key);
        if (current && (kind === "nfo" || !hasDetails(current))) {
          const attr = kind === "nfo" ? "data-search-nfo" : "data-search-details";
          for (const button of document.querySelectorAll(`#search-body [${attr}]`)) {
            if (button.getAttribute(attr) === current.download_token) button.remove();
          }
        }
      } else if (res.stale || !res.ok || !(kind === "nfo" ? res.data?.nfo : res.data?.fields?.length)) {
        releaseCache.delete(key);
      }
      return res;
    });
    if (releaseCache.size >= 24) releaseCache.delete(releaseCache.keys().next().value);
    releaseCache.set(key, entry);
    return entry.promise;
  }
  function lookupError(res) {
    if (res.httpStatus === 429) return I18N.t("Quota reached");
    if (res.data?.error === "expired_result") return I18N.t("Search again to refresh this result.");
    if (res.data?.error === "metadata_missing") return I18N.t("No metadata available from this indexer.");
    return I18N.t("Could not load this information. Try again later.");
  }
  async function openNfo(item, triggerEl) {
    const identity = APP.getIdentitySeq();
    const panel = document.createElement("pre");
    panel.className = "release-nfo";
    panel.setAttribute("aria-live", "polite");
    panel.tabIndex = 0;
    panel.textContent = I18N.t("Loading...");
    APP.openModal({
      title: "NFO · " + item.title, bodyEl: panel, triggerEl,
      actions: [{ label: I18N.t("close") }],
      onClose: () => { releasePanel = null; },
    });
    releasePanel = panel;
    const res = await lookup(item, "nfo");
    if (panel !== releasePanel || res.stale || identity !== APP.getIdentitySeq()) return;
    panel.textContent = res.ok && res.data?.nfo ? res.data.nfo : lookupError(res);
  }

  function openReleasePanel(item, triggerEl) {
    const identity = APP.getIdentitySeq();
    const panel = document.createElement("div");
    panel.className = "release-panel";
    const name = document.createElement("strong");
    name.textContent = item.title;
    const summary = document.createElement("div");
    summary.className = "muted";
    summary.textContent = [item.indexer, item.category, I18N.formatBytes(item.size_bytes), I18N.formatTimestamp(item.pub_date)].filter(Boolean).join(" · ");
    panel.append(name, summary);
    const labels = {
      genre: I18N.t("Genre"), rating: I18N.t("Rating"), imdbrating: I18N.t("IMDb rating"),
      group: I18N.t("Newsgroup"), codec: I18N.t("Codec"),
      videocodec: I18N.t("Video codec"), audiocodec: I18N.t("Audio codec"),
      season: I18N.t("Season"), episode: I18N.t("Episode"),
      title: I18N.t("Title"), category: I18N.t("Category"), language: I18N.t("Language"),
      size: I18N.t("Size"), pubdate: I18N.t("Published"), imdbid: "IMDb", tvdbid: "TVDB",
      tmdbid: "TMDB", codecid: "Codec ID", hdrformat: "HDR", displayaspectratio: "DAR",
      formatprofile: "Format profile", overallbitrate: "Overall bitrate", bitdepth: "Bit depth",
      samplingrate: "Sampling rate", channellayout: "Channel layout",
      video: I18N.t("Video"),
      audio: I18N.t("Audio"),
      subtitles: I18N.t("Subtitles"),
      duration: I18N.t("Duration"),
      resolution: I18N.t("Resolution"),
      format: I18N.t("Format"),
      bitrate: I18N.t("Bitrate"),
      framerate: I18N.t("Frame rate"),
      width: I18N.t("Width"),
      height: I18N.t("Height"),
      channels: I18N.t("Channels"),
      grabs: I18N.t("Downloads"),
      type: I18N.t("Type"),
    };
    function renderFields(rows) {
      const fields = document.createElement("dl");
      for (const [key, value] of rows) {
        const term = document.createElement("dt");
        term.textContent = labels[key] || key;
        const description = document.createElement("dd");
        description.textContent = value;
        fields.append(term, description);
      }
      return fields;
    }
    if (item.metadata.fields?.length) {
      const heading = document.createElement("strong");
      heading.textContent = I18N.t("Release details");
      panel.append(heading, renderFields(item.metadata.fields));
    }
    if (canLookup(item, "mediainfo")) {
      const section = document.createElement("details");
      const header = document.createElement("summary");
      header.textContent = I18N.t("Media information");
      const body = document.createElement("div");
      body.setAttribute("aria-live", "polite");
      section.append(header, body);
      panel.appendChild(section);
      const hint = document.createElement("small");
      if (!releaseCache.has(lookupKey(item, "mediainfo"))) {
        hint.className = "muted";
        hint.textContent = I18N.t("Loading media information uses one indexer API request.");
        panel.appendChild(hint);
      }
      let loaded = false;
      section.addEventListener("toggle", async () => {
        if (!section.open || loaded || panel !== releasePanel || identity !== APP.getIdentitySeq()) return;
        loaded = true;
        hint.hidden = true;
        body.textContent = I18N.t("Loading...");
        const res = await lookup(item, "mediainfo");
        if (panel !== releasePanel || res.stale || identity !== APP.getIdentitySeq()) return;
        if (!res.ok || !res.data?.fields?.length) {
          loaded = res.data?.error === "metadata_missing";
          body.textContent = lookupError(res);
          return;
        }
        body.replaceChildren(renderFields(res.data.fields));
      });
    }
    APP.openModal({
      title: I18N.t("Details"), bodyEl: panel, triggerEl,
      actions: [{ label: I18N.t("close") }],
      onClose: () => { releasePanel = null; },
    });
    releasePanel = panel;
  }

  function bindSearchControls() {
    document.getElementById("search-empty-cta").addEventListener("click", () => APP.navigate("config", "nzbsearch"));
    document.getElementById("search-type").addEventListener("change", (ev) => {
      APP.state.searchType = ev.target.value || "search";
      syncSearchFormControls(APP.state, I18N.renderKey());
      renderSearch();
    });
    document.getElementById("search-cat").addEventListener("change", (ev) => {
      APP.state.searchCat = ev.target.value || "";
    });
    document.getElementById("search-q").addEventListener("input", (ev) => {
      APP.state.searchQuery = ev.target.value;
    });
    for (const f of STRUCTURED_FIELDS) {
      document.getElementById(f.input).addEventListener("input", (ev) => {
        APP.state[f.key] = ev.target.value;
        const qEl = document.getElementById("search-q");
        if (qEl) qEl.required = !hasActiveStructuredId(APP.state);
      });
    }
    document.getElementById("search-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      APP.state.searchType = document.getElementById("search-type").value || "search";
      APP.state.searchQuery = document.getElementById("search-q").value;
      APP.state.searchCat = document.getElementById("search-cat").value;
      for (const f of STRUCTURED_FIELDS) APP.state[f.key] = document.getElementById(f.input).value;
      if (!hasRunnableSearch(APP.state)) {
        stopSearch();
        searchRun = null;
        APP.state.searchData = null;
        APP.state.searchError = I18N.t("Enter a search query or structured ID.");
        renderSearch();
        document.getElementById("search-q")?.focus();
        return;
      }
      APP.state.searchOffset = 0;
      executeIndexerSearch();
    });
    document.getElementById("btn-search-cancel").addEventListener("click", () => {
      if (!searchRun?.pending) return;
      stopSearch();
      cancelled = true;
      renderSearch();
      document.getElementById("search-q")?.focus();
    });
    document.getElementById("search-status-box").addEventListener("click", (ev) => {
      if (ev.target.closest("#btn-search-refresh")) {
        executeIndexerSearch({ nocache: true });
      }
    });
    document.getElementById("search-sort").addEventListener("change", (ev) => {
      searchSort = ev.target.value || "default";
      renderSearch();
    });
    document.getElementById("search-filter-indexer").addEventListener("change", (ev) => {
      searchIndexerFilter = ev.target.value || "";
      renderSearch();
    });
    document.getElementById("search-filter-min-size").addEventListener("change", (ev) => {
      searchMinSize = Number(ev.target.value) || 0;
      renderSearch();
    });
    document.getElementById("search-limit").addEventListener("change", (ev) => {
      const nextLimit = Number(ev.target.value) || 25;
      if (APP.state.searchLimit === nextLimit) return;
      APP.state.searchLimit = nextLimit;
      APP.state.searchOffset = 0;
      if (hasRunnableSearch(APP.state)) {
        executeIndexerSearch();
      } else {
        renderSearch();
      }
    });
    document.getElementById("search-select-all").addEventListener("change", (ev) => {
      const rawItems = (APP.state.searchData && Array.isArray(APP.state.searchData.items) && APP.state.searchData.items) || [];
      const visible = filterAndSortSearchItems(rawItems);
      const checked = Boolean(ev.target.checked);
      for (const it of visible) {
        if (queuedSearchTokens.has(it.download_token)) continue;
        if (checked) selectedSearchTokens.add(it.download_token);
        else selectedSearchTokens.delete(it.download_token);
      }
      renderSearch();
    });
    document.getElementById("btn-search-add-selected").addEventListener("click", () => {
      addSelectedSearchItems();
    });
    document.getElementById("search-body").addEventListener("change", (ev) => {
      if (APP.state.searchLoading || APP.state.searchError || !APP.state.searchData) return;
      const chk = ev.target.closest("input[data-search-sel]");
      if (!chk) return;
      const tok = chk.dataset.searchSel;
      if (!tok || queuedSearchTokens.has(tok)) return;
      if (chk.checked) selectedSearchTokens.add(tok);
      else selectedSearchTokens.delete(tok);
      renderSearch();
    });
    document.getElementById("search-body").addEventListener("click", async (ev) => {
      if (APP.state.searchLoading || APP.state.searchError || !APP.state.searchData) return;
      const nfo = ev.target.closest("button[data-search-nfo]");
      if (nfo) {
        const item = APP.state.searchData.items.find(it => it.download_token === nfo.dataset.searchNfo);
        if (item && canLookup(item, "nfo")) await openNfo(item, nfo);
        return;
      }
      const details = ev.target.closest("button[data-search-details]");
      if (details) {
        const item = APP.state.searchData.items.find(it => it.download_token === details.dataset.searchDetails);
        if (item && hasDetails(item)) openReleasePanel(item, details);
        return;
      }
      const btn = ev.target.closest("button[data-search-add]");
      if (!btn || btn.disabled) return;
      btn.disabled = true;
      const startIdentity = APP.getIdentitySeq();
      const tok = btn.dataset.searchAdd;
      const title = btn.dataset.searchTitle;
      const cat = btn.dataset.searchCat;
      const res = await APP.apiRequest(
        "addurl",
        { download_token: tok, nzbname: title, search_category: cat },
        { method: "POST" }
      );
      if (res.stale || res.status === 401 || res.httpStatus === 401 || APP.getIdentitySeq() !== startIdentity) return;
      if (!res.ok) {
        APP.showToast(I18N.t("Could not add “{title}”: {error}", { title, error: res.error }), "danger", true);
        btn.disabled = false;
      } else {
        queuedSearchTokens.add(tok);
        selectedSearchTokens.delete(tok);
        renderSearch();
        APP.showToast(I18N.t("Added “{name}” to the queue", { name: title }), "ok");
      }
    });
  }

  SHARED.registerReset(() => {
    releaseCache.clear();
    if (releasePanel || document.querySelector(".image-overlay")) APP.closeModal(true);
    stopSearch();
    cancelled = false;
    searchRun = null;
    paintProgress(null);
    for (const id of ["search-progress-sources", "search-progress-label", "search-progress-wait", "search-body", "search-status-box"]) {
      const el = document.getElementById(id);
      if (el) el.innerHTML = "";
    }
    selectedSearchTokens.clear();
    queuedSearchTokens.clear();
    searchBatchAdding = false;
    lastSearchRender = null;
    lastSearchDataRef = null;
    lastSearchCapsRef = null;
    lastSearchCapsLang = "";
    searchSort = "default";
    searchIndexerFilter = "";
    searchMinSize = 0;
    for (const id of [
      "search-q",
      "search-season",
      "search-ep",
      "search-tvdbid",
      "search-rid",
      "search-traktid",
      "search-tvmazeid",
      "search-imdbid",
      "search-tmdbid",
    ]) {
      const el = document.getElementById(id);
      if (el) el.value = "";
    }
    const typeEl = document.getElementById("search-type");
    if (typeEl) typeEl.value = "search";
    const catEl = document.getElementById("search-cat");
    if (catEl) {
      catEl.innerHTML = `<option value="">${esc(I18N.t("All categories"))}</option>`;
      catEl.value = "";
    }
    const structuredRow = document.getElementById("search-structured-row");
    if (structuredRow) structuredRow.hidden = true;
  });

  window.addEventListener("DOMContentLoaded", () => {
    if (APP.state.route.tab === "search") pendingUrlSearch = readUrlSearch();
    bindSearchControls();
  });
  SHARED.registerView({ renderSearch });
})();
