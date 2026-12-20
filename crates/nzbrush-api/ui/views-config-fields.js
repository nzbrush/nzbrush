// Field validation and settings search share the rendered controls, never their stored values.
window.NZB_CONFIG_FIELDS = function createConfigFields(openEditor, invalidateAndRender) {
  const APP = window.NZB_APP;
  const I18N = window.NZB_I18N;
  const { esc } = APP;

  // Use the browser's constraints, but keep all feedback visible after focus moves.
  const fieldErrors = new WeakMap();
  let errorId = 0;

  function clearFieldError(input) {
    const previous = fieldErrors.get(input);
    if (!previous) return;
    const { target, message } = previous;
    const ids = (target.getAttribute("aria-describedby") || "").split(/\s+/).filter(id => id && id !== message.id);
    if (ids.length) target.setAttribute("aria-describedby", ids.join(" "));
    else target.removeAttribute("aria-describedby");
    target.removeAttribute("aria-invalid");
    message.remove();
    input.removeEventListener("input", clearOnEdit);
    input.removeEventListener("change", clearOnEdit);
    fieldErrors.delete(input);
  }

  function clearOnEdit(ev) {
    clearFieldError(ev.currentTarget);
  }

  function markFieldError(input, text) {
    clearFieldError(input);
    const target = input._selectTrigger || input;
    const message = document.createElement("span");
    message.id = "cfg-error-" + ++errorId;
    message.className = "field-error config-field-error";
    message.textContent = text;
    // Keep compact input/button rows intact when a message appears.
    const row = target.closest(".add-url-row, .search-controls");
    (row || target).after(message);
    target.setAttribute("aria-invalid", "true");
    target.setAttribute("aria-describedby", [target.getAttribute("aria-describedby"), message.id].filter(Boolean).join(" "));
    fieldErrors.set(input, { target, message });
    input.addEventListener("input", clearOnEdit);
    input.addEventListener("change", clearOnEdit);
    return target;
  }

  function revealError(target) {
    if (!target?.isConnected || target.closest("[hidden]")) return;
    for (let parent = target.parentElement; parent; parent = parent.parentElement) {
      if (parent.tagName === "DETAILS") parent.open = true;
    }
    const focus = () => {
      if (!target.isConnected) return;
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "center", inline: "nearest" });
    };
    // runFormSave releases inert in its finally handler.
    if (target.closest("[inert]")) requestAnimationFrame(focus);
    else focus();
  }

  function constraintMessage(input) {
    if (!input.willValidate || input.closest("[hidden]")) return "";
    const v = input.validity;
    if (v.customError) return input.validationMessage;
    const value = input.value.trim();
    if (input.type === "number" && (v.badInput || v.stepMismatch)) return I18N.t("Enter a whole number.");
    if (v.typeMismatch && input.type === "email") return I18N.t("Enter a valid email address.");
    if (v.typeMismatch && input.type === "url") return I18N.t("Invalid address. Example: {example}", { example: "https://example.org/file.nzb" });
    if (v.valueMissing || (input.required && !value && input.dataset.trim === "1")) return I18N.t("Required");
    if (v.rangeUnderflow) return I18N.t("Minimum: {value}", { value: input.min });
    if (v.rangeOverflow) return I18N.t("Maximum: {value}", { value: input.max });
    const socks = input.id === "px-socks5";
    if (value && (socks || ["px-http", "px-https", "idx-url", "px-test-url"].includes(input.id))) {
      let url;
      try { url = new URL(value); } catch { /* Invalid address */ }
      const schemes = socks ? ["socks5:", "socks5h:"] : ["http:", "https:"];
      if (!url?.hostname || !schemes.includes(url.protocol) || url.port === "0" || !/^[a-z0-9]+:\/\/[^/]/i.test(value)
          || (socks && (url.search || url.hash || (url.pathname && url.pathname !== "/")))) {
        return I18N.t("Invalid address. Example: {example}", { example: socks ? "socks5://localhost:1080" : "https://example.com" });
      }
    }
    return v.valid === false ? I18N.t("Check the format of this field.") : "";
  }

  // Native validation stops submit before form handlers run. Capture invalid
  // (which does not bubble) for login, search, add jobs and future dynamic forms.
  const pendingFocus = new WeakSet();
  function handleInvalid(event) {
    const input = event.target;
    const form = input.form;
    if (!form || !input.willValidate) return;
    const text = constraintMessage(input);
    if (!text) return;
    event.preventDefault();
    const target = markFieldError(input, text);
    if (pendingFocus.has(form)) return;
    pendingFocus.add(form);
    requestAnimationFrame(() => {
      pendingFocus.delete(form);
      revealError(target);
    });
  }

  function bindConfigValidation(host) {
    host.querySelectorAll("form").forEach(form => {
      form.noValidate = true;
      const fields = () => Array.from(form.querySelectorAll("input, select, textarea"));
      form.addEventListener("submit", ev => {
        let first;
        for (const input of fields()) {
          clearFieldError(input);
          const text = constraintMessage(input);
          if (text) {
            const target = markFieldError(input, text);
            first ||= target;
          }
        }
        if (first) {
          ev.preventDefault();
          ev.stopImmediatePropagation();
          revealError(first);
        }
      }, true);

      form.showSaveError = result => {
        if (!form.isConnected || result.stale) return;
        const keyword = result.data?.keyword || result.data?.field;
        if (!keyword) return; // Generic failures stay in the form's notification.
        const input = fields().find(el => el.dataset.param === keyword && !el.disabled);
        if (input) revealError(markFieldError(input, result.error || I18N.t("Error")));
      };
    });
  }

  // Only static metadata goes into the index. Never read settings, form values or saved names.
  const queueChecks = [
    ["sw-directwrite", "direct_write", "Direct Write (write decoded segments straight to disk)"],
    ["sw-direct_decode", "direct_decode", "Write each segment immediately with Direct Write"],
    ["sw-directunpack", "direct_unpack", "Direct Unpack (extract RAR volumes while downloading)"],
    ["sw-preserve_paused_state", "preserve_paused_state", "Remember pause state across restarts"],
    ["sw-pause_on_post_processing", "pause_on_post_processing", "Pause downloads during post-processing (except Force)"],
    ["sw-queue_complete_pers", "queue_complete_pers", "Keep the queue completion script for future runs"],
    ["sw-start_paused", "start_paused", "Pause downloads on startup"],
    ["sw-precheck", "pre_check", "Check availability before download (warn only if automatic abort is off)"],
    ["sw-new_nzb_on_failure", "new_nzb_on_failure", "Request a replacement NZB on failure if available"],
    ["sw-fast_fail", "fast_fail", "Stop early if most files are missing their first segment"],
    ["sw-health-pause", "pause_on_missing_data", "Pause instead of failing when missing articles cannot be recovered"],
    ["sw-failhopeless", "fail_hopeless_jobs", "Abort hopeless jobs when missing blocks exceed recovery"],
    ["sw-allowinc", "allow_incomplete_nzb", "Try to read incomplete NZB files"],
    ["sw-rss_filenames", "rss_filenames", "Use NZB filenames for RSS downloads"],
    ["sw-toponly", "top_only", "Wait for the first job if its category is paused or propagation is pending"],
    ["sw-no_penalties", "no_penalties", "Limit NNTP connection cooldowns to one minute"],
    ["sw-ipv6_servers", "ipv6_servers", "Allow IPv6 for automatic NNTP connections"],
    ["sw-disconn", "disconnect_on_empty_queue", "Close idle NNTP connections when the queue is empty"],
  ];
  const ppChecks = [
    ["sw-flat", "flat_unpack", "Ignore subfolders when unpacking"],
    ["sw-ignore_unrar_dates", "ignore_unrar_dates", "Use extraction time instead of original RAR timestamps"],
    ["sw-enable_unrar", "enable_unrar", "Extract RAR archives"],
    ["sw-enable_7zip", "enable_7zip", "Extract 7z archives"],
    ["sw-enable_tar", "enable_tar", "Extract TAR archives"],
    ["sw-enable_filejoin", "enable_filejoin", "Join numbered file parts (video.mkv.001)"],
    ["sw-enable_tsjoin", "enable_tsjoin", "Join split MPEG-TS files (video.ts.001 / video.001.ts)"],
    ["sw-rec", "enable_recursive", "Process nested archives and PAR2 files"],
    ["sw-keepbroken", "keep_broken_archives", "Keep Broken Archives (retain intact/partial files with .broken marker)"],
    ["sw-sfv", "sfv_check", "SFV Verification"],
    ["sw-enable_par_cleanup", "enable_par_cleanup", "Remove PAR2 files after repair (off downloads all volumes)"],
    ["sw-process_unpacked_par2", "process_unpacked_par2", "Process PAR2 files found inside archives"],
    ["sw-enable_all_par", "enable_all_par", "Download all PAR2 recovery volumes"],
    ["sw-onlyver", "only_process_verified", "Only unpack verified jobs during post-processing"],
    ["sw-enable_season_sorting", "enable_season_sorting", "Detect individual episodes in season packs"],
    ["sw-deobf", "deobfuscate_final_filenames", "Deobfuscate final filenames"],
    ["sw-repsp", "replace_spaces", "Replace spaces with underscores"],
    ["sw-replace_underscores", "replace_underscores", "Replace underscores with spaces"],
    ["sw-repdot", "replace_dots", "Replace dots with spaces"],
    ["sw-repill", "replace_illegal", "Replace illegal filesystem characters"],
    ["sw-scriptfail", "script_can_fail", "Mark job Failed if post-processing script exits non-zero"],
  ];
  const duplicateChecks = [
    ["sw-dupes_propercheck", "dupes_propercheck", "Allow the first PROPER, REAL or REPACK release in smart duplicate checks"],
    ["sw-warn_dupl_jobs", "warn_dupl_jobs", "Warn when a duplicate is paused or rejected"],
    ["sw-backup_for_duplicates", "backup_for_duplicates", "Check NZB backup filenames for duplicates"],
  ];

  const SEARCH_FIELDS = {
    general: [
      ["cfg-https", "https", "HTTPS"],
      ["g-host", "host", "Listen Host (Restart required)"],
      ["g-port", "port", "Listen Port (Restart required)"],
      ["g-urlbase", "url_base", "URL Base Prefix (Restart required)"],
      ["g-exposure", "inet_exposure", "External Access (inet_exposure)"],
      ["g-bwmax", "bandwidth_max", "Max Line Speed (bandwidth_max, e.g. 100M)"],
      ["g-local_ranges", "local_ranges", "Local IPs or CIDRs (replaces private network defaults)"],
      ["g-host_whitelist", "host_whitelist", "Allowed hosts (include your current host, omit ports)"],
      ["g-selftest", "selftest_host", "HTTPS test host (save first, bypasses proxies)"],
      ["g-selftest_path", "selftest_path", "Public speed test file path (at least 64 KiB)"],
      ["g-ssdp_broadcast_interval", "ssdp_broadcast_interval", "SSDP interval (1–600 seconds)"],
      ["g-frame_ancestors", "frame_ancestors", "Trusted HTTPS origins allowed to embed this interface"],
      ["g-https_ca_pem", "https_ca_pem", "Additional trusted CA certificates for outbound HTTPS (PEM, no private keys)"],
      ["g-xff", "xff_trusted_hosts", "Trusted proxy hosts and CIDR ranges"],
      ["g-prefixes", "script_env_prefixes", "Script environment variable prefixes"],
      ["g-lang", "language", "Default UI Language"],
      ["g-refresh", "ui_refresh_secs", "Default UI Refresh (secs, 0=off)"],
      ["g-auto_browser", "auto_browser", "Open the Web UI on interactive startup"],
      ["g-ipv6_hosting", "ipv6_hosting", "Listen on IPv4 and IPv6 for localhost (restart required)"],
      ["g-api_warnings", "api_warnings", "Warn about unauthorized API access"],
      ["g-helpful_warnings", "helpful_warnings", "Check password files and folder conflicts at startup"],
      ["g-check_new_rel", "check_new_rel", "Check GitHub for new NZBrush releases daily"],
      ["g-enable_broadcast", "enable_broadcast", "Announce the Web UI over SSDP / Bonjour (bind a private IPv4 address)"],
      ["g-keep_awake", "keep_awake", "Prevent automatic sleep during downloads and post-processing (macOS and Windows)"],
      ["g-verify_xff_header", "verify_xff_header", "Use client IPs forwarded by trusted proxies"],
      ["g-x_frame_options", "x_frame_options", "Restrict embedding to this site and trusted origins. Turning this off allows any site to frame the UI."],
      ["g-ipv6_staging", "ipv6_staging", "Allow direct speed tests (up to 16 MiB each for IPv4 and IPv6)"],
      ["g-tray_icon", "tray_icon", "Show desktop tray icon after restart (Linux requires yad)"],
      ["g-lock", "config_lock", "Prevent configuration changes via the API or Web UI"],
      ["g-webuser", "web_username", "Web Username"],
      ["g-webpass", "web_password", "Web Password"],
      ["bk-cfg-path", "", "Config Backup File Path"],
      ["bk-preserve-keys", "", "Keep current API and NZB keys and web login on restore"],
      ["bk-db-path", "", "State DB Backup File Path"],
      ["ab-enabled", "auto_backup_enabled", "Enable automatic backups"],
      ["ab-interval", "auto_backup_interval", "Schedule"],
      ["ab-retention", "auto_backup_retention", "Keep last N backups"],
      ["ab-inc-cfg", "auto_backup_include_config", "Include Config TOML (redacted)"],
      ["ab-inc-db", "auto_backup_include_state_db", "Include State Database (SQLite)"],
      ["btn-rot-api", "api_key", "Admin API Key"],
      ["btn-rot-nzb", "nzb_key", "Add-Only NZB Key"],
      ["bk-upload-file", "", "Upload & Restore .db"],
    ],
    preferences: [
      ["pref-refresh", "refreshSecs", "Auto-Refresh Interval"],
      ["pref-qpage", "queuePageSize", "Queue jobs per page"],
      ["pref-hpage", "historyPageSize", "History entries per page"],
      ["pref-date", "dateFormat", "Date Format"],
      ["pref-eta", "etaFormat", "Download ETA display"],
      ["pref-speed", "speedUnit", "Transfer Rate Unit"],
      ["pref-size", "sizeUnit", "Size Unit"],
      ["pref-density", "density", "Layout Density"],
      ["pref-skin", "skin", "designTheme"],
      ["pref-theme", "theme", "colorMode"],
      ["pref-lang", "lang", "Language"],
      ["pref-extra", "extraColumns", "Show the {column} column in the queue"],
      ["pref-shortcuts", "shortcuts", "Enable keyboard shortcuts (r, /, p, 1-6; disabled while typing)"],
      ["pref-confdel", "confirmDelete", "Require delete confirmation modal"],
      ["cfg-appearance-card", "ui_theme", "Theme"],
    ],
    folders: [
      ["f-minfree", "min_free_space_bytes", "Download folder minimum free space (e.g. 2G)"],
      ["f-complete_free", "complete_free", "Completed folder minimum free space (e.g. 2G)"],
      ["f-fulldisk_autoresume", "fulldisk_autoresume", "Resume disk-paused jobs when space is available"],
      ["f-wait_for_dfolder", "wait_for_dfolder", "Wait for the download folder at startup instead of creating it"],
      ["f-wait_ext_drive", "wait_ext_drive", "Destination drive attempts (once per second)"],
      ["f-permissions", "permissions", "Unix permissions for completed downloads (blank to inherit)"],
      ["f-nomedia_marker", "nomedia_marker", "Temporary media scanner marker (blank to disable)"],
      ["f-watchsecs", "watch_dir_scan_secs", "Watch Scan Interval (seconds)"],
      ["f-roots", "allowed_root_dirs", "Allowed root directories"],
      ["f-download", "download_dir", "Temporary Download Folder (download_dir)"],
      ["f-complete", "complete_dir", "Completed Download Folder (complete_dir)"],
      ["f-snapshots", "backup_dir", "Private backup folder (absolute path, Unix mode 0700)"],
      ["f-log", "log_dir", "Log folder (blank for default)"],
      ["f-admin", "admin_dir", "Admin / State Folder (admin_dir)"],
      ["f-watch", "dirscan_dir", "Watched Folder (watch_dir)"],
      ["f-script", "script_dir", "Scripts Folder (script_dir)"],
      ["f-backup", "nzb_backup_dir", "NZB Backup Folder (nzb_backup_dir)"],
      ["f-pwfile", "password_file", "Password Dictionary File (optional)"],
    ],
    server: [
      ["srv-display", "display_name", "Name"],
      ["srv-host", "host", "Host (domain or IP)"],
      ["srv-port", "port", "Port"],
      ["srv-conns", "connections", "Connections"],
      ["srv-prio", "priority", "Priority (0 = highest)"],
      ["srv-user", "username", "Username"],
      ["srv-pass", "password", "Password"],
      ["srv-ssl", "ssl", "TLS Enabled"],
      ["srv-verify", "ssl_verify", "Certificate Verification"],
      ["srv-ciphers", "ssl_ciphers", "TLS Ciphers (optional)"],
      ["srv-ipver", "ip_version", "IP Version"],
      ["srv-timeout", "timeout_secs", "Timeout (seconds)"],
      ["srv-group", "server_group", "Shared article group (skip peers on 430, 0 = off)"],
      ["srv-retention", "retention_days", "Retention (days, 0=unlimited)"],
      ["srv-expire", "expire_date", "Expiry Date (YYYY-MM-DD)"],
      ["srv-quota", "quota", "Quota (e.g. 500G or blank)"],
      ["srv-pipe", "articles_per_request", "Pipelining Override (blank=default)"],
      ["srv-adapt", "adaptive_pipeline", "Adaptive pipeline"],
      ["srv-depth", "max_pipeline_depth", "Maximum pipeline depth"],
      ["srv-conns-auto", "adaptive_connections", "Adaptive connections"],
      ["srv-notes", "notes", "Notes"],
      ["srv-enabled", "enabled", "Enabled"],
      ["srv-required", "required", "Pause the queue if this server fails"],
      ["srv-optional", "optional", "Temporarily skip this server on failure"],
      ["srv-use-proxy", "proxy_name", "NNTP proxy"],
      ["srv-sendgroup", "send_group", "Send GROUP"],
    ],
    categories: [
      ["c-name", "name", "Category Name"],
      ["c-dir", "dir", "Folder / Path (append * to omit job subdir)"],
      ["c-order", "order", "Order"],
      ["c-prio", "priority", "Priority"],
      ["c-pp", "pp", "postProcessing"],
      ["c-script", "script", "Script"],
      ["c-aliases", "aliases", "Category aliases (* and ?)"],
      ["c-groups", "groups", "Indexer categories and newsgroups"],
    ],
    switches: [
      ...queueChecks, ...ppChecks, ...duplicateChecks,
      ["sw-defpp", "default_pp", "Default Post-Processing Level"],
      ["sw-retries", "max_art_tries", "Max Article Retries"],
      ["sw-max_url_retries", "max_url_retries", "NZB URL retries"],
      ["sw-propdelay", "propagation_delay", "Wait after posting (minutes)"],
      ["sw-auto_sort", "auto_sort", "Sort within each priority when adding jobs"],
      ["sw-publish_conflict", "publish_conflict", "When output names conflict"],
      ["sw-folder_rename", "folder_rename", "Publish new job folders by renaming a staged folder"],
      ["sw-max_foldername_length", "max_foldername_length", "Maximum folder name length (characters)"],
      ["sw-nice", "nice", "Post-processing CPU nice increment (0 = inherit, 19 = lowest priority)"],
      ["sw-ionice", "ionice", "Post-processing I/O priority (0 = highest, 7 = lowest)"],
      ["sw-par2_file_threads", "par2_file_threads", "PAR2 file verification threads (0 = inherit)"],
      ["sw-direct_unpack_threads", "direct_unpack_threads", "Concurrent Direct Unpack sessions (0 = inherit)"],
      ["sw-outgoing_nntp_ip", "outgoing_nntp_ip", "Local IP for NNTP connections (blank for automatic)"],
      ["sw-req_completion_rate", "req_completion_rate", "Pre-check threshold including PAR2 (100–200%, 0 = sample only)"],
      ["sw-rss_odd_titles", "rss_odd_titles", "RSS download hosts that should use NZB filenames"],
      ["sw-size_limit", "size_limit", "Pause larger jobs at low priority (e.g. 4.7G, 0 disables)"],
      ["sw-prescript", "pre_script", "Pre-Queue Script"],
      ["sw-endscript", "end_queue_script", "End-of-Queue Script"],
      ["sw-pwrar", "pause_on_pwrar", "Encrypted Archive Policy (pause_on_pwrar)"],
      ["sw-unwext", "unwanted_extensions", "File extensions to check"],
      ["sw-extension_allowlist", "extension_allowlist", "Allow only listed extensions (files without an extension are allowed)"],
      ["sw-unwmode", "unwanted_extensions_mode", "Action for disallowed extensions"],
      ["sw-cleanup", "cleanup_list", "File extensions to remove after processing"],
      ["sw-ext_rename_ignore", "ext_rename_ignore", "Keep these extensions during deobfuscation"],
      ["sw-qcignore", "quick_check_ext_ignore", "File extensions to ignore during PAR2 quick checks"],
      ["sw-nodup", "no_dupes", "Exact Dupes"],
      ["sw-noserdup", "no_series_dupes", "Series Dupes"],
      ["sw-nosmartdup", "no_smart_dupes", "Smart Dupes"],
      ["sw-qsize", "quota_size", "Quota Size (e.g. 500G or blank=disabled)"],
      ["sw-quota_timezone", "quota_timezone", "Quota reset time zone (IANA)"],
      ["sw-quota_day", "quota_day", "Quota reset day (1 = Monday, optional HH:MM)"],
      ["sw-qperiod", "quota_period", "Quota Period"],
      ["sw-qresume", "quota_resume", "Auto-resume queue when quota period resets"],
      ["sw-disable_archive", "disable_archive", "Skip archiving by default when deleting history"],
      ["sw-hret", "history_retention", "History Retention Policy"],
    ],
    sorting: [
      ["so-name", "name", "Rule Name"],
      ["so-type", "sort_type", "Media Type"],
      ["so-tpl", "template", "Template"],
      ["so-cats", "categories", "Categories"],
      ["so-label", "multipart_label", "Multipart label (%1 = part number)"],
      ["so-min", "min_size_bytes", "Minimum size to rename (bytes)"],
      ["so-en", "enabled", "Enabled"],
      ["sp-sample", "sample", "Sample Release Name"],
      ["sp-cat", "category", "Category"],
      ["sp-ext", "ext", "Extension"],
      ["sp-size", "size_bytes", "Preview file size (bytes)"],
    ],
    notify: [
      ["n-events", "events", "Trigger Events (leave all unchecked for ALL events):"],
      ["n-name", "name", "Channel Name"],
      ["n-kind", "kind", "Type"],
      ["n-cats", "categories", "Categories"],
      ["n-url", "url", "Webhook URL"],
      ["n-enabled", "enabled", "Enabled"],
      ["n-smtp-host", "host", "SMTP Host"],
      ["n-smtp-port", "port", "SMTP Port"],
      ["n-smtp-from", "from", "From"],
      ["n-smtp-to", "to", "Recipients"],
      ["n-smtp-user", "username", "Username (optional)"],
      ["n-smtp-pass", "password", "Password (optional)"],
      ["n-apprise-urls", "urls", "Apprise URLs (one per line)"],
      ["n-script-name", "script_name", "Script"],
    ],
    scheduling: [
      ["sch-h", "hour", "Hour (0-23)"],
      ["sch-m", "minute", "Minute (0-59)"],
      ["sch-act", "action", "Action"],
      ["sch-en", "enabled", "Enabled"],
      ["sch-days", "days", "Days of the week"],
    ],
    rss: [
      ["rss-name", "name", "Feed Name"],
      ["rss-cat", "category", "Default Category"],
      ["rss-media", "dupe_by_media", "Group candidates by movie or episode"],
      ["rss-score", "dupe_score", "Candidate score (higher wins)"],
      ["rss-prio", "priority", "Default Priority"],
      ["rss-transform", "feed_script", "Feed script (before filtering, including preview)"],
      ["rss-uris", "uris", "Feed URL(s) — one URL per line (multi-URL supported; one failing URL does not block others)"],
      ["rss-en", "enabled", "Enabled"],
      ["rss-minutes", "poll_minutes", "Poll interval (minutes, 0 = inherit, minimum 15)"],
      ["rss-category-source", "category_source", "Category source"],
      ["rss-initial", "download_initial", "Download matching items on first poll"],
      ["rss-cert", "cert_verification", "Verify feed TLS certificate (recommended)"],
      ["rss-cart", "is_cart", "Indexer Cart Feed"],
      ["rss-dupes", "allow_duplicates", "Allow Duplicate / Re-fetch Cart Entries"],
      ["rf-pattern", "filters", "Pattern (e.g. *1080p* or re:S02E)"],
    ],
    nzbsearch: [
      ["idx-global-en", "search_enabled", "Enable Built-In Parallel Indexer Search"],
      ["idx-name", "name", "Name"],
      ["idx-url", "url", "Newznab API URL"],
      ["idx-key", "api_key", "API Key"],
      ["idx-en", "enabled", "Enabled"],
      ["idx-use-proxy", "use_proxy", "Use proxy for API calls"],
      ["idx-limit-en", "", "Limit API calls per rolling window"],
      ["idx-limit-window", "api_limit_window_hours", "Window (hours)"],
      ["idx-limit-count", "api_limit_count", "Max API calls"],
    ],
    proxy: [
      ["px-socks5", "socks5_url", "SOCKS5 Proxy URL"],
      ["px-http", "http_proxy", "HTTP Proxy URL"],
      ["px-https", "https_proxy", "HTTPS Proxy URL"],
      ["px-noproxy", "no_proxy", "Bypass Rules"],
      ["px-nntp-connect", "nntp_over_http_connect", "NNTP over HTTP CONNECT"],
      ["px-test-url", "target_url", "Target HTTP(S) URL (NZB / RSS / Indexer)"],
      ["px-test-nntp", "nntp_host", "Target NNTP Host"],
      ["px-test-port", "nntp_port", "Target NNTP Port"],
    ],
  };

  function findSettings(query, special) {
    const normalize = s => s.normalize("NFKC").toLowerCase().replace(/[_.-]+/g, " ").trim();
    if (!normalize(query)) return [];
    const phrase = normalize(query).replace(/\s+/g, " ");
    const words = phrase.split(" ");
    const lang = I18N.getLang();
    const languages = [...new Set([lang, "en", ...(/\p{Script=Han}/u.test(query) ? ["zh", "zh-TW"] : [])])];
    const results = [];
    for (const section of [...Object.keys(SEARCH_FIELDS), "special"]) {
      const titles = languages.map(l => I18N.settingLabel(section, l, true));
      const fields = section === "special"
        ? special.map(({ key, description }) => [null, key, description || key])
        : SEARCH_FIELDS[section];
      for (const [id, key, source] of fields) {
        if (key === "nice" && APP.state.config?.misc?.postproc_priority_supported === false) continue;
        if (key === "ionice" && APP.state.config?.misc?.postproc_priority_supported === false) continue;
        if (key === "keep_awake" && APP.state.config?.misc?.keep_awake_supported === false) continue;
        const labels = languages.map(l => I18N.settingLabel(source, l));
        const needle = normalize(key + " " + labels.join(" "));
        const haystack = needle + " " + normalize(titles.join(" "));
        if (words.every(w => haystack.includes(w))) {
          const exact = key && (normalize(key) === phrase || titles.some(title => normalize(title + " " + key) === phrase));
          const rank = exact ? 0 : words.every(w => needle.includes(w)) ? 1 : 2;
          results.push({ section, id, key, title: titles[0], label: labels[0], rank });
        }
      }
    }
    return results.sort((a, b) => a.rank - b.rank);
  }

  // Only opening a form should move the viewport, never a stats refresh.
  function revealEditor(formId, firstField) {
    invalidateAndRender();
    const card = document.getElementById(formId)?.closest(".card");
    const title = card?.querySelector("h2");
    if (!title) return;
    // Focus the heading so Tab enters the form without opening a mobile keyboard.
    title.tabIndex = -1;
    const field = firstField && !window.matchMedia?.("(pointer: coarse)").matches
      ? document.getElementById(firstField) : null;
    (field || title).focus({ preventScroll: true });
    const nav = document.querySelector(".app-nav")?.getBoundingClientRect();
    const rect = card.getBoundingClientRect();
    const inset = nav && nav.right > rect.left && nav.left < rect.right ? nav.bottom : 0;
    const top = inset + 16;
    const dock = document.querySelector(".primary-nav");
    const bottom = dock && getComputedStyle(dock).position === "fixed"
      ? dock.getBoundingClientRect().top : window.innerHeight;
    if (rect.top < top || rect.bottom > bottom - 16) {
      window.scrollBy({ top: rect.top - top, behavior: "instant" });
    }
  }

  const editorForms = {
    server: "server", categories: "cat", sorting: "sort", notify: "notify",
    scheduling: "sch", rss: "rss", nzbsearch: "idx",
  };

  function revealSetting({ section, id, key }) {
    if (APP.state.route.tab !== "config" || APP.state.route.configSection !== section) return;
    const byId = name => document.getElementById(name);
    const form = editorForms[section];
    let target = id ? byId(id) : null;
    if (section === "special") {
      const changed = byId("special-changed");
      if (changed?.checked) {
        changed.checked = false;
        changed.dispatchEvent(new Event("change"));
      }
      const filter = byId("special-filter");
      if (filter) {
        filter.value = "";
        filter.dispatchEvent(new Event("input"));
      }
      target = document.querySelector('[data-spec-input="' + CSS.escape(key) + '"]');
    } else if (!target && form && !byId("cfg-" + form + "-form")) {
      // Open a blank editor only when there is no existing draft to replace.
      openEditor(section);
      target = byId(id);
    }
    if (section === "notify" && !target) {
      const kind = byId("n-kind");
      const editor = byId("cfg-notify-form");
      // Search may switch a blank template, never a user's draft.
      if (kind && editor && !APP.state.dirtyForms.has(editor)) {
        kind.value = id === "n-url" ? "webhook" : id.split("-")[1];
        kind.dispatchEvent(new Event("change"));
        APP.formSaved(editor);
      }
      target = byId(id) || kind;
    }
    // Do not enable a quota just to reveal its fields.
    if (section === "nzbsearch" && target?.closest("[hidden]")) target = byId("idx-limit-en");
    if (!target) return;
    const group = target.closest("label, tr, .row-between") || target;
    const focus = target._selectTrigger || target;
    const focusGroup = focus.disabled || focus.tabIndex < 0;
    if (focusGroup) group.tabIndex = -1;
    (focusGroup ? group : focus).focus({ preventScroll: true });
    group.scrollIntoView({ block: "center" });
    group.classList.add("setting-highlight");
    setTimeout(() => group.classList.remove("setting-highlight"), 2500);
  }

  let searchRevision = 0;
  function resetSettingsSearch() {
    searchRevision++;
    const box = document.getElementById("settings-search");
    if (!box) return;
    box.hidden = true;
    document.getElementById("settings-query").value = "";
    const list = document.getElementById("settings-results");
    list.replaceChildren();
    list.hidden = true;
    list.onclick = null;
  }

  function bindSettingsSearch() {
    const box = document.getElementById("settings-search");
    if (!box) return;
    box.hidden = false;
    const input = document.getElementById("settings-query");
    const list = document.getElementById("settings-results");
    function clear() {
      searchRevision++;
      input.value = "";
      list.hidden = true;
      list.replaceChildren();
    }
    function choose(item) {
      clear();
      if (APP.state.route.configSection === item.section) revealSetting(item);
      else APP.navigate("config", item.section, true, () => revealSetting(item));
    }
    function render() {
      const q = input.value.trim();
      if (!q) {
        list.hidden = true;
        list.replaceChildren();
        return;
      }
      const matches = findSettings(q, APP.state.specialMeta || []);
      list.hidden = false;
      list.innerHTML = matches.length ? matches.map(({ title, label, key }, i) =>
        `<button type="button" class="secondary" data-result="${i}"><span>${esc(title)} · ${esc(label)}</span><code>${esc(key)}</code></button>`
      ).join("") : `<span role="status" class="muted">${esc(I18N.t("No matching settings"))}</span>`;
      list.onclick = ev => {
        const button = ev.target.closest("[data-result]");
        if (button) choose(matches[button.dataset.result]);
      };
    }
    let pending = false;
    input.oninput = () => {
      render();
      const revision = searchRevision;
      const update = () => {
        if (revision === searchRevision && input.value && document.activeElement === input) render();
      };
      if (/\p{Script=Han}/u.test(input.value)) {
        for (const lang of ["zh", "zh-TW"]) if (!I18N.isLoaded(lang)) I18N.load(lang).then(update);
      }
      if (input.value.trim() && !APP.state.specialMeta && !pending) {
        pending = true;
        APP.apiRequest("special_meta").then(r => {
          if (!r.stale && r.ok && revision === searchRevision) {
            APP.state.specialMeta = r.data.items || [];
            update();
          }
        }).finally(() => { pending = false; });
      }
    };
    box.onkeydown = ev => {
      if (ev.isComposing || list.hidden) return;
      const buttons = Array.from(list.querySelectorAll("button"));
      const index = buttons.indexOf(ev.target);
      if (ev.key === "Escape") { clear(); input.focus(); }
      else if (ev.key === "ArrowDown") buttons[index + 1]?.focus();
      else if (ev.key === "ArrowUp") (buttons[index - 1] || input).focus();
      else if (ev.key === "Enter" && ev.target === input) buttons[0]?.click();
      else return;
      ev.preventDefault();
      ev.stopPropagation();
    };
    if (input.value && box.dataset.language !== I18N.renderKey()) render();
    box.dataset.language = I18N.renderKey();
  }

  function bindNetworkTest(m, getBackupWritePerm) {
    const testHost = m.selftest_host != null && document.getElementById("g-selftest");
    const checkIp = document.getElementById("g-test-ip");
    if (testHost && checkIp) {
      const output = document.getElementById("g-test-address");
      const speed = document.getElementById("g-speed");
      const path = document.getElementById("g-selftest_path");
      const enabled = document.getElementById("g-ipv6_staging");
      let pending = null;
      const syncCheck = () => {
        checkIp.disabled = !!pending || !getBackupWritePerm().canWriteConfig ||
          !m.selftest_host || testHost.value.trim().toLowerCase() !== m.selftest_host;
        checkIp.textContent = I18N.t(pending === checkIp ? "Testing…" : "Test Connection");
        if (speed) {
          speed.disabled = checkIp.disabled || !enabled?.checked || path?.value.trim() !== m.selftest_path;
          speed.textContent = I18N.t(pending === speed ? "Testing…" : "Test speed");
        }
      };
      syncCheck();
      for (const field of [testHost, path, enabled]) field?.addEventListener("input", () => { output.textContent = ""; syncCheck(); });
      for (const button of [checkIp, speed]) button?.addEventListener("click", async () => {
        if (button.disabled) return;
        const bandwidth = button === speed;
        const identity = APP.getIdentitySeq();
        const target = m.selftest_host;
        pending = button;
        syncCheck();
        output.textContent = "";
        try {
          const r = await APP.apiRequest("network_selftest", { bandwidth: bandwidth ? "1" : "0" }, {method:"POST"});
          if (identity !== APP.getIdentitySeq() || target !== testHost.value.trim().toLowerCase()) return;
          if (bandwidth && (!enabled.checked || path.value.trim() !== m.selftest_path)) return;
          const format = p => p ? [p.ip, bandwidth && (p.bytes_per_sec == null ? "—" : I18N.formatBytes(p.bytes_per_sec) + "/s"), "HTTP " + p.http, p.elapsed_ms + " ms"].filter(Boolean).join(" · ") : "—";
          output.textContent = r.ok ? "IPv4 " + format(r.data.ipv4) + " / IPv6 " + format(r.data.ipv6) : I18N.t("Failed");
        } finally {
          pending = null;
          syncCheck();
        }
      });
    }
  }

  async function loadHttps(m, permission, invalidateHash) {
    const { uiField, uiSelect, uiCheck } = APP;
    const panel = document.getElementById("cfg-https");
    if (!panel) return;
    const identity = APP.getIdentitySeq();
    const current = () => panel.isConnected && APP.getIdentitySeq() === identity;
    const r = await APP.apiRequest("https_status", {}, { allowErrorStatus: true });
    if (!current() || r.stale) return;
    if (!r.ok || !r.data?.settings) {
      panel.textContent = r.error || "HTTPS";
      return;
    }
    const { settings: s, certificate, active_mode, pending, token_set } = r.data;
    const modes = [["off", I18N.t("Off")], ["manual", I18N.t("Manual certificate")], ["automatic", I18N.t("Automatic")]];
    const date = (ts) => new Date(ts * 1000).toLocaleString();
    const status = [modes.find(([key]) => key === active_mode)?.[1] || active_mode];
    if (certificate) {
      status.push(certificate.issuer, I18N.t("Expires {date}", { date: date(certificate.expires) }));
      if (active_mode === "automatic") status.push(I18N.t("Renewal {date}", { date: date(certificate.renew_at) }));
    }
    if (pending) status.push(I18N.t("Restart required"));
    const field = (id, label, extra = {}) => uiField({ id: "tls-" + id, label, value: s[id] || "", ...extra });
    const check = (id, label) => uiCheck({ id: "tls-" + id, label, checked: !!s[id] });
    panel.innerHTML = `
      <h2>HTTPS</h2>
      <div class="muted">${esc(status.join(" · "))}</div>
      ${r.data.last_error ? `<div class="banner warn">${esc(r.data.last_error)} ${r.data.retry_at ? esc(date(r.data.retry_at)) : ""}</div>` : ""}
      <form id="cfg-https-form" class="stack">
        <div class="grid-3">
          ${uiSelect({ id: "tls-mode", label: "HTTPS · " + I18N.t("Restart required"), options: modes, selected: s.mode })}
          ${field("domain", I18N.t("Domain name"), { placeholder: "nzb.example.com" })}
          ${field("port", "HTTPS " + I18N.t("Port"), { type: "number", min: 1, max: 65535 })}
        </div>
        <div id="tls-manual" class="grid-3">
          ${field("cert_path", I18N.t("Certificate or full chain (PEM)"), { placeholder: "/etc/nzbrush/fullchain.pem" })}
          ${field("chain_path", I18N.t("Intermediate certificates (optional PEM)"), { placeholder: "/etc/nzbrush/chain.pem" })}
          ${field("key_path", I18N.t("Private key (PEM)"), { placeholder: "/etc/nzbrush/privkey.pem" })}
        </div>
        <div id="tls-auto" class="stack">
          <div class="tls-grid">
            ${uiSelect({ id: "tls-challenge", label: "ACME", selected: s.challenge, options: [["http-01","HTTP-01"],["dns-01","DNS-01"]] })}
            ${field("email", I18N.t("Contact email"), { type: "email" })}
          </div>
          <div id="tls-dns" class="tls-grid">
            ${uiSelect({ id: "tls-dns_provider", label: I18N.t("DNS provider"), selected: s.dns_provider, options: r.data.dns_profiles.map(([id, label]) => [id, label]) })}
            <div id="tls-credentials"></div>
            <div id="tls-dns-note" class="muted">${esc(I18N.t("For CNAME delegation, enter the DNS zone and credentials for the final target."))}</div>
          </div>
          <div class="muted" id="tls-http-note">${esc(I18N.t("Forward public port 80 to the HTTP listener."))}</div>
          <div class="row">
            ${check("staging", I18N.t("Test CA (untrusted)"))}
            ${check("accept_terms", I18N.t("I agree to the subscriber agreement"))}
            <a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener noreferrer">Let's Encrypt ↗</a>
          </div>
          <div class="banner warn">${esc(I18N.t("After restart, the UI is unavailable until a certificate is issued."))}</div>
        </div>
        ${token_set ? check("clear_token", I18N.t("Clear saved DNS credentials")) : '<input type="checkbox" hidden id="tls-clear_token">'}
        <div id="tls-redirect">${check("redirect_http", I18N.t("Redirect HTTP to HTTPS"))}</div>
        <div id="tls-result" role="status" hidden></div>
        <div class="row form-actions">
          <button type="button" data-aux id="tls-probe" class="secondary">${esc(I18N.t("Check HTTPS"))}</button>
          ${active_mode === "manual" && !pending ? `<button type="button" data-aux id="tls-reload" class="secondary">${esc(I18N.t("Reload certificate"))}</button>` : ""}
          <button type="submit">${esc(I18N.t("save"))}</button>
        </div>
      </form>`;
    const form = panel.querySelector("form");
    const el = (name) => form.querySelector("#tls-" + name);
    let renderedProvider, keys;
    const needsCredentials = () => !token_set || renderedProvider !== s.dns_provider || el("zone_id").value.trim() !== s.zone_id;
    const renderCredentials = () => {
      const provider = el("dns_provider").value;
      if (provider === renderedProvider) return;
      renderedProvider = provider;
      keys = r.data.dns_profiles.find(([id]) => id === provider)[2];
      const cf = provider === "cloudflare";
      el("credentials").innerHTML = field("zone_id", cf ? "Cloudflare Zone ID" : I18N.t("DNS zone"), {
        value: provider === s.dns_provider ? s.zone_id : "",
        placeholder: cf ? "" : provider === "duckdns" ? "home.duckdns.org" : "example.org",
      }) + keys.map((key, i) => field("key-" + i, key.endsWith("?") ? key.slice(0, -1) + " " + I18N.t("(optional)") : key,
        { type: "password", autocomplete: "new-password" })).join("");
      el("zone_id").dataset.trim = "1";
      el("zone_id").setAttribute("aria-describedby", "tls-dns-note");
    };
    const credentials = () => {
      const pairs = keys.map((key, i) => [key.replace(/\?$/, ""), el("key-" + i).value.trim()]);
      if (!pairs.some(([, v]) => v)) return "";
      return renderedProvider === "cloudflare" ? pairs[0][1] : JSON.stringify(Object.fromEntries(pairs));
    };
    const sync = () => {
      renderCredentials();
      const mode = el("mode").value, auto = mode === "automatic", dns = el("challenge").value === "dns-01";
      for (const [id, show] of [["manual",mode === "manual"],["auto",auto],["dns",auto && dns],["http-note",auto && !dns],["redirect",mode !== "off"]]) {
        el(id).hidden = !show;
        el(id).querySelectorAll("input,select").forEach((v) => { v.disabled = !show || !permission().canWriteConfig; });
      }
      el("probe").hidden = mode === "off";
      el("result").hidden = true;
      el("domain").required = mode !== "off";
      for (const id of ["cert_path", "key_path"]) el(id).required = mode === "manual";
      for (const id of ["domain", "cert_path", "chain_path", "key_path"]) el(id).dataset.trim = "1";
      el("port").required = mode !== "off";
      el("port").disabled = mode === "off" || !permission().canWriteConfig;
      el("accept_terms").required = auto;
      el("zone_id").required = auto && dns;
      const replacing = !!credentials();
      keys.forEach((key, i) => {
        const input = el("key-" + i);
        if (!auto || !dns || !window.isSecureContext) input.value = "";
        if (!window.isSecureContext) input.disabled = true;
        input.placeholder = !window.isSecureContext ? "HTTPS / localhost" : needsCredentials() ? "" : I18N.t("Saved — leave blank to keep");
        input.required = auto && dns && (needsCredentials() || replacing) && !key.endsWith("?");
      });
      el("clear_token").disabled = (auto && dns) || !token_set || !permission().canWriteConfig;
      if (auto && dns) el("clear_token").checked = false;
      for (const input of form.querySelectorAll("input:disabled,select:disabled")) clearFieldError(input);
    };
    if (!permission().canWriteConfig) form.querySelectorAll("select,input,button").forEach((v) => { v.disabled = true; });
    form.addEventListener("input", sync);
    sync();
    bindConfigValidation(panel);
    APP.trackConfigForms?.(panel);
    async function submit(reload, probe = false) {
      if (!current() || !permission().canWriteConfig) return;
      const next = { ...s };
      for (const name of Object.keys(s)) {
        const node = el(name);
        if (node) next[name] = node.type === "checkbox" ? node.checked : node.type === "number" ? Number(node.value) : node.value.trim();
      }
      if (!reload && next.mode === "automatic" && next.challenge === "dns-01" &&
          !window.isSecureContext && needsCredentials()) {
        APP.showToast("DNS-01 · HTTPS / localhost", "warn");
        return;
      }
      const params = reload ? {} : { settings: JSON.stringify(next), token: credentials(), clear_token: el("clear_token").checked ? "1" : "0" };
      const report = el("result");
      report.hidden = !probe;
      if (probe) {
        report.className = "banner";
        report.textContent = I18N.t("Loading...");
        const response = await APP.apiRequest("preflight_https", params, { method: "POST" });
        if (!current() || !form.isConnected || response.stale) return;
        if (!response.ok) {
          report.className = "banner danger";
          report.textContent = I18N.t("Test failed") + " · " + I18N.t(response.error || "Unknown failure");
          return;
        }
        const { checked, owner } = response.data;
        report.className = checked === "format" ? "banner warn" : "banner ok";
        report.textContent = [
          checked === "manual" ? "✓ " + I18N.t("Manual certificate")
            : checked === "http" ? I18N.t("DNS resolved. Check public access to port 80.")
            : checked === "format" ? I18N.t("Only the zone and credential format were checked.")
            : I18N.t("DNS read access verified. Write access was not tested."),
          owner,
        ].filter(Boolean).join(" · ");
        return;
      }
      const result = await APP.apiRequest(reload ? "reload_https" : "set_https", params, { method: "POST" });
      if (!current() || result.stale) return;
      if (!result.ok) return APP.showToast(result.error, "danger", true);
      APP.showToast(I18N.t("Saved"), "ok");
      if (!reload) {
        APP.formSaved(form);
        invalidateHash();
        await APP.refreshActiveView(true);
      } else if (!APP.state.dirtyForms?.has(form)) {
        await loadHttps(m, permission, invalidateHash);
      }
    }
    form.addEventListener("submit", (e) => { e.preventDefault(); APP.runFormSave(form, () => submit(false)); });
    el("probe").addEventListener("click", () => {
      if (form.checkValidity()) APP.runFormSave(form, () => submit(false, true));
    });
    el("reload")?.addEventListener("click", () => APP.runFormSave(form, () => submit(true)));
    const preview = document.getElementById("g-reconnect-preview");
    if (preview && pending && s.mode === "off") preview.textContent = "http://" + window.location.hostname + ":" + m.port + "/" + (m.url_base || "").replace(/^\/+|\/+$/g, "");
    if (preview && s.mode !== "off") preview.textContent = "https://" + s.domain + (s.port === 443 ? "" : ":" + s.port) + (m.url_base ? "/" + m.url_base.replace(/^\/+|\/+$/g, "") : "") + "/";
  }

  function openDirBrowserModal(targetInputId, triggerEl) {
    const input = document.getElementById(targetInputId);
    let currentPath = input ? input.value.trim() : "";
    const wrap = document.createElement("div");
    wrap.className = "stack";
    wrap.innerHTML = `
      <div class="row-between">
        <strong class="mono" id="dir-cur-path">${esc(I18N.t("loading"))}</strong>
        <button type="button" class="secondary sm" id="dir-up-btn">${esc(I18N.t("Up"))}</button>
      </div>
      <div id="dir-list" class="stack" style="max-height:260px;overflow:auto;"></div>
      <div id="dir-err" class="field-error"></div>
    `;

    async function loadDir(p) {
      const r = await APP.apiRequest("browse_dir", p ? { path: p } : {});
      const listEl = wrap.querySelector("#dir-list");
      const errEl = wrap.querySelector("#dir-err");
      if (!r.ok) {
        errEl.textContent = r.error || I18N.t("Cannot read directory");
        return;
      }
      errEl.textContent = "";
      currentPath = r.data.current || "";
      wrap.querySelector("#dir-cur-path").textContent = currentPath;
      const upBtn = wrap.querySelector("#dir-up-btn");
      upBtn.disabled = !r.data.parent;
      upBtn.onclick = () => r.data.parent && loadDir(r.data.parent);
      const dirs = r.data.directories || [];
      listEl.innerHTML = dirs.length
        ? dirs.map((d) => `<button type="button" class="secondary sm" style="justify-content:flex-start;" data-dir-path="${esc(d.path)}">${esc(d.name)}/</button>`).join("")
        : `<div class="muted">${esc(I18N.t("No subdirectories"))}</div>`;
      listEl.querySelectorAll("[data-dir-path]").forEach((b) => b.addEventListener("click", () => loadDir(b.dataset.dirPath)));
    }

    APP.openModal({
      title: I18N.t("Browse Server Directories"),
      bodyEl: wrap,
      triggerEl,
      actions: [
        { label: I18N.t("cancel"), className: "secondary" },
        { label: I18N.t("Select Current Directory"), className: "primary", onClick: () => { if (input && currentPath) input.value = currentPath; } },
      ],
    });
    loadDir(currentPath);
  }

  function bindClientKeys(m, backupPermAttrs, confirmChange, invalidateHash) {
    const grants = {
      queue:I18N.t("Queue"), history:I18N.t("History"), addfile:I18N.t("Add NZB"), addurl:I18N.t("Add URL"),
      pause:I18N.t("Pause")+" / "+I18N.t("Resume"), priority:I18N.t("Priority"), category:I18N.t("Category"), reorder:I18N.t("Reorder queue"),
    };
    const renderClients = () => {
      const root = document.getElementById("client-keys");
      if (!root) return;
      root.innerHTML = [...(m.clients || []), {id:"",permissions:{queue:true}}].map(({id,permissions}) =>
        `<fieldset data-client="${esc(id)}" class="stack"${backupPermAttrs}>
          <legend>${esc(id || I18N.t("Create client key"))}</legend>
          <div class="row">${Object.entries(grants).map(([k,label]) =>
            `<label><input type="checkbox" value="${k}" ${permissions[k] ? "checked" : ""}> ${esc(label)}</label>`).join("")}</div>
          <div class="row"><button type="button" data-save>${esc(id ? I18N.t("Save") : I18N.t("Create client key"))}</button>
          ${id ? `<button type="button" class="secondary caution" data-revoke>${esc(I18N.t("Revoke"))}</button>` : ""}</div>
        </fieldset>`).join("");
      for (const group of root.querySelectorAll("[data-client]")) {
        const id = group.dataset.client;
        const save = group.querySelector("[data-save]");
        const selected = () => Array.from(group.querySelectorAll("input:checked"), el => [el.value,true]);
        group.onchange = () => { save.disabled = !selected().length; };
        const change = async revoke => {
          if (revoke && !await confirmChange(group.querySelector("[data-revoke]"), I18N.t("Revoke")+" "+id+"?")) return;
          group.disabled = true;
          try {
            const result = await APP.apiRequest(revoke ? "revoke_client" : id ? "update_client" : "create_client",
              {id,permissions:JSON.stringify(Object.fromEntries(selected()))}, {method:"POST"});
            if (!root.isConnected) return;
            if (!result.ok) return APP.showToast(result.error, "danger", true);
            m.clients = result.data.clients;
            const box = document.getElementById("rotated-key-box");
            box.hidden = !result.data.client_key;
            box.textContent = box.hidden ? "" : result.data.id+" · "+I18N.t("Copy now")+" · "+result.data.client_key;
            invalidateHash();
            renderClients();
          } finally { group.disabled = false; }
        };
        save.onclick = () => change(false);
        if (id) group.querySelector("[data-revoke]").onclick = () => change(true);
      }
    };
    renderClients();

  }

  return { bindConfigValidation, bindClientKeys, bindNetworkTest, queueChecks, ppChecks, duplicateChecks, openDirBrowserModal, revealEditor, constraintMessage, handleInvalid, loadHttps, clearFieldError, markFieldError, revealError, bindSettingsSearch, resetSettingsSearch };
};
