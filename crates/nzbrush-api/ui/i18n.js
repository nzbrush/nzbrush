(function () {
  const DICT = {
    en: {
      appTitle: "NZBrush",
      skipToContent: "Skip to main content",
      navQueue: "Queue",
      navAdd: "Add NZB",
      navHistory: "History",
      navSearch: "Search",
      navConfig: "Config",
      navStatus: "Status",
      navWizard: "Setup Wizard",
      authRequiredTitle: "Authentication Required",
      authInvalidTitle: "Invalid Credentials",
      authNetworkTitle: "Connection Error",
      authForbiddenTitle: "Restricted Key Scope",
      authHint: "Enter an Admin API key (full queue, history, config), an Add-Only NZB key (can only submit NZBs), or sign in with web username/password if configured.",
      authSaveKey: "Sign In with Key",
      authSwitchId: "Switch Identity",
      authLogout: "Sign Out",
      statusPaused: "Paused",
      statusIdle: "Idle",
      statusDownloading: "Downloading",
      statusPostProcessing: "Post-Processing",
      ppIdle: "PP enabled · idle",
      ppBusy: "PP enabled · {running} running, {waiting} waiting",
      ppPaused: "PP paused · {waiting} waiting",
      ppPausedReason: "Post-processing is paused",
      etaUnknown: "Unknown",
      transferRemaining: "Est. download remaining",
      downloadEta: "Download ETA",
      networkSpeed: "Network speed",
      downloadSpeed: "Speed {speed}",
      directUnpackProgress: "Direct Unpack {progress}",
      abortPostProc: "Abort",
      abortPostProcTitle: "Stop post-processing and mark this job Failed. Files already published are kept.",
      abortPostProcSent: "Abort requested",
      speedHint: "Downloaded payload since the previous sample",
      downloadedSize: "Downloaded {size}",
      downloadProgress: "{pct}% · {done} / {total} · {left} left",
      unknownSize: "Unknown size",
      queueCount: "Showing {shown} of {total} jobs",
      filteredQueueCount: "{matched} of {total} jobs match",
      nzbSize: "NZB size {size}",
      notMeasured: "Not measured yet",
      refreshNow: "Refresh",
      lastUpdated: "Updated",
      loading: "Loading...",
      retry: "Retry",
      cancel: "Cancel",
      confirm: "Confirm",
      save: "Save",
      delete: "Delete",
      close: "Close",
      stageLabels: {
        Grabbing: "Grabbing NZB",
        Fetching: "Fetching PAR2",
        Queued: "Queued",
        Paused: "Paused",
        Downloading: "Downloading",
        UnpackingLocal: "Unpacking local volumes",
        Idle: "Idle",
        PostProcessing: "Post-processing",
        WaitingPP: "Waiting for post-processing",
        Verifying: "Verifying",
        Repairing: "Repairing",
        Extracting: "Extracting",
        Unpacking: "Extracting",
        Moving: "Publishing files",
        Running: "Running Script",
        RunningScript: "Running Script",
        Completed: "Completed",
        Failed: "Failed",
      },
      configNav: {
        general: "General",
        folders: "Folders",
        server: "Servers",
        categories: "Categories",
        switches: "Switches",
        sorting: "Sorting",
        notify: "Notifications",
        scheduling: "Scheduling",
        rss: "RSS",
        nzbsearch: "Indexers",
        special: "Special",
        proxy: "Proxy",
      },
    },
    zh: {
      appTitle: "NZBrush",
      skipToContent: "跳到主内容",
      navQueue: "队列",
      navAdd: "添加 NZB",
      navHistory: "历史",
      navSearch: "搜索",
      navConfig: "配置",
      navStatus: "状态与诊断",
      navWizard: "首次向导",
      authRequiredTitle: "需要认证",
      authInvalidTitle: "凭证无效",
      authNetworkTitle: "网络连接失败",
      authForbiddenTitle: "凭证权限受限",
      authHint: "管理 API Key 可管理队列、历史与配置；仅添加 NZB Key 仅可提交 NZB；若已配置网页账号也可使用用户名/密码登录会话。",
      authSaveKey: "使用 Key 登录",
      authSwitchId: "切换身份",
      authLogout: "退出登录",
      statusPaused: "已暂停",
      statusIdle: "空闲",
      statusDownloading: "下载中",
      statusPostProcessing: "后处理中",
      ppIdle: "后处理已启用，当前空闲",
      ppBusy: "后处理已启用，{running} 个处理中，{waiting} 个等待",
      ppPaused: "后处理已暂停，{waiting} 个任务等待",
      ppPausedReason: "后处理已暂停",
      etaUnknown: "未知",
      transferRemaining: "预计剩余下载量",
      downloadEta: "预计下载用时",
      networkSpeed: "网络下载速度",
      downloadSpeed: "下载速度 {speed}",
      directUnpackProgress: "边下边解压 {progress}",
      abortPostProc: "中止",
      abortPostProcTitle: "停止后处理并把任务记为失败，已发布的文件会保留",
      abortPostProcSent: "已请求中止",
      speedHint: "按两次采样之间的有效下载量计算",
      downloadedSize: "已下载 {size}",
      downloadProgress: "{pct}% · {done} / {total} · 剩余 {left}",
      unknownSize: "大小未知",
      queueCount: "显示 {shown} 个任务，共 {total} 个",
      filteredQueueCount: "共 {total} 个任务，{matched} 个符合筛选条件",
      nzbSize: "NZB 总大小 {size}",
      notMeasured: "尚未测量",
      refreshNow: "立即刷新",
      lastUpdated: "上次更新",
      loading: "加载中...",
      retry: "重试",
      cancel: "取消",
      confirm: "确认",
      save: "保存",
      delete: "删除",
      close: "关闭",
      stageLabels: {
        Grabbing: "正在抓取 NZB",
        Fetching: "正在补下 PAR2",
        Queued: "排队中",
        Paused: "已暂停",
        Downloading: "下载中",
        UnpackingLocal: "正在解压本地分卷",
        Idle: "空闲",
        PostProcessing: "后处理中",
        WaitingPP: "等待后处理",
        Verifying: "校验中",
        Repairing: "修复中",
        Extracting: "正在解压",
        Unpacking: "正在解压",
        Moving: "正在发布文件",
        Running: "正在运行脚本",
        RunningScript: "正在运行脚本",
        Completed: "已完成",
        Failed: "失败",
      },
      configNav: {
        general: "通用",
        folders: "文件夹",
        server: "服务器",
        categories: "分类",
        switches: "开关",
        sorting: "整理重命名",
        notify: "通知",
        scheduling: "调度",
        rss: "RSS",
        nzbsearch: "索引器",
        special: "高级项",
        proxy: "代理路由",
      },
    },
  };

  window.NZB_I18N = {
    getLang() {
      const p = window.NZB_PREFS ? window.NZB_PREFS.get() : { lang: "en" };
      return DICT[p.lang] ? p.lang : "en";
    },
    t(key, values) {
      const lang = this.getLang();
      const label = DICT[lang][key] || DICT.en[key] || key;
      return values ? label.replace(/\{(\w+)\}/g, (_, name) => values[name]) : label;
    },
    configLabel(section) {
      const lang = this.getLang();
      return (
        (DICT[lang] && DICT[lang].configNav && DICT[lang].configNav[section]) ||
        DICT.en.configNav[section] ||
        section
      );
    },
    stageLabel(raw) {
      const lang = this.getLang();
      const s = String(raw || "");
      const known =
        (DICT[lang] && DICT[lang].stageLabels && DICT[lang].stageLabels[s]) ||
        DICT.en.stageLabels[s];
      return known ? known : `Unknown stage (${s})`;
    },
    formatBytes(bytes, forceUnit) {
      const n = Number(bytes || 0);
      const prefs = window.NZB_PREFS ? window.NZB_PREFS.get() : {};
      const binary = (forceUnit || prefs.sizeUnit || "binary") === "binary";
      const base = binary ? 1024 : 1000;
      const units = binary ? ["B", "KiB", "MiB", "GiB", "TiB"] : ["B", "KB", "MB", "GB", "TB"];
      if (!Number.isFinite(n) || n <= 0) return "0 B";
      let v = n;
      let idx = 0;
      while (v >= base && idx < units.length - 1) {
        v /= base;
        idx++;
      }
      return `${v >= 100 || idx === 0 ? v.toFixed(0) : v.toFixed(2)} ${units[idx]}`;
    },
    formatSpeed(bps) {
      const n = Number(bps || 0);
      const prefs = window.NZB_PREFS ? window.NZB_PREFS.get() : {};
      if (prefs.speedUnit === "bits") {
        const bits = n * 8;
        const units = ["bit/s", "Kbit/s", "Mbit/s", "Gbit/s"];
        let v = bits;
        let idx = 0;
        while (v >= 1000 && idx < units.length - 1) {
          v /= 1000;
          idx++;
        }
        return `${v >= 100 || idx === 0 ? v.toFixed(0) : v.toFixed(2)} ${units[idx]}`;
      }
      return `${this.formatBytes(n)}/s`;
    },
    formatDuration(secs) {
      const s = Math.max(0, Math.floor(Number(secs || 0)));
      const h = Math.floor(s / 3600);
      const m = Math.floor((s % 3600) / 60);
      const rem = s % 60;
      if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m ${String(rem).padStart(2, "0")}s`;
      if (m > 0) return `${m}m ${String(rem).padStart(2, "0")}s`;
      return `${rem}s`;
    },
    formatTimestamp(ts) {
      const n = Number(ts || 0);
      if (!n) return "—";
      const d = new Date(n * 1000);
      const prefs = window.NZB_PREFS ? window.NZB_PREFS.get() : {};
      const fmt = prefs.dateFormat || "locale";
      if (fmt === "iso") return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
      if (fmt === "relative") {
        const diff = Math.floor((Date.now() - d.getTime()) / 1000);
        if (Math.abs(diff) < 60) return `${diff}s ago`;
        if (Math.abs(diff) < 3600) return `${Math.floor(diff / 60)}m ago`;
        if (Math.abs(diff) < 86400) return `${Math.floor(diff / 3600)}h ago`;
        return `${Math.floor(diff / 86400)}d ago`;
      }
      return d.toLocaleString(this.getLang() === "zh" ? "zh-CN" : "en-US");
    },
  };
})();
