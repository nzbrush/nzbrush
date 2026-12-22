//! Settings schema for the native clients.
//!
//! The Mac and Windows apps draw their settings pages from this table instead of
//! copying the Web UI: each field says how it is edited, what it may hold and when
//! a change takes effect, and carries its current value. Changes still go through
//! `set_config section=misc`. Settings that only make sense for the HTTP server
//! (listener, web login, browser framing) are left out; see [`EXCLUDED`].

use super::read::handle_get_config;
use crate::web_api::{self, SpecialField};
use axum::http::StatusCode;
use nzbrush_core::config::Config;
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    Bool,
    Int,
    Text,
    Size,
    List,
    Choice,
    Folder,
    File,
    Script,
    Multiline,
    /// A password or key: shown blank, and left blank it keeps the saved one.
    Secret,
    /// Several of `options`, sent comma-separated.
    Multi,
    /// A list of rules, each with the `rules` fields, sent as a JSON array.
    Rules,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Bool => "bool",
            Kind::Int => "int",
            Kind::Text => "text",
            Kind::Size => "size",
            Kind::List => "list",
            Kind::Choice => "choice",
            Kind::Folder => "folder",
            Kind::File => "file",
            Kind::Script => "script",
            Kind::Multiline => "multiline",
            Kind::Secret => "secret",
            Kind::Multi => "multi",
            Kind::Rules => "rules",
        }
    }
}

/// Where a field applies. Fields for another platform are left out of the reply.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Platform {
    Any,
    Unix,
    Linux,
    MacOrWindows,
}

impl Platform {
    fn here(self) -> bool {
        match self {
            Platform::Any => true,
            Platform::Unix => cfg!(unix),
            Platform::Linux => cfg!(target_os = "linux"),
            Platform::MacOrWindows => cfg!(any(target_os = "macos", windows)),
        }
    }
}

pub(super) struct Field {
    pub(super) key: &'static str,
    kind: Kind,
    label: &'static str,
    help: &'static str,
    example: &'static str,
    min: Option<i64>,
    max: Option<i64>,
    options: Vec<(String, String)>,
    effect: Option<&'static str>,
    excludes: &'static [&'static str],
    confirm: Option<(&'static str, &'static str)>,
    platform: Platform,
    /// A number field that may be left blank.
    optional: bool,
    /// In a list editor: the request parameter, when it is not `key`.
    param: Option<&'static str>,
    /// In a list editor: shown only while field `.0` holds one of `.1`.
    when: Option<(&'static str, &'static [&'static str])>,
    /// In a list editor: the item cannot be saved while this is blank.
    required: bool,
    /// For a secret: the parameter that clears the saved value.
    clear: Option<&'static str>,
    /// For rules: the fields of one rule.
    rules: Vec<Field>,
}

pub(super) fn field(key: &'static str, kind: Kind, label: &'static str) -> Field {
    Field {
        key,
        kind,
        label,
        help: "",
        example: "",
        min: None,
        max: None,
        options: Vec::new(),
        effect: None,
        excludes: &[],
        confirm: None,
        platform: Platform::Any,
        optional: false,
        param: None,
        when: None,
        required: false,
        clear: None,
        rules: Vec::new(),
    }
}

pub(super) fn toggle(key: &'static str, label: &'static str) -> Field {
    field(key, Kind::Bool, label)
}

pub(super) fn number(key: &'static str, label: &'static str, min: i64, max: Option<i64>) -> Field {
    Field {
        min: Some(min),
        max,
        ..field(key, Kind::Int, label)
    }
}

pub(super) fn choice(key: &'static str, label: &'static str, options: &[(&str, &str)]) -> Field {
    Field {
        options: options
            .iter()
            .map(|(value, label)| (value.to_string(), label.to_string()))
            .collect(),
        ..field(key, Kind::Choice, label)
    }
}

impl Field {
    pub(super) fn help(mut self, help: &'static str) -> Self {
        self.help = help;
        self
    }
    pub(super) fn example(mut self, example: &'static str) -> Self {
        self.example = example;
        self
    }
    pub(super) fn effect(mut self, effect: &'static str) -> Self {
        self.effect = Some(effect);
        self
    }
    pub(super) fn options(mut self, options: Vec<(String, String)>) -> Self {
        self.options = options;
        self
    }
    pub(super) fn optional(mut self) -> Self {
        self.optional = true;
        self
    }
    pub(super) fn param(mut self, param: &'static str) -> Self {
        self.param = Some(param);
        self
    }
    pub(super) fn when(mut self, key: &'static str, values: &'static [&'static str]) -> Self {
        self.when = Some((key, values));
        self
    }
    pub(super) fn required(mut self) -> Self {
        self.required = true;
        self
    }
    pub(super) fn clear(mut self, param: &'static str) -> Self {
        self.clear = Some(param);
        self
    }
    pub(super) fn rules(mut self, fields: Vec<Field>) -> Self {
        self.rules = fields;
        self
    }
    pub(super) fn kind_name(&self) -> &'static str {
        self.kind.name()
    }
    fn only(mut self, platform: Platform) -> Self {
        self.platform = platform;
        self
    }
}

struct Group {
    title: &'static str,
    note: &'static str,
    fields: Vec<Field>,
}

fn group(title: &'static str, fields: Vec<Field>) -> Group {
    Group {
        title,
        note: "",
        fields,
    }
}

struct Section {
    id: &'static str,
    title: &'static str,
    /// When a change applies, for fields that do not say otherwise.
    effect: &'static str,
    groups: Vec<Group>,
}

/// Settings the native clients do not show, and why. Every misc setting that
/// `get_config` reports is either in the schema or listed here.
pub(crate) const EXCLUDED: &[(&str, &str)] = &[
    ("host", "web server"),
    ("port", "web server"),
    ("url_base", "web server"),
    ("inet_exposure", "web server"),
    ("ipv6_hosting", "web server"),
    ("auto_browser", "web server"),
    ("api_warnings", "web server"),
    ("local_ranges", "web server"),
    ("host_whitelist", "web server"),
    ("xff_trusted_hosts", "web server"),
    ("verify_xff_header", "web server"),
    ("x_frame_options", "web server"),
    ("frame_ancestors", "web server"),
    ("enable_broadcast", "web server"),
    ("ssdp_broadcast_interval", "web server"),
    ("clients", "web server"),
    ("api_key", "web login"),
    ("nzb_key", "web login"),
    ("web_username", "web login"),
    ("web_password", "web login"),
    ("has_web_login", "web login"),
    ("web_session_lifetime", "web login"),
    // A lock would keep the app out of its own settings.
    ("config_lock", "web login"),
    ("language", "Web UI appearance"),
    ("ui_color_scheme", "Web UI appearance"),
    ("ui_theme", "Web UI appearance"),
    ("ui_refresh_secs", "Web UI appearance"),
    ("tray_icon", "the app has its own menu bar or tray item"),
    (
        "bandwidth_limit_bps",
        "speed limit, set from the main window",
    ),
    ("bandwidth_perc", "speed limit, set from the main window"),
    ("overwrite_files", "older name for publish_conflict"),
    ("download_free", "older name for min_free_space_bytes"),
    ("cache_limit", "older name for article_cache_limit_bytes"),
    ("par2_quick_verify", "older name for par2_streaming_verify"),
    ("sequential_postproc", "older name for postproc_strategy"),
    ("rss_rate", "older name for rss_rate_mins"),
    ("socks5_proxy_url", "proxy editor"),
    ("http_proxy", "proxy editor"),
    ("https_proxy", "proxy editor"),
    ("search_enabled", "indexer editor"),
    ("extensions", "extension editor"),
    ("nscript_parameters", "extension editor"),
    ("selftest_host", "network test on the Status page"),
    ("selftest_path", "network test on the Status page"),
    ("ipv6_staging", "network test on the Status page"),
    ("postproc_priority_supported", "capability, not a setting"),
    ("keep_awake_supported", "capability, not a setting"),
    ("pending_restart", "status, not a setting"),
    ("pending_restart_fields", "status, not a setting"),
    ("cli_overridden_fields", "status, not a setting"),
];

const DUPLICATE_ACTIONS: &[(&str, &str)] = &[
    ("0", "Off"),
    ("1", "Ignore"),
    ("2", "Pause"),
    ("3", "Fail"),
    ("4", "Tag"),
];

pub(super) const PP_LEVELS: &[(&str, &str)] = &[
    ("0", "Download only"),
    ("1", "+Repair"),
    ("2", "+Unpack"),
    ("3", "+Delete archives"),
];

fn general() -> Section {
    Section {
        id: "general",
        title: "General",
        effect: "hot",
        groups: vec![
            group(
                "General",
                vec![
                    field("bandwidth_max", Kind::Size, "Bandwidth limit")
                        .help("Your line's top speed; percentage speed limits use it.")
                        .example("50M"),
                    toggle(
                        "keep_awake",
                        "Prevent automatic sleep during downloads and post-processing",
                    )
                    .only(Platform::MacOrWindows),
                    toggle(
                        "helpful_warnings",
                        "Check password files and folder conflicts at startup",
                    ),
                    toggle("check_new_rel", "Check GitHub for new NZBrush releases daily"),
                ],
            ),
            Group {
                title: "Automatic backups",
                note: "Back up the configuration (without secrets) and the state database, and remove older backups.",
                fields: vec![
                    toggle("auto_backup_enabled", "Enable automatic backups"),
                    choice(
                        "auto_backup_interval",
                        "Schedule",
                        &[("daily", "Daily"), ("weekly", "Weekly")],
                    ),
                    number("auto_backup_retention", "Keep last N backups", 1, Some(365)),
                    toggle("auto_backup_include_config", "Include the configuration"),
                    toggle("auto_backup_include_state_db", "Include the state database"),
                ],
            },
        ],
    }
}

fn folders() -> Section {
    Section {
        id: "folders",
        title: "Folders",
        effect: "next_use",
        groups: vec![
            Group {
                title: "Folders",
                note: "Unless noted otherwise, path changes apply at the start of the next job or processing stage.",
                fields: vec![
                    field("download_dir", Kind::Folder, "Temporary download folder"),
                    field("complete_dir", Kind::Folder, "Completed download folder"),
                    field("backup_dir", Kind::Folder, "Private backup folder")
                        .help("Absolute path; created with Unix mode 0700."),
                    field("log_dir", Kind::Folder, "Log folder")
                        .help("Leave blank for the default.")
                        .effect("live"),
                    field("admin_dir", Kind::Folder, "Admin and state folder").effect("restart"),
                    field("dirscan_dir", Kind::Folder, "Watched folder").effect("next_cycle"),
                    field("script_dir", Kind::Folder, "Scripts folder"),
                    field("nzb_backup_dir", Kind::Folder, "NZB backup folder"),
                    field("password_file", Kind::File, "Password dictionary file")
                        .help("Optional. One archive password per line."),
                ],
            },
            group(
                "Disk space",
                vec![
                    field("min_free_space_bytes", Kind::Size, "Download folder minimum free space")
                        .example("2G"),
                    field("complete_free", Kind::Size, "Completed folder minimum free space")
                        .example("2G"),
                    toggle(
                        "fulldisk_autoresume",
                        "Resume disk-paused jobs when space is available",
                    ),
                    toggle(
                        "wait_for_dfolder",
                        "Wait for the download folder at startup instead of creating it",
                    ),
                    number("wait_ext_drive", "Destination drive attempts", 1, Some(60))
                        .help("One attempt per second."),
                ],
            ),
            group(
                "Files",
                vec![
                    field("permissions", Kind::Text, "Unix permissions for completed downloads")
                        .help("Leave blank to inherit.")
                        .example("0775")
                        .only(Platform::Unix),
                    field("nomedia_marker", Kind::Text, "Temporary media scanner marker")
                        .help("Leave blank to turn it off.")
                        .example(".nomedia"),
                    number("watch_dir_scan_secs", "Watched folder scan interval (seconds)", 1, None)
                        .effect("next_cycle"),
                    field("allowed_root_dirs", Kind::List, "Allowed root folders")
                        .help("Folders NZBrush may write to and clean up. Leave blank for no limit."),
                ],
            ),
        ],
    }
}

fn downloads() -> Section {
    Section {
        id: "downloads",
        title: "Downloading",
        effect: "next_use",
        groups: vec![
            group(
                "Queue",
                vec![
                    choice("default_pp", "Default post-processing", PP_LEVELS).effect("job"),
                    choice(
                        "auto_sort",
                        "Automatic sorting within each priority",
                        &[
                            ("", "Off"),
                            ("remaining asc", "Most progress first (every 30 s)"),
                            ("remaining_bytes asc", "Least remaining data first (every 30 s)"),
                            ("avg_age desc", "Post age, oldest first"),
                            ("avg_age asc", "Post age, newest first"),
                            ("name asc", "Name, A → Z"),
                            ("name desc", "Name, Z → A"),
                            ("size asc", "Size, smallest first"),
                            ("size desc", "Size, largest first"),
                        ],
                    ),
                    toggle("start_paused", "Pause downloads on startup"),
                    toggle("preserve_paused_state", "Remember pause state across restarts"),
                    toggle(
                        "pause_on_post_processing",
                        "Pause downloads during post-processing (except Force)",
                    ),
                    toggle(
                        "top_only",
                        "Wait for the first job if its category is paused or propagation is pending",
                    ),
                    toggle(
                        "queue_complete_pers",
                        "Keep the queue completion script for future runs",
                    ),
                    field("size_limit", Kind::Size, "Pause larger jobs at low priority")
                        .help("0 turns it off.")
                        .example("4.7G"),
                    number("propagation_delay", "Wait after posting (minutes)", 0, None),
                ],
            ),
            group(
                "Writing to disk",
                vec![
                    toggle("direct_write", "Direct Write (write decoded segments straight to disk)"),
                    toggle("direct_decode", "Write each segment immediately with Direct Write"),
                    toggle("direct_unpack", "Direct Unpack (extract RAR volumes while downloading)"),
                ],
            ),
            group(
                "Missing articles",
                vec![
                    toggle(
                        "pre_check",
                        "Check availability before download (warn only if automatic abort is off)",
                    ),
                    field("req_completion_rate", Kind::Text, "Pre-check threshold including PAR2")
                        .help("100–200%. 0 checks a sample only."),
                    toggle(
                        "fast_fail",
                        "Stop early if most files are missing their first segment",
                    ),
                    toggle(
                        "pause_on_missing_data",
                        "Pause instead of failing when missing articles cannot be recovered",
                    ),
                    toggle(
                        "fail_hopeless_jobs",
                        "Abort hopeless jobs when missing blocks exceed recovery",
                    ),
                    toggle(
                        "new_nzb_on_failure",
                        "Request a replacement NZB on failure if available",
                    ),
                    toggle("allow_incomplete_nzb", "Try to read incomplete NZB files"),
                    number("max_art_tries", "Max article retries", 1, None),
                    number("max_url_retries", "NZB URL retries", 0, Some(255)),
                ],
            ),
            group(
                "Connections",
                vec![
                    field("outgoing_nntp_ip", Kind::Text, "Local IP for NNTP connections")
                        .help("Leave blank to choose automatically."),
                    toggle("no_penalties", "Limit NNTP connection cooldowns to one minute"),
                    toggle("ipv6_servers", "Allow IPv6 for automatic NNTP connections"),
                    toggle(
                        "disconnect_on_empty_queue",
                        "Close idle NNTP connections when the queue is empty",
                    ),
                ],
            ),
            group(
                "RSS",
                vec![
                    toggle("rss_filenames", "Use NZB filenames for RSS downloads"),
                    field(
                        "rss_odd_titles",
                        Kind::List,
                        "RSS download hosts that should use NZB filenames",
                    )
                    .example("example.org"),
                ],
            ),
        ],
    }
}

fn processing() -> Section {
    Section {
        id: "processing",
        title: "Post-processing",
        effect: "next_use",
        groups: vec![
            group(
                "Repair",
                vec![
                    toggle("sfv_check", "SFV verification"),
                    toggle("enable_all_par", "Download all PAR2 recovery volumes"),
                    toggle(
                        "enable_par_cleanup",
                        "Remove PAR2 files after repair (off downloads all volumes)",
                    ),
                    toggle("process_unpacked_par2", "Process PAR2 files found inside archives"),
                    toggle("only_process_verified", "Only unpack verified jobs"),
                    number("par2_file_threads", "PAR2 file verification threads", 0, Some(64))
                        .help("0 inherits the default."),
                ],
            ),
            group(
                "Extraction",
                vec![
                    toggle("enable_unrar", "Extract RAR archives"),
                    toggle("enable_7zip", "Extract 7z archives"),
                    toggle("enable_tar", "Extract TAR archives"),
                    toggle("enable_filejoin", "Join numbered file parts (video.mkv.001)"),
                    toggle(
                        "enable_tsjoin",
                        "Join split MPEG-TS files (video.ts.001 / video.001.ts)",
                    ),
                    toggle("enable_recursive", "Process nested archives and PAR2 files"),
                    toggle("flat_unpack", "Ignore subfolders when unpacking"),
                    toggle(
                        "ignore_unrar_dates",
                        "Use extraction time instead of original RAR timestamps",
                    ),
                    toggle(
                        "keep_broken_archives",
                        "Keep broken archives (retain intact and partial files with a .broken marker)",
                    ),
                    number("direct_unpack_threads", "Concurrent Direct Unpack sessions", 0, Some(4))
                        .help("0 inherits the default."),
                ],
            ),
            group(
                "Naming",
                vec![
                    toggle("deobfuscate_final_filenames", "Deobfuscate final filenames"),
                    toggle("enable_season_sorting", "Detect individual episodes in season packs"),
                    Field {
                        excludes: &["replace_underscores"],
                        ..toggle("replace_spaces", "Replace spaces with underscores")
                    },
                    Field {
                        excludes: &["replace_spaces"],
                        ..toggle("replace_underscores", "Replace underscores with spaces")
                    },
                    toggle("replace_dots", "Replace dots with spaces"),
                    toggle("replace_illegal", "Replace illegal filesystem characters"),
                    Field {
                        confirm: Some((
                            "overwrite",
                            "Existing files with the same name will be replaced. This cannot be undone.",
                        )),
                        ..choice(
                            "publish_conflict",
                            "When output names conflict",
                            &[
                                ("rename", "Rename the new item"),
                                ("skip", "Skip existing files"),
                                ("overwrite", "Overwrite existing files permanently"),
                                ("fail", "Fail the job"),
                            ],
                        )
                    },
                    toggle(
                        "folder_rename",
                        "Publish new job folders by renaming a staged folder",
                    ),
                    number("max_foldername_length", "Maximum folder name length (characters)", 1, Some(245)),
                ],
            ),
            group(
                "Scripts",
                vec![
                    field("pre_script", Kind::Script, "Pre-queue script"),
                    field("end_queue_script", Kind::Script, "End-of-queue script"),
                    toggle(
                        "script_can_fail",
                        "Mark the job failed if the post-processing script exits non-zero",
                    ),
                ],
            ),
            group(
                "Priority",
                vec![
                    number("nice", "Post-processing CPU nice increment", 0, Some(19))
                        .help("0 inherits, 19 is the lowest priority.")
                        .only(Platform::Linux),
                    choice(
                        "ionice",
                        "Post-processing I/O priority",
                        &[
                            ("", "Inherit"),
                            ("0", "0 (highest)"),
                            ("1", "1"),
                            ("2", "2"),
                            ("3", "3"),
                            ("4", "4"),
                            ("5", "5"),
                            ("6", "6"),
                            ("7", "7 (lowest)"),
                            ("idle", "Idle"),
                        ],
                    )
                    .only(Platform::Linux),
                ],
            ),
        ],
    }
}

fn archives() -> Section {
    Section {
        id: "archives",
        title: "Archives & duplicates",
        effect: "next_use",
        groups: vec![
            group(
                "Encrypted archives",
                vec![choice(
                    "pause_on_pwrar",
                    "When an archive is encrypted",
                    &[("0", "Ignore and try anyway"), ("1", "Pause the job"), ("2", "Fail the job")],
                )],
            ),
            Group {
                title: "File extensions",
                note: "Checks NZB filenames and final outputs. Only list archive and PAR2 extensions if you keep these files. An empty allowlist blocks all extensions.",
                fields: vec![
                    field("unwanted_extensions", Kind::List, "File extensions to check")
                        .example("exe, scr, vbs"),
                    toggle(
                        "extension_allowlist",
                        "Allow only listed extensions (files without an extension are allowed)",
                    ),
                    choice(
                        "unwanted_extensions_mode",
                        "Action for disallowed extensions",
                        &[("0", "Off"), ("1", "Pause"), ("2", "Fail")],
                    ),
                    field("cleanup_list", Kind::List, "File extensions to remove after processing")
                        .example("nfo, sfv, srr"),
                    choice(
                        "ignore_samples",
                        "Remove sample files after processing",
                        &[
                            ("0", "Keep"),
                            ("1", "Remove when the job has other files"),
                            ("2", "Always remove"),
                        ],
                    ),
                    field("ext_rename_ignore", Kind::List, "Keep these extensions during deobfuscation"),
                    field(
                        "quick_check_ext_ignore",
                        Kind::List,
                        "File extensions to ignore during PAR2 quick checks",
                    )
                    .example("nfo, sfv, srr"),
                ],
            },
            group(
                "Duplicate jobs",
                vec![
                    choice("no_dupes", "Exact duplicates", DUPLICATE_ACTIONS),
                    choice("no_series_dupes", "Series duplicates", DUPLICATE_ACTIONS),
                    choice("no_smart_dupes", "Smart duplicates", DUPLICATE_ACTIONS),
                    toggle(
                        "dupes_propercheck",
                        "Allow the first PROPER, REAL or REPACK release in smart duplicate checks",
                    ),
                    toggle("warn_dupl_jobs", "Warn when a duplicate is paused or rejected"),
                    toggle("backup_for_duplicates", "Check NZB backup filenames for duplicates"),
                ],
            ),
        ],
    }
}

fn quota() -> Section {
    Section {
        id: "quota",
        title: "Quota & history",
        effect: "next_use",
        groups: vec![
            group(
                "Download quota",
                vec![
                    field("quota_size", Kind::Size, "Download quota")
                        .help("Leave blank to turn the quota off.")
                        .example("500G"),
                    choice(
                        "quota_period",
                        "Quota period",
                        &[
                            ("none", "None (off)"),
                            ("day", "Daily"),
                            ("week", "Weekly"),
                            ("month", "Monthly"),
                            ("manual", "Manual reset"),
                        ],
                    ),
                    field("quota_day", Kind::Text, "Quota reset day")
                        .help("1 is Monday; a time (HH:MM) is optional.")
                        .example("1 00:00"),
                    field("quota_timezone", Kind::Text, "Quota reset time zone (IANA)")
                        .example("Asia/Singapore"),
                    toggle(
                        "quota_resume",
                        "Resume the queue when the quota period resets",
                    ),
                ],
            ),
            group(
                "History",
                vec![
                    field("history_retention", Kind::Text, "History retention")
                        .help("all, archive, keep:N (newest N entries) or days:N.")
                        .example("days:30"),
                    toggle(
                        "disable_archive",
                        "Skip archiving by default when deleting history",
                    ),
                ],
            ),
        ],
    }
}

/// The Web UI's Special page groups, minus settings shown in another section.
const ADVANCED_GROUPS: &[(&str, &[&str])] = &[
    (
        "Network and connections",
        &[
            "max_concurrent_downloads",
            "articles_per_request",
            "adaptive_pipeline",
            "max_pipeline_depth",
            "adaptive_connections",
            "article_retry_ms",
            "article_read_kib",
        ],
    ),
    (
        "Download scheduling",
        &[
            "max_inflight_articles",
            "tail_hedging",
            "tail_hedge_delay_ms",
        ],
    ),
    (
        "Disk and cache",
        &[
            "storage_io_profile",
            "article_cache_limit_bytes",
            "max_open_file_handles",
            "hard_linking",
            "hard_linking_ignore_ext",
        ],
    ),
    (
        "Verification and repair",
        &[
            "par2_streaming_verify",
            "par2_full_md5_verify",
            "par2_inplace",
            "par2_threads",
            "par2_memory_mb",
            "par2_time_limit_secs",
        ],
    ),
    (
        "Extraction and post-processing",
        &[
            "postproc_strategy",
            "pause_on_repair",
            "pause_on_unpack",
            "max_concurrent_unpack",
        ],
    ),
    (
        "Scripts",
        &[
            "script_env_prefixes",
            "script_timeout_secs",
            "pause_on_script",
            "postproc_success_scripts",
            "postproc_failure_scripts",
            "unrar_bin",
            "sevenz_bin",
        ],
    ),
    (
        "Polling",
        &[
            "watch_stable_secs",
            "rss_rate_mins",
            "rss_rate_secs",
            "schedule_poll_ms",
        ],
    ),
    ("Troubleshooting", &["download_timeline", "api_logging"]),
];

fn special(key: &'static str, spec: &SpecialField) -> Field {
    let (min, max) = web_api::special_range(key)
        .map(|(lo, hi)| (Some(lo as i64), Some(hi as i64)))
        .unwrap_or((None, None));
    let base = match spec.value_type {
        "boolean" => field(key, Kind::Bool, spec.description),
        "integer" | "optional_integer" => field(key, Kind::Int, spec.description),
        "bytes" => field(key, Kind::Size, spec.description),
        "optional_path" => field(key, Kind::File, spec.description),
        "csv" => field(key, Kind::List, spec.description),
        "strategy" => choice(
            key,
            spec.description,
            &[
                ("serial", "Serial (1 job)"),
                ("balanced", "Balanced (1 + fast lane)"),
                ("parallel", "Parallel (2 + fast lane)"),
            ],
        ),
        "profile" => choice(
            key,
            spec.description,
            &[("auto", "Automatic"), ("ssd", "SSD"), ("hdd", "HDD")],
        ),
        _ => field(key, Kind::Text, spec.description),
    };
    let unbounded_int = base.kind == Kind::Int && min.is_none();
    Field {
        min: if unbounded_int { Some(0) } else { min },
        max,
        optional: spec.value_type == "optional_integer",
        ..base
    }
}

/// Every key the fixed sections declare, on any platform, for tests. The
/// Advanced section adds the Special settings and `https_ca_pem`.
#[cfg(test)]
pub(crate) fn declared_keys() -> Vec<&'static str> {
    [
        general(),
        folders(),
        downloads(),
        processing(),
        archives(),
        quota(),
    ]
    .iter()
    .flat_map(|s| &s.groups)
    .flat_map(|g| &g.fields)
    .map(|f| f.key)
    .chain(["https_ca_pem"])
    .collect()
}

pub(super) fn text_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "1" } else { "0" }.to_string(),
        Value::Array(items) => items.iter().map(text_value).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

fn bool_value(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => matches!(s.trim(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

pub(super) fn shown_value(kind: Kind, value: &Value) -> Value {
    if kind == Kind::Bool {
        json!(bool_value(value))
    } else {
        json!(text_value(value))
    }
}

pub(in super::super) fn handle_settings_schema(
    engine: &NzbEngine,
    cfg: &Config,
    local: bool,
) -> (StatusCode, Value) {
    let params = HashMap::from([("section".to_string(), "misc".to_string())]);
    // Local-only settings are missing from `misc` for remote callers and so
    // drop out of the schema below.
    let (_, config) = handle_get_config(engine, cfg, &params, local);
    let misc = config["config"]["misc"]
        .as_object()
        .cloned()
        .unwrap_or_else(Map::new);
    let defaults = Config::with_base_dir(&cfg.admin_dir);
    let scripts = super::list_scripts(cfg);
    let excluded: HashSet<&str> = EXCLUDED.iter().map(|(key, _)| *key).collect();

    let mut sections = vec![
        general(),
        folders(),
        downloads(),
        processing(),
        archives(),
        quota(),
    ];
    let mut placed: HashSet<&str> = sections
        .iter()
        .flat_map(|s| &s.groups)
        .flat_map(|g| &g.fields)
        .map(|f| f.key)
        .collect();
    let mut advanced = Vec::new();
    let mut add_special_group = |title: &'static str, keys: Vec<&'static str>| {
        let fields: Vec<Field> = keys
            .into_iter()
            .filter(|key| !excluded.contains(key) && placed.insert(key))
            .filter_map(|key| web_api::special_field(key, cfg, &defaults).map(|s| special(key, &s)))
            .collect();
        if !fields.is_empty() {
            advanced.push(group(title, fields));
        }
    };
    for (title, keys) in ADVANCED_GROUPS {
        add_special_group(title, keys.to_vec());
    }
    add_special_group("Other settings", web_api::special_keys().collect());
    if let Some(network) = advanced.first_mut() {
        network.fields.push(
            field(
                "https_ca_pem",
                Kind::Multiline,
                "Additional trusted CA certificates for outbound HTTPS",
            )
            .help("PEM certificates only, no private keys.")
            .example("-----BEGIN CERTIFICATE-----"),
        );
    }
    sections.push(Section {
        id: "advanced",
        title: "Advanced",
        effect: "next_use",
        groups: advanced,
    });

    let sections: Vec<Value> = sections
        .into_iter()
        .map(|section| {
            let groups: Vec<Value> = section
                .groups
                .into_iter()
                .filter_map(|group| {
                    let fields: Vec<Value> = group
                        .fields
                        .into_iter()
                        .filter(|f| f.platform.here())
                        .filter(|f| {
                            misc.contains_key(f.key)
                                || web_api::special_keys().any(|key| key == f.key)
                        })
                        .map(|f| {
                            render_field(f, section.effect, &misc, cfg, &defaults, engine, &scripts)
                        })
                        .collect();
                    (!fields.is_empty()).then(|| {
                        let mut out = json!({ "title": group.title, "fields": fields });
                        if !group.note.is_empty() {
                            out["note"] = json!(group.note);
                        }
                        out
                    })
                })
                .collect();
            json!({ "id": section.id, "title": section.title, "groups": groups })
        })
        .collect();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "sections": sections,
            "lists": super::lists::render(cfg, &scripts),
            "job_options": super::lists::job_options(cfg, &scripts),
            "pending_restart": config["pending_restart"],
            "pending_restart_fields": config["pending_restart_fields"],
        }),
    )
}

fn render_field(
    f: Field,
    section_effect: &'static str,
    misc: &Map<String, Value>,
    cfg: &Config,
    defaults: &Config,
    engine: &NzbEngine,
    scripts: &[String],
) -> Value {
    let special = web_api::special_field(f.key, cfg, defaults);
    let current = special
        .as_ref()
        .map(|s| s.current.clone())
        .or_else(|| misc.get(f.key).cloned())
        .unwrap_or(Value::Null);
    let effect = f
        .effect
        .or_else(|| web_api::setting_effect(f.key, cfg, engine))
        .unwrap_or(section_effect);
    let kind = f.kind;
    let mut out = describe(f, effect, scripts);
    out["value"] = shown_value(kind, &current);
    if let Some(special) = special {
        out["default"] = shown_value(kind, &special.default);
        out["resettable"] = json!(true);
    }
    out
}

/// A field's description, without its value: shared by the settings and the
/// list editors.
pub(super) fn describe(f: Field, effect: &'static str, scripts: &[String]) -> Value {
    let mut out = json!({
        "key": f.key,
        "kind": f.kind.name(),
        "label": f.label,
        "effect": effect,
    });
    for (name, text) in [("help", f.help), ("example", f.example)] {
        if !text.is_empty() {
            out[name] = json!(text);
        }
    }
    if let Some(min) = f.min {
        out["min"] = json!(min);
    }
    if let Some(max) = f.max {
        out["max"] = json!(max);
    }
    let options: Vec<(String, String)> = if f.kind == Kind::Script {
        scripts.iter().map(|s| (s.clone(), s.clone())).collect()
    } else {
        f.options
    };
    if !options.is_empty() {
        out["options"] = options
            .into_iter()
            .map(|(value, label)| json!({ "value": value, "label": label }))
            .collect();
    }
    if f.optional {
        out["optional"] = json!(true);
    }
    if !f.excludes.is_empty() {
        out["excludes"] = json!(f.excludes);
    }
    if let Some((value, message)) = f.confirm {
        out["confirm"] = json!({ "value": value, "message": message });
    }
    if let Some(param) = f.param {
        out["param"] = json!(param);
    }
    if let Some((key, values)) = f.when {
        out["when"] = json!({ "key": key, "values": values });
    }
    if f.required {
        out["required"] = json!(true);
    }
    if let Some(clear) = f.clear {
        out["clear"] = json!(clear);
    }
    if !f.rules.is_empty() {
        out["rules"] = f
            .rules
            .into_iter()
            .map(|rule| describe(rule, effect, scripts))
            .collect();
    }
    out
}
