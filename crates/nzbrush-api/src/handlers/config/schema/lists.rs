//! List editors for the native clients: servers, categories, indexers, proxies,
//! notifications, schedules, sorting rules and RSS feeds.
//!
//! Each list names the request that saves, deletes and tests an item, describes
//! the editor's fields with the same shape as the settings schema, and carries
//! its items with their values ready to send back. To save, an editor sends, as
//! form parameters to `save`:
//!
//! - the list's `key` parameter with the item's key, unless a field already has
//!   that name. For a new item, `new_key` says where the key comes from:
//!   `typed` (that field, which stays read-only once saved), `client` (a unique
//!   `srv-` name the editor makes) or `engine` (left out);
//! - each field whose `when` holds, as `param` (or `key`) = value. Booleans are
//!   "1" or "0", `when` compares against that same text, `multi` values are
//!   comma-separated and `rules` are a JSON array of objects with text values;
//! - the item's `send` values, unchanged.
//!
//! A new item starts from `new`. Secrets come back blank: left blank they keep
//! the saved value, and their `clear` parameter removes it. URLs come back with
//! their passwords masked, and the engine puts the saved ones back.
//!
//! Some lists offer more than editing:
//!
//! - `reorder`: the items are in order, and sending `order`, every key
//!   comma-separated, to this request puts them in a new one;
//! - `actions`: requests a row offers for its item, sent with the `key`
//!   parameter. One with `confirm` asks first, in those words;
//! - `draft_preview`: the editor can send its unsaved values here, as it would
//!   to `save`, to see what they would do;
//! - `tools`: forms under the list for trying the saved items out. A tool sends
//!   its fields to `mode` the way an editor sends an item's, starting from
//!   `values`;
//! - `records`: a request for what the list's items did lately.

use super::{
    choice, describe, field, number, shown_value, text_value, toggle, Field, Kind, PP_LEVELS,
};
use crate::handlers::format_bandwidth_max;
use nzbrush_core::config::{
    redact_url_secrets, CategoryConfig, Config, IndexerConfig, IpVersion, NotificationChannel,
    NotificationChannelKind, Priority, RssFeedConfig, ScheduleAction, ScheduleItem, ServerConfig,
    SmtpTlsMode, SortType, SortingRule, TlsVerifyLevel,
};
use serde_json::{json, Map, Value};

/// How a new item gets its key.
#[derive(Clone, Copy)]
enum NewKey {
    /// The user names it in the field named like the key parameter.
    Typed,
    /// The client leaves the key out and the engine makes one.
    Engine,
    /// The client makes a unique `srv-` key (the server editor's convention).
    Client,
}

struct List {
    id: &'static str,
    title: &'static str,
    /// What one item is called, in lower case: "Add {noun}", "Delete {noun}".
    noun: &'static str,
    /// The parameter that names the item on save, delete and test.
    key: &'static str,
    new_key: NewKey,
    save: &'static str,
    /// The delete request and extra parameters; none for a list of one.
    delete: Option<(&'static str, &'static [(&'static str, &'static str)])>,
    test: Option<&'static str>,
    /// A boolean field the list row can switch without opening the editor.
    toggle: Option<&'static str>,
    /// One item that always exists: no add, no delete.
    single: bool,
    effect: &'static str,
    note: &'static str,
    fields: Vec<Field>,
    items: Vec<Item>,
    /// The values a new item starts with; none for a list of one.
    blank: Option<Item>,
    extras: Extras,
}

/// A request a list row offers for its item.
struct Action {
    id: &'static str,
    title: &'static str,
    mode: &'static str,
    /// Asked before sending, in these words.
    confirm: Option<&'static str>,
}

const fn action(id: &'static str, title: &'static str, mode: &'static str) -> Action {
    Action {
        id,
        title,
        mode,
        confirm: None,
    }
}

/// A form under a list for trying its saved items out.
struct Tool {
    id: &'static str,
    title: &'static str,
    note: &'static str,
    mode: &'static str,
    /// The button that sends it.
    button: &'static str,
    fields: Vec<Field>,
    values: Map<String, Value>,
}

/// What a list offers besides editing; see the module notes.
#[derive(Default)]
struct Extras {
    reorder: Option<&'static str>,
    actions: Vec<Action>,
    draft_preview: Option<&'static str>,
    tools: Vec<Tool>,
    records: Option<&'static str>,
}

struct Item {
    key: String,
    title: String,
    subtitle: String,
    values: Map<String, Value>,
    /// Sent with every save of this item, never shown.
    send: Map<String, Value>,
    /// Cannot be deleted (the default category).
    fixed: bool,
}

impl Item {
    fn new(key: impl Into<String>, title: impl Into<String>, subtitle: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            title: title.into(),
            subtitle: subtitle.into(),
            values: Map::new(),
            send: Map::new(),
            fixed: false,
        }
    }

    fn set(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.values.insert(key.into(), value.into());
        self
    }
}

const PRIORITIES: &[Priority] = &[
    Priority::Force,
    Priority::High,
    Priority::Normal,
    Priority::Low,
    Priority::Paused,
];

fn priority_options(inherit: Option<&str>) -> Vec<(String, String)> {
    inherit
        .map(|label| (String::new(), label.to_string()))
        .into_iter()
        .chain(
            PRIORITIES
                .iter()
                .map(|p| (p.as_i32().to_string(), p.label().to_string())),
        )
        .collect()
}

fn pp_options(inherit: Option<&str>) -> Vec<(String, String)> {
    inherit
        .map(|label| (String::new(), label.to_string()))
        .into_iter()
        .chain(
            PP_LEVELS
                .iter()
                .map(|(v, l)| (v.to_string(), l.to_string())),
        )
        .collect()
}

fn named(first: (&str, &str), names: impl IntoIterator<Item = String>) -> Vec<(String, String)> {
    std::iter::once((first.0.to_string(), first.1.to_string()))
        .chain(names.into_iter().map(|n| (n.clone(), n)))
        .collect()
}

fn category_names(cfg: &Config) -> Vec<String> {
    cfg.categories
        .iter()
        .map(|c| c.name.clone())
        .filter(|n| n != "*")
        .collect()
}

fn script_names(scripts: &[String]) -> Vec<String> {
    scripts.iter().filter(|s| *s != "None").cloned().collect()
}

fn opt_num<T: ToString>(value: Option<T>) -> Value {
    json!(value.map(|v| v.to_string()).unwrap_or_default())
}

fn opt_bool(value: Option<bool>) -> Value {
    json!(match value {
        None => "",
        Some(true) => "1",
        Some(false) => "0",
    })
}

const POLICY: &[(&str, &str)] = &[("", "Use the global setting"), ("1", "On"), ("0", "Off")];

fn servers(cfg: &Config) -> List {
    let proxies = named(
        ("global", "Use the global proxy"),
        std::iter::once("direct".to_string())
            .chain(cfg.proxy.named_proxies.keys().cloned())
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .map(|(v, l)| {
        let label = if v == "direct" {
            "Connect directly".into()
        } else {
            l
        };
        (v, label)
    })
    .collect();
    let fields = vec![
        field("displayname", Kind::Text, "Name").help("Shown in the window. Blank uses the host."),
        field("host", Kind::Text, "Host")
            .example("news.example.com")
            .required(),
        number("port", "Port", 1, Some(65535)),
        toggle("ssl", "Use TLS"),
        choice(
            "ssl_verify",
            "Certificate check",
            &[
                ("3", "Strict"),
                ("2", "Default"),
                ("1", "Minimal"),
                ("0", "Off"),
            ],
        )
        .when("ssl", &["1"]),
        field("ssl_ciphers", Kind::Text, "TLS ciphers")
            .help("Blank uses the defaults.")
            .when("ssl", &["1"]),
        field("username", Kind::Text, "Username").clear("clear_username"),
        field("password", Kind::Secret, "Password").clear("clear_password"),
        number("connections", "Connections", 1, Some(200)),
        number("priority", "Priority", 0, Some(99)).help("0 is tried first."),
        toggle("enabled", "Enabled"),
        toggle("required", "Pause the queue when this server fails"),
        toggle("optional", "Skip this server for a while when it fails"),
        number("timeout", "Timeout (seconds)", 1, Some(600)),
        choice(
            "ip_version",
            "IP version",
            &[
                ("auto", "Automatic"),
                ("v4_only", "IPv4 only"),
                ("v6_only", "IPv6 only"),
            ],
        ),
        number("retention_days", "Retention (days)", 0, None).help("0 means unlimited."),
        field("expire_date", Kind::Text, "Account expires").example("2027-12-31"),
        field("quota_bytes", Kind::Size, "Quota")
            .help("Blank for none.")
            .example("500G")
            .optional(),
        number("server_group", "Shared article group", 0, Some(65535))
            .help("Servers in one group skip each other's missing articles. 0 is off."),
        toggle("send_group", "Send GROUP before each article"),
        number("articles_per_request", "Pipelining", 1, Some(64))
            .help("Articles requested at once. Blank uses the global setting.")
            .optional(),
        choice(
            "adaptive_pipeline",
            "NNTP request mode",
            &[
                ("", "Use the global setting"),
                ("1", "Automatic"),
                ("pipelined", "Pipelined"),
                ("sequential", "Sequential"),
                ("0", "Fixed depth"),
            ],
        ),
        number("max_pipeline_depth", "Maximum pipeline depth", 0, Some(64))
            .help("0 uses the global setting."),
        choice("adaptive_connections", "Adaptive connections", POLICY),
        field("proxy_name", Kind::Choice, "Proxy").options(proxies),
        field("notes", Kind::Multiline, "Notes"),
    ];
    let items = cfg.servers.iter().map(server_item).collect();
    let blank = server_item(&ServerConfig {
        name: String::new(),
        display_name: String::new(),
        host: String::new(),
        port: 563,
        ssl: true,
        ..ServerConfig::default()
    });
    List {
        id: "servers",
        title: "Servers",
        noun: "server",
        key: "name",
        new_key: NewKey::Client,
        save: "set_server",
        delete: Some(("del_server", &[])),
        test: Some("test_server"),
        toggle: Some("enabled"),
        single: false,
        effect: "immediate",
        extras: Extras::default(),
        note: "",
        fields,
        items,
        blank: Some(blank),
    }
}

fn server_item(s: &ServerConfig) -> Item {
    let title = if s.display_name.is_empty() {
        s.host.clone()
    } else {
        s.display_name.clone()
    };
    let subtitle = format!(
        "{}:{}{} with {} connection{}",
        s.host,
        s.port,
        if s.ssl { " over TLS" } else { "" },
        s.connections,
        if s.connections == 1 { "" } else { "s" },
    );
    let proxy = if !s.use_proxy {
        "direct".to_string()
    } else if s.proxy_name.is_empty() {
        "global".to_string()
    } else {
        s.proxy_name.clone()
    };
    Item::new(&s.name, title, subtitle)
        .set("displayname", s.display_name.clone())
        .set("host", s.host.clone())
        .set("port", s.port.to_string())
        .set("ssl", s.ssl)
        .set(
            "ssl_verify",
            match s.ssl_verify {
                TlsVerifyLevel::Disabled => "0",
                TlsVerifyLevel::Minimal => "1",
                TlsVerifyLevel::Medium => "2",
                TlsVerifyLevel::Strict => "3",
            },
        )
        .set("ssl_ciphers", s.ssl_ciphers.clone())
        .set("username", s.username.clone())
        .set("password", "")
        .set("password_saved", !s.password.is_empty())
        .set("connections", s.connections.to_string())
        .set("priority", s.priority.to_string())
        .set("enabled", s.enabled)
        .set("required", s.required)
        .set("optional", s.optional)
        .set("timeout", s.timeout_secs.to_string())
        .set(
            "ip_version",
            match s.ip_version {
                IpVersion::Auto => "auto",
                IpVersion::V4Only => "v4_only",
                IpVersion::V6Only => "v6_only",
            },
        )
        .set("retention_days", s.retention_days.to_string())
        .set("expire_date", s.expire_date.clone().unwrap_or_default())
        .set(
            "quota_bytes",
            if s.quota_bytes == 0 {
                String::new()
            } else {
                format_bandwidth_max(s.quota_bytes)
            },
        )
        .set("server_group", s.server_group.to_string())
        .set("send_group", s.send_group)
        .set("articles_per_request", opt_num(s.articles_per_request))
        .set(
            "adaptive_pipeline",
            match s.configured_pipeline_mode() {
                Some(nzbrush_core::config::PipelineMode::Auto) => json!("1"),
                Some(nzbrush_core::config::PipelineMode::Fixed) => json!("0"),
                Some(mode) => json!(mode),
                None => json!(""),
            },
        )
        .set("max_pipeline_depth", s.max_pipeline_depth.to_string())
        .set("adaptive_connections", opt_bool(s.adaptive_connections))
        .set("proxy_name", proxy)
        .set("notes", s.notes.clone())
}

fn categories(cfg: &Config, scripts: &[String]) -> List {
    let fields = vec![
        field("name", Kind::Text, "Name").required(),
        field("dir", Kind::Text, "Folder")
            .help("Relative to the completed downloads folder. End with * to leave out the job's own folder.")
            .example("tv or /media/tv*"),
        number("order", "Order", 0, None).help("Lower comes first in menus."),
        field("priority", Kind::Choice, "Priority")
            .options(priority_options(Some("Use the default"))),
        field("pp", Kind::Choice, "Post-processing")
            .options(pp_options(Some("Use the default"))),
        field("script", Kind::Choice, "Script").options(named(
            ("", "Use the default"),
            std::iter::once("None".to_string()).chain(script_names(scripts)),
        )),
        field("aliases", Kind::List, "Aliases")
            .help("Other category names that map to this one; * and ? match.")
            .example("TV - HD, Series*"),
        field("groups", Kind::List, "Indexer categories and newsgroups")
            .example("tv, alt.binaries.tv*"),
    ];
    let mut cats: Vec<&CategoryConfig> = cfg.categories.iter().collect();
    cats.sort_by_key(|c| (c.name != "*", c.order, c.name.to_lowercase()));
    let item = |c: &CategoryConfig| {
        let title = if c.name == "*" {
            "Default".to_string()
        } else {
            c.name.clone()
        };
        let subtitle = if c.dir.is_empty() {
            "Completed downloads folder".to_string()
        } else {
            c.dir.clone()
        };
        let mut item = Item::new(&c.name, title, subtitle)
            .set("name", c.name.clone())
            .set("dir", c.dir.clone())
            .set("order", c.order.to_string())
            .set("priority", opt_num(c.priority.map(Priority::as_i32)))
            .set("pp", opt_num(c.pp.map(|p| p.as_i32())))
            .set("script", c.script.clone().unwrap_or_default())
            .set("aliases", c.aliases.join(", "))
            .set("groups", c.groups.join(", "));
        item.fixed = c.name == "*";
        item
    };
    let items = cats.into_iter().map(item).collect();
    let blank = item(&CategoryConfig {
        name: String::new(),
        order: cfg.categories.iter().map(|c| c.order).max().unwrap_or(0) + 1,
        ..CategoryConfig::default()
    });
    List {
        id: "categories",
        title: "Categories",
        noun: "category",
        key: "name",
        new_key: NewKey::Typed,
        save: "set_category",
        delete: Some(("del_category", &[])),
        test: None,
        toggle: None,
        single: false,
        effect: "next_use",
        extras: Extras::default(),
        note: "",
        fields,
        items,
        blank: Some(blank),
    }
}

fn indexers(cfg: &Config) -> List {
    let fields = vec![
        field("name", Kind::Text, "Name").required(),
        field("url", Kind::Text, "Newznab API URL")
            .help("The full API address: NZBrush does not add /api.")
            .example("https://indexer.example/api")
            .required(),
        field("api_key", Kind::Secret, "API key").clear("clear_api_key"),
        toggle("enabled", "Enabled"),
        toggle("use_proxy", "Use the proxy for API calls"),
        field("categories", Kind::List, "Categories")
            .help("Newznab category numbers to search. Blank searches all.")
            .example("5000, 2000"),
        number("api_limit_count", "API calls allowed", 1, None)
            .help("Blank for no limit.")
            .optional(),
        number("api_limit_window_hours", "Per (hours)", 1, Some(720)).optional(),
    ];
    let items = cfg.indexers.iter().map(indexer_item).collect();
    List {
        id: "indexers",
        title: "Indexers",
        noun: "indexer",
        key: "name",
        new_key: NewKey::Typed,
        save: "set_indexer",
        delete: Some(("del_indexer", &[])),
        test: Some("test_indexer"),
        toggle: Some("enabled"),
        single: false,
        effect: "http",
        extras: Extras::default(),
        note: "",
        fields,
        items,
        blank: Some(indexer_item(&IndexerConfig::default())),
    }
}

fn indexer_item(i: &IndexerConfig) -> Item {
    let mut item = Item::new(&i.name, &i.name, redact_url_secrets(&i.url))
        .set("name", i.name.clone())
        .set("url", redact_url_secrets(&i.url))
        .set("api_key", "")
        .set("api_key_saved", !i.api_key.is_empty())
        .set("enabled", i.enabled)
        .set("use_proxy", i.use_proxy)
        .set("categories", i.categories.join(", "))
        .set("api_limit_count", opt_num(i.api_limit_count))
        .set("api_limit_window_hours", opt_num(i.api_limit_window_hours));
    item.send
        .insert("expected_revision".into(), json!(i.revision.to_string()));
    item
}

fn proxy(cfg: &Config) -> List {
    let p = &cfg.proxy;
    let url = |u: &Option<String>| u.as_deref().map(redact_url_secrets).unwrap_or_default();
    let fields = vec![
        field("socks5_url", Kind::Text, "SOCKS5 proxy").example("socks5h://127.0.0.1:1080"),
        field("http_proxy", Kind::Text, "HTTP proxy").example("http://127.0.0.1:8888"),
        field("https_proxy", Kind::Text, "HTTPS proxy").example("http://127.0.0.1:8888"),
        field("no_proxy", Kind::List, "Connect directly to")
            .example("localhost, 127.0.0.1, .internal"),
        choice(
            "nntp_over_http_connect",
            "News servers through an HTTP proxy",
            &[
                ("auto", "When an http:// proxy is set"),
                ("enabled", "Always (HTTP CONNECT)"),
                ("disabled", "Never: connect directly unless SOCKS5 is set"),
            ],
        ),
    ];
    let item = Item::new("proxy", "Proxy", "")
        .set("socks5_url", url(&p.socks5_url))
        .set("http_proxy", url(&p.http_proxy))
        .set("https_proxy", url(&p.https_proxy))
        .set("no_proxy", p.no_proxy.join(", "))
        .set("nntp_over_http_connect", p.nntp_over_http_connect.as_str());
    List {
        id: "proxy",
        title: "Proxy",
        noun: "proxy",
        key: "",
        new_key: NewKey::Engine,
        save: "set_proxy",
        delete: None,
        test: None,
        toggle: None,
        single: true,
        effect: "next_use",
        extras: Extras {
            tools: proxy_tools(),
            ..Extras::default()
        },
        note: "Leave a proxy blank to connect directly.",
        fields,
        items: vec![item],
        blank: None,
    }
}

/// The route each kind of connection takes, and a live HTTP request through it.
fn proxy_tools() -> Vec<Tool> {
    let target = || {
        field("target_url", Kind::Text, "Web address")
            .help("An indexer, RSS feed or NZB link.")
            .example("https://indexer.example.com/api")
    };
    let values = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect()
    };
    vec![
        Tool {
            id: "proxy_explain",
            title: "Connection Routes",
            note: "Shows whether news servers, NZB links, RSS feeds and indexers connect directly or through a proxy. Nothing is sent.",
            mode: "proxy_explain",
            button: "Show Routes",
            fields: vec![
                target(),
                field("nntp_host", Kind::Text, "News server").example("news.example.com"),
                number("nntp_port", "Port", 1, Some(65535)),
            ],
            values: values(&[("target_url", ""), ("nntp_host", ""), ("nntp_port", "563")]),
        },
        Tool {
            id: "proxy_test",
            title: "Test a Web Address",
            note: "Requests the address through the route NZB links take.",
            mode: "proxy_test",
            button: "Test",
            fields: vec![target().required()],
            values: values(&[("target_url", "")]),
        },
    ]
}

fn named_proxies(cfg: &Config) -> List {
    let fields = vec![
        field("proxy_name", Kind::Text, "Name").required(),
        field("proxy_url", Kind::Text, "Proxy URL")
            .help("socks5://, socks5h:// or http://")
            .required(),
    ];
    let items = cfg
        .proxy
        .named_proxies
        .iter()
        .map(|(name, url)| {
            let shown = redact_url_secrets(url);
            Item::new(name, name, shown.clone())
                .set("proxy_name", name.clone())
                .set("proxy_url", shown)
        })
        .collect();
    List {
        id: "named_proxies",
        title: "News server proxies",
        noun: "proxy",
        key: "proxy_name",
        new_key: NewKey::Typed,
        save: "set_proxy",
        delete: Some(("set_proxy", &[("delete_named", "1")])),
        test: None,
        toggle: None,
        single: false,
        effect: "next_use",
        extras: Extras::default(),
        note: "A server can use one of these instead of the global proxy.",
        fields,
        items,
        blank: Some(
            Item::new("", "", "")
                .set("proxy_name", "")
                .set("proxy_url", ""),
        ),
    }
}

const EVENTS: &[(&str, &str)] = &[
    ("startup", "NZBrush started"),
    ("shutdown", "NZBrush stopped"),
    ("pause_resume", "Paused or resumed"),
    ("nzb_added", "Job added"),
    ("post_process_start", "Post-processing started"),
    ("complete", "Job finished"),
    ("failed", "Job failed"),
    ("queue_done", "Queue finished"),
    ("login_failed", "Failed login"),
    ("warning", "Warning"),
    ("error", "Error"),
    ("disk_full", "Disk full"),
    ("quota_reached", "Quota reached"),
    ("other", "Other"),
];

fn notifications(cfg: &Config, scripts: &[String]) -> List {
    let fields = vec![
        field("name", Kind::Text, "Name").required(),
        choice(
            "kind",
            "Send with",
            &[
                ("desktop", "Desktop notification"),
                ("webhook", "Webhook"),
                ("apprise", "Apprise"),
                ("smtp", "Email"),
                ("script", "Script"),
            ],
        ),
        toggle("enabled", "Enabled"),
        field("url", Kind::Text, "Webhook URL")
            .example("https://hooks.example/notify")
            .when("kind", &["webhook"]),
        field("urls", Kind::Multiline, "Apprise URLs")
            .help("One per line.")
            .when("kind", &["apprise"]),
        field("host", Kind::Text, "SMTP server").when("kind", &["smtp"]),
        number("port", "Port", 1, Some(65535)).when("kind", &["smtp"]),
        choice(
            "tls_mode",
            "Security",
            &[
                ("starttls", "STARTTLS"),
                ("implicit_tls", "TLS"),
                ("plain", "None"),
            ],
        )
        .when("kind", &["smtp"]),
        field("username", Kind::Text, "Username").when("kind", &["smtp"]),
        field("password", Kind::Secret, "Password")
            .clear("clear_password")
            .when("kind", &["smtp"]),
        field("from", Kind::Text, "From")
            .example("nzbrush@example.com")
            .when("kind", &["smtp"]),
        field("to", Kind::List, "To")
            .example("me@example.com")
            .when("kind", &["smtp"]),
        field("template", Kind::Multiline, "Message template")
            .help("Blank uses the built-in message.")
            .when("kind", &["smtp"]),
        field("script_name", Kind::Choice, "Script")
            .options(
                script_names(scripts)
                    .into_iter()
                    .map(|s| (s.clone(), s))
                    .collect(),
            )
            .when("kind", &["script"]),
        field("events", Kind::Multi, "Events")
            .help("None selected means every event.")
            .options(
                EVENTS
                    .iter()
                    .map(|(v, l)| (v.to_string(), l.to_string()))
                    .collect(),
            ),
        field("categories", Kind::Multi, "Only for categories")
            .help("None selected means every category.")
            .options(
                category_names(cfg)
                    .into_iter()
                    .map(|c| (c.clone(), c))
                    .collect(),
            ),
    ];
    let items = cfg.notifications.iter().map(notification_item).collect();
    List {
        id: "notifications",
        title: "Notifications",
        noun: "notification",
        key: "name",
        new_key: NewKey::Typed,
        save: "set_notification",
        delete: Some(("del_notification", &[])),
        test: Some("test_notification"),
        toggle: Some("enabled"),
        single: false,
        effect: "immediate",
        extras: Extras {
            records: Some("notification_records"),
            ..Extras::default()
        },
        note: "",
        fields,
        items,
        blank: Some(notification_item(&NotificationChannel {
            name: String::new(),
            enabled: true,
            kind: NotificationChannelKind::Desktop,
            events: Vec::new(),
            categories: Vec::new(),
        })),
    }
}

fn notification_item(n: &NotificationChannel) -> Item {
    let events: Vec<&str> = n.events.iter().map(|e| e.as_str()).collect();
    let (kind, summary) = match &n.kind {
        NotificationChannelKind::Smtp { to, .. } => ("smtp", format!("Email to {}", to.join(", "))),
        NotificationChannelKind::Webhook { url, .. } => {
            ("webhook", format!("Webhook {}", redact_url_secrets(url)))
        }
        NotificationChannelKind::Apprise { urls } => (
            "apprise",
            format!(
                "Apprise, {} URL{}",
                urls.len(),
                if urls.len() == 1 { "" } else { "s" }
            ),
        ),
        NotificationChannelKind::Script { script_name } => {
            ("script", format!("Script {script_name}"))
        }
        NotificationChannelKind::Desktop => ("desktop", "Desktop notification".to_string()),
    };
    let mut item = Item::new(&n.name, &n.name, summary)
        .set("name", n.name.clone())
        .set("kind", kind)
        .set("enabled", n.enabled)
        .set("events", events.join(","))
        .set("categories", n.categories.join(","))
        .set("url", "")
        .set("urls", "")
        .set("host", "")
        .set("port", "587")
        .set("tls_mode", "starttls")
        .set("username", "")
        .set("password", "")
        .set("from", "")
        .set("to", "")
        .set("template", "")
        .set("script_name", "");
    match &n.kind {
        NotificationChannelKind::Smtp {
            host,
            port,
            username,
            password,
            from,
            to,
            template,
            tls_mode,
            ..
        } => {
            item = item
                .set("host", host.clone())
                .set("port", port.to_string())
                .set(
                    "tls_mode",
                    match tls_mode {
                        SmtpTlsMode::Plain => "plain",
                        SmtpTlsMode::StartTls => "starttls",
                        SmtpTlsMode::ImplicitTls => "implicit_tls",
                    },
                )
                .set("username", username.clone())
                .set("password_saved", !password.is_empty())
                .set("from", from.clone())
                .set("to", to.join(", "))
                .set("template", template.clone().unwrap_or_default());
        }
        NotificationChannelKind::Webhook { url, .. } => {
            item = item.set("url", redact_url_secrets(url));
        }
        NotificationChannelKind::Apprise { urls } => {
            let shown: Vec<String> = urls.iter().map(|u| redact_url_secrets(u)).collect();
            item = item.set("urls", shown.join("\n"));
        }
        NotificationChannelKind::Script { script_name } => {
            item = item.set("script_name", script_name.clone());
        }
        NotificationChannelKind::Desktop => {}
    }
    item
}

const DAYS: &[(&str, &str)] = &[
    ("1", "Mon"),
    ("2", "Tue"),
    ("3", "Wed"),
    ("4", "Thu"),
    ("5", "Fri"),
    ("6", "Sat"),
    ("7", "Sun"),
];

const ACTIONS: &[(&str, &str)] = &[
    ("pause", "Pause downloading"),
    ("resume", "Resume downloading"),
    ("speedlimit", "Set the speed limit"),
    ("pause_pp", "Pause post-processing"),
    ("resume_pp", "Resume post-processing"),
    ("enable_server", "Turn a server on"),
    ("disable_server", "Turn a server off"),
    ("pause_category", "Pause a category"),
    ("resume_category", "Resume a category"),
    ("set_priority", "Set a category's priority"),
    ("scan_watch_dir", "Scan the watched folder"),
    ("read_rss", "Read RSS feeds"),
    ("backup", "Back up"),
    ("purge_history", "Clear History"),
    ("reset_quota", "Reset the quota"),
    ("process", "Run a program"),
];

fn schedules(cfg: &Config, scripts: &[String]) -> List {
    let servers: Vec<(String, String)> = cfg
        .servers
        .iter()
        .map(|s| {
            let label = if s.display_name.is_empty() {
                &s.host
            } else {
                &s.display_name
            };
            (s.name.clone(), label.clone())
        })
        .collect();
    let categories: Vec<(String, String)> = category_names(cfg)
        .into_iter()
        .map(|c| (c.clone(), c))
        .collect();
    let fields = vec![
        choice("action", "Action", ACTIONS),
        field("arg_speed", Kind::Size, "Speed limit")
            .param("arg")
            .help("Per second. 0 removes the limit.")
            .example("5M")
            .when("action", &["speedlimit"]),
        field("arg_server", Kind::Choice, "Server")
            .param("arg")
            .options(servers)
            .when("action", &["enable_server", "disable_server"]),
        field("arg_category", Kind::Choice, "Category")
            .param("arg")
            .options(categories)
            .when(
                "action",
                &["pause_category", "resume_category", "set_priority"],
            ),
        field("arg2", Kind::Choice, "Priority")
            .options(priority_options(None))
            .when("action", &["set_priority"]),
        field("arg_program", Kind::Choice, "Program")
            .param("arg")
            .help("An executable file in the scripts folder.")
            .options(
                script_names(scripts)
                    .into_iter()
                    .map(|s| (s.clone(), s))
                    .collect(),
            )
            .when("action", &["process"]),
        number("hour", "Hour", 0, Some(23)),
        number("minute", "Minute", 0, Some(59)),
        field("days", Kind::Multi, "Days")
            .help("None selected means every day.")
            .options(
                DAYS.iter()
                    .map(|(v, l)| (v.to_string(), l.to_string()))
                    .collect(),
            ),
        toggle("enabled", "Enabled"),
    ];
    let items = cfg.schedules.iter().map(schedule_item).collect();
    List {
        id: "schedules",
        title: "Schedule",
        noun: "schedule",
        key: "id",
        new_key: NewKey::Engine,
        save: "set_schedule",
        delete: Some(("del_schedule", &[])),
        test: None,
        toggle: Some("enabled"),
        single: false,
        effect: "immediate",
        extras: Extras::default(),
        note: "Times are in this computer's time zone.",
        fields,
        items,
        blank: Some(schedule_item(&ScheduleItem {
            id: String::new(),
            enabled: true,
            days: Vec::new(),
            hour: 8,
            minute: 0,
            priority: 0,
            action: ScheduleAction::PauseDownload,
        })),
    }
}

fn schedule_item(s: &ScheduleItem) -> Item {
    let (action, arg_field, arg, arg2) = match &s.action {
        ScheduleAction::PauseDownload => ("pause", "", String::new(), String::new()),
        ScheduleAction::ResumeDownload => ("resume", "", String::new(), String::new()),
        ScheduleAction::PausePostProc => ("pause_pp", "", String::new(), String::new()),
        ScheduleAction::ResumePostProc => ("resume_pp", "", String::new(), String::new()),
        ScheduleAction::SpeedLimit { bps } => (
            "speedlimit",
            "arg_speed",
            if *bps == 0 {
                "0".into()
            } else {
                format_bandwidth_max(*bps)
            },
            String::new(),
        ),
        ScheduleAction::EnableServer { server } => {
            ("enable_server", "arg_server", server.clone(), String::new())
        }
        ScheduleAction::DisableServer { server } => (
            "disable_server",
            "arg_server",
            server.clone(),
            String::new(),
        ),
        ScheduleAction::PauseCategory { category } => (
            "pause_category",
            "arg_category",
            category.clone(),
            String::new(),
        ),
        ScheduleAction::ResumeCategory { category } => (
            "resume_category",
            "arg_category",
            category.clone(),
            String::new(),
        ),
        ScheduleAction::SetPriority { category, priority } => (
            "set_priority",
            "arg_category",
            category.clone(),
            priority.as_i32().to_string(),
        ),
        ScheduleAction::ScanWatchDir => ("scan_watch_dir", "", String::new(), String::new()),
        ScheduleAction::ReadRss => ("read_rss", "", String::new(), String::new()),
        ScheduleAction::Backup => ("backup", "", String::new(), String::new()),
        ScheduleAction::PurgeHistory => ("purge_history", "", String::new(), String::new()),
        ScheduleAction::ResetQuota => ("reset_quota", "", String::new(), String::new()),
        ScheduleAction::Process { program } => {
            ("process", "arg_program", program.clone(), String::new())
        }
    };
    let action_label = ACTIONS
        .iter()
        .find(|(v, _)| *v == action)
        .map_or(action, |(_, l)| l);
    let title = if arg.is_empty() {
        action_label.to_string()
    } else {
        format!("{action_label}: {arg}")
    };
    let days = if s.days.is_empty() || s.days.len() == 7 {
        "Every day".to_string()
    } else {
        s.days
            .iter()
            .filter_map(|d| DAYS.iter().find(|(v, _)| *v == d.to_string()))
            .map(|(_, l)| *l)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut item = Item::new(
        &s.id,
        title,
        format!("{days} at {:02}:{:02}", s.hour, s.minute),
    )
    .set("action", action)
    .set("arg_speed", "")
    .set("arg_server", "")
    .set("arg_category", "")
    .set("arg_program", "")
    .set(
        "arg2",
        if arg2.is_empty() {
            "0".to_string()
        } else {
            arg2
        },
    )
    .set("hour", s.hour.to_string())
    .set("minute", s.minute.to_string())
    .set(
        "days",
        s.days
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(","),
    )
    .set("enabled", s.enabled);
    if !arg_field.is_empty() {
        item = item.set(arg_field, arg);
    }
    item.send
        .insert("priority".into(), json!(s.priority.to_string()));
    item
}

fn sorting(cfg: &Config) -> List {
    let fields = vec![
        field("name", Kind::Text, "Name").required(),
        choice(
            "sort_type",
            "Kind",
            &[
                ("tv", "TV"),
                ("movie", "Movie"),
                ("date", "Date"),
                ("generic", "Generic"),
            ],
        ),
        field("template", Kind::Text, "Folder template")
            .example("%sn/Season %s/%sn - S%0sE%0e - %en.%ext")
            .required(),
        field("categories", Kind::Multi, "Categories")
            .help("None selected means every category.")
            .options(
                category_names(cfg)
                    .into_iter()
                    .map(|c| (c.clone(), c))
                    .collect(),
            ),
        field("min_size_bytes", Kind::Size, "Smallest job")
            .help("Smaller jobs are not sorted. Blank sorts every job.")
            .example("50M")
            .optional(),
        field("multipart_label", Kind::Text, "Multi-part label").example("CD%1"),
        toggle("enabled", "Enabled"),
    ];
    let items = cfg.sorting.iter().map(sorting_item).collect();
    List {
        id: "sorting",
        title: "Sorting",
        noun: "sorting rule",
        key: "name",
        new_key: NewKey::Typed,
        save: "set_sorting",
        delete: Some(("del_sorting", &[])),
        test: None,
        toggle: Some("enabled"),
        single: false,
        effect: "next_use",
        extras: Extras {
            reorder: Some("reorder_sorting"),
            tools: vec![sorting_preview(cfg)],
            ..Extras::default()
        },
        note: "The first enabled rule that matches a job sorts it.",
        fields,
        items,
        blank: Some(sorting_item(&SortingRule {
            name: String::new(),
            enabled: true,
            sort_type: SortType::Tv,
            template: String::new(),
            categories: Vec::new(),
            min_size_bytes: 0,
            multipart_label: String::new(),
        })),
    }
}

/// Where the saved rules would put a release.
fn sorting_preview(cfg: &Config) -> Tool {
    Tool {
        id: "preview_sorting",
        title: "Try the Rules",
        note: "Shows where the enabled rules, in order, would put a release.",
        mode: "preview_sorting",
        button: "Preview",
        fields: vec![
            field("sample", Kind::Text, "Release name")
                .example("Example.Show.S02E05.Pilot.1080p")
                .required(),
            field("category", Kind::Choice, "Category")
                .options(named(("*", "Default"), category_names(cfg))),
            field("ext", Kind::Text, "File extension").example("mkv"),
            number("size_bytes", "File size (bytes)", 0, None),
        ],
        values: [
            ("sample", "Example.Show.S02E05.Pilot.1080p"),
            ("category", "*"),
            ("ext", "mkv"),
            ("size_bytes", "1500000000"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect(),
    }
}

fn sorting_item(r: &SortingRule) -> Item {
    let kind = text_value(&json!(r.sort_type));
    Item::new(&r.name, &r.name, r.template.clone())
        .set("name", r.name.clone())
        .set("sort_type", kind)
        .set("template", r.template.clone())
        .set("categories", r.categories.join(","))
        .set(
            "min_size_bytes",
            if r.min_size_bytes == 0 {
                String::new()
            } else {
                format_bandwidth_max(r.min_size_bytes)
            },
        )
        .set("multipart_label", r.multipart_label.clone())
        .set("enabled", r.enabled)
}

const RULE_ACTIONS: &[(&str, &str)] = &[
    ("accept", "Accept if it contains"),
    ("reject", "Reject if it contains"),
    ("requires", "Require that it contains"),
    ("requires_cat", "Require the category"),
    ("accept_expression", "Accept if the expression matches"),
    ("reject_expression", "Reject if the expression matches"),
    ("requires_expression", "Require that the expression matches"),
    (
        "options_expression",
        "Set options if the expression matches",
    ),
    ("min_size", "Smallest size"),
    ("max_size", "Largest size"),
    ("max_age", "Oldest (days)"),
    ("from_season_episode", "From season and episode"),
];

const DUPE_RULES: &[&str] = &["accept", "accept_expression", "options_expression"];

fn rss(cfg: &Config, scripts: &[String]) -> List {
    let categories = named(("", "Use the feed's"), category_names(cfg));
    let rule_categories = named(("", "Keep"), category_names(cfg));
    let rule_scripts = named(("", "Keep"), script_names(scripts));
    let fields = vec![
        field("name", Kind::Text, "Name").required(),
        field("uris", Kind::Multiline, "Feed URLs")
            .help("One per line.")
            .required(),
        toggle("enabled", "Enabled"),
        field("category", Kind::Choice, "Category").options(categories),
        field("pp", Kind::Choice, "Post-processing")
            .options(pp_options(Some("Use the category's"))),
        field("script", Kind::Choice, "Script")
            .options(named(("", "Use the category's"), script_names(scripts))),
        field("priority", Kind::Choice, "Priority")
            .options(priority_options(Some("Use the category's"))),
        number("poll_minutes", "Read every (minutes)", 0, Some(1440))
            .help("0 uses the global interval."),
        choice(
            "category_source",
            "Category from",
            &[
                ("feed_first", "The feed, then the NZB"),
                ("nzb_first", "The NZB, then the feed"),
                ("feed_only", "The feed only"),
                ("nzb_only", "The NZB only"),
            ],
        ),
        toggle("download_initial", "Download what the feed already lists"),
        toggle("allow_duplicates", "Allow duplicates"),
        toggle("dupe_by_media", "Find duplicates by series and episode"),
        number("dupe_score", "Duplicate score", -1000, Some(1000))
            .help("A better score replaces a duplicate."),
        toggle(
            "is_cart",
            "Shopping-cart feed (remove items once downloaded)",
        ),
        toggle("cert_verification", "Check the feed's certificate"),
        field("feed_script", Kind::Choice, "Feed script")
            .help("Rewrites the feed before it is read.")
            .options(named(("", "None"), script_names(scripts))),
        field("filters", Kind::Rules, "Filters")
            .param("filters_json")
            .help("Applied from the top; the first rule that decides wins.")
            .rules(vec![
                choice("action", "Rule", RULE_ACTIONS),
                field("pattern", Kind::Text, "Text"),
                field("category", Kind::Choice, "Category").options(rule_categories),
                field("pp", Kind::Choice, "Post-processing").options(pp_options(Some("Keep"))),
                field("script", Kind::Choice, "Script").options(rule_scripts),
                field("priority", Kind::Choice, "Priority").options(priority_options(Some("Keep"))),
                number("dupe_score", "Duplicate score", -1000, Some(1000))
                    .optional()
                    .when("action", DUPE_RULES),
                choice(
                    "dupe_mode",
                    "Duplicates",
                    &[
                        ("", "Use the feed's setting"),
                        ("score", "Replace by score"),
                        ("all", "Download all"),
                        ("force", "Always download"),
                    ],
                )
                .when("action", DUPE_RULES),
                toggle("enabled", "Enabled"),
            ]),
    ];
    let items = cfg.rss_feeds.iter().map(rss_item).collect();
    List {
        id: "rss",
        title: "RSS",
        noun: "feed",
        key: "name",
        new_key: NewKey::Typed,
        save: "set_rss",
        delete: Some(("del_rss", &[])),
        test: None,
        toggle: Some("enabled"),
        single: false,
        effect: "next_use",
        extras: Extras {
            actions: vec![
                action("preview", "Preview…", "rss_preview"),
                action("read", "Read Now", "rss_read"),
                action("force", "Add Matching Items Now", "rss_force_download"),
                Action {
                    confirm: Some(
                        "The feed forgets which items it already added, so the next read can add them again.",
                    ),
                    ..action("clear", "Forget Added Items…", "rss_clear_downloaded")
                },
            ],
            draft_preview: Some("rss_preview"),
            ..Extras::default()
        },
        note: "",
        fields,
        items,
        blank: serde_json::from_value::<RssFeedConfig>(json!({ "name": "", "uri": "" }))
            .ok()
            .map(|feed| rss_item(&feed)),
    }
}

fn rss_item(f: &RssFeedConfig) -> Item {
    let uris: Vec<String> = f
        .effective_uris()
        .iter()
        .map(|u| redact_url_secrets(u))
        .collect();
    let rules: Vec<Value> = f
        .filters
        .iter()
        .map(|r| {
            json!({
                "action": text_value(&json!(r.action)),
                "pattern": r.pattern,
                "category": r.category.clone().unwrap_or_default(),
                "pp": r.pp.map(|p| p.as_i32().to_string()).unwrap_or_default(),
                "script": r.script.clone().unwrap_or_default(),
                "priority": r.priority.map(|p| p.as_i32().to_string()).unwrap_or_default(),
                "dupe_score": r.dupe_score.map(|n| n.to_string()).unwrap_or_default(),
                "dupe_mode": r.dupe_mode.map(|m| text_value(&json!(m))).unwrap_or_default(),
                "enabled": r.enabled,
            })
        })
        .collect();
    Item::new(&f.name, &f.name, uris.first().cloned().unwrap_or_default())
        .set("name", f.name.clone())
        .set("uris", uris.join("\n"))
        .set("enabled", f.enabled)
        .set("category", f.category.clone().unwrap_or_default())
        .set("pp", opt_num(f.pp.map(|p| p.as_i32())))
        .set("script", f.script.clone().unwrap_or_default())
        .set("priority", opt_num(f.priority.map(Priority::as_i32)))
        .set("poll_minutes", f.poll_minutes.to_string())
        .set("category_source", text_value(&json!(f.category_source)))
        .set("download_initial", f.download_initial)
        .set("allow_duplicates", f.allow_duplicates)
        .set("dupe_by_media", f.dupe_by_media)
        .set("dupe_score", f.dupe_score.to_string())
        .set("is_cart", f.is_cart)
        .set("cert_verification", f.cert_verification)
        .set("feed_script", f.feed_script.clone().unwrap_or_default())
        .set("filters", Value::Array(rules))
}

fn all(cfg: &Config, scripts: &[String]) -> Vec<List> {
    vec![
        servers(cfg),
        categories(cfg, scripts),
        indexers(cfg),
        proxy(cfg),
        named_proxies(cfg),
        notifications(cfg, scripts),
        schedules(cfg, scripts),
        sorting(cfg),
        rss(cfg, scripts),
    ]
}

/// The choices a client offers when it edits a queued job: its category,
/// priority, post-processing and script.
pub(super) fn job_options(cfg: &Config, scripts: &[String]) -> Value {
    let pairs = |options: Vec<(String, String)>| -> Value {
        options
            .into_iter()
            .map(|(value, label)| json!({ "value": value, "label": label }))
            .collect()
    };
    json!({
        "categories": pairs(named(("*", "Default"), category_names(cfg))),
        "priorities": pairs(priority_options(None)),
        "pp": pairs(pp_options(None)),
        "scripts": pairs(named(("None", "None"), script_names(scripts))),
    })
}

/// The list editors, with their items, for the settings schema reply.
pub(super) fn render(cfg: &Config, scripts: &[String]) -> Vec<Value> {
    all(cfg, scripts)
        .into_iter()
        .map(|list| render_list(list, scripts))
        .collect()
}

fn render_list(list: List, scripts: &[String]) -> Value {
    let kinds: Map<String, Value> = list
        .fields
        .iter()
        .map(|f| (f.key.to_string(), json!(f.kind_name())))
        .collect();
    let values = |values: Map<String, Value>| -> Map<String, Value> {
        values
            .into_iter()
            .map(|(key, value)| {
                let shown = match kinds.get(&key).and_then(Value::as_str) {
                    Some("bool") => shown_value(Kind::Bool, &value),
                    Some("rules") | None => value,
                    Some(_) => shown_value(Kind::Text, &value),
                };
                (key, shown)
            })
            .collect()
    };
    let blank = list.blank.map(|item| values(item.values));
    let items: Vec<Value> = list
        .items
        .into_iter()
        .map(|item| {
            let values = values(item.values);
            let mut out = json!({
                "key": item.key,
                "title": item.title,
                "subtitle": item.subtitle,
                "values": values,
            });
            if !item.send.is_empty() {
                out["send"] = Value::Object(item.send);
            }
            if item.fixed {
                out["fixed"] = json!(true);
            }
            out
        })
        .collect();
    let effect = list.effect;
    let mut out = json!({
        "id": list.id,
        "title": list.title,
        "noun": list.noun,
        "key": list.key,
        "new_key": match list.new_key {
            NewKey::Typed => "typed",
            NewKey::Engine => "engine",
            NewKey::Client => "client",
        },
        "save": list.save,
        "single": list.single,
        "effect": effect,
        "fields": list
            .fields
            .into_iter()
            .map(|f| describe(f, effect, scripts))
            .collect::<Vec<_>>(),
        "items": items,
    });
    if let Some((mode, extra)) = list.delete {
        let extra: Map<String, Value> = extra
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect();
        out["delete"] = json!({ "mode": mode, "send": extra });
    }
    if let Some(test) = list.test {
        out["test"] = json!(test);
    }
    if let Some(blank) = blank {
        out["new"] = Value::Object(blank);
    }
    if let Some(toggle) = list.toggle {
        out["toggle"] = json!(toggle);
    }
    if !list.note.is_empty() {
        out["note"] = json!(list.note);
    }
    let extras = list.extras;
    if let Some(mode) = extras.reorder {
        out["reorder"] = json!(mode);
    }
    if !extras.actions.is_empty() {
        out["actions"] = extras
            .actions
            .iter()
            .map(|a| {
                let mut action = json!({ "id": a.id, "title": a.title, "mode": a.mode });
                if let Some(confirm) = a.confirm {
                    action["confirm"] = json!(confirm);
                }
                action
            })
            .collect();
    }
    if let Some(mode) = extras.draft_preview {
        out["draft_preview"] = json!(mode);
    }
    if !extras.tools.is_empty() {
        out["tools"] = extras
            .tools
            .into_iter()
            .map(|t| {
                json!({
                    "id": t.id,
                    "title": t.title,
                    "note": t.note,
                    "mode": t.mode,
                    "button": t.button,
                    "fields": t
                        .fields
                        .into_iter()
                        .map(|f| describe(f, "immediate", scripts))
                        .collect::<Vec<_>>(),
                    "values": t.values,
                })
            })
            .collect();
    }
    if let Some(mode) = extras.records {
        out["records"] = json!(mode);
    }
    out
}
