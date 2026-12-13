use super::rotation::format_dropped_lines_notice;
use super::*;
use crate::config::redact_urls_in_text;

fn assert_redacted(clean: &str, leaked: &[&str], expected: &[&str]) {
    for &secret in leaked {
        assert!(
            !clean.contains(secret),
            "secret `{secret}` leaked in: {clean}"
        );
    }
    for &exp in expected {
        assert!(
            clean.contains(exp),
            "expected `{exp}` preserved/redacted in: {clean}"
        );
    }
}

fn test_entry(
    level: u8,
    component: &str,
    nzo_id: Option<&str>,
    server: Option<&str>,
    msg: &str,
) -> RuntimeLogEntry {
    RuntimeLogEntry {
        time: 1_700_000_000,
        time_ms: 1_700_000_000_456,
        level,
        level_name: log_level_name(level).to_string(),
        component: component.to_string(),
        nzo_id: nzo_id.map(String::from),
        server: server.map(String::from),
        message: msg.to_string(),
    }
}

#[test]
fn redact_log_message_scrubs_urls_authinfo_and_inline_secrets() {
    let sample =
        "Fetching https://alice:SuperSecret99@idx.example/api?t=get&apikey=MyApiKey123&id=42";
    assert_redacted(
        &redact_log_message(sample),
        &["SuperSecret99", "MyApiKey123"],
        &["apikey=**********"],
    );

    let auth = "NNTP tx: AUTHINFO PASS Hunter2Secret! -> 281 ok";
    assert_redacted(
        &redact_log_message(auth),
        &["Hunter2Secret"],
        &["AUTHINFO PASS **********"],
    );

    let kv = "connect password=\"P@ss word!\" token=tok999 bypass=true compass=north";
    assert_redacted(
        &redact_log_message(kv),
        &["P@ss word!", "tok999"],
        &[
            "password=\"**********\"",
            "token=**********",
            "bypass=true",
            "compass=north",
        ],
    );
}

#[test]
fn rotating_file_writer_enforces_size_and_backup_limits() {
    let dir = tempfile::tempdir().unwrap();
    let settings = FileSinkSettings {
        enabled: true,
        log_dir: dir.path().to_path_buf(),
        max_log_size: 300,
        log_backups: 3,
    };
    let mut writer = RotatingFileWriter::new(settings.clone());

    // Write 60 lines of ~60 bytes each (~3600 bytes >> 4 * 300B cap).
    for i in 0..60 {
        writer
            .write_line(&format!(
                "2026-12-09 23:00:00.{i:03} INFO [test] synthetic-log-payload-{i:04}"
            ))
            .unwrap();
    }
    writer.flush();

    let active = dir.path().join(LOG_FILE_NAME);
    assert!(active.is_file());
    assert!(dir.path().join(format!("{LOG_FILE_NAME}.1")).is_file());
    assert!(dir.path().join(format!("{LOG_FILE_NAME}.2")).is_file());
    assert!(dir.path().join(format!("{LOG_FILE_NAME}.3")).is_file());
    assert!(
        !dir.path().join(format!("{LOG_FILE_NAME}.4")).exists(),
        "backups beyond log_backups=3 must never accumulate"
    );

    let total_bytes: u64 = fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.metadata().unwrap().len())
        .sum();
    assert!(
        total_bytes <= (settings.log_backups as u64 + 1) * settings.max_log_size,
        "total log footprint {total_bytes} exceeded strict cap"
    );

    // Reducing log_backups from 3 to 1 prunes .2 and .3 immediately.
    writer.reconfigure(FileSinkSettings {
        enabled: true,
        log_dir: dir.path().to_path_buf(),
        max_log_size: 300,
        log_backups: 1,
    });
    assert!(dir.path().join(format!("{LOG_FILE_NAME}.1")).is_file());
    assert!(!dir.path().join(format!("{LOG_FILE_NAME}.2")).exists());
    assert!(!dir.path().join(format!("{LOG_FILE_NAME}.3")).exists());

    // Setting log_backups=0 truncates in-place and deletes all backups.
    writer.reconfigure(FileSinkSettings {
        enabled: true,
        log_dir: dir.path().to_path_buf(),
        max_log_size: 300,
        log_backups: 0,
    });
    for i in 0..20 {
        writer
            .write_line(&format!("truncate-only-line-{i:04}-padding-0123456789"))
            .unwrap();
    }
    writer.flush();
    assert!(!dir.path().join(format!("{LOG_FILE_NAME}.1")).exists());
    assert!(fs::metadata(&active).unwrap().len() <= 300);
}

#[test]
fn log_ring_filters_global_and_per_job_and_evicts_oldest_jobs() {
    let mut ring = LogRing::new(10, 5, 2);
    ring.push(test_entry(
        1,
        "download",
        Some("job1"),
        None,
        "started job1",
    ));
    ring.push(test_entry(
        2,
        "par2",
        Some("job1"),
        None,
        "debug slice check",
    ));
    ring.push(test_entry(0, "unpack", Some("job2"), None, "rar failed"));
    // Push 12 noisy global messages to evict job1 from the 10-slot global ring, while
    // job1's dedicated per-job ring still retains its entries!
    for i in 0..12 {
        ring.push(test_entry(1, "rss", None, None, &format!("poll tick {i}")));
    }

    let job1_logs = ring.query(&LogQuery {
        max_level: 2,
        limit: 50,
        nzo_id: Some("job1".into()),
        ..Default::default()
    });
    assert_eq!(job1_logs.len(), 2);
    assert_eq!(job1_logs[0].message, "debug slice check");
    assert_eq!(job1_logs[1].message, "started job1");

    // Component + search filter
    let par2_only = ring.query(&LogQuery {
        max_level: 2,
        limit: 50,
        nzo_id: Some("job1".into()),
        component: Some("PAR2".into()),
        search: Some("slice".into()),
    });
    assert_eq!(par2_only.len(), 1);

    // Pushing a 3rd distinct job evicts oldest job1 (max_jobs = 2).
    ring.push(test_entry(1, "ingest", Some("job3"), None, "added job3"));
    assert!(ring
        .query(&LogQuery {
            max_level: 2,
            limit: 50,
            nzo_id: Some("job1".into()),
            ..Default::default()
        })
        .is_empty());
    assert_eq!(
        ring.query(&LogQuery {
            max_level: 2,
            limit: 50,
            nzo_id: Some("job2".into()),
            ..Default::default()
        })
        .len(),
        1
    );
}

#[test]
fn format_log_entry_supports_text_and_json() {
    let entry = test_entry(
        1,
        "postproc",
        Some("NZBrush_nzo_abc"),
        Some("primary"),
        "PAR2 verified",
    );
    let text = format_log_entry(&entry, LogFormat::Text);
    assert!(
        text.contains("INFO    [postproc] nzo_id=NZBrush_nzo_abc server=primary PAR2 verified"),
        "{text}"
    );

    let json_str = format_log_entry(&entry, LogFormat::Json);
    let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(v["level"], "INFO");
    assert_eq!(v["component"], "postproc");
    assert_eq!(v["nzo_id"], "NZBrush_nzo_abc");
    assert_eq!(v["server"], "primary");
    assert_eq!(v["message"], "PAR2 verified");
}

#[test]
fn logging_config_toml_round_trip_and_legacy_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = format!(
        "download_dir = {:?}\ncomplete_dir = {:?}\nadmin_dir = {:?}\n",
        dir.path().join("incomplete"),
        dir.path().join("complete"),
        dir.path().join("admin"),
    );
    let cfg: crate::config::Config = toml::from_str(&legacy).unwrap();
    assert_eq!(cfg.logging.log_level, LoggingConfig::DEFAULT_LOG_LEVEL);
    assert!(cfg.logging.log_to_file);
    assert_eq!(
        cfg.logging.max_log_size,
        LoggingConfig::DEFAULT_MAX_LOG_SIZE
    );
    assert_eq!(cfg.logging.log_backups, LoggingConfig::DEFAULT_LOG_BACKUPS);
    assert_eq!(cfg.logging.log_format, LogFormat::Text);
    assert!(!cfg.logging.api_logging);
    assert_eq!(
        cfg.effective_log_dir(),
        dir.path().join("admin").join("logs")
    );
    assert_eq!(
        cfg.log_file_path(),
        dir.path().join("admin").join("logs").join(LOG_FILE_NAME)
    );

    let mut custom = cfg;
    custom.logging.log_level = 2;
    custom.logging.log_to_file = true;
    custom.logging.max_log_size = 10 * 1024 * 1024;
    custom.logging.log_backups = 7;
    custom.logging.log_format = LogFormat::Json;
    custom.logging.api_logging = true;
    custom.logging.log_dir = Some(PathBuf::from("custom_logs"));
    let toml_path = dir.path().join("nzbrush.toml");
    custom.save_toml(&toml_path).unwrap();

    let reloaded = crate::config::Config::load_toml(&toml_path).unwrap();
    assert_eq!(reloaded.logging, custom.logging);
    assert_eq!(
        reloaded.effective_log_dir(),
        dir.path().join("admin").join("custom_logs")
    );
}

#[test]
fn redact_log_message_braced_extended_kv_auth_and_zero_false_positives() {
    // Braced SABnzbd/NZBrush passwords
    let braced = "Downloading Release{{TopSecretPw42}}.nzb empty={{}} unclosed={{keep";
    assert_redacted(
        &redact_log_message(braced),
        &["TopSecretPw42"],
        &["Release{{**********}}.nzb", "empty={{}}", "unclosed={{keep"],
    );

    // Extended prefix snake/kebab keys, `=` and `:` separators, JSON quotes, Rust Debug `Some(...)`
    assert_eq!(
        redact_log_message(r#"password: "secret""#),
        r#"password: "**********""#
    );
    assert_eq!(
        redact_log_message(r#""password":"secret""#),
        r#""password":"**********""#
    );
    let secrets = concat!(
        r#"nzb_password=abc proxy_password=xyz x_api_key=k123 x-api-key: k456 "#,
        r#"auth_token=t789 client-secret=s000 nzb_password=true "#,
        r#"password: "dbg_pw" "password":"json_pw" "api_key": "json_key" "#,
        r#"password: Some("opt_pw") escaped_password: "p\"ss\\word" "#,
        r#"Authorization: Bearer eyJ123.abc.def authorization: basic dXNlcjpwYXNz== "#,
        r#""Authorization": "Bearer quoted_tok" Proxy-Authorization: Basic c2VjcmV0"#,
    );
    assert_redacted(
        &redact_log_message(secrets),
        &[
            "abc",
            "xyz",
            "k123",
            "k456",
            "t789",
            "s000",
            "dbg_pw",
            "json_pw",
            "json_key",
            "opt_pw",
            "p\\\"ss\\\\word",
            "eyJ123",
            "dXNlcjpwYXNz",
            "quoted_tok",
            "c2VjcmV0",
            "nzb_password=true",
        ],
        &[
            "nzb_password=**********",
            "proxy_password=**********",
            "x_api_key=**********",
            "x-api-key: **********",
            "auth_token=**********",
            "client-secret=**********",
            "password: \"**********\"",
            "\"password\":\"**********\"",
            "\"api_key\": \"**********\"",
            "password: Some(\"**********\")",
            "escaped_password: \"**********\"",
            "Authorization: Bearer **********",
            "authorization: basic **********",
            "\"Authorization\": \"Bearer **********\"",
            "Proxy-Authorization: Basic **********",
        ],
    );

    // Zero false positives on ordinary words, boolean presence flags, metadata fields, and Rust paths
    let benign = concat!(
        "pass=ok pass=true bypass=true compass=north ",
        "has_password=true has_header_password=false has_new_password=true ",
        "password_source=explicit password_candidates=2 password_updated=true ",
        "module=crate::password::validate",
    );
    assert_eq!(redact_log_message(benign), benign);
}

#[test]
fn format_log_entry_and_layer_prevent_newline_and_control_injection() {
    let entry = test_entry(
        1,
        "post\nproc",
        Some("job_1\r\nFAKE"),
        Some("srv\t1\x1b[31m"),
        "line1\n2026-12-09T00:00:00.000Z ERROR [fake] spoof\r\0\x7fend",
    );
    let text = format_log_entry(&entry, LogFormat::Text);
    assert!(
        !text.contains('\n'),
        "text log must be single line: {text:?}"
    );
    assert!(!text.contains('\r'), "text log must escape CR: {text:?}");
    assert!(
        !text.bytes().any(|b| b < 0x20 || b == 0x7f),
        "text log must escape all ASCII control chars: {text:?}"
    );
    assert_redacted(
        &text,
        &[],
        &[
            "[post\\nproc]",
            "nzo_id=job_1\\r\\nFAKE",
            "server=srv\\t1\\x1b[31m",
            "line1\\n2026-12-09T00:00:00.000Z ERROR [fake] spoof\\r\\x00\\x7fend",
        ],
    );

    // Verify NzbrushLogLayer::on_event sanitizes metadata and redacts secrets in tracing events.
    let dir = tempfile::tempdir().unwrap();
    let runtime = Arc::new(LoggingRuntime::for_test(
        &LoggingConfig {
            log_level: 3,
            log_to_file: false,
            ..LoggingConfig::default()
        },
        dir.path().to_path_buf(),
    ));
    let subscriber = tracing_subscriber::registry().with(NzbrushLogLayer {
        runtime: Arc::clone(&runtime),
    });
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            component = "api\ninjected",
            nzo_id = "nzo\r\n1",
            server = "srv\n2",
            nzb_password = "my secret pw",
            has_password = true,
            "handled {}",
            "job{{BracedPw99}}"
        );
    });
    let logs = runtime.query_logs(&LogQuery {
        max_level: 3,
        limit: 10,
        ..Default::default()
    });
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].component, "api\\ninjected");
    assert_eq!(logs[0].nzo_id.as_deref(), Some("nzo\\r\\n1"));
    assert_eq!(logs[0].server.as_deref(), Some("srv\\n2"));
    assert_redacted(
        &logs[0].message,
        &["my secret pw", "BracedPw99"],
        &[
            "nzb_password=**********",
            "has_password=true",
            "job{{**********}}",
        ],
    );
}

#[test]
fn rotating_file_writer_enforces_cap_when_rename_fails() {
    let dir = tempfile::tempdir().unwrap();
    // Pre-create a non-empty directory at `nzbrush.log.1` so `fs::rename` fails.
    let blocker_dir = dir.path().join(format!("{LOG_FILE_NAME}.1"));
    fs::create_dir(&blocker_dir).unwrap();
    fs::write(blocker_dir.join("keep"), b"blocker").unwrap();

    let mut writer = RotatingFileWriter::new(FileSinkSettings {
        enabled: true,
        log_dir: dir.path().to_path_buf(),
        max_log_size: 256,
        log_backups: 1,
    });

    let payload = "x".repeat(100);
    for i in 0..200 {
        writer
            .write_line(&format!("{i:03}-{payload}")[..100])
            .unwrap();
    }
    writer.flush();

    let active = dir.path().join(LOG_FILE_NAME);
    let active_len = fs::metadata(&active).unwrap().len();
    assert!(
        active_len <= 256,
        "active log file grew to {active_len} bytes (> 256) when rename failed"
    );
    assert!(
        active_len > 0,
        "active log file should still retain recent lines"
    );
}

#[test]
fn rotating_file_writer_truncates_oversized_lines_within_strict_disk_cap() {
    let dir = tempfile::tempdir().unwrap();
    let settings = FileSinkSettings {
        enabled: true,
        log_dir: dir.path().to_path_buf(),
        max_log_size: 256,
        log_backups: 2,
    };
    let mut writer = RotatingFileWriter::new(settings.clone());

    let giant_ascii = "A".repeat(10 * 1024);
    for _ in 0..5 {
        writer.write_line(&giant_ascii).unwrap();
    }
    // Also verify multi-byte UTF-8 truncation lands on a valid char boundary.
    let giant_utf8 = "🦀".repeat(2500);
    writer.write_line(&giant_utf8).unwrap();
    writer.flush();

    let mut total_bytes = 0u64;
    for entry in fs::read_dir(dir.path()).unwrap().flatten() {
        let len = entry.metadata().unwrap().len();
        assert!(
            len <= settings.max_log_size,
            "file {:?} length {len} exceeded max_log_size {}",
            entry.path(),
            settings.max_log_size
        );
        let content =
            fs::read_to_string(entry.path()).expect("truncated log file must remain valid UTF-8");
        assert!(
            content.contains("...[truncated]\n"),
            "expected truncation marker in {:?}",
            entry.path()
        );
        total_bytes += len;
    }
    let strict_cap = (settings.log_backups as u64 + 1) * settings.max_log_size;
    assert!(
        total_bytes <= strict_cap,
        "total directory bytes {total_bytes} exceeded strict cap {strict_cap}"
    );
}

#[cfg(unix)]
#[test]
fn rotating_file_writer_recovers_after_external_unlink() {
    let dir = tempfile::tempdir().unwrap();
    let mut writer = RotatingFileWriter::new(FileSinkSettings {
        enabled: true,
        log_dir: dir.path().to_path_buf(),
        max_log_size: 4096,
        log_backups: 2,
    });

    let active = dir.path().join(LOG_FILE_NAME);
    writer.write_line("before-external-delete").unwrap();
    writer.flush();
    assert!(fs::read_to_string(&active)
        .unwrap()
        .contains("before-external-delete"));

    fs::remove_file(&active).unwrap();
    assert!(!active.exists());

    writer.write_line("after-external-delete").unwrap();
    writer.flush();

    assert!(active.is_file(), "log file must be recreated after unlink");
    let after = fs::read_to_string(&active).unwrap();
    assert!(after.contains("after-external-delete"), "{after}");
    assert!(!after.contains("before-external-delete"), "{after}");
}

#[test]
fn ensure_dirs_succeeds_even_when_custom_log_dir_is_unwritable() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config::with_base_dir(dir.path());
    // Create a regular file where the custom log_dir parent lives so create_dir_all fails.
    let blocker_file = dir.path().join("not_a_dir");
    fs::write(&blocker_file, b"file").unwrap();
    cfg.logging.log_to_file = true;
    cfg.logging.log_dir = Some(blocker_file.join("logs"));

    cfg.ensure_dirs()
        .expect("unwritable custom log_dir must not abort ensure_dirs");
}

#[test]
fn redact_p3_3_and_p3_4_refined_keys_cli_escaped_json_and_false_positive_exemptions() {
    // Bare `pass=` preserves benign status/bool/numbers while redacting real secrets.
    let pass_sample = "pass=ok pass=true pass=false pass=1 pass=passed pass=none pass=MySecret99";
    assert_redacted(
        &redact_log_message(pass_sample),
        &["MySecret99"],
        &[
            "pass=ok",
            "pass=true",
            "pass=false",
            "pass=1",
            "pass=passed",
            "pass=none",
            "pass=**********",
        ],
    );

    // Boolean-status prefixes preserve bool/digit metadata while still redacting real secrets.
    let bool_flags = "no_password=true wrong_password=true missing_token=true has_password=true \
                      is_secret=false needs_password=1 requires_token=0 use_password=false \
                      with_token=true allow_password=true no_password=MyActualSecret";
    assert_redacted(
        &redact_log_message(bool_flags),
        &["MyActualSecret"],
        &[
            "no_password=true",
            "wrong_password=true",
            "missing_token=true",
            "has_password=true",
            "is_secret=false",
            "needs_password=1",
            "requires_token=0",
            "use_password=false",
            "with_token=true",
            "allow_password=true",
            "no_password=**********",
        ],
    );

    // Unquoted colon diagnostic prose is preserved, while unquoted secrets and quoted strings are redacted.
    assert_eq!(
        redact_log_message("password: invalid UTF-8 sequence"),
        "password: invalid UTF-8 sequence"
    );
    assert_eq!(
        redact_log_message("token: expired at 2026-12-09"),
        "token: expired at 2026-12-09"
    );
    assert_eq!(
        redact_log_message("password: MySecret99"),
        "password: **********"
    );
    assert_eq!(
        redact_log_message(r#"password: "invalid""#),
        r#"password: "**********""#
    );
    assert_eq!(
        redact_log_message("password: invalid for apikey=InlineSecret77"),
        "password: invalid for apikey=**********"
    );

    // Additional auth schemes, headers, secret keys, CLI flags, and Rust Debug escaped JSON.
    let extended = concat!(
        r#"Authorization: Token tok123 "#,
        r#"Authorization: Digest resp "#,
        r#"Authorization: Digest username="alice", realm="app", response="dig_secret" status=401 "#,
        r#"authorization=rawtok "#,
        r#"Cookie: session=sess_abc; csrf=csrf_xyz ok=1 "#,
        r#"Set-Cookie: sid=set_cookie_secret; HttpOnly; Path=/ "#,
        r#"nzbkey=abc nzb_key=nzk1 secret_key=xyz private_key=pk1 access_key=ak1 "#,
        r#"auth_key=auk1 signing_key=sk1 encryption_key=ek1 pw=pw1 pwd=pwd1 "#,
        r#"active_split_key=keep_split entry_key=keep_entry dedup_key=keep_dedup "#,
        r#"--password mypw --apikey cli_ak --api-key cli_ak2 --token cli_tok --secret cli_sec "#,
        r#"--password "cli spaced pw" --no-password release.nzb "#,
        r#"\"password\":\"escaped\" \"api_key\": \"esc_key\" \"password\":\"a\\\"b\\\\c\""#,
    );
    assert_redacted(
        &redact_log_message(extended),
        &[
            "tok123",
            "resp",
            "dig_secret",
            "rawtok",
            "sess_abc",
            "csrf_xyz",
            "set_cookie_secret",
            "abc",
            "nzk1",
            "xyz",
            "pk1",
            "ak1",
            "auk1",
            "sk1",
            "ek1",
            "pw1",
            "pwd1",
            "mypw",
            "cli_ak",
            "cli_ak2",
            "cli_tok",
            "cli_sec",
            "cli spaced pw",
            "escaped",
            "esc_key",
            r#"a\\\"b\\\\c"#,
        ],
        &[
            "Authorization: Token **********",
            "Authorization: Digest **********",
            "status=401",
            "authorization=**********",
            "Cookie: ********** ok=1",
            "Set-Cookie: **********",
            "nzbkey=**********",
            "secret_key=**********",
            "active_split_key=keep_split",
            "entry_key=keep_entry",
            "dedup_key=keep_dedup",
            "--password **********",
            "--apikey **********",
            "--api-key **********",
            "--token **********",
            "--secret **********",
            "--password \"**********\"",
            "--no-password release.nzb",
            r#"\"password\":\"**********\""#,
            r#"\"api_key\": \"**********\""#,
        ],
    );

    // Standalone CLI flag input (no `=` or `:`) must not be skipped by fast path.
    assert_eq!(
        redact_log_message("--password mypw"),
        "--password **********"
    );
}

#[test]
fn redact_braced_passwords_preserves_category_prefixes_and_redacts_passwords() {
    assert_eq!(
        redact_braced_passwords("{{movies}}Release.2026.nzb"),
        "{{movies}}Release.2026.nzb"
    );
    assert_eq!(
        redact_braced_passwords("{{movies}}Release{{TopSecret42}}.nzb"),
        "{{movies}}Release{{**********}}.nzb"
    );
    assert_eq!(
        redact_braced_passwords("{{tv}}Show{{RealPass}}.nzb"),
        "{{tv}}Show{{**********}}.nzb"
    );
    assert_eq!(
        redact_braced_passwords("{{OnlyPw}}.nzb"),
        "{{**********}}.nzb"
    );
    assert_eq!(redact_braced_passwords("{{OnlyPass}}"), "{{**********}}");
    assert_eq!(
        redact_braced_passwords("Movie{{pw}}.nzb"),
        "Movie{{**********}}.nzb"
    );
    assert_eq!(
        redact_braced_passwords("file=/watch/{{movies}}Release{{pw}}.nzb"),
        "file=/watch/{{movies}}Release{{**********}}.nzb"
    );
    // Invalid category contents (whitespace or >32 chars) must still be redacted.
    assert_eq!(
        redact_braced_passwords("{{has space}}Release.nzb"),
        "{{**********}}Release.nzb"
    );
    assert_eq!(
        redact_braced_passwords(
            "{{this_category_name_is_way_longer_than_32_characters}}Release.nzb"
        ),
        "{{**********}}Release.nzb"
    );
}

#[test]
fn format_log_entry_bounded_truncates_oversized_json_as_valid_json() {
    let base_entry = test_entry(
        1,
        "postproc",
        Some("NZBrush_nzo_json"),
        Some("primary"),
        &format!(
            "{}{}{}",
            "A".repeat(300),
            "🦀\"\\\n\x01".repeat(80),
            "Z".repeat(300)
        ),
    );

    for cap in [256usize, 180, 128, 64] {
        let line = format_log_entry_bounded(&base_entry, LogFormat::Json, Some(cap));
        assert!(
            line.len() < cap,
            "bounded JSON len {} + 1 exceeded cap {cap}: {line}",
            line.len()
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&line).expect("bounded JSON must parse cleanly");
        assert_eq!(
            parsed["truncated"],
            serde_json::Value::Bool(true),
            "expected truncated=true for cap {cap}: {line}"
        );
        assert!(parsed["message"].is_string(), "{line}");
    }

    // Verify LoggingRuntime::ingest_entry writes valid truncated JSON to disk without breaking mid-JSON.
    let dir = tempfile::tempdir().unwrap();
    let file_cap = 512u64;
    let runtime = LoggingRuntime::for_test(
        &LoggingConfig {
            log_level: 1,
            log_to_file: true,
            max_log_size: file_cap,
            log_backups: 1,
            log_format: LogFormat::Json,
            ..LoggingConfig::default()
        },
        dir.path().to_path_buf(),
    );
    runtime.ingest_entry(base_entry.clone());
    runtime.flush();
    let on_disk = fs::read_to_string(dir.path().join(LOG_FILE_NAME)).unwrap();
    let disk_line = on_disk.lines().next().expect("expected json line on disk");
    assert!(disk_line.len() < file_cap as usize, "{disk_line}");
    let disk_json: serde_json::Value =
        serde_json::from_str(disk_line).expect("on-disk truncated line must be valid JSON");
    assert_eq!(disk_json["truncated"], serde_json::Value::Bool(true));

    // Normal-sized JSON lines must not gain a `truncated` field.
    let small = RuntimeLogEntry {
        message: "short ok".into(),
        ..base_entry
    };
    let small_line = format_log_entry_bounded(&small, LogFormat::Json, Some(512));
    let parsed_small: serde_json::Value = serde_json::from_str(&small_line).unwrap();
    assert!(parsed_small.get("truncated").is_none(), "{small_line}");
    assert_eq!(parsed_small["message"], "short ok");
}

#[test]
fn format_log_entry_escapes_unicode_line_separators_c1_and_bidi_controls() {
    let entry = test_entry(
        1,
        "comp\u{0085}x",
        Some("nzo\u{2028}y"),
        Some("srv\u{202E}z"),
        "a\u{0085}b\u{009B}31mc\u{2028}d\u{2029}e\u{202E}f\u{2066}g🦀",
    );
    let text = format_log_entry(&entry, LogFormat::Text);
    for forbidden in [
        '\u{0085}', '\u{009B}', '\u{2028}', '\u{2029}', '\u{202E}', '\u{2066}',
    ] {
        assert!(
            !text.contains(forbidden),
            "raw unicode control U+{:04X} leaked into text log: {text:?}",
            forbidden as u32
        );
    }
    assert!(text.contains("[comp\\u{0085}x]"), "{text}");
    assert!(text.contains("nzo_id=nzo\\u{2028}y"), "{text}");
    assert!(text.contains("server=srv\\u{202E}z"), "{text}");
    assert!(
        text.contains("a\\u{0085}b\\u{009B}31mc\\u{2028}d\\u{2029}e\\u{202E}f\\u{2066}g🦀"),
        "{text}"
    );
    assert_eq!(
        sanitize_log_metadata("bad\u{202E}name".into()),
        "bad\\u{202E}name"
    );
}

#[test]
fn unwritable_log_dir_emits_one_time_warning_and_updates_output_mode_label() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker_file");
    fs::write(&blocker, b"not a directory").unwrap();
    let bad_dir = blocker.join("logs");

    let cfg = LoggingConfig {
        log_to_file: true,
        ..LoggingConfig::default()
    };
    let runtime = LoggingRuntime::for_test(
        &LoggingConfig {
            log_to_file: false,
            ..LoggingConfig::default()
        },
        dir.path().to_path_buf(),
    );

    runtime.apply_config(&cfg, bad_dir.clone(), false);
    assert!(
        runtime
            .output_mode_label()
            .contains("rotating file (unavailable)"),
        "expected unavailable label: {}",
        runtime.output_mode_label()
    );
    // Re-applying config with the same unwritable dir must not spam duplicate warnings.
    runtime.apply_config(&cfg, bad_dir, false);
    let warns = runtime.query_logs(&LogQuery {
        max_level: 1,
        limit: 20,
        component: Some("logging".into()),
        ..Default::default()
    });
    assert_eq!(warns.len(), 1, "expected exactly one warning: {warns:?}");
    assert_eq!(warns[0].level_name, "WARNING");
    assert!(
        warns[0]
            .message
            .contains("File logging directory is not writable"),
        "{}",
        warns[0].message
    );

    // Switching to a writable directory clears unavailable state.
    let good_dir = dir.path().join("good_logs");
    runtime.apply_config(&cfg, good_dir, false);
    assert!(
        runtime.output_mode_label().contains("rotating file")
            && !runtime.output_mode_label().contains("(unavailable)"),
        "expected healthy rotating file label: {}",
        runtime.output_mode_label()
    );
}

#[test]
fn redact_webhook_and_apprise_url_path_tokens() {
    use crate::config::redact_url_secrets;

    // Telegram Bot API
    let tg = "https://api.telegram.org/bot123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11/sendMessage";
    assert_eq!(
        redact_url_secrets(tg),
        "https://api.telegram.org/bot**********/sendMessage"
    );
    assert_eq!(
        redact_url_secrets("https://api.telegram.org/file/bot987654:SecretTok99/doc.bin"),
        "https://api.telegram.org/file/bot**********/doc.bin"
    );

    // Discord webhooks (unversioned & versioned)
    assert_eq!(
        redact_url_secrets("https://discord.com/api/webhooks/123456789/SuperSecretDiscordTok"),
        "https://discord.com/api/webhooks/123456789/**********"
    );
    assert_eq!(
        redact_url_secrets(
            "https://discord.com/api/v10/webhooks/123456789/SuperSecretDiscordTok/slack?wait=true"
        ),
        "https://discord.com/api/v10/webhooks/123456789/**********/slack?wait=true"
    );

    // Slack webhooks
    assert_eq!(
        redact_url_secrets(
            "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
        ),
        "https://hooks.slack.com/services/T00000000/B00000000/**********"
    );

    // Apprise schemes
    assert_eq!(
        redact_url_secrets("tgram://123456:AppriseSecret000/98765"),
        "tgram://**********/98765"
    );
    assert_eq!(
        redact_url_secrets("discord://123456789/AppriseDiscordSecret"),
        "discord://123456789/**********"
    );
    assert_eq!(
        redact_url_secrets("slack://T00000000/B00000000/AppriseSlackSecret"),
        "slack://**********/**********/**********"
    );
    assert_eq!(
        redact_url_secrets("gotify://push.example.com:8443/GotifyAppSecret"),
        "gotify://push.example.com:8443/**********"
    );

    // Benign non-webhook URLs remain untouched
    assert_eq!(
        redact_url_secrets("https://example.com/services/billing/books/list"),
        "https://example.com/services/billing/books/list"
    );
    assert_eq!(
        redact_url_secrets("https://example.com/bot/status"),
        "https://example.com/bot/status"
    );

    // Embedded webhook and Apprise URLs scrubbed by `redact_urls_in_text` and `redact_log_message`
    let log_line = "notify failed: https://api.telegram.org/bot123456:TgSecret77/sendMessage, \
                    https://discord.com/api/v10/webhooks/999/DiscSecret88, \
                    https://hooks.slack.com/services/T11111111/B22222222/SlackSecret99, \
                    tgram://777:AppriseTgSecret/42, discord://888/AppriseDiscSecret, \
                    slack://T1/B2/AppriseSlackTok, gotify://gotify.local/GotifyTok";
    let scrubbed = redact_urls_in_text(log_line);
    assert_redacted(
        &scrubbed,
        &[
            "TgSecret77",
            "DiscSecret88",
            "SlackSecret99",
            "AppriseTgSecret",
            "AppriseDiscSecret",
            "AppriseSlackTok",
            "GotifyTok",
        ],
        &[
            "https://api.telegram.org/bot**********/sendMessage,",
            "https://discord.com/api/v10/webhooks/999/**********,",
            "https://hooks.slack.com/services/T11111111/B22222222/**********,",
            "tgram://**********/42,",
            "discord://888/**********,",
            "slack://**********/**********/**********,",
            "gotify://gotify.local/**********",
        ],
    );
    assert_eq!(redact_log_message(log_line), scrubbed);
}

#[test]
fn unwritable_log_dir_auto_recovers_after_retry_interval() {
    let dir = tempfile::tempdir().unwrap();
    let target_log_dir = dir.path().join("delayed_nas_logs");
    // Occupy `log_dir` with a regular file so initial probe fails.
    fs::write(&target_log_dir, b"blocking file").unwrap();

    let cfg = LoggingConfig {
        log_to_file: true,
        ..LoggingConfig::default()
    };
    let runtime = LoggingRuntime::for_test(
        &LoggingConfig {
            log_to_file: false,
            ..LoggingConfig::default()
        },
        dir.path().to_path_buf(),
    );

    runtime.apply_config(&cfg, target_log_dir.clone(), false);
    assert!(!runtime.file_writable.load(Ordering::Relaxed));
    assert!(
        runtime.output_mode_label().contains("(unavailable)"),
        "expected unavailable label: {}",
        runtime.output_mode_label()
    );

    // Replace blocking file with a real writable directory.
    fs::remove_file(&target_log_dir).unwrap();
    fs::create_dir_all(&target_log_dir).unwrap();

    // Within the 30s retry interval, recovery probe is throttled.
    assert!(!runtime
        .try_recover_file_sink_at(std::time::Instant::now() + std::time::Duration::from_secs(5),));
    assert!(!runtime.file_writable.load(Ordering::Relaxed));
    assert!(runtime.output_mode_label().contains("(unavailable)"));

    // Past the 30s retry interval, recovery succeeds deterministically without sleeping.
    assert!(runtime
        .try_recover_file_sink_at(std::time::Instant::now() + std::time::Duration::from_secs(31),));
    assert!(runtime.file_writable.load(Ordering::Relaxed));
    assert!(
        runtime.output_mode_label().contains("rotating file")
            && !runtime.output_mode_label().contains("(unavailable)"),
        "expected recovered label: {}",
        runtime.output_mode_label()
    );

    runtime.ingest_entry(test_entry(
        1,
        "test",
        None,
        None,
        "line-after-auto-recovery",
    ));
    runtime.flush();

    let log_file = target_log_dir.join(LOG_FILE_NAME);
    assert!(
        log_file.is_file(),
        "expected {} to exist",
        log_file.display()
    );
    let content = fs::read_to_string(&log_file).unwrap();
    assert!(
        content.contains("File logging directory is writable again; resumed rotating file output"),
        "expected recovery notice in file: {content}"
    );
    assert!(
        content.contains("line-after-auto-recovery"),
        "expected post-recovery line in file: {content}"
    );

    // Exactly one INFO recovery entry emitted into the in-memory ring.
    let logging_entries = runtime.query_logs(&LogQuery {
        max_level: 1,
        limit: 20,
        component: Some("logging".into()),
        ..Default::default()
    });
    let recovery_count = logging_entries
        .iter()
        .filter(|e| {
            e.level_name == "INFO"
                && e.message.contains(
                    "File logging directory is writable again; resumed rotating file output",
                )
        })
        .count();
    assert_eq!(recovery_count, 1, "logging entries: {logging_entries:?}");
}

#[test]
fn dropped_lines_notice_formats_valid_json_and_text() {
    let json_notice = format_dropped_lines_notice(12, LogFormat::Json);
    let parsed: serde_json::Value =
        serde_json::from_str(&json_notice).expect("dropped-lines notice must be valid JSON");
    assert_eq!(parsed["level"], "WARNING");
    assert_eq!(parsed["component"], "logging");
    assert_eq!(
        parsed["message"],
        "Dropped 12 log line(s) because file log writer queue was full"
    );
    assert!(parsed["ts"].is_string(), "{json_notice}");

    let text_notice = format_dropped_lines_notice(12, LogFormat::Text);
    assert!(!text_notice.contains('\n'), "{text_notice:?}");
    assert!(
        text_notice.contains(
            "WARNING [logging] Dropped 12 log line(s) because file log writer queue was full"
        ),
        "{text_notice}"
    );

    // End-to-end check via AsyncRotatingFileSink under LogFormat::Json.
    let dir = tempfile::tempdir().unwrap();
    let sink = AsyncRotatingFileSink::spawn(FileSinkSettings {
        enabled: true,
        log_dir: dir.path().to_path_buf(),
        max_log_size: 4096,
        log_backups: 1,
    });
    sink.set_dropped_for_test(4);
    let sample_entry = test_entry(1, "test", None, None, "after-drop");
    sink.write_line(
        format_log_entry(&sample_entry, LogFormat::Json),
        LogFormat::Json,
    );
    sink.flush();

    let disk = fs::read_to_string(dir.path().join(LOG_FILE_NAME)).unwrap();
    let lines: Vec<&str> = disk.lines().collect();
    assert_eq!(lines.len(), 2, "expected dropped notice + entry: {disk:?}");
    let v0: serde_json::Value =
        serde_json::from_str(lines[0]).expect("dropped notice on disk must be valid JSON");
    assert_eq!(v0["level"], "WARNING");
    assert_eq!(v0["component"], "logging");
    assert_eq!(
        v0["message"],
        "Dropped 4 log line(s) because file log writer queue was full"
    );
    let v1: serde_json::Value =
        serde_json::from_str(lines[1]).expect("following entry on disk must be valid JSON");
    assert_eq!(v1["message"], "after-drop");
}

#[test]
fn redact_p3_6_tightened_numeric_cli_pass_and_session_key() {
    let sensitive = concat!(
        "pass=12345678 use_password=123456 --pass secretA --pass 987654 ",
        "session_key=sess999 user_session_key=sess888 x-session-key: sess777",
    );
    assert_redacted(
        &redact_log_message(sensitive),
        &[
            "12345678", "123456", "secretA", "987654", "sess999", "sess888", "sess777",
        ],
        &[
            "pass=**********",
            "use_password=**********",
            "--pass **********",
            "session_key=**********",
            "user_session_key=**********",
            "x-session-key: **********",
        ],
    );

    let benign = concat!(
        "pass=ok pass=0 pass=1 has_password=true use_password=1 use_password=0 ",
        "--pass ok --pass true --pass false --pass 0 --pass 1 ",
        "-p 8080 --port 8080",
    );
    assert_eq!(redact_log_message(benign), benign);
}

#[test]
fn redact_p3_2_slack_bark_and_telegram_urls() {
    use crate::config::redact_url_secrets;

    // Slack Apprise URLs
    assert_eq!(
        redact_url_secrets("slack://xoxb-123-BOTTOKEN/@user"),
        "slack://**********/@user"
    );
    let slack_bot_with_user = redact_url_secrets("slack://bot@xoxb-123-BOTTOKEN/C01234");
    assert!(
        !slack_bot_with_user.contains("bot") && !slack_bot_with_user.contains("xoxb-123-BOTTOKEN"),
        "{slack_bot_with_user}"
    );
    assert_eq!(slack_bot_with_user, "slack://**********@**********/C01234");
    assert_eq!(
        redact_url_secrets("slack://TokenA/TokenB/TokenC"),
        "slack://**********/**********/**********"
    );
    assert_eq!(
        redact_url_secrets("slack://TokenA/TokenB/TokenC/#general"),
        "slack://**********/**********/**********/#general"
    );
    assert_eq!(
        redact_url_secrets("slack://TokenA/TokenB/TokenC/#general?token=QuerySecret&format=text"),
        "slack://**********/**********/**********/#general?token=**********&format=text"
    );

    // Slack HTTPS webhooks
    assert_eq!(
        redact_url_secrets("https://hooks.slack.com/services/T000/B000/SECRET"),
        "https://hooks.slack.com/services/T000/B000/**********"
    );
    assert_eq!(
        redact_url_secrets("https://hooks.slack.com/services/xoxb-123-BOTTOKEN/"),
        "https://hooks.slack.com/services/**********/"
    );
    assert_eq!(
        redact_url_secrets("https://slack.com/services/xoxb-123/456-BOTTOKEN/"),
        "https://slack.com/services/**********/**********/"
    );
    assert_eq!(
        redact_url_secrets("https://hooks.slack.com/triggers/T000/123456/SECRET"),
        "https://hooks.slack.com/triggers/**********/**********/**********"
    );
    assert_eq!(
        redact_url_secrets("https://hooks.slack.com/workflows/T000/A000/123456/SECRET"),
        "https://hooks.slack.com/workflows/**********/**********/**********/**********"
    );

    // Bark Apprise URLs (all device keys masked)
    assert_eq!(
        redact_url_secrets("bark://host/KEY1/KEY2"),
        "bark://host/**********/**********"
    );
    assert_eq!(
        redact_url_secrets("barks://api.day.app/KEY1/KEY2/KEY3?sound=bell"),
        "barks://api.day.app/**********/**********/**********?sound=bell"
    );

    // Telegram Apprise URLs (with `:` token that fails url::Url::parse)
    assert_eq!(
        redact_url_secrets("tgram://123456789:AAH_SECRET/987654"),
        "tgram://**********/987654"
    );
    assert_eq!(
        redact_url_secrets("tgram://123456789:AAH_SECRET/987654?token=QSec&silent=yes"),
        "tgram://**********/987654?token=**********&silent=yes"
    );

    // Embedded in free text (including non-ASCII delimiters)
    let embedded = concat!(
        "failed: “tgram://123456789:AAH_SECRET/987654”, ",
        "slack://xoxb-123-BOTTOKEN/@user, ",
        "slack://bot@xoxb-123-BOTTOKEN/C01234, ",
        "slack://TokenA/TokenB/TokenC/#general, ",
        "https://hooks.slack.com/services/xoxb-123-BOTTOKEN/, ",
        "https://hooks.slack.com/triggers/T000/12345/TRIGSEC, ",
        "https://hooks.slack.com/workflows/T000/A000/WFSEC, ",
        "bark://host/KEY1/KEY2",
    );
    let scrubbed = redact_urls_in_text(embedded);
    assert_redacted(
        &scrubbed,
        &[
            "AAH_SECRET",
            "123456789",
            "xoxb-123-BOTTOKEN",
            "TokenA",
            "TokenB",
            "TokenC",
            "TRIGSEC",
            "WFSEC",
            "KEY1",
            "KEY2",
        ],
        &[
            "tgram://**********/987654",
            "slack://**********/@user",
            "slack://**********@**********/C01234",
            "slack://**********/**********/**********/#general",
            "https://hooks.slack.com/services/**********/",
            "https://hooks.slack.com/triggers/**********/**********/**********",
            "https://hooks.slack.com/workflows/**********/**********/**********",
            "bark://host/**********/**********",
        ],
    );
    assert_eq!(redact_log_message(embedded), scrubbed);
}

#[test]
fn redact_p2_1_malformed_and_encoded_telegram_urls() {
    use crate::config::redact_url_secrets;

    let variants = [
        (
            "https://api.telegram.org/botBOT123456789:SECRET/sendMessage",
            "https://api.telegram.org/bot**********/sendMessage",
        ),
        (
            "https://api.telegram.org/botBot123456789:SECRET/sendMessage",
            "https://api.telegram.org/bot**********/sendMessage",
        ),
        (
            "https://api.telegram.org/bot123456789%3ASECRET/sendMessage",
            "https://api.telegram.org/bot**********/sendMessage",
        ),
        (
            "https://API.TELEGRAM.ORG/BOTcustomTokenNoColon/sendMessage",
            "https://API.TELEGRAM.ORG/bot**********/sendMessage",
        ),
        // Custom Telegram reverse proxy hosts
        (
            "https://tg-proxy.example.com/botBOT123456789:SECRET/sendMessage",
            "https://tg-proxy.example.com/bot**********/sendMessage",
        ),
        (
            "https://tg-proxy.example.com/botBot123456789:SECRET/sendMessage",
            "https://tg-proxy.example.com/bot**********/sendMessage",
        ),
        (
            "https://tg-proxy.example.com/bot123456789%3ASECRET/sendMessage",
            "https://tg-proxy.example.com/bot**********/sendMessage",
        ),
        (
            "https://tg-proxy.example.com/BOT123456789%3asecret/sendMessage",
            "https://tg-proxy.example.com/bot**********/sendMessage",
        ),
    ];

    for (raw, expected) in variants {
        let redacted = redact_url_secrets(raw);
        assert_eq!(redacted, expected, "raw={raw}");
        assert!(!redacted.contains("SECRET"), "raw={raw} -> {redacted}");
        assert!(!redacted.contains("secret"), "raw={raw} -> {redacted}");
        assert!(!redacted.contains("123456789"), "raw={raw} -> {redacted}");
        assert!(
            !redacted.contains("customTokenNoColon"),
            "raw={raw} -> {redacted}"
        );
    }

    // Non-secret paths remain untouched
    assert_eq!(
        redact_url_secrets("https://api.telegram.org/bot/status"),
        "https://api.telegram.org/bot/status"
    );
    assert_eq!(
        redact_url_secrets("https://example.com/bot/status"),
        "https://example.com/bot/status"
    );
    assert_eq!(
        redact_url_secrets("https://example.com/bottles/123"),
        "https://example.com/bottles/123"
    );

    let embedded = concat!(
        "telegram failed: ",
        "(https://api.telegram.org/botBOT123456789:SECRET1/sendMessage), ",
        "https://api.telegram.org/botBot123456789:SECRET2/sendMessage, ",
        "https://api.telegram.org/bot123456789%3ASECRET3/sendMessage, ",
        "https://tg-proxy.example.com/bot123456789%3aSECRET4/sendMessage",
    );
    let scrubbed = redact_urls_in_text(embedded);
    assert_redacted(
        &scrubbed,
        &["SECRET1", "SECRET2", "SECRET3", "SECRET4", "123456789"],
        &[
            "(https://api.telegram.org/bot**********/sendMessage),",
            "https://tg-proxy.example.com/bot**********/sendMessage",
        ],
    );
    assert_eq!(redact_log_message(embedded), scrubbed);
}

#[test]
fn unwritable_log_dir_auto_recovers_silently_at_log_level_zero() {
    let dir = tempfile::tempdir().unwrap();
    let target_log_dir = dir.path().join("delayed_nas_logs_lvl0");
    fs::write(&target_log_dir, b"blocking file").unwrap();

    let cfg = LoggingConfig {
        log_level: 0,
        log_to_file: true,
        ..LoggingConfig::default()
    };
    let runtime = LoggingRuntime::for_test(
        &LoggingConfig {
            log_level: 0,
            log_to_file: false,
            ..LoggingConfig::default()
        },
        dir.path().to_path_buf(),
    );

    runtime.apply_config(&cfg, target_log_dir.clone(), false);
    assert_eq!(runtime.level(), 0);
    assert!(!runtime.file_writable.load(Ordering::Relaxed));
    assert!(runtime.warned_unwritable_dir.lock().is_some());
    assert!(runtime.last_dir_probe.lock().is_some());

    // Replace blocking file with a writable directory and recover after retry interval.
    fs::remove_file(&target_log_dir).unwrap();
    fs::create_dir_all(&target_log_dir).unwrap();

    assert!(runtime
        .try_recover_file_sink_at(std::time::Instant::now() + std::time::Duration::from_secs(31),));
    assert!(runtime.file_writable.load(Ordering::Relaxed));
    assert!(runtime.warned_unwritable_dir.lock().is_none());
    assert!(runtime.last_dir_probe.lock().is_none());
    assert!(
        runtime.output_mode_label().contains("rotating file")
            && !runtime.output_mode_label().contains("(unavailable)"),
        "expected recovered label: {}",
        runtime.output_mode_label()
    );

    runtime.ingest_entry(test_entry(
        0,
        "test",
        None,
        None,
        "warning-after-level0-recovery",
    ));
    runtime.flush();

    let log_file = target_log_dir.join(LOG_FILE_NAME);
    assert!(
        log_file.is_file(),
        "expected {} to exist",
        log_file.display()
    );
    let content = fs::read_to_string(&log_file).unwrap();
    assert!(
        content.contains("warning-after-level0-recovery"),
        "expected post-recovery warning in file: {content}"
    );
    assert!(
        !content.contains("INFO") && !content.contains("resumed rotating file output"),
        "unexpected INFO recovery entry in file at log_level=0: {content}"
    );

    let all_ring_entries = runtime.query_logs(&LogQuery {
        max_level: 3,
        limit: 50,
        ..Default::default()
    });
    let info_entries: Vec<&RuntimeLogEntry> = all_ring_entries
        .iter()
        .filter(|e| e.level == 1 || e.level_name == "INFO")
        .collect();
    assert!(
        info_entries.is_empty(),
        "expected zero INFO entries in ring at log_level=0, got: {info_entries:?}"
    );
}

#[test]
fn redact_p3_7_camelcase_session_key() {
    let sensitive = concat!(
        "sessionKey=MySessionSecret99 ",
        "\"sessionKey\":\"MySessionSecret88\" ",
        "user_sessionKey=MySessionSecret77 ",
        "x-sessionKey: MySessionSecret66 ",
        "has_sessionKey=MySessionSecret55",
    );
    assert_redacted(
        &redact_log_message(sensitive),
        &[
            "MySessionSecret99",
            "MySessionSecret88",
            "MySessionSecret77",
            "MySessionSecret66",
            "MySessionSecret55",
        ],
        &[
            "sessionKey=**********",
            "\"sessionKey\":\"**********\"",
            "user_sessionKey=**********",
            "x-sessionKey: **********",
            "has_sessionKey=**********",
        ],
    );

    let benign = "hasSessionKey=true has_sessionKey=true has_session_key=false";
    assert_eq!(redact_log_message(benign), benign);
}
