#[test]
fn scan_limit_is_independent_from_repair_threads() {
    let mut cfg = super::Config::with_base_dir(std::path::Path::new("."));
    cfg.par2_threads = 8;
    assert_eq!(cfg.par2_scan_threads(), 8);
    cfg.par2_file_threads = 1;
    assert_eq!(cfg.par2_scan_threads(), 1);
    assert_eq!(cfg.par2_threads, 8);
    cfg.par2_file_threads = usize::MAX;
    assert_eq!(cfg.par2_scan_threads(), 64);
}

use super::*;

#[test]
fn redact_url_secrets_redacts_exact_api_query_param() {
    assert_eq!(
        redact_url_secrets("https://api.example.org/nzb/?id=123&user=alice&api=SecretVal99"),
        format!("https://api.example.org/nzb/?id=123&user=alice&api={SECRET_MASK}")
    );
    // Case-insensitive exact match preserves original parameter casing.
    assert_eq!(
        redact_url_secrets("https://api.example.org/nzb/?id=123&API=SecretVal99&Api=OtherVal"),
        format!("https://api.example.org/nzb/?id=123&API={SECRET_MASK}&Api={SECRET_MASK}")
    );
    // Empty `api=` value stays unchanged.
    assert_eq!(
        redact_url_secrets("https://api.example.org/nzb/?id=123&api="),
        "https://api.example.org/nzb/?id=123&api="
    );
    // Substring matches containing "api" (not exact key "api") must NOT be falsely redacted.
    assert_eq!(
        redact_url_secrets(
            "https://api.example.org/nzb/?capital=foo&rapid=bar&api=SecretVal99#frag"
        ),
        format!("https://api.example.org/nzb/?capital=foo&rapid=bar&api={SECRET_MASK}#frag")
    );
    assert_eq!(
        redact_url_secrets("https://api.example.org/nzb/?capital=foo&rapid=bar"),
        "https://api.example.org/nzb/?capital=foo&rapid=bar"
    );
}

#[test]
fn redact_urls_in_text_redacts_api_query_param_in_error_text() {
    let err = "URL fetch failed for (https://api.example.org/nzb/?id=123&user=alice&api=SecretVal99&capital=foo&rapid=bar): HTTP 500";
    let scrubbed = redact_urls_in_text(err);
    assert!(!scrubbed.contains("SecretVal99"), "{scrubbed}");
    assert_eq!(
        scrubbed,
        format!(
            "URL fetch failed for (https://api.example.org/nzb/?id=123&user=alice&api={SECRET_MASK}&capital=foo&rapid=bar): HTTP 500"
        )
    );
    assert_eq!(crate::logging::redact_log_message(err), scrubbed);
}

#[test]
fn quick_verify_alias_preserves_existing_defaults_and_canonical_toml() {
    let legacy: Config = toml::from_str("").unwrap();
    assert!(legacy.par2_streaming_verify);
    assert!(!legacy.direct_decode);
    for key in ["par2_quick_verify", "par2_streaming_verify"] {
        let cfg: Config = toml::from_str(&format!("{key} = false")).unwrap();
        assert!(!cfg.par2_streaming_verify);
        let written = toml::to_string(&cfg).unwrap();
        assert!(!written.contains("par2_quick_verify"));
        assert!(written.contains("par2_streaming_verify = false"));
    }
}

#[test]
fn auto_backup_config_defaults_and_backward_compat() {
    // Legacy TOML without [auto_backup] loads cleanly with defaults.
    let legacy: Config = toml::from_str(
        r#"
        download_dir = "/tmp/dl"
        complete_dir = "/tmp/done"
        admin_dir = "/tmp/admin"
        "#,
    )
    .unwrap();
    assert_eq!(legacy.auto_backup, AutoBackupConfig::default());
    assert!(!legacy.auto_backup.enabled);
    assert_eq!(legacy.auto_backup.interval, AutoBackupInterval::Daily);
    assert_eq!(legacy.auto_backup.retention_count, 7);
    assert!(legacy.auto_backup.include_config);
    assert!(legacy.auto_backup.include_state_db);

    // Partial [auto_backup] fills missing fields from defaults.
    let partial: Config = toml::from_str(
        r#"
        [auto_backup]
        enabled = true
        interval = "weekly"
        "#,
    )
    .unwrap();
    assert!(partial.auto_backup.enabled);
    assert_eq!(partial.auto_backup.interval, AutoBackupInterval::Weekly);
    assert_eq!(partial.auto_backup.retention_count, 7);
    assert!(partial.auto_backup.include_config);
    assert!(partial.auto_backup.include_state_db);

    // Effective retention clamps out-of-range handwritten TOML values.
    let low = AutoBackupConfig {
        retention_count: 0,
        ..Default::default()
    };
    assert_eq!(low.effective_retention_count(), 1);
    let high = AutoBackupConfig {
        retention_count: 9999,
        ..Default::default()
    };
    assert_eq!(high.effective_retention_count(), 365);

    // Parse & round-trip interval.
    assert_eq!(
        AutoBackupInterval::parse("DAILY"),
        Some(AutoBackupInterval::Daily)
    );
    assert_eq!(
        AutoBackupInterval::parse(" weekly "),
        Some(AutoBackupInterval::Weekly)
    );
    assert_eq!(AutoBackupInterval::parse("hourly"), None);
    assert_eq!(AutoBackupInterval::Daily.interval_secs(), 86_400);
    assert_eq!(AutoBackupInterval::Weekly.interval_secs(), 604_800);
}

#[test]
fn publish_conflict_legacy_defaults_and_explicit_policy() {
    let old: Config = toml::from_str("").unwrap();
    assert!(old.folder_rename);
    assert_eq!(old.publish_conflict, PublishConflict::Rename);
    let cfg: Config =
        toml::from_str("folder_rename = false\npublish_conflict = 'overwrite'").unwrap();
    assert!(!cfg.folder_rename);
    assert_eq!(cfg.publish_conflict, PublishConflict::Overwrite);
    assert!(toml::from_str::<Config>("publish_conflict = 'unknown'").is_err());
}

#[test]
fn apprise_gateway_id_is_never_exported() {
    for scheme in ["apprise", "Apprises"] {
        let url =
            format!("{scheme}://user:private-pass@example.test/subdir/private-id/?tag=internal");
        let mut cfg = Config::default();
        cfg.notifications.push(NotificationChannel {
            name: "gateway".into(),
            enabled: true,
            events: vec![NotifyEvent::Complete],
            categories: vec![],
            kind: NotificationChannelKind::Apprise {
                urls: vec![url.clone()],
            },
        });
        let mut backup = cfg.redacted_for_backup();
        for safe in [
            redact_urls_in_text(&format!("test {url}")),
            serde_json::to_string(&backup).unwrap(),
        ] {
            assert!(!safe.contains("private-") && !safe.contains("internal"));
        }
        backup.sanitize_restored_credentials(false);
        assert!(!backup.notifications.last().unwrap().enabled);
    }
}

#[test]
fn public_default_keys_are_replaced_with_distinct_random_keys() {
    let mut cfg = Config::default();
    assert!(cfg.uses_public_default_key());
    assert!(cfg.replace_public_default_keys());
    assert!(!cfg.uses_public_default_key());
    assert_eq!(cfg.api_key.len(), 32);
    assert_ne!(cfg.api_key, cfg.nzb_key);
    let chosen = cfg.api_key.clone();
    assert!(!cfg.replace_public_default_keys());
    assert_eq!(cfg.api_key, chosen, "a key someone chose must be kept");

    cfg.nzb_key = PUBLIC_DEFAULT_NZB_KEY.into();
    assert!(cfg.uses_public_default_key());
    assert!(cfg.replace_public_default_keys());
    assert_eq!(cfg.api_key, chosen);

    // A public key is still public if the two fields were swapped.
    cfg.api_key = PUBLIC_DEFAULT_NZB_KEY.into();
    cfg.nzb_key = PUBLIC_DEFAULT_API_KEY.into();
    assert!(cfg.uses_public_default_key());
    assert!(cfg.replace_public_default_keys());
    assert!(!cfg.uses_public_default_key());
}
