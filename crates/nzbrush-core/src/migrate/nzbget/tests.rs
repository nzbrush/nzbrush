use super::*;
use crate::config::DupeMode;
fn parse(text: &str) -> (Config, MigrationReport) {
    import_legacy_ini(text, std::env::temp_dir().join("nzbget-fixture")).unwrap()
}
#[test]
fn nzbget_conf_imports_indexed_entities_and_units_without_script_execution() {
    // MainDir must be absolute on the importing OS, including a drive on Windows.
    let library = std::env::temp_dir().join("library");
    let source = r#"InterDir=${MainDir}/incomplete
DestDir=${MainDir}/finished
NzbDir=${MainDir}/watch
ControlPassword=never-print
Server10.Host=example.org
Server10.Username=test
Server10.Password=foo!=#hidden
Server10.Active=yes
Server10.Level=9
Server10.Name=Example
Server10.Encryption=yes
Server10.JoinGroup=yes
Server10.CertVerification=strict
Server10.Group=3
Server2.Host=another.example.org
Server2.Encryption=no
Server2.Optional=yes
Server2.IpVersion=IPv6
Category1.Name=TV
Category1.Aliases=series*,Shows;Episode
Category1.DestDir=${DestDir}/TV
Category1.Extensions=never-print
Category1.Unpack=no
Feed1.Name=Weekly
Feed1.URL=https://example.org/rss?token=never-print
Feed1.Filter=Reject: sample % Options(dupescore:30,dupemode:all): 1080p % Accept(category:TV): orbit
Feed1.Backlog=no
Feed1.Interval=30
Feed1.PauseNzb=yes
Task1.Time=08:30,18:30
Task1.WeekDays=1-3,7
Task1.Command=ActivateServer
Task1.Param=10
Task2.Time=09:00
Task2.Command=Process
Task2.Param=never-print
DownloadRate=2048
MonthlyQuota=100
QuotaStartDay=12
ArticleCache=64
ArticleRetries=2
ParTimeLimit=12
DirectWrite=no
DiskSpace=500
"#;
    let (cfg, r) = parse(&format!("MainDir={}\n{source}", library.display()));
    assert_eq!(cfg.servers.len(), 2);
    assert!(cfg.servers[0].optional);
    assert_eq!(cfg.servers[0].ip_version, IpVersion::V6Only);
    assert_eq!(cfg.servers[1].password, "foo!=#hidden");
    assert_eq!(cfg.servers[1].priority, 9);
    assert_eq!(cfg.servers[1].server_group, 3);
    assert!(cfg.servers[1].send_group);
    assert_eq!(cfg.complete_dir, library.join("finished"));
    assert_eq!(cfg.download_dir, library.join("incomplete"));
    assert_eq!(cfg.watch_dir, Some(library.join("watch")));
    let cat = cfg.categories.iter().find(|c| c.name == "TV").unwrap();
    assert_eq!(cat.aliases, ["series*", "Shows", "Episode"]);
    assert_eq!(cat.dir, "TV");
    assert_eq!(cat.pp, Some(PostProcessLevel::Repair));
    assert!(cat.script.is_none());
    assert_eq!(cfg.rss_feeds[0].filters[1].dupe_mode, Some(DupeMode::All));
    assert_eq!(cfg.rss_feeds[0].filters[2].category.as_deref(), Some("TV"));
    assert_eq!(cfg.rss_feeds[0].priority, Some(Priority::Paused));
    assert!(cfg.rss_feeds[0].download_initial);
    assert_eq!(cfg.schedules.len(), 2);
    assert_eq!(cfg.schedules[0].days, [1, 2, 3, 7]);
    assert!(
        matches!(&cfg.schedules[0].action,ScheduleAction::EnableServer{server} if server==&cfg.servers[1].name)
    );
    assert_eq!(cfg.bandwidth_limit_bps, 2 << 20);
    assert_eq!(cfg.article_cache_limit_bytes, 64 << 20);
    assert_eq!(cfg.par2_time_limit_secs, 720);
    assert_eq!(cfg.min_free_space_bytes, 500 << 20);
    assert_eq!(cfg.quota_size_bytes, 100 << 20);
    assert_eq!(cfg.quota_day, "12");
    assert!(!cfg.direct_write);
    assert_eq!(cfg.max_art_tries, 3);
    let report = serde_json::to_string(&r).unwrap();
    assert!(!report.contains("never-print") && !report.contains("hidden"));
}
#[test]
fn nzbget_conf_does_not_expand_secrets_or_bad_paths() {
    assert!(!is_nzbget_conf("[misc]\nDirectWrite=no"));
    let (cfg,r)=parse("MainDir=${DestDir}\nDestDir=${MainDir}\nInterDir=${Server1.Password}\nCategory1.Name=Bad\nCategory1.DestDir=../bad\nFeed1.URL=https://example.test/feed\nFeed1.Filter=Options(script:unsafe): movie\nTask1.Time=*:00\nTask1.Command=DownloadRate\nTask1.Param=12");
    assert!(cfg.complete_dir.ends_with("complete"));
    assert_eq!(cfg.schedules.len(), 24);
    assert!(!cfg.rss_feeds[0].enabled);
    assert!(r.imported_categories.is_empty());
    assert!(r.warnings.len() >= 3);
}

#[test]
fn import_nzbget_short_rule_options() {
    let (cfg,_)=parse("Feed1.URL=https://example.test/feed\nFeed1.Filter=O(m:a,r:-50): 720p % A(p:y,r:50,m:f): orbit");
    let rules = &cfg.rss_feeds[0].filters;
    assert_eq!(rules[0].dupe_mode, Some(DupeMode::All));
    assert_eq!(rules[0].priority, Some(Priority::Low));
    assert_eq!(rules[1].dupe_mode, Some(DupeMode::Force));
    assert_eq!(rules[1].priority, Some(Priority::Paused));
}
