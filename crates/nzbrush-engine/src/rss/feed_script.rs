use super::{Config, NzbError, Result, MAX_XML_RESPONSE_BYTES};
use std::{process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

/// A local extension edits one private XML file in place. Never expose the
/// subscription URL, command output or raw feed content to the diagnostics.
pub(super) async fn transform(cfg: &Config, name: &str, script: &str, xml: &str) -> Result<String> {
    let fail = || NzbError::Storage("RSS feed script failed".into());
    let env = crate::scripts::extensions::environment(cfg, script);
    let local = cfg.clone();
    let script = script.to_owned();
    let (exe, temp) = tokio::task::spawn_blocking(move || {
        let path = crate::scripts::resolve_script_path(&local, &script)
            .ok()?
            .canonicalize()
            .ok()?;
        if !path.is_file() {
            return None;
        }
        Some((path, tempfile::NamedTempFile::new().ok()?.into_temp_path()))
    })
    .await
    .map_err(|_| fail())?
    .ok_or_else(fail)?;
    tokio::fs::write(&temp, xml).await.map_err(|_| fail())?;
    let mut cmd = Command::new(&exe);
    cmd.envs(env)
        .current_dir(exe.parent().ok_or_else(fail)?)
        .env("NZBFP_FILENAME", &temp)
        .env("NZBFP_FEEDNAME", name)
        .env("NZBRUSH_FEED_FILE", &temp)
        .env("NZBRUSH_FEED_NAME", name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let status = tokio::time::timeout(
        Duration::from_secs(cfg.script_timeout_secs.max(1)),
        cmd.status(),
    )
    .await
    .map_err(|_| NzbError::Storage("RSS feed script timed out".into()))?
    .map_err(|_| fail())?;
    if !matches!(status.code(), Some(0 | 93)) {
        return Err(fail());
    }
    let meta = tokio::fs::symlink_metadata(&temp)
        .await
        .map_err(|_| fail())?;
    if !meta.is_file() || meta.len() > MAX_XML_RESPONSE_BYTES as u64 {
        return Err(fail());
    }
    let mut out = String::new();
    tokio::fs::File::open(&temp)
        .await
        .map_err(|_| fail())?
        .take(MAX_XML_RESPONSE_BYTES as u64 + 1)
        .read_to_string(&mut out)
        .await
        .map_err(|_| fail())?;
    if out.len() > MAX_XML_RESPONSE_BYTES {
        return Err(fail());
    }
    Ok(out)
}
#[cfg(unix)]
#[tokio::test]
async fn feed_extension_edits_xml_inside_script_boundary() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.script_dir = Some(tmp.path().to_owned());
    let exe = tmp.path().join("feed.sh");
    std::fs::write(
        &exe,
        r#"#!/bin/sh
[ "$NZBFP_FEEDNAME" = example ] || exit 94
printf '<rss><channel/></rss>' > "$NZBFP_FILENAME"
exit 93
"#,
    )
    .unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        transform(&cfg, "example", "feed.sh", "original")
            .await
            .unwrap(),
        "<rss><channel/></rss>"
    );
    assert!(transform(&cfg, "other", "feed.sh", "original")
        .await
        .is_err());
    assert!(transform(&cfg, "example", "../feed.sh", "original")
        .await
        .is_err());
}
