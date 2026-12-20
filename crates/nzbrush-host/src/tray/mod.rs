//! An optional desktop helper. The daemon owns its lifetime; it never receives
//! credentials, a configuration file, or a privileged API endpoint.
use nzbrush_core::config::{Config, HttpsMode};
use nzbrush_engine::engine::{NzbEngine, UiEventSnapshot};
use std::{future::pending, net::SocketAddr, process::Stdio};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

pub(super) struct Tray {
    base: String,
    https: Option<(String, u16)>,
}

/// Browser target for an interactive launch with a configured HTTPS listener.
pub fn https_ui_url(cfg: &Config, addr: SocketAddr) -> Option<String> {
    if cfg.https.mode == HttpsMode::Off || cfg.https.port == 0 {
        return None;
    }
    Tray::endpoint(cfg).url(addr)
}

impl Tray {
    pub(super) fn from_config(cfg: &Config) -> Option<Self> {
        cfg.tray_icon.then(|| Self::endpoint(cfg))
    }

    fn endpoint(cfg: &Config) -> Self {
        Self {
            base: nzbrush_api::ui::normalize_url_base(&cfg.url_base),
            https: (cfg.https.mode != HttpsMode::Off)
                .then(|| (cfg.https.domain.clone(), cfg.https.port)),
        }
    }

    fn url(self, mut address: SocketAddr) -> Option<String> {
        // Only accept ordinary URL paths, not query strings, shell syntax or
        // traversal segments. In particular, yad takes its action as a command.
        if !self
            .base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b))
            || self.base.split('/').any(|v| matches!(v, "." | ".."))
        {
            return None;
        }
        let origin = if let Some((domain, port)) = self.https {
            if domain.is_empty()
                || !domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            {
                return None;
            }
            format!("https://{domain}:{port}")
        } else {
            if address.ip().is_unspecified() {
                address.set_ip(if address.is_ipv4() {
                    std::net::Ipv4Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv6Addr::LOCALHOST.into()
                });
            }
            format!("http://{address}")
        };
        Some(format!("{origin}{}/", self.base))
    }
}

// Desktop tools and the browser they open do not need the daemon's
// environment (notably API keys, proxy credentials and provider secrets).
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn desktop_command(executable: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(executable);
    cmd.env_clear();
    for name in [
        "HOME",
        "USER",
        "PATH",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_DIRS",
        "XDG_CURRENT_DESKTOP",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "SystemRoot",
        "USERPROFILE",
        "TEMP",
        "TMP",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramFiles",
    ] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd
}

#[cfg(target_os = "macos")]
fn command(url: &str) -> Option<Command> {
    let mut cmd = desktop_command("/usr/bin/osascript");
    cmd.args(["-l", "JavaScript", "-e", include_str!("status.js"), url]);
    Some(cmd)
}

#[cfg(windows)]
fn command(url: &str) -> Option<Command> {
    let root = std::path::PathBuf::from(std::env::var_os("SystemRoot")?);
    let mut cmd = desktop_command(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
    cmd.creation_flags(0x08000000) // CREATE_NO_WINDOW
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-STA",
            "-Command",
            include_str!("status.ps1"),
        ])
        .env("NZBRUSH_TRAY_URL", url)
        .env("NZBRUSH_TRAY_PID", std::process::id().to_string());
    Some(cmd)
}

#[cfg(target_os = "linux")]
fn command(url: &str) -> Option<Command> {
    if (std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none())
        || !std::path::Path::new("/usr/bin/xdg-open").is_file()
    {
        return None;
    }
    let mut cmd = desktop_command("/usr/bin/yad");
    // Keeping stdin open ties --listen to the host even on an unclean exit.
    cmd.args([
        "--notification",
        "--listen",
        "--image=folder-download",
        "--text=NZBrush",
        "--menu=Pause downloads!/bin/echo pause|Pause for 15 min!/bin/echo pause15|Resume downloads!/bin/echo resume|Pause post-processing!/bin/echo pausepp|Resume post-processing!/bin/echo resumepp",
    ])
    .arg(format!("--command=/usr/bin/xdg-open '{url}'"))
    .stdin(Stdio::piped());
    Some(cmd)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn command(_: &str) -> Option<Command> {
    None
}

// The desktop receives only aggregate counts and rates. No job names, URLs
// with query strings, or user-supplied labels enter the helper protocol.
fn status(state: &UiEventSnapshot) -> String {
    let activity = if state.quota_paused {
        "Quota hold"
    } else if state.paused {
        "Paused"
    } else if state.active_downloads == 0 {
        "Idle"
    } else {
        "Downloading"
    };
    let pp = if state.pp_paused {
        "paused".to_string()
    } else {
        state.pp_running.to_string()
    };
    let rate = state.speed_bps as f64 / 1048576.0;
    let rate = if rate >= 1.0 {
        format!("{rate:.1} MiB/s")
    } else {
        format!("{:.0} KiB/s", rate * 1024.0)
    };
    format!(
        "NZBrush - {activity} ({}) - {rate} - PP {pp}",
        state.active_downloads
    )
}

async fn action(engine: &NzbEngine, verb: &str) {
    match verb {
        "pause" => engine.pause_global(Some("Desktop".into())).await,
        "pause15" => engine.pause_global_for(900, Some("Desktop".into())).await,
        "resume" => engine.clear_queue_pause().await,
        "pausepp" => engine.pause_pp(),
        "resumepp" => engine.resume_pp(),
        _ => {}
    }
}

async fn communicate(engine: &NzbEngine, child: &mut tokio::process::Child) -> std::io::Result<()> {
    let mut input = child.stdin.take().expect("piped tray input");
    let mut lines = BufReader::new(child.stdout.take().expect("piped tray output")).lines();
    let mut clock = tokio::time::interval(std::time::Duration::from_secs(2));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            result=child.wait()=>return result.map(|_|()),
            line=lines.next_line()=>{
                let Some(verb)=line? else{return Ok(())};
                action(engine,&verb).await;
                clock.reset_immediately();
            },
            _=clock.tick()=>{
                let label=status(&engine.ui_event_fingerprint());
                let prefix=if cfg!(target_os="linux"){"tooltip:"}else{""};
                input.write_all(format!("{prefix}{label}\n").as_bytes()).await?;
            }
        }
    }
}

pub(super) async fn run(tray: Option<Tray>, address: Option<SocketAddr>, engine: &NzbEngine) {
    if let (Some(tray), Some(address)) = (tray, address) {
        if let Some(mut cmd) = tray.url(address).as_deref().and_then(command) {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);

            match cmd.spawn() {
                Ok(mut child) => {
                    let _ = communicate(engine, &mut child).await;
                    tracing::warn!("NZBrush tray helper exited");
                }
                Err(error) => tracing::warn!(%error,"Could not start NZBrush tray helper"),
            }
        } else {
            tracing::warn!("Tray unavailable; check desktop support and WebUI address");
        }
    }
    pending::<()>().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tray_actions_and_summary() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(root.path());
        cfg.api_key = "private-admin-key".into();
        let engine = NzbEngine::new(cfg).unwrap();
        action(&engine, "pause").await;
        action(&engine, "resume; echo untrusted").await;
        assert!(engine.is_global_paused());
        action(&engine, "pausepp").await;
        let text = status(&engine.ui_event_fingerprint());
        assert!(text.contains("Paused") && text.contains("PP paused"));
        assert!(!text.contains("private-admin-key"));
        action(&engine, "resume").await;
        assert!(!engine.is_global_paused() && engine.is_pp_paused());
        action(&engine, "resumepp").await;
        let mut snapshot = engine.ui_event_fingerprint();
        snapshot.active_downloads = 3;
        snapshot.speed_bps = 3 * 1048576;
        assert_eq!(
            status(&snapshot),
            "NZBrush - Downloading (3) - 3.0 MiB/s - PP 0"
        );
        action(&engine, "pause15").await;
        assert!(engine.is_global_paused());
        action(&engine, "resume").await;
        assert!(!engine.is_global_paused());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tray_pipe_delivers_status_and_actions() {
        let root = tempfile::tempdir().unwrap();
        let engine = NzbEngine::new(Config::with_base_dir(root.path())).unwrap();
        let mut child = desktop_command("/bin/sh")
            .args([
                "-c",
                r#"
                read -r line
                case "$line" in *NZBrush*Idle*) echo pause ;; *) exit 1 ;; esac
                read -r line
                case "$line" in *NZBrush*Paused*) echo pausepp ;; *) exit 2 ;; esac
                read -r line
                case "$line" in *"PP paused"*) echo resume ;; *) exit 3 ;; esac
                read -r line
            "#,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            communicate(&engine, &mut child),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(child.wait().await.unwrap().success());
        assert!(engine.is_pp_paused());
        assert!(!engine.is_global_paused());
    }

    #[test]
    fn tray_uses_effective_address_and_respects_tls() {
        let mut cfg = Config::with_base_dir(std::path::Path::new("unused"));
        assert!(Tray::from_config(&cfg).is_none());
        cfg.tray_icon = true;
        cfg.url_base = " nzbrush/sub/ ".into();
        for (addr, expected) in [
            ("0.0.0.0:3210", "127.0.0.1:3210"),
            ("[::]:3211", "[::1]:3211"),
            ("192.0.2.1:80", "192.0.2.1:80"),
        ] {
            assert_eq!(
                Tray::from_config(&cfg)
                    .unwrap()
                    .url(addr.parse().unwrap())
                    .unwrap(),
                format!("http://{expected}/nzbrush/sub/")
            );
        }
        cfg.https.mode = HttpsMode::Manual;
        cfg.https.redirect_http = false;
        cfg.https.domain = "rush.example.org".into();
        cfg.https.port = 8443;
        assert_eq!(
            Tray::from_config(&cfg)
                .unwrap()
                .url("127.0.0.1:80".parse().unwrap())
                .unwrap(),
            "https://rush.example.org:8443/nzbrush/sub/"
        );
    }

    #[test]
    fn tray_rejects_unsafe_paths_and_tracks_restart() {
        let root = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(root.path());
        let engine = nzbrush_engine::engine::NzbEngine::new(cfg).unwrap();
        engine.update_config(|c| c.tray_icon = true);
        assert!(engine.pending_restart_fields().contains(&"tray_icon"));
        let mut cfg = engine.config_snapshot();
        for base in ["a' b", "../api", "/api?apikey=private", "/x;$HOME"] {
            cfg.url_base = base.into();
            assert!(Tray::from_config(&cfg)
                .unwrap()
                .url("127.0.0.1:8080".parse().unwrap())
                .is_none());
        }
        engine.update_config(|c| c.tray_icon = false);
        assert!(!engine.pending_restart_fields().contains(&"tray_icon"));
    }
}
