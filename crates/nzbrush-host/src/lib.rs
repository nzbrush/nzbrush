//! Run NZBrush: load the configuration, start the engine and the optional HTTP server,
//! and restart or stop on request. Shared by the `nzbrush` command and embedding hosts
//! (native clients that run the engine inside their own process).

use anyhow::Result;
use nzbrush_api::{spawn_http_server_with_state, ApiState};
use nzbrush_core::config::Config;
use nzbrush_engine::engine::NzbEngine;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Filename under `data_dir` holding the active HTTP listener endpoint while [`serve`] runs.
pub const RUNTIME_LISTENER_FILENAME: &str = ".nzbrush-runtime-listener";

static RUNTIME_LISTENER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Path to the active HTTP listener endpoint file inside `data_dir`.
pub fn runtime_listener_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RUNTIME_LISTENER_FILENAME)
}

/// Read the active HTTP listener address published by a running [`serve`] loop, if present and valid.
pub fn read_runtime_listener(data_dir: &Path) -> Option<SocketAddr> {
    let raw = std::fs::read_to_string(runtime_listener_path(data_dir)).ok()?;
    parse_runtime_listener(&raw)
}

fn parse_runtime_listener(raw: &str) -> Option<SocketAddr> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(addr_str) = trimmed.strip_prefix("addr=") {
            return addr_str.trim().parse::<SocketAddr>().ok();
        }
    }
    None
}

struct RuntimeListenerGuard {
    path: PathBuf,
    contents: String,
}

impl RuntimeListenerGuard {
    fn publish(data_dir: &Path, addr: SocketAddr) -> Option<Self> {
        if let Err(err) = std::fs::create_dir_all(data_dir) {
            tracing::warn!(
                component = "host",
                dir = %data_dir.display(),
                error = %err,
                "Failed to create data_dir for runtime listener metadata"
            );
            return None;
        }
        let path = runtime_listener_path(data_dir);
        let pid = std::process::id();
        let seq = RUNTIME_LISTENER_SEQ.fetch_add(1, Ordering::Relaxed);
        let contents = format!("addr={addr}\npid={pid}\nseq={seq}\n");
        let tmp_path = data_dir.join(format!("{RUNTIME_LISTENER_FILENAME}.tmp.{pid}.{seq}"));
        if let Err(err) = std::fs::write(&tmp_path, &contents) {
            tracing::warn!(
                component = "host",
                path = %tmp_path.display(),
                error = %err,
                "Failed to write runtime listener metadata"
            );
            return None;
        }
        if let Err(err) = std::fs::rename(&tmp_path, &path) {
            let _ = std::fs::remove_file(&tmp_path);
            tracing::warn!(
                component = "host",
                path = %path.display(),
                error = %err,
                "Failed to publish runtime listener metadata"
            );
            return None;
        }
        Some(Self { path, contents })
    }
}

impl Drop for RuntimeListenerGuard {
    fn drop(&mut self) {
        if std::fs::read_to_string(&self.path).ok().as_deref() == Some(self.contents.as_str()) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// How to run the engine.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    /// Configuration file. When it does not exist the engine starts from defaults under
    /// `data_dir`.
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    /// Override the configured listen host.
    pub host: Option<String>,
    /// Override the configured listen port.
    pub port: Option<u16>,
    /// Serve the HTTP API and Web UI. An embedding host may turn it off and use only
    /// in-process calls (`nzbrush_api::host::call_api`).
    pub http: bool,
}

/// The live engine of one run, between a start and the next restart or stop.
#[derive(Clone)]
pub struct Running {
    pub engine: Arc<NzbEngine>,
    /// Shared with the HTTP server, so in-process calls see the same sessions and
    /// search tokens.
    pub api: ApiState,
    /// Bound HTTP address, when the HTTP server runs.
    pub http_addr: Option<SocketAddr>,
}

/// Lifecycle steps reported by [`serve`].
pub enum Lifecycle {
    /// The engine is up and takes requests, for the first time or again after a
    /// restart. Reported before the startup notifications are dispatched.
    Started(Running),
    /// A restart was requested: the engine stops, then starts again from the saved
    /// configuration.
    Restarting,
    /// The engine is stopping for good; [`serve`] returns once it has stopped.
    Stopping,
}

/// Run the engine until `stop` completes or the engine is shut down through the API.
/// A restart requested through the API reloads the configuration and starts a new engine.
pub async fn serve(
    opts: &ServeOptions,
    stop: impl Future<Output = ()>,
    mut on_lifecycle: impl FnMut(Lifecycle),
) -> Result<()> {
    tokio::pin!(stop);
    loop {
        let mut cfg = load_or_default_config(Some(&opts.config_path), &opts.data_dir)?;
        if let Some(ref h) = opts.host {
            cfg.host = h.clone();
        }
        if let Some(p) = opts.port {
            cfg.port = p;
        }
        let logging_rt = nzbrush_core::logging::init_global_logging(
            &cfg.logging,
            cfg.effective_log_dir(),
            nzbrush_core::logging::ConsoleSink::Stdout,
            None,
        );
        let bind_addr = bind_address(&cfg);
        let log_file_display = logging_rt.log_file_path();
        let log_to_file = cfg.logging.log_to_file;
        let log_level_label =
            nzbrush_core::logging::log_level_name(cfg.logging.clamped_log_level());
        let engine = NzbEngine::with_config_path(cfg, opts.config_path.clone())?;
        engine.set_listener_overrides(opts.host.is_some(), opts.port.is_some());
        engine.attach_logging_runtime(logging_rt.clone());
        tracing::info!(
            component = "host",
            config = %opts.config_path.display(),
            log_file = %log_file_display.display(),
            log_to_file,
            log_level = log_level_label,
            "NZBrush engine started"
        );
        let _ = engine.queue_repair();

        let api = ApiState::new(engine.clone());
        let (http_addr, server_handle, listener_guard) = if opts.http {
            let (addr, handle) = spawn_http_server_with_state(api.clone(), &bind_addr).await?;
            let guard = RuntimeListenerGuard::publish(&opts.data_dir, addr);
            tracing::info!("NZBrush listening on http://{}", addr);
            (Some(addr), Some(handle), guard)
        } else {
            (None, None, None)
        };

        // Report the run before the startup notifications, so a host that subscribes
        // to notices on `Started` sees them.
        on_lifecycle(Lifecycle::Started(Running {
            engine: engine.clone(),
            api,
            http_addr,
        }));

        // Dispatch daemon startup notification across configured channels
        engine.notify_startup().await;

        // Check provider account expiry warnings on startup
        let expiry_warnings = engine.check_and_notify_server_expiries().await;
        for w in expiry_warnings {
            tracing::warn!("{w}");
        }

        // Spawn all 5 background daemon loops:
        // 1. Download worker
        // 2. Concurrent Post-Processing worker
        // 3. Watch-folder scanner
        // 4. Periodic RSS poller (yields to enabled ReadRss schedules)
        // 5. Periodic Schedule ticker
        let bg_loops = engine.spawn_background_loops();

        let should_restart = tokio::select! {
            _ = &mut stop => {
                tracing::info!("Shutting down NZBrush gracefully...");
                false
            }
            _ = engine.wait_for_shutdown() => engine.restart_requested(),
        };
        if should_restart {
            tracing::info!("Restarting NZBrush with the saved configuration");
            let _ = engine.persist_config();
            on_lifecycle(Lifecycle::Restarting);
        } else {
            on_lifecycle(Lifecycle::Stopping);
        }

        // Emit initial shutdown notification before draining/flushing active workers
        engine.notify_shutting_down().await;
        // Gracefully stop active downloads & post-processing so cached segments flush to disk and SQLite commits cleanly
        engine.request_shutdown();
        engine.wait_for_active_flush(Duration::from_secs(5)).await;
        engine.notify_shutdown().await;

        bg_loops.abort_all();
        if let Some(mut server_handle) = server_handle {
            if tokio::time::timeout(Duration::from_secs(5), &mut server_handle)
                .await
                .is_err()
            {
                server_handle.abort();
                let _ = server_handle.await;
            }
        }
        drop(listener_guard);
        engine.disconnect_idle_connections().await;
        logging_rt.flush();

        if !should_restart {
            return Ok(());
        }
        // Brief pause so OS releases listening socket before re-binding
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Load `config_path` when it exists, otherwise default settings under `data_dir`.
pub fn load_or_default_config(config_path: Option<&Path>, data_dir: &Path) -> Result<Config> {
    if let Some(p) = config_path {
        if p.exists() {
            return Ok(Config::load_toml(p)?);
        }
    }
    Ok(Config::with_base_dir(data_dir))
}

/// `host:port` to bind, with brackets around a bare IPv6 host.
fn bind_address(cfg: &Config) -> String {
    let raw_host = cfg.host.trim();
    if raw_host.contains(':') && !(raw_host.starts_with('[') && raw_host.ends_with(']')) {
        format!("[{raw_host}]:{}", cfg.port)
    } else {
        format!("{raw_host}:{}", cfg.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_api::host::call_api;
    use std::collections::HashMap;
    use tokio::sync::{mpsc, oneshot};

    #[test]
    fn bind_address_brackets_bare_ipv6_hosts() {
        let mut cfg = Config::with_base_dir("/nonexistent");
        cfg.port = 8080;
        cfg.host = "127.0.0.1".into();
        assert_eq!(bind_address(&cfg), "127.0.0.1:8080");
        cfg.host = "::1".into();
        assert_eq!(bind_address(&cfg), "[::1]:8080");
        cfg.host = "[::1]".into();
        assert_eq!(bind_address(&cfg), "[::1]:8080");
    }

    async fn next_step(rx: &mut mpsc::UnboundedReceiver<Lifecycle>) -> Lifecycle {
        tokio::time::timeout(Duration::from_secs(30), rx.recv())
            .await
            .expect("lifecycle step timed out")
            .expect("serve ended early")
    }

    /// A restart requested through the API brings up a new engine and HTTP server; the
    /// stop future ends the run.
    #[tokio::test]
    async fn serve_restarts_on_request_and_stops_on_the_stop_future() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let config_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.api_key = "host-crate-test".into();
        cfg.save_toml(&config_path).unwrap();
        let opts = ServeOptions {
            config_path,
            data_dir: data_dir.clone(),
            host: Some("127.0.0.1".into()),
            port: Some(0),
            http: true,
        };

        let (step_tx, mut steps) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let run = serve(
            &opts,
            async {
                let _ = stop_rx.await;
            },
            move |step| {
                let _ = step_tx.send(step);
            },
        );
        let data_dir_for_drive = data_dir.clone();
        let drive = async move {
            let Lifecycle::Started(first) = next_step(&mut steps).await else {
                panic!("expected Started");
            };
            let first_addr = first.http_addr.expect("expected bound http_addr");
            assert_eq!(
                read_runtime_listener(&data_dir_for_drive),
                Some(first_addr),
                "runtime listener file must reflect the active bound address"
            );
            let restart = HashMap::from([("mode".to_string(), "restart".to_string())]);
            let resp = call_api(&first.api, restart, None).await;
            assert_eq!(resp.status, 200, "{:?}", resp.body);

            assert!(matches!(next_step(&mut steps).await, Lifecycle::Restarting));
            let Lifecycle::Started(second) = next_step(&mut steps).await else {
                panic!("expected Started after the restart");
            };
            let second_addr = second
                .http_addr
                .expect("expected bound http_addr after restart");
            assert_eq!(
                read_runtime_listener(&data_dir_for_drive),
                Some(second_addr),
                "runtime listener file must update after restart"
            );
            assert!(!Arc::ptr_eq(&first.engine, &second.engine));
            assert!(first.engine.is_shutdown_requested());
            let version = HashMap::from([("mode".to_string(), "version".to_string())]);
            assert_eq!(call_api(&second.api, version, None).await.status, 200);

            stop_tx.send(()).unwrap();
            assert!(matches!(next_step(&mut steps).await, Lifecycle::Stopping));
            second
        };
        let (result, second) = tokio::join!(run, drive);
        result.unwrap();
        assert!(second.engine.is_shutdown_requested());
        assert_eq!(
            read_runtime_listener(&data_dir),
            None,
            "runtime listener file must be removed after clean shutdown"
        );
    }
}
