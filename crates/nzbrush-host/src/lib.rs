//! Run NZBrush: load the configuration, start the engine and the optional HTTP server,
//! and restart or stop on request. Shared by the `nzbrush` command and embedding hosts
//! (native clients that run the engine inside their own process).

mod discovery;
mod instance_lock;
mod tray;
pub use instance_lock::{InstanceLock, INSTANCE_LOCK_FILENAME};
pub use tray::https_ui_url;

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

async fn wait_for_download_dir(path: &Path) -> std::io::Result<()> {
    let mut warned = false;
    loop {
        match tokio::fs::metadata(path).await {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !warned {
                    tracing::warn!("Waiting for the configured download folder");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Run the engine until `stop` completes or the engine is shut down through the API.
/// A restart requested through the API reloads the configuration and starts a new engine.
pub async fn serve(
    opts: &ServeOptions,
    stop: impl Future<Output = ()>,
    mut on_lifecycle: impl FnMut(Lifecycle),
) -> Result<()> {
    // Listener restarts keep the same host process and uptime.
    let started_at = std::time::Instant::now();
    let mut recovery_delay = Duration::from_secs(1);
    // Held across restarts: another process must never repair or rewrite this queue.
    let mut instance_lock: Option<InstanceLock> = None;
    let mut first_run = true;
    tokio::pin!(stop);
    loop {
        let (cfg, created) = load_or_create_config(&opts.config_path, &opts.data_dir)?;
        let effective_host = opts.host.as_deref().unwrap_or(&cfg.host);
        let effective_port = opts.port.unwrap_or(cfg.port);
        let logging_rt = nzbrush_core::logging::init_global_logging(
            &cfg.logging,
            cfg.effective_log_dir(),
            nzbrush_core::logging::ConsoleSink::Stdout,
            None,
        );
        let bind_addr = bind_address_parts(effective_host, effective_port);
        let log_file_display = logging_rt.log_file_path();
        let log_to_file = cfg.logging.log_to_file;
        let log_level_label =
            nzbrush_core::logging::log_level_name(cfg.logging.clamped_log_level());
        if instance_lock
            .as_ref()
            .is_none_or(|held| held.dir() != cfg.admin_dir)
        {
            // Release the old directory first; a restart may point at a new one.
            drop(instance_lock.take());
            instance_lock = Some(InstanceLock::acquire(&cfg.admin_dir)?);
        }
        if cfg.wait_for_dfolder {
            tokio::select! {
                _ = &mut stop => {
                    on_lifecycle(Lifecycle::Stopping);
                    return Ok(());
                }
                result = wait_for_download_dir(&cfg.download_dir) => result?,
            }
        }
        let tray = tray::Tray::from_config(&cfg);
        let engine = NzbEngine::with_config_path_and_listener_overrides(
            cfg,
            opts.config_path.clone(),
            opts.host.clone(),
            opts.port,
        )?;
        engine.attach_logging_runtime(logging_rt.clone());
        if std::mem::take(&mut first_run)
            && !created
            && engine.config_snapshot().uses_public_default_key()
        {
            let _ = engine.record_warning("WARNING", PUBLIC_DEFAULT_KEY_WARNING);
        }
        tracing::info!(
            component = "host",
            config = %opts.config_path.display(),
            log_file = %log_file_display.display(),
            log_to_file,
            log_level = log_level_label,
            "NZBrush engine started"
        );
        engine.repair_before_workers();

        let api = ApiState::with_start_time(engine.clone(), started_at);
        let (http_addr, server_handle, listener_guard) = if opts.http {
            let (addr, handle) = spawn_http_server_with_state(api.clone(), &bind_addr).await?;
            engine.record_bound_listener(addr);
            let guard = RuntimeListenerGuard::publish(&opts.data_dir, addr);
            tracing::info!("NZBrush listening on http://{}", addr);
            if created {
                print_new_config_notice(&opts.config_path, &engine.config_snapshot().api_key);
            }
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

        // Keep a single management listener alive during recovery. Never start
        // queue workers while durable state is only partially repaired.
        let mut retry = Duration::from_secs(1);
        let mut started_loops = std::time::Instant::now();
        let mut bg_loops = None;
        let should_restart = {
            let discovery = discovery::run(&engine, http_addr);
            let tray = tray::run(tray, http_addr, &engine);
            tokio::pin!(discovery, tray);
            loop {
                if !engine.startup_repair_pending() && !engine.is_shutdown_requested() {
                    started_loops = std::time::Instant::now();
                    bg_loops = Some(engine.spawn_background_loops());
                }
                tokio::select! {
                    _ = &mut discovery => unreachable!(),
                    _ = &mut tray => unreachable!(),
                    _ = &mut stop => {
                        tracing::info!("Shutting down NZBrush gracefully...");
                        break false;
                    }
                    _ = engine.wait_for_shutdown() => break engine.restart_requested() || bg_loops.as_ref().is_some_and(|bg| bg.has_failed()),
                    _ = tokio::time::sleep(retry), if bg_loops.is_none() => {
                        let repair = engine.clone();
                        tokio::task::spawn_blocking(move || repair.repair_before_workers()).await?;
                        retry = (retry * 2).min(Duration::from_secs(60));
                    }
                }
            }
        };
        let recovering = bg_loops.as_ref().is_some_and(|bg| bg.has_failed());
        if should_restart {
            tracing::info!("Restarting NZBrush with the saved configuration");
            if !recovering && engine.persist_config().is_err() {
                tracing::error!("Failed to persist configuration before restart");
            }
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

        if let Some(bg_loops) = bg_loops {
            bg_loops.stop_and_join().await;
        }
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
        let delay = if recovering {
            if started_loops.elapsed() >= Duration::from_secs(300) {
                recovery_delay = Duration::from_secs(1);
            }
            let delay = recovery_delay;
            recovery_delay = (recovery_delay * 2).min(Duration::from_secs(60));
            tracing::warn!(?delay, "Backing off before engine recovery");
            delay
        } else {
            Duration::from_millis(100)
        };
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = &mut stop => return Ok(()),
        }
    }
}

/// Shown at each process start while a public default key still works.
const PUBLIC_DEFAULT_KEY_WARNING: &str = "The Admin API key or the NZB key is still the public \
     default, so anyone who can reach NZBrush can use it. Rotate both under Config → General.";

/// Load `config_path`, or on first start create it under `data_dir` with new random
/// keys. Returns whether the file was created.
fn load_or_create_config(config_path: &Path, data_dir: &Path) -> Result<(Config, bool)> {
    if config_path.exists() {
        return Ok((Config::load_toml(config_path)?, false));
    }
    let mut cfg = Config::with_base_dir(data_dir);
    cfg.replace_public_default_keys();
    cfg.save_toml(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Could not save the new configuration at {}: {e}",
            config_path.display()
        )
    })?;
    Ok((cfg, true))
}

/// Tell the person who started NZBrush how to sign in. Printed to the console only,
/// never to the log file.
fn print_new_config_notice(config_path: &Path, api_key: &str) {
    println!(
        "\nNZBrush created a new configuration at {}\n\
         Sign in to the Web UI with this Admin API key: {api_key}\n\
         It is saved as api_key in that file. Rotate it under Config → General.\n",
        config_path.display()
    );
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
fn bind_address_parts(host: &str, port: u16) -> String {
    let raw_host = host.trim();
    if raw_host.contains(':') && !(raw_host.starts_with('[') && raw_host.ends_with(']')) {
        format!("[{raw_host}]:{port}")
    } else {
        format!("{raw_host}:{port}")
    }
}

#[cfg(test)]
fn bind_address(cfg: &Config) -> String {
    bind_address_parts(&cfg.host, cfg.port)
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

    #[tokio::test]
    async fn folder_wait_honors_stop_before_engine_creation() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = ServeOptions {
            config_path: tmp.path().join("settings.toml"),
            data_dir: tmp.path().join("data"),
            host: None,
            port: None,
            http: false,
        };
        let mut cfg = Config::with_base_dir(&opts.data_dir);
        cfg.wait_for_dfolder = true;
        cfg.save_toml(&opts.config_path).unwrap();
        let mut stopped = false;
        let run = serve(&opts, tokio::task::yield_now(), |ev| {
            assert!(matches!(ev, Lifecycle::Stopping));
            stopped = true;
        });
        tokio::time::timeout(Duration::from_secs(2), run)
            .await
            .unwrap()
            .unwrap();
        assert!(stopped && !cfg.download_dir.exists());
    }

    async fn start_and_stop(opts: &ServeOptions) -> Arc<NzbEngine> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let run = serve(
            opts,
            async {
                let _ = stopped.await;
            },
            move |ev| {
                let _ = tx.send(ev);
            },
        );
        let drive = async move {
            let Lifecycle::Started(running) = next_step(&mut rx).await else {
                panic!("expected Started")
            };
            stop.send(()).unwrap();
            running.engine
        };
        let (res, engine) = tokio::join!(run, drive);
        res.unwrap();
        engine
    }

    #[tokio::test]
    async fn first_start_saves_random_keys_and_old_public_keys_raise_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = ServeOptions {
            config_path: tmp.path().join("settings.toml"),
            data_dir: tmp.path().join("data"),
            host: Some("127.0.0.1".into()),
            port: Some(0),
            http: true,
        };
        let engine = start_and_stop(&opts).await;
        let saved = Config::load_toml(&opts.config_path).unwrap();
        assert!(!saved.uses_public_default_key());
        assert_eq!(engine.config_snapshot().api_key, saved.api_key);
        let public_warning = |engine: &NzbEngine| {
            engine
                .list_warnings()
                .unwrap()
                .iter()
                .any(|w| w.text == PUBLIC_DEFAULT_KEY_WARNING)
        };
        assert!(!public_warning(&engine));
        drop(engine);

        // A configuration from an earlier build keeps its keys, but says so.
        let mut old = saved.clone();
        old.api_key = nzbrush_core::config::PUBLIC_DEFAULT_API_KEY.into();
        old.save_toml(&opts.config_path).unwrap();
        let engine = start_and_stop(&opts).await;
        assert_eq!(
            Config::load_toml(&opts.config_path).unwrap().api_key,
            nzbrush_core::config::PUBLIC_DEFAULT_API_KEY
        );
        assert!(public_warning(&engine));
    }

    #[tokio::test]
    async fn second_process_on_the_same_state_refuses_before_starting() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = ServeOptions {
            config_path: tmp.path().join("settings.toml"),
            data_dir: tmp.path().join("data"),
            host: Some("127.0.0.1".into()),
            port: Some(0),
            http: true,
        };
        let cfg = Config::with_base_dir(&opts.data_dir);
        cfg.save_toml(&opts.config_path).unwrap();
        let _running = InstanceLock::acquire(&cfg.admin_dir).unwrap();
        let run = serve(&opts, std::future::pending(), |_| {
            panic!("a second process must not start the engine")
        });
        let err = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("already using"), "{err:#}");
        assert!(!cfg.admin_dir.join("nzbrush_state.db").exists());
    }

    #[tokio::test]
    async fn startup_repair_retries_with_the_same_management_listener() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = ServeOptions {
            config_path: tmp.path().join("settings.toml"),
            data_dir: tmp.path().join("data"),
            host: Some("127.0.0.1".into()),
            port: Some(0),
            http: true,
        };
        let cfg = Config::with_base_dir(&opts.data_dir);
        cfg.save_toml(&opts.config_path).unwrap();
        let engine = NzbEngine::new(cfg).unwrap();
        engine.add_nzb_bytes("test.nzb", br#"<nzb><file poster="test" date="1700000000" subject="test.bin"><groups><group>alt.test</group></groups><segments><segment bytes="128" number="1">sample@example.com</segment></segments></file></nzb>"#, Default::default()).await.unwrap();
        let db = rusqlite::Connection::open(engine.state_db_path()).unwrap();
        drop(engine);
        db.execute_batch(
            "UPDATE jobs SET status='Downloading',paused=1;
            CREATE TRIGGER block_recovery BEFORE UPDATE OF status ON jobs
            WHEN OLD.status='Downloading' BEGIN SELECT RAISE(ABORT,'unavailable'); END;",
        )
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let run = serve(
            &opts,
            async {
                let _ = stopped.await;
            },
            move |ev| {
                let _ = tx.send(ev);
            },
        );
        let drive = async move {
            let Lifecycle::Started(first) = next_step(&mut rx).await else {
                panic!("listener unavailable")
            };
            let addr = first.http_addr.unwrap();
            assert!(first.engine.startup_repair_pending());
            async fn health(addr: SocketAddr) -> String {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                stream
                    .write_all(
                        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                response
            }
            assert!(health(addr).await.contains("503 Service Unavailable"));
            db.execute_batch("DROP TRIGGER block_recovery").unwrap();
            let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(8));
            while first.engine.startup_repair_pending() {
                assert!(!deadline.expired(), "queue recovery never retried");
                deadline.retry().await;
            }
            assert!(health(addr).await.contains("200 OK"));
            assert_eq!(
                db.query_row("SELECT status FROM jobs", [], |row| row.get::<_, String>(0))
                    .unwrap(),
                "Paused"
            );
            stop.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(run, drive);
        result.unwrap();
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

    #[tokio::test]
    async fn cli_listener_overrides_do_not_overwrite_persisted_toml_on_save_or_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let config_path = tmp.path().join("nzbrush.toml");

        // Reserve an ephemeral free port to represent the original persisted TOML port.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let original_port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.api_key = "host-cli-override-test".into();
        cfg.host = "127.0.0.1".into();
        cfg.port = original_port;
        cfg.save_toml(&config_path).unwrap();

        // 1. Start with temporary CLI host/port overrides (e.g., --host 0.0.0.0 --port 0).
        let override_opts = ServeOptions {
            config_path: config_path.clone(),
            data_dir: data_dir.clone(),
            host: Some("0.0.0.0".into()),
            port: Some(0),
            http: true,
        };
        let (step_tx, mut steps) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let run = serve(
            &override_opts,
            async {
                let _ = stop_rx.await;
            },
            move |step| {
                let _ = step_tx.send(step);
            },
        );
        let drive = async move {
            let Lifecycle::Started(first) = next_step(&mut steps).await else {
                panic!("expected Started");
            };
            let active_port = first.http_addr.expect("expected active listener").port();
            assert_ne!(active_port, 0);

            // get_config exposes the active runtime overrides and flags them as CLI-overridden.
            let get_cfg = call_api(
                &first.api,
                HashMap::from([("mode".to_string(), "get_config".to_string())]),
                None,
            )
            .await;
            assert_eq!(get_cfg.status, 200);
            let misc = &get_cfg.body["config"]["misc"];
            assert_eq!(misc["host"], "0.0.0.0");
            assert_eq!(misc["port"], active_port);
            let overridden: Vec<&str> = misc["cli_overridden_fields"]
                .as_array()
                .expect("cli_overridden_fields array")
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert_eq!(overridden, vec!["host", "port"]);

            let st = call_api(
                &first.api,
                HashMap::from([("mode".to_string(), "status".to_string())]),
                None,
            )
            .await;
            assert_eq!(st.status, 200);
            assert_eq!(st.body["status"]["localipv4"], "0.0.0.0");
            assert_eq!(st.body["status"]["port"], active_port);
            let st_overridden: Vec<&str> = st.body["status"]["cli_overridden_fields"]
                .as_array()
                .expect("status cli_overridden_fields array")
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert_eq!(st_overridden, vec!["host", "port"]);

            // Save an unrelated setting through the API and trigger a restart (which calls persist_config).
            let save_resp = call_api(
                &first.api,
                HashMap::from([
                    ("mode".to_string(), "set_config".to_string()),
                    ("section".to_string(), "misc".to_string()),
                    ("keyword".to_string(), "bandwidth_max".to_string()),
                    ("value".to_string(), "50M".to_string()),
                ]),
                None,
            )
            .await;
            assert_eq!(save_resp.status, 200, "{:?}", save_resp.body);

            let restart_resp = call_api(
                &first.api,
                HashMap::from([("mode".to_string(), "restart".to_string())]),
                None,
            )
            .await;
            assert_eq!(restart_resp.status, 200, "{:?}", restart_resp.body);
            assert!(matches!(next_step(&mut steps).await, Lifecycle::Restarting));
            let Lifecycle::Started(_second) = next_step(&mut steps).await else {
                panic!("expected Started after restart");
            };

            stop_tx.send(()).unwrap();
            assert!(matches!(next_step(&mut steps).await, Lifecycle::Stopping));
        };
        let (res, _) = tokio::join!(run, drive);
        res.unwrap();

        // 2. Persisted TOML must still retain the original host/port alongside the saved bandwidth_max.
        let saved = Config::load_toml(&config_path).unwrap();
        assert_eq!(saved.host, "127.0.0.1");
        assert_eq!(saved.port, original_port);
        assert_eq!(saved.bandwidth_max_bps, 50 * 1024 * 1024);

        // 3. Starting again WITHOUT CLI overrides restores the original persisted listener.
        let restored_opts = ServeOptions {
            config_path: config_path.clone(),
            data_dir: data_dir.clone(),
            host: None,
            port: None,
            http: true,
        };
        let (step_tx2, mut steps2) = mpsc::unbounded_channel();
        let (stop_tx2, stop_rx2) = oneshot::channel::<()>();
        let run2 = serve(
            &restored_opts,
            async {
                let _ = stop_rx2.await;
            },
            move |step| {
                let _ = step_tx2.send(step);
            },
        );
        let drive2 = async move {
            let Lifecycle::Started(running) = next_step(&mut steps2).await else {
                panic!("expected Started without CLI overrides");
            };
            let bound = running.http_addr.expect("expected active listener");
            assert_eq!(bound.ip().to_string(), "127.0.0.1");
            assert_eq!(bound.port(), original_port);
            assert!(running.engine.cli_overridden_fields().is_empty());

            let st2 = call_api(
                &running.api,
                HashMap::from([("mode".to_string(), "status".to_string())]),
                None,
            )
            .await;
            assert_eq!(st2.status, 200);
            assert_eq!(st2.body["status"]["localipv4"], "127.0.0.1");
            assert_eq!(st2.body["status"]["port"], original_port);
            assert_eq!(
                st2.body["status"]["cli_overridden_fields"]
                    .as_array()
                    .expect("status cli_overridden_fields array")
                    .len(),
                0
            );

            // Stress concurrent effective_* and pending_restart_fields reads without overrides
            // to ensure no lock-order inversion exists.
            let eng_a = Arc::clone(&running.engine);
            let eng_b = Arc::clone(&running.engine);
            let t_a = std::thread::spawn(move || {
                for _ in 0..2000 {
                    assert_eq!(eng_a.effective_host(), "127.0.0.1");
                    assert_eq!(eng_a.effective_port(), original_port);
                }
            });
            let t_b = std::thread::spawn(move || {
                for _ in 0..2000 {
                    assert!(eng_b.pending_restart_fields().is_empty());
                    assert!(eng_b.cli_overridden_fields().is_empty());
                }
            });
            t_a.join().unwrap();
            t_b.join().unwrap();

            stop_tx2.send(()).unwrap();
            assert!(matches!(next_step(&mut steps2).await, Lifecycle::Stopping));
        };
        let (res2, _) = tokio::join!(run2, drive2);
        res2.unwrap();
    }
}
