use anyhow::Result;
use clap::{Parser, Subcommand};
use nzbrush_api::spawn_http_server;
use nzbrush_core::config::Config;
use nzbrush_core::migrate::{
    import_legacy_history_json, import_legacy_ini_with_context, import_legacy_queue_json_detailed,
};
use nzbrush_core::state::StateStore;
use nzbrush_engine::engine::NzbEngine;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[allow(non_upper_case_globals)]
#[used]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: Option<&'static u8> =
    Some(&b"dirty_decay_ms:1000,muzzy_decay_ms:1000\0"[0]);

#[derive(Parser)]
#[command(
    name = "nzbrush",
    version,
    about = "NZBrush: Self-contained Rust NZB downloader"
)]
struct Cli {
    /// Path to nzbrush.toml configuration file
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Base data directory (used when --config is omitted)
    #[arg(short, long, global = true, default_value = "./nzbrush_data")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the NZBrush daemon, Web UI, and HTTP API server
    Serve {
        /// Override listen host
        #[arg(long)]
        host: Option<String>,
        /// Override listen port
        #[arg(short, long)]
        port: Option<u16>,
    },
    /// Initialize a new default configuration file (setup wizard)
    Init {
        #[arg(short, long, default_value = "./nzbrush.toml")]
        output: PathBuf,
    },
    /// Import a legacy INI configuration (and optional history/queue JSON + partial downloads) into NZBrush
    Migrate {
        #[arg(long)]
        ini: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Optional path to legacy history JSON export to import into SQLite state store
        #[arg(long)]
        history: Option<PathBuf>,
        /// Optional path to legacy queue JSON export to import in-flight/paused jobs
        #[arg(long)]
        queue: Option<PathBuf>,
        /// Optional path to legacy incomplete download directory containing partial files/.nzb
        #[arg(long)]
        legacy_download_dir: Option<PathBuf>,
    },
    /// Run directory, queue, and provider diagnostics
    Diagnose,
    /// Print version information
    Version,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Serve {
        host: None,
        port: None,
    }) {
        Commands::Version => {
            println!(
                "nzbrush {} (self-contained)",
                env!("CARGO_PKG_VERSION"),
            );
            Ok(())
        }
        Commands::Init { output } => {
            let cfg = Config::with_base_dir(&cli.data_dir);
            cfg.ensure_dirs()?;
            cfg.save_toml(&output)?;
            println!("Initialized NZBrush configuration at {}", output.display());
            Ok(())
        }
        Commands::Migrate {
            ini,
            output,
            history,
            queue,
            legacy_download_dir,
        } => {
            let raw = std::fs::read_to_string(&ini)?;
            let (cfg, report) = import_legacy_ini_with_context(
                &raw,
                cli.data_dir,
                Some(&ini),
                legacy_download_dir.as_deref(),
            )?;
            cfg.ensure_dirs()?;
            cfg.save_toml(&output)?;
            let mut imported_history = 0usize;
            let mut imported_queue = 0usize;
            let mut imported_queue_files = 0usize;
            let mut queue_warnings: Vec<String> = Vec::new();
            if history.is_some() || queue.is_some() {
                let store = StateStore::open(cfg.admin_dir.join("nzbrush_state.db"))?;
                if let Some(hist_path) = history {
                    let hist_raw = std::fs::read_to_string(&hist_path)?;
                    imported_history = import_legacy_history_json(&store, &hist_raw)?;
                }
                if let Some(queue_path) = queue {
                    let q_raw = std::fs::read_to_string(&queue_path)?;
                    let (q_jobs, q_files, q_warns) = import_legacy_queue_json_detailed(
                        &store,
                        &cfg.download_dir,
                        &q_raw,
                        legacy_download_dir.as_deref(),
                    )?;
                    imported_queue = q_jobs;
                    imported_queue_files = q_files;
                    queue_warnings = q_warns;
                }
            }
            let out = serde_json::json!({
                "report": report,
                "imported_history": imported_history,
                "imported_queue": imported_queue,
                "imported_queue_files": imported_queue_files,
                "queue_warnings": queue_warnings,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Commands::Diagnose => {
            let cfg = load_or_default_config(cli.config.as_deref(), &cli.data_dir)?;
            let engine = NzbEngine::new(cfg.clone())?;
            let diag = engine.diagnostics();
            let active = engine.store.list_active_jobs()?;
            let hist = engine.store.list_history(false, false, None, None)?;
            let out = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "api_version": nzbrush_api::handlers::API_VERSION,
                "download_dir": cfg.download_dir,
                "complete_dir": cfg.complete_dir,
                "active_jobs": active.len(),
                "history_count": hist.len(),
                "diagnostics": diag,
                "servers": engine.pool.all_stats(),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Commands::Serve { host, port } => {
            let config_path = cli
                .config
                .clone()
                .unwrap_or_else(|| cli.data_dir.join("nzbrush.toml"));
            loop {
                let mut cfg = load_or_default_config(Some(&config_path), &cli.data_dir)?;
                if let Some(ref h) = host {
                    cfg.host = h.clone();
                }
                if let Some(p) = port {
                    cfg.port = p;
                }
                let raw_host = cfg.host.trim();
                let bind_addr = if raw_host.contains(':')
                    && !(raw_host.starts_with('[') && raw_host.ends_with(']'))
                {
                    format!("[{raw_host}]:{}", cfg.port)
                } else {
                    format!("{raw_host}:{}", cfg.port)
                };
                let engine = NzbEngine::new(cfg.clone())?;
                engine.set_config_path(config_path.clone());
                let _ = engine.queue_repair();

                let (local_addr, server_handle) =
                    spawn_http_server(engine.clone(), &bind_addr).await?;
                tracing::info!("NZBrush listening on http://{}", local_addr);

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
                    _ = wait_for_termination_signal() => {
                        tracing::info!("Shutting down NZBrush gracefully...");
                        false
                    }
                    _ = engine.wait_for_restart() => {
                        tracing::info!("API restart requested — persisting & reloading configuration and restarting services...");
                        let _ = engine.persist_config();
                        // Allow the HTTP `{"status": true}` response to flush before tearing down listener
                        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                        true
                    }
                };

                // Emit initial shutdown notification before draining/flushing active workers
                engine.notify_shutting_down().await;
                // Gracefully stop active downloads & post-processing so cached segments flush to disk and SQLite commits cleanly
                engine.request_shutdown();
                engine
                    .wait_for_active_flush(std::time::Duration::from_secs(5))
                    .await;
                engine.notify_shutdown().await;

                bg_loops.abort_all();
                server_handle.abort();
                engine.pool.disconnect_idle().await;

                if !should_restart {
                    break;
                }
                // Brief pause so OS releases listening socket before re-binding
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Ok(())
        }
    }
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn load_or_default_config(config_path: Option<&std::path::Path>, data_dir: &std::path::Path) -> Result<Config> {
    if let Some(p) = config_path {
        if p.exists() {
            return Ok(Config::load_toml(p)?);
        }
    }
    let cfg = Config::with_base_dir(data_dir);
    Ok(cfg)
}
