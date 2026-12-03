use anyhow::Result;
use clap::{Parser, Subcommand};
use nzbrush_api::spawn_http_server;
use nzbrush_core::config::Config;
use nzbrush_core::migrate::import_legacy_ini;
use nzbrush_engine::engine::NzbEngine;
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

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
    /// Import a legacy INI configuration into NZBrush TOML
    Migrate {
        #[arg(long)]
        ini: PathBuf,
        #[arg(long)]
        output: PathBuf,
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
        Commands::Migrate { ini, output } => {
            let raw = std::fs::read_to_string(&ini)?;
            let (cfg, report) = import_legacy_ini(&raw, cli.data_dir)?;
            cfg.save_toml(&output)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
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
            let mut cfg = load_or_default_config(cli.config.as_deref(), &cli.data_dir)?;
            if let Some(h) = host {
                cfg.host = h;
            }
            if let Some(p) = port {
                cfg.port = p;
            }
            let bind_addr = format!("{}:{}", cfg.host, cfg.port);
            let engine = NzbEngine::new(cfg.clone())?;
            let _ = engine.queue_repair();

            let (local_addr, _server_handle) = spawn_http_server(engine.clone(), &bind_addr).await?;
            tracing::info!("NZBrush listening on http://{}", local_addr);

            // Spawn background worker loop
            let worker_engine = engine.clone();
            tokio::spawn(async move {
                loop {
                    match worker_engine.process_next_job().await {
                        Ok(true) => continue,
                        Ok(false) => tokio::time::sleep(Duration::from_millis(250)).await,
                        Err(e) => {
                            tracing::error!("Worker error: {e}");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            });

            // Spawn watch-folder scanner loop
            let watch_engine = engine.clone();
            tokio::spawn(async move {
                loop {
                    let secs = watch_engine.config_snapshot().watch_dir_scan_secs.max(1);
                    let _ = watch_engine.scan_watch_dir(true).await;
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                }
            });

            // Wait for Ctrl+C shutdown signal
            tokio::signal::ctrl_c().await?;
            tracing::info!("Shutting down NZBrush gracefully...");
            engine.pool.disconnect_idle().await;
            Ok(())
        }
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
