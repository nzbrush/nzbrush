mod healthcheck;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nzbrush_core::config::{Config, LoggingConfig};
use nzbrush_core::logging::{init_global_logging, ConsoleSink};
use nzbrush_core::migrate::{
    import_legacy_history_json, import_legacy_ini_with_context, import_legacy_queue_json_detailed,
};
use nzbrush_core::state::StateStore;
use nzbrush_core::SecretStore;
use nzbrush_engine::engine::NzbEngine;
use nzbrush_host::{load_or_default_config, serve, ServeOptions};
use std::path::PathBuf;
use std::sync::Arc;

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

    /// Base data directory (used when --config is omitted; defaults to NZBRUSH_DATA_DIR or ./nzbrush_data)
    #[arg(short, long, global = true)]
    data_dir: Option<PathBuf>,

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
    /// Probe the HTTP /healthz endpoint (for container HEALTHCHECK and monitors)
    Healthcheck {
        /// Health endpoint URL to probe (defaults to NZBRUSH_HEALTHCHECK_URL, active listener, or NZBRUSH_HOST/NZBRUSH_PORT/config fallback)
        #[arg(long)]
        url: Option<String>,
        /// Request timeout in seconds
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
    /// Print version information
    Version,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_env_port(name: &str) -> Result<Option<u16>> {
    match non_empty_env(name) {
        Some(raw) => {
            let port = raw
                .parse::<u16>()
                .with_context(|| format!("invalid {name} value: {raw:?}"))?;
            Ok(Some(port))
        }
        None => Ok(None),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = cli
        .data_dir
        .or_else(|| non_empty_env("NZBRUSH_DATA_DIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./nzbrush_data"));

    match cli.command.unwrap_or(Commands::Serve {
        host: None,
        port: None,
    }) {
        Commands::Version => {
            println!("nzbrush {} (self-contained)", env!("CARGO_PKG_VERSION"),);
            Ok(())
        }
        Commands::Init { output } => {
            let cfg = Config::with_base_dir(&data_dir);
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
            let cli_log_cfg = LoggingConfig {
                log_to_file: false,
                ..LoggingConfig::default()
            };
            let _ = init_global_logging(
                &cli_log_cfg,
                data_dir.join("admin").join("logs"),
                ConsoleSink::Stderr,
                None,
            );
            let raw = std::fs::read_to_string(&ini)?;
            let (cfg, report) = import_legacy_ini_with_context(
                &raw,
                data_dir,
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
                let secret_store = Arc::new(SecretStore::open(&cfg.admin_dir)?);
                let store = StateStore::open_with_secret_store(
                    cfg.admin_dir.join("nzbrush_state.db"),
                    secret_store,
                )?;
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
            let cli_log_cfg = LoggingConfig {
                log_to_file: false,
                ..LoggingConfig::default()
            };
            let _ = init_global_logging(
                &cli_log_cfg,
                data_dir.join("admin").join("logs"),
                ConsoleSink::Stderr,
                None,
            );
            let cfg = load_or_default_config(cli.config.as_deref(), &data_dir)?;
            let engine = NzbEngine::new(cfg.clone())?;
            let diag = engine.diagnostics();
            let active = engine.list_active_jobs()?;
            let hist = engine.list_history(false, false, None, None)?;
            let out = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "api_version": nzbrush_api::handlers::API_VERSION,
                "download_dir": cfg.download_dir,
                "complete_dir": cfg.complete_dir,
                "active_jobs": active.len(),
                "history_count": hist.len(),
                "diagnostics": diag,
                "servers": engine.server_stats(),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Commands::Healthcheck { url, timeout_secs } => {
            let resolved_url = healthcheck::resolve_healthcheck_url(
                url.as_deref(),
                cli.config.as_deref(),
                &data_dir,
            )?;
            healthcheck::run_healthcheck(&resolved_url, timeout_secs).await
        }
        Commands::Serve { host, port } => {
            let host = host.or_else(|| non_empty_env("NZBRUSH_HOST"));
            let port = match port {
                Some(p) => Some(p),
                None => parse_env_port("NZBRUSH_PORT")?,
            };
            let opts = ServeOptions {
                config_path: cli
                    .config
                    .clone()
                    .unwrap_or_else(|| data_dir.join("nzbrush.toml")),
                data_dir,
                host,
                port,
                http: true,
            };
            serve(&opts, wait_for_termination_signal(), |_| {}).await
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
