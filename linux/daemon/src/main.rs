//! dvpn-core — the Linux Network Core service binary.
//! Subcommands map to systemd units: run (dvpn-core.service),
//! monitor (dvpn-monitor.service), api (dvpn-api.service).
//! Readiness handshake (config validated) before sd_notify(READY);
//! SIGTERM/SIGINT handled gracefully. Engine/API logic is milestone 2
//! (docs/STATUS.md) — the lifecycle stays honest in the meantime.

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "dvpn-core",
    version,
    about = "Decentralized VPN — Linux Network Core service"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the main orchestrator (dvpn-core.service).
    Run {
        #[arg(long, default_value = "/etc/dvpn/config.toml")]
        config: PathBuf,
    },
    /// Run the health watchdog (dvpn-monitor.service).
    Monitor {
        #[arg(long, default_value = "/etc/dvpn/config.toml")]
        config: PathBuf,
    },
    /// Run the management API listener (dvpn-api.service).
    Api {
        #[arg(long, default_value = "/etc/dvpn/config.toml")]
        config: PathBuf,
    },
    /// Print version information.
    Version,
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

fn sd_notify(state: &str) {
    use std::os::unix::net::UnixDatagram;
    if let Ok(sock) = std::env::var("NOTIFY_SOCKET") {
        if let Ok(dg) = UnixDatagram::unbound() {
            let payload = format!("STATUS={state}\nREADY=1\n");
            let _ = dg.connect(sock).and_then(|_| dg.send(payload.as_bytes()));
        }
    }
}

fn sd_notify_stopping() {
    use std::os::unix::net::UnixDatagram;
    if let Ok(sock) = std::env::var("NOTIFY_SOCKET") {
        if let Ok(dg) = UnixDatagram::unbound() {
            let _ = dg.connect(sock).and_then(|_| dg.send(b"STOPPING=1\n"));
        }
    }
}

async fn wait_for_shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM received"),
        _ = int.recv() => tracing::info!("SIGINT received"),
    }
}

fn load_config(path: &PathBuf) -> dvpn_shared::DvpnConfig {
    match dvpn_shared::DvpnConfig::load_or_default(path) {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::error!(error = %e, path = %path.display(), "invalid configuration; refusing to start (fail-closed)");
            std::process::exit(50);
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_tracing();
    match cli.command {
        Command::Version => {
            println!(
                "dvpn-core {} ({})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::ARCH
            );
        }
        Command::Run { config } => {
            let cfg = load_config(&config);
            tracing::info!(network = cfg.network.as_str(), instance = %cfg.sentinel.instance, rpc = %cfg.rpc_url(), "dvpn-core starting (milestone 1: lifecycle + contracts; engine lands next)");
            sd_notify("core ready (config validated; engine milestone pending)");
            let interval = Duration::from_secs(cfg.monitor.interval_secs.max(1));
            loop {
                tokio::select! {
                    _ = wait_for_shutdown() => break,
                    _ = tokio::time::sleep(interval) => tracing::debug!("heartbeat"),
                }
            }
            sd_notify_stopping();
            tracing::info!("dvpn-core stopped");
        }
        Command::Monitor { config } => {
            let cfg = load_config(&config);
            tracing::info!(
                interval_secs = cfg.monitor.interval_secs,
                "dvpn-monitor watchdog active"
            );
            sd_notify("monitor active (recovery engine milestone pending)");
            let interval = Duration::from_secs(cfg.monitor.interval_secs.max(1));
            loop {
                tokio::select! {
                    _ = wait_for_shutdown() => break,
                    _ = tokio::time::sleep(interval) => {
                        let api_socket = std::path::Path::new(&cfg.api.unix_socket).exists();
                        tracing::debug!(api_socket, "monitor probe");
                    }
                }
            }
            sd_notify_stopping();
            tracing::info!("dvpn-monitor stopped");
        }
        Command::Api { config } => {
            let cfg = load_config(&config);
            tracing::warn!(socket = %cfg.api.unix_socket, port = cfg.api.port, "dvpn-api: mTLS listener is scaffolded, not yet serving (see docs/STATUS.md)");
            sd_notify("api scaffold; listener milestone pending");
            wait_for_shutdown().await;
            sd_notify_stopping();
            tracing::info!("dvpn-api stopped");
        }
    }
}
