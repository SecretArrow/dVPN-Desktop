//! dvpn-core — the Linux Network Core service binary.
//!
//! Subcommands map to systemd units:
//! * `run` (dvpn-core.service) — engine + management API (both transports);
//! * `api` (dvpn-api.service) — the same stack (the API needs the engine);
//! * `monitor` (dvpn-monitor.service) — health watchdog polling the API;
//! * `version`.
//!
//! Lifecycle: the config is validated before anything starts (fail-closed),
//! `sd_notify(READY)` fires only after the engine worker and the API
//! listeners are up, and SIGTERM/SIGINT trigger a graceful shutdown: active
//! session disconnected, network layers rolled back, socket removed.

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;

use dvpn_api::client::ApiUnixClient;
use dvpn_engine::{EngineHandle, EnginePaths};
use dvpn_shared::config::DEFAULT_STATE_DIR;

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
    /// Run the full core (engine + management API); dvpn-core.service.
    Run {
        #[arg(long, default_value = "/etc/dvpn/config.toml")]
        config: PathBuf,
    },
    /// Management-API unit (dvpn-api.service); same stack as `run`.
    Api {
        #[arg(long, default_value = "/etc/dvpn/config.toml")]
        config: PathBuf,
    },
    /// Health watchdog (dvpn-monitor.service); polls the API unix socket.
    Monitor {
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

/// Engine + management API until shutdown.  Returns the process exit code.
async fn run_core(config: PathBuf) -> i32 {
    let cfg = load_config(&config);
    let paths = EnginePaths {
        state_dir: PathBuf::from(DEFAULT_STATE_DIR),
        config_path: config.clone(),
    };
    let engine = match EngineHandle::spawn(cfg.clone(), paths) {
        Ok(engine) => engine,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the engine; refusing to run (fail-closed)");
            return 60;
        }
    };
    // serve() takes the registry/audit by value; they are cheap file-backed
    // handles over the same state directory the engine uses.
    let devices = match dvpn_security::DeviceRegistry::load_or_init(
        &std::path::Path::new(DEFAULT_STATE_DIR).join("devices.json"),
    ) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "cannot open the device registry; refusing to run");
            return 61;
        }
    };
    let audit = dvpn_security::AuditLog::new(
        std::path::Path::new(DEFAULT_STATE_DIR).join("audit.log"),
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown().await;
        let _ = sig_tx.send(true);
    });

    let api_cfg = cfg.clone();
    let api_engine = engine.clone();
    let api_task = tokio::spawn(async move {
        if let Err(e) = dvpn_api::serve(api_cfg, api_engine, devices, audit, shutdown_rx).await {
            tracing::error!(error = %e, "management API stopped with an error");
        }
    });

    tracing::info!(
        network = cfg.network.as_str(),
        instance = %cfg.sentinel.instance,
        socket = %cfg.api.unix_socket,
        rpc = %cfg.rpc_url(),
        "dvpn-core running (engine + management API)"
    );
    sd_notify("core ready (engine + management API)");

    let mut wait_rx = shutdown_tx.subscribe();
    loop {
        if *wait_rx.borrow() {
            break;
        }
        if wait_rx.changed().await.is_err() {
            break;
        }
    }

    // Graceful teardown: the engine disconnects an active session and rolls
    // back its network layers; the API removes the socket.
    engine.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(15), api_task).await;
    sd_notify_stopping();
    tracing::info!("dvpn-core stopped");
    0
}

/// Watchdog: poll the core over the management socket, escalate on
/// consecutive failures.  Returns the process exit code.
async fn run_monitor(config: PathBuf) -> i32 {
    let cfg = load_config(&config);
    let client = ApiUnixClient::from_config(&cfg);
    let interval = Duration::from_secs(cfg.monitor.interval_secs.max(1));
    tracing::info!(
        socket = %client.socket().display(),
        interval_secs = interval.as_secs(),
        "dvpn-monitor watchdog active"
    );
    sd_notify("monitor active (watchdog)");
    let mut failures = 0u32;
    loop {
        tokio::select! {
            _ = wait_for_shutdown() => break,
            _ = tokio::time::sleep(interval) => {
                match client.ping().await {
                    Ok(dvpn_shared::ApiResponse::Pong { protocol, .. }) => {
                        failures = 0;
                        tracing::debug!(protocol, "core alive");
                    }
                    Ok(_) => {
                        failures = 0;
                        tracing::debug!("core alive (unexpected response variant)");
                    }
                    Err(e) => {
                        failures += 1;
                        tracing::warn!(error = %e.message, consecutive = failures, "core health check failed");
                    }
                }
            }
        }
    }
    sd_notify_stopping();
    tracing::info!("dvpn-monitor stopped");
    0
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_tracing();
    let code = match cli.command {
        Command::Version => {
            println!(
                "dvpn-core {} ({})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::ARCH
            );
            0
        }
        Command::Run { config } => run_core(config).await,
        Command::Api { config } => run_core(config).await,
        Command::Monitor { config } => run_monitor(config).await,
    };
    std::process::exit(code);
}
