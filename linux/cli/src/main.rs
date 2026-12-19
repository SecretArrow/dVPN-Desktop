//! dvpnctl — headless CLI for the Decentralized VPN Linux core.
//! Chain reads go through dvpn-solana (live RPC); service status through
//! systemd. Commands requiring the engine/API milestone return a
//! machine-readable conflict error (exit 60) instead of pretending.

use clap::{Parser, Subcommand, ValueEnum};
use dvpn_shared::{DvpnConfig, DvpnError, ErrorKind, NetworkEnv};
use std::time::Duration;

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum NetworkArg {
    Devnet,
    Mainnet,
}

impl From<NetworkArg> for NetworkEnv {
    fn from(v: NetworkArg) -> Self {
        match v {
            NetworkArg::Devnet => NetworkEnv::Devnet,
            NetworkArg::Mainnet => NetworkEnv::Mainnet,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "dvpnctl",
    version,
    about = "Manage the Decentralized VPN Linux Network Core (headless)"
)]
struct Cli {
    #[arg(long, global = true)]
    network: Option<NetworkArg>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Version,
    /// Overall status of the core (systemd + API socket probe).
    Status,
    /// List Sentinel nodes from the on-chain registry (live RPC read).
    Nodes {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
    },
    /// Wallet balances (SOL + dVPN token) for an address.
    Balance {
        address: String,
    },
    /// Solana RPC endpoint health.
    RpcStatus,
    /// Show the effective configuration.
    ConfigShow,
    /// Validate a configuration file.
    ConfigValidate {
        #[arg(default_value = "/etc/dvpn/config.toml")]
        path: String,
    },
    /// Service health (systemd units).
    Health,
    Connect {
        #[arg(long)]
        node: Option<String>,
    },
    Disconnect,
    Sessions,
    Diagnose,
}

fn out_json(v: &impl serde::Serialize) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn fail(e: DvpnError, json: bool) -> ! {
    if json {
        out_json(&e);
    } else {
        eprintln!("{e}");
    }
    std::process::exit(e.kind.exit_code());
}

fn effective_network(cli: &Cli) -> NetworkEnv {
    match cli.network {
        Some(n) => n.into(),
        None => DvpnConfig::load_or_default(std::path::Path::new("/etc/dvpn/config.toml"))
            .map(|c| c.network)
            .unwrap_or_default(),
    }
}

fn registry(net: NetworkEnv, json: bool) -> dvpn_solana::SentinelRegistry {
    if !dvpn_solana::network::profile(net).is_fully_configured() {
        fail(DvpnError::new(ErrorKind::InvalidConfig, "this network profile is not configured yet (mainnet program id/mint must be set once published upstream)"), json);
    }
    match dvpn_solana::SentinelRegistry::http(net, Duration::from_secs(20), 2) {
        Ok(r) => r,
        Err(e) => fail(e, json),
    }
}

fn systemd_state(unit: &str) -> String {
    match std::process::Command::new("systemctl")
        .args(["is-active", unit])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(_) => "unknown".to_string(),
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            if cli.json {
                out_json(
                    &serde_json::json!({"name": "dvpnctl", "version": env!("CARGO_PKG_VERSION"), "protocol": dvpn_shared::PROTOCOL_VERSION}),
                );
            } else {
                println!(
                    "dvpnctl {} (protocol v{})",
                    env!("CARGO_PKG_VERSION"),
                    dvpn_shared::PROTOCOL_VERSION
                );
            }
        }
        Command::Status => {
            let state = systemd_state("dvpn-core.service");
            let cfg = DvpnConfig::load_or_default(std::path::Path::new("/etc/dvpn/config.toml"))
                .unwrap_or_default();
            let socket = std::path::Path::new(&cfg.api.unix_socket).exists();
            let core = match state.as_str() {
                "active" if socket => "CORE_READY",
                "activating" | "active" => "CORE_STARTING",
                "failed" => "CORE_UNAVAILABLE",
                _ => "CORE_OFFLINE",
            };
            let snap = dvpn_shared::StatusSnapshot {
                core_state: match core {
                    "CORE_READY" => dvpn_shared::CoreState::CoreReady,
                    "CORE_STARTING" => dvpn_shared::CoreState::CoreStarting,
                    "CORE_UNAVAILABLE" => dvpn_shared::CoreState::CoreUnavailable,
                    _ => dvpn_shared::CoreState::CoreOffline,
                },
                operational_state: dvpn_shared::OperationalState::CoreOffline,
                message: format!("dvpn-core.service={state} api_socket={socket}"),
                network: cfg.network,
                timestamp_unix: chrono::Utc::now().timestamp(),
                ..Default::default()
            };
            if cli.json {
                out_json(&snap);
            } else {
                println!("core:        {core}");
                println!("service:     {state}");
                println!("api socket:  {socket}");
                println!("network:     {}", cfg.network.as_str());
            }
        }
        Command::Nodes {
            limit,
            ref country,
            ref protocol,
        } => {
            let net = effective_network(&cli);
            let reg = registry(net, cli.json);
            match reg
                .list_nodes(limit, country.as_deref(), protocol.as_deref())
                .await
            {
                Ok(nodes) => {
                    if cli.json {
                        out_json(&nodes);
                    } else if nodes.is_empty() {
                        println!("no nodes matched (network: {})", net.as_str());
                    } else {
                        println!(
                            "{:<45} {:<6} {:<8} {:<12} {}",
                            "NODE", "LIVE", "COUNTRY", "PRICE/GB", "PROTOCOLS"
                        );
                        for n in &nodes {
                            println!(
                                "{:<45} {:<6} {:<8} {:<12} {}",
                                n.address,
                                if n.live { "yes" } else { "no" },
                                n.country,
                                n.prices.price_per_gb_base_units,
                                n.protocols.join(",")
                            );
                        }
                    }
                }
                Err(e) => fail(e, cli.json),
            }
        }
        Command::Balance { ref address } => {
            let net = effective_network(&cli);
            let reg = registry(net, cli.json);
            match reg.wallet_balances(address).await {
                Ok(b) => {
                    if cli.json {
                        out_json(&b);
                    } else {
                        println!("owner:       {}", b.owner);
                        println!("SOL:         {} lamports", b.sol_lamports);
                        println!(
                            "dVPN:        {} base units ({} decimals)",
                            b.dvpn_base_units, b.dvpn_decimals
                        );
                    }
                }
                Err(e) => fail(e, cli.json),
            }
        }
        Command::RpcStatus => {
            let net = effective_network(&cli);
            let reg = registry(net, cli.json);
            let h = reg.health().await;
            match Ok::<_, dvpn_shared::DvpnError>(h) {
                Ok(h) => {
                    if cli.json {
                        out_json(&h);
                    } else {
                        println!("network:     {}", h.network.as_str());
                        println!("endpoint:    {}", h.endpoint);
                        println!("healthy:     {}", h.healthy);
                        println!("slot:        {:?}", h.slot);
                        println!("latency:     {:?}", h.latency_ms.map(|l| format!("{l}ms")));
                    }
                }
                Err(e) => fail(e, cli.json),
            }
        }
        Command::ConfigShow => {
            match DvpnConfig::load_or_default(std::path::Path::new("/etc/dvpn/config.toml")) {
                Ok(cfg) => match cfg.serialize_toml() {
                    Ok(t) => println!("{t}"),
                    Err(e) => fail(e, cli.json),
                },
                Err(e) => fail(e, cli.json),
            }
        }
        Command::ConfigValidate { path } => match DvpnConfig::load(std::path::Path::new(&path)) {
            Ok(_) => {
                if cli.json {
                    out_json(&serde_json::json!({"valid": true, "issues": []}));
                } else {
                    println!("OK: {path} is a valid dvpn configuration");
                }
            }
            Err(e) => {
                if cli.json {
                    out_json(&e);
                    std::process::exit(50);
                }
                eprintln!("{e}");
                std::process::exit(50);
            }
        },
        Command::Health => {
            let units = [
                "dvpn-core.service",
                "dvpn-monitor.service",
                "dvpn-api.service",
            ];
            if cli.json {
                let states: Vec<serde_json::Value> = units
                    .iter()
                    .map(|u| serde_json::json!({"unit": u, "state": systemd_state(u)}))
                    .collect();
                out_json(&states);
            } else {
                for u in units {
                    println!("{:<24} {}", u, systemd_state(u));
                }
            }
        }
        Command::Connect { .. } | Command::Disconnect | Command::Sessions | Command::Diagnose => {
            let what = match cli.command {
                Command::Connect { .. } => "connect",
                Command::Disconnect => "disconnect",
                Command::Sessions => "sessions",
                _ => "diagnose",
            };
            fail(
                DvpnError::new(
                    ErrorKind::Conflict,
                    format!("`{what}` requires the dvpn-engine/API milestone (see docs/STATUS.md)"),
                ),
                cli.json,
            );
        }
    }
}
