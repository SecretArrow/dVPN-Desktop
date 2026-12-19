//! dvpnctl — headless management CLI for the Decentralized VPN Linux core.
//!
//! Every command talks to the management API on the unix socket (default
//! `/run/dvpn/api.sock`) except `version` and `client register` (local CA
//! access).  Errors exit with a mapped code (see `--help`), usage errors
//! exit 64, success exits 0.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use dvpn_shared::config::DEFAULT_STATE_DIR;
use dvpn_shared::protocol::PaymentMode;
use dvpn_shared::{DvpnError, NetworkEnv, PROTOCOL_VERSION};

use dvpnctl::api::Ctl;
use dvpnctl::cmd::{self, Output, RegisterArgs};
use dvpnctl::exit::exit_code;

const EXIT_HELP: &str = "\
EXIT CODES:
  0   success
  1   other error (rpc_unavailable, wallet_unavailable, insufficient_funds)
  64  usage error
  70  core_offline
  71  conflict, replay_detected
  72  invalid_config
  73  core_starting, core_degraded, core_unavailable
  74  node_unavailable
  75  sentinel_unavailable
  76  tunnel_failed
  77  authentication_failed, device_unauthorized
  78  rate_limited
  79  session_expired
  80  network_unavailable
  81  internal

MANAGEMENT SOCKET (checked in this order):
  --socket <path> > $DVPN_API_SOCKET > api.unix_socket from the loaded
  config (--config / $DVPN_CONFIG, default /etc/dvpn/config.toml)
  > /run/dvpn/api.sock

ERROR FORMAT (stderr, one line):
  error [<kind_snake>]: <message> (retryable)
";

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ModeArg {
    Voucher,
    Stream,
}

impl From<ModeArg> for PaymentMode {
    fn from(v: ModeArg) -> Self {
        match v {
            ModeArg::Voucher => PaymentMode::Voucher,
            ModeArg::Stream => PaymentMode::Stream,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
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

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ProtocolArg {
    Wireguard,
    V2ray,
    Openvpn,
    Amneziawg,
    Xray,
    Hysteria2,
}

impl ProtocolArg {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Wireguard => "wireguard",
            Self::V2ray => "v2ray",
            Self::Openvpn => "openvpn",
            Self::Amneziawg => "amneziawg",
            Self::Xray => "xray",
            Self::Hysteria2 => "hysteria2",
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "dvpnctl",
    version,
    about = "Manage the Decentralized VPN Linux Network Core (headless)",
    after_help = EXIT_HELP
)]
struct Cli {
    /// Configuration file (default: /etc/dvpn/config.toml, or $DVPN_CONFIG)
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Management API unix socket (default: $DVPN_API_SOCKET, then
    /// api.unix_socket from the config, then /run/dvpn/api.sock)
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<String>,
    /// Machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Overall status of the core (states, network, uptime).
    Status,
    /// Component health table.
    Health,
    /// Resource, API and tunnel metrics.
    Metrics,
    /// Full diagnostics report.
    Diagnostics,
    /// Run the connectivity test suite.
    ConnectivityTest,
    /// Connection history.
    History {
        /// Maximum entries to show
        #[arg(default_value_t = 20)]
        limit: u32,
    },
    /// List Sentinel nodes from the on-chain registry.
    Nodes {
        /// Maximum entries to show
        #[arg(default_value_t = 20)]
        limit: u32,
        /// Two-letter country filter
        #[arg(long)]
        country: Option<String>,
        /// Transport filter
        #[arg(long, value_enum)]
        protocol: Option<ProtocolArg>,
    },
    /// Show one node in detail.
    Node {
        /// Node account address
        address: String,
    },
    /// Probe one node (reachability + metadata signature).
    Inspect {
        /// Node account address
        address: String,
    },
    /// Active / recent sessions.
    Sessions,
    /// Payment channels.
    Channels,
    /// Access tickets.
    Tickets,
    /// Sentinel client daemon status.
    Sentinel,
    /// Connect (no node = automatic selection).
    Connect {
        /// Node address; omit for automatic selection
        node: Option<String>,
        /// New-channel payment mode
        #[arg(long, value_enum, default_value_t = ModeArg::Voucher)]
        mode: ModeArg,
        /// Escrow amount in base units (1 DVPN = 1e9)
        #[arg(long, default_value_t = 10_000_000_000u64)]
        escrow_units: u64,
    },
    /// Disconnect the active session.
    Disconnect {
        /// Reason recorded in the connection history (free text)
        reason: Vec<String>,
    },
    /// Reconnect the last session.
    Reconnect,
    /// Current connection detail (session, tunnel, traffic).
    Connection,
    /// Wallet status.
    Wallet,
    /// Wallet balances (SOL + DVPN).
    Balance,
    /// Recent wallet transactions.
    Transactions {
        /// Maximum entries to show
        #[arg(default_value_t = 20)]
        limit: u32,
    },
    /// Solana RPC endpoint status.
    Rpc,
    /// Show / switch the network environment.
    Network {
        #[command(subcommand)]
        command: NetworkCmd,
    },
    /// Registered devices.
    Devices {
        #[command(subcommand)]
        command: Option<DeviceCmd>,
    },
    /// Configuration management.
    Config {
        #[command(subcommand)]
        command: ConfigCmd,
    },
    /// Security posture summary.
    Security,
    /// Certificates (CA / server / devices).
    Certs,
    /// Audit log tail.
    Audit {
        /// Maximum entries to show
        #[arg(default_value_t = 20)]
        limit: u32,
    },
    /// Engine log tail.
    Logs {
        /// Maximum entries to show
        #[arg(default_value_t = 50)]
        limit: u32,
        /// Only entries at/after this unix timestamp
        #[arg(long)]
        since: Option<i64>,
        /// Only entries containing this text
        #[arg(long)]
        filter: Option<String>,
    },
    /// Local device management (no API involved).
    Client {
        #[command(subcommand)]
        command: ClientCmd,
    },
    /// Print version information.
    Version,
}

#[derive(Debug, Subcommand)]
enum NetworkCmd {
    /// Show the active network environment.
    Get,
    /// Switch network (wipes cached nodes and sessions).
    Set {
        network: NetworkArg,
        /// Actually apply the switch (required: the API rejects it otherwise)
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceCmd {
    /// List registered devices.
    List,
    /// Revoke a device.
    Revoke {
        /// Device id (see `dvpnctl devices`)
        device_id: String,
        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCmd {
    /// Print the effective configuration (plain TOML).
    Get,
    /// Validate a configuration file ('-' = stdin).
    Validate {
        /// Config file to validate, or '-' for stdin
        file: String,
    },
    /// Apply a configuration file ('-' = stdin).
    Set {
        /// Config file to apply, or '-' for stdin
        file: String,
    },
}

#[derive(Debug, Subcommand)]
enum ClientCmd {
    /// Issue and register a device certificate from the local CA.
    Register {
        /// Common name of the new device certificate
        #[arg(long)]
        cn: String,
        /// Output file prefix (default: ./<cn>)
        #[arg(long, value_name = "PREFIX")]
        out: Option<String>,
        /// Device certificate lifetime in days
        #[arg(long, default_value_t = 397)]
        days: u32,
        /// State directory holding the CA and device registry
        /// (default: /var/lib/dvpn; requires root)
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => clap_exit(e),
    };
    let json = cli.json;

    // Commands that never touch the management API.
    match &cli.command {
        Command::Version => {
            print_version(json);
            std::process::exit(0);
        }
        Command::Client { command } => match command {
            ClientCmd::Register {
                cn,
                out,
                days,
                state_dir,
            } => {
                let args = RegisterArgs {
                    cn: cn.clone(),
                    out: out.clone(),
                    days: *days,
                    state_dir: state_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR)),
                    json,
                };
                match cmd::register_device(&args) {
                    Ok(output) => emit(output),
                    Err(e) => fail(e, json),
                }
            }
        },
        _ => {}
    }

    let ctl = match Ctl::resolve(cli.config.as_deref(), cli.socket.as_deref(), json) {
        Ok(c) => c,
        Err(e) => fail(e, json),
    };

    let result = dispatch(&ctl, cli.command).await;
    match result {
        Ok(output) => emit(output),
        Err(e) => fail(e, json),
    }
}

/// Routes a parsed command to its renderer.
async fn dispatch(ctl: &Ctl, command: Command) -> Result<Output, DvpnError> {
    match command {
        Command::Version | Command::Client { .. } => unreachable!("handled before resolve"),
        Command::Status => cmd::status(ctl).await,
        Command::Health => cmd::health(ctl).await,
        Command::Metrics => cmd::metrics(ctl).await,
        Command::Diagnostics => cmd::diagnostics(ctl).await,
        Command::ConnectivityTest => cmd::connectivity_test(ctl).await,
        Command::History { limit } => cmd::history(ctl, limit).await,
        Command::Nodes {
            limit,
            country,
            protocol,
        } => {
            let protocol = protocol.map(|p| p.as_str().to_string());
            cmd::nodes(ctl, limit, country.as_deref(), protocol.as_deref()).await
        }
        Command::Node { address } => cmd::node(ctl, &address).await,
        Command::Inspect { address } => cmd::inspect(ctl, &address).await,
        Command::Sessions => cmd::sessions(ctl).await,
        Command::Channels => cmd::channels(ctl).await,
        Command::Tickets => cmd::tickets(ctl).await,
        Command::Sentinel => cmd::sentinel(ctl).await,
        Command::Connect {
            node,
            mode,
            escrow_units,
        } => cmd::connect(ctl, node.as_deref(), mode.into(), escrow_units).await,
        Command::Disconnect { reason } => {
            let reason = if reason.is_empty() {
                None
            } else {
                Some(reason.join(" "))
            };
            cmd::disconnect(ctl, reason.as_deref()).await
        }
        Command::Reconnect => cmd::reconnect(ctl).await,
        Command::Connection => cmd::connection(ctl).await,
        Command::Wallet => cmd::wallet(ctl).await,
        Command::Balance => cmd::balance(ctl).await,
        Command::Transactions { limit } => cmd::transactions(ctl, limit).await,
        Command::Rpc => cmd::rpc(ctl).await,
        Command::Network { command } => match command {
            NetworkCmd::Get => cmd::network_get(ctl).await,
            NetworkCmd::Set { network, confirm } => {
                cmd::network_set(ctl, network.into(), confirm).await
            }
        },
        Command::Devices { command } => match command {
            None | Some(DeviceCmd::List) => cmd::devices(ctl).await,
            Some(DeviceCmd::Revoke { device_id, yes }) => {
                cmd::devices_revoke(ctl, &device_id, yes).await
            }
        },
        Command::Config { command } => match command {
            ConfigCmd::Get => cmd::config_get(ctl).await,
            ConfigCmd::Validate { file } => cmd::config_validate(ctl, &file).await,
            ConfigCmd::Set { file } => cmd::config_set(ctl, &file).await,
        },
        Command::Security => cmd::security(ctl).await,
        Command::Certs => cmd::certs(ctl).await,
        Command::Audit { limit } => cmd::audit(ctl, limit).await,
        Command::Logs {
            limit,
            since,
            filter,
        } => cmd::logs(ctl, limit, since, filter).await,
    }
}

fn print_version(json: bool) {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "name": "dvpnctl",
                "version": env!("CARGO_PKG_VERSION"),
                "protocol": PROTOCOL_VERSION,
            })
        );
    } else {
        println!(
            "dvpnctl {} (protocol v{})",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION
        );
    }
}

/// Writes a rendered command result and exits 0.
fn emit(output: Output) -> ! {
    use std::io::Write as _;
    print!("{}", output.stdout);
    eprint!("{}", output.stderr);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(0);
}

/// Single-line stderr error + mapped exit code (or JSON on stdout).
fn fail(e: DvpnError, json: bool) -> ! {
    use std::io::Write as _;
    if json {
        match serde_json::to_string_pretty(&e) {
            Ok(s) => println!("{s}"),
            Err(_) => eprintln!("error [internal]: cannot serialize error"),
        }
    } else {
        let retryable = if e.retryable { " (retryable)" } else { "" };
        eprintln!("error [{}]: {}{}", e.kind.as_str(), e.message, retryable);
    }
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(exit_code(&e));
}

/// clap errors: help/version print and exit 0, usage errors exit 64.
fn clap_exit(e: clap::Error) -> ! {
    use std::io::Write as _;
    let code = if e.use_stderr() { 64 } else { 0 };
    let _ = e.print();
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind as ClapErrorKind;

    fn expect_help(args: &[&str]) {
        let argv = std::iter::once("dvpnctl").chain(args.iter().copied());
        match Cli::try_parse_from(argv) {
            Err(e) => assert!(
                e.kind() == ClapErrorKind::DisplayHelp,
                "expected --help, got {e:?}"
            ),
            Ok(_) => panic!("--help must not parse into a command"),
        }
    }

    #[test]
    fn help_parses_without_panic() {
        expect_help(&["--help"]);
        expect_help(&["status", "--help"]);
        expect_help(&["nodes", "--help"]);
        expect_help(&["connect", "--help"]);
        expect_help(&["network", "set", "--help"]);
    }

    #[test]
    fn commands_parse_without_panic() {
        for args in [
            vec!["--socket", "/run/dvpn/api.sock", "status"],
            vec!["--config", "/tmp/c.toml", "--json", "health"],
            vec!["nodes", "10", "--country", "DE", "--protocol", "wireguard"],
            vec!["nodes", "--protocol", "hysteria2"],
            vec!["node", "SomeBase58Address"],
            vec!["inspect", "SomeBase58Address"],
            vec!["connect"],
            vec![
                "connect",
                "nodeaddr",
                "--mode",
                "stream",
                "--escrow-units",
                "5",
            ],
            vec!["disconnect"],
            vec!["disconnect", "user", "asked", "for", "this"],
            vec!["network", "get"],
            vec!["network", "set", "mainnet"],
            vec!["network", "set", "devnet", "--confirm"],
            vec!["devices"],
            vec!["devices", "list"],
            vec!["devices", "revoke", "ab12cd34", "--yes"],
            vec!["config", "get"],
            vec!["config", "validate", "/etc/dvpn/config.toml"],
            vec!["config", "validate", "-"],
            vec!["config", "set", "-"],
            vec!["security"],
            vec!["certs"],
            vec!["audit", "50"],
            vec!["logs", "100", "--since", "1700000000", "--filter", "tunnel"],
            vec!["client", "register", "--cn", "win-01", "--days", "30"],
            vec![
                "client",
                "register",
                "--cn",
                "win-01",
                "--out",
                "/tmp/win-01",
                "--state-dir",
                "/tmp/d",
            ],
            vec!["history", "5"],
            vec!["transactions", "7"],
            vec!["connectivity-test"],
            vec!["diagnostics", "--json"],
            vec!["connection"],
            vec!["version"],
        ] {
            let argv = std::iter::once("dvpnctl").chain(args.iter().copied());
            Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
        }
    }

    #[test]
    fn usage_error_is_detected() {
        let argv = std::iter::once("dvpnctl").chain(["bogus-command"]);
        let err = Cli::try_parse_from(argv).expect_err("unknown command must fail");
        assert!(err.use_stderr(), "usage errors print to stderr (exit 64)");
    }
}
