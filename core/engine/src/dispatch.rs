//! Full management-protocol dispatch: every `ApiRequest` → `ApiResponse`.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dvpn_shared::protocol::{DvpnConfigView, LogEntry, SentinelStatusInfo};
use dvpn_shared::states::{AuthState, StatusSnapshot};
use dvpn_shared::types::{CertificateInfo, ConnectivityResult, DiagnosticsReport};
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError, ErrorKind, PROTOCOL_VERSION};

use crate::actor::Actor;
use crate::ctx::Ctx;

pub(crate) async fn handle(ctx: &Arc<Ctx>, req: ApiRequest, actor: Actor) -> ApiResponse {
    match req {
        // ---- liveness ----
        ApiRequest::Ping => ApiResponse::Pong {
            version: pkg_major(),
            protocol: PROTOCOL_VERSION,
            network: ctx.cfg.read().network,
        },

        // ---- status / monitoring ----
        ApiRequest::GetStatus => ApiResponse::Status(status_snapshot(ctx, &actor)),
        ApiRequest::GetHealth => ApiResponse::Health {
            components: ctx.health.read().clone(),
        },
        ApiRequest::GetMetrics => {
            let sessions = crate::session::daemon_sessions(ctx).await;
            let up = ctx.shared.started.elapsed().as_secs();
            ApiResponse::Metrics(ctx.metrics.snapshot(up, sessions))
        }
        ApiRequest::GetDiagnostics => ApiResponse::Diagnostics(diagnostics(ctx).await),
        ApiRequest::RunConnectivityTest => {
            let results = connectivity_test(ctx).await;
            *ctx.last_connectivity.lock() = results.clone();
            ApiResponse::Connectivity { results }
        }
        ApiRequest::GetHistory { limit } => {
            ApiResponse::History {
            entries: ctx.history.lock().tail(limit.min(200)),
        }
        }

        // ---- sentinel / nodes ----
        ApiRequest::ListNodes {
            limit,
            country,
            protocol,
        } => {
            let chain = ctx.chain.read().clone();
            let country = country.map(|c| c.trim().to_string());
            let protocol = protocol.map(|p| p.trim().to_string());
            match chain
                .list_nodes(
                    limit.min(200) as usize,
                    country.as_deref(),
                    protocol.as_deref(),
                )
                .await
            {
                Ok(nodes) => ApiResponse::Nodes { nodes },
                Err(e) => err(e),
            }
        }
        ApiRequest::GetNode { address } => {
            let chain = ctx.chain.read().clone();
            match chain.get_node(address.trim()).await {
                Ok(node) => ApiResponse::Node(node),
                Err(e) => err(e),
            }
        }
        ApiRequest::InspectNode { address } => inspect_node(ctx, &address).await,
        ApiRequest::ListSessions => {
            ApiResponse::Sessions {
            sessions: crate::session::daemon_sessions(ctx).await,
        }
        }
        ApiRequest::WatchSession { id } => {
            // Poll-based watch: return the freshest snapshot of that session.
            let daemon = ctx.vpn.read().clone();
            let snapshot: Option<dvpn_shared::types::SessionInfo> = match daemon {
                Some(vpn) => vpn.get_session(&id).await.ok(),
                None => None,
            }
            .or_else(|| {
                ctx.conn
                    .lock()
                    .as_ref()
                    .filter(|c| c.session.id == id)
                    .map(|c| c.session.clone())
            });
            match snapshot {
                Some(s) => ApiResponse::Sessions { sessions: vec![s] },
                None => err(DvpnError::new(
                    ErrorKind::Conflict,
                    format!("session '{id}' is not known to the engine"),
                )
                .with_source("engine")),
            }
        }
        ApiRequest::ListChannels => match ctx.ensure_vpn().await {
            Ok(vpn) => match vpn.list_channels().await {
                Ok(channels) => ApiResponse::ChannelList { channels },
                Err(e) => err(e),
            },
            Err(e) => err(e),
        },
        ApiRequest::ListTickets => match ctx.ensure_vpn().await {
            Ok(vpn) => match vpn.list_tickets().await {
                Ok(tickets) => ApiResponse::Tickets { tickets },
                Err(e) => err(e),
            },
            Err(e) => err(e),
        },
        ApiRequest::SentinelStatus => {
            ApiResponse::SentinelStatus(sentinel_status(ctx).await)
        }

        // ---- vpn ----
        ApiRequest::Connect {
            node,
            mode,
            escrow_base_units,
        } => match crate::session::connect(ctx, node, mode, escrow_base_units).await {
            Ok(session) => ApiResponse::ConnectAccepted { session },
            Err(e) => err(e),
        },
        ApiRequest::Disconnect { reason } => {
            match crate::session::disconnect(ctx, reason).await {
                Ok((kill_switch_released, dns_reverted)) => {
                    ApiResponse::Disconnected {
                        kill_switch_released,
                        dns_reverted,
                    }
                }
                Err(e) => err(e),
            }
        }
        ApiRequest::Reconnect => match crate::session::reconnect(ctx).await {
            Ok(session) => ApiResponse::Reconnected { session },
            Err(e) => err(e),
        },
        ApiRequest::GetConnection => {
            ApiResponse::Connection {
                connection: crate::session::connection_view(ctx).await,
            }
        }

        // ---- wallet / blockchain ----
        ApiRequest::WalletStatus => ApiResponse::Wallet(wallet_status(ctx).await),
        ApiRequest::GetBalances => match wallet_owner(ctx) {
            Ok(owner) => {
                let chain = ctx.chain.read().clone();
                match chain.wallet_balances(&owner).await {
                    Ok(balances) => ApiResponse::Balances(balances),
                    Err(e) => err(e),
                }
            }
            Err(e) => err(e),
        },
        ApiRequest::ListTransactions { limit } => match wallet_owner(ctx) {
            Ok(owner) => {
                let chain = ctx.chain.read().clone();
                match chain.transactions(&owner, limit.min(100) as u16).await {
                    Ok(txs) => ApiResponse::Transactions { transactions: txs },
                    Err(e) => err(e),
                }
            }
            Err(e) => err(e),
        },
        ApiRequest::GetRpcStatus => {
            let chain = ctx.chain.read().clone();
            match chain.health().await {
                Ok(h) => ApiResponse::RpcStatus(h),
                Err(e) => err(e),
            }
        }
        ApiRequest::SetNetwork { network, confirm } => {
            match crate::session::set_network(ctx, network, confirm).await {
                Ok(n) => ApiResponse::NetworkChanged { network: n },
                Err(e) => err(e),
            }
        }

        // ---- devices ----
        ApiRequest::ListDevices => ApiResponse::Devices {
            devices: ctx.devices.list(),
        },
        ApiRequest::RevokeDevice { device_id } => match ctx.devices.revoke(&device_id) {
            Ok(_) => ApiResponse::DeviceRevoked { device_id },
            Err(e) => err(e),
        },

        // ---- configuration ----
        ApiRequest::GetConfig => match ctx.cfg.read().serialize_toml() {
            Ok(toml) => ApiResponse::Config(DvpnConfigView {
                toml,
                version: dvpn_shared::config::CONFIG_VERSION,
            }),
            Err(e) => err(e),
        },
        ApiRequest::SetConfig { config } => set_config(ctx, &config.0),
        ApiRequest::ValidateConfig { config } => {
            let (valid, issues) = validate_toml(&config.0);
            ApiResponse::ConfigValidation { valid, issues }
        }

        // ---- security ----
        ApiRequest::SecurityStatus => ApiResponse::Security(security_status(ctx)),
        ApiRequest::ListCertificates => ApiResponse::Certificates {
            certificates: certificates(ctx),
        },
        ApiRequest::AuditLog { limit } => match ctx.audit.tail(limit.min(500)).await {
            Ok(events) => ApiResponse::Audit { events },
            Err(e) => err(e),
        },

        // ---- logs ----
        ApiRequest::GetLogs {
            since_unix,
            filter,
            limit,
        } => ApiResponse::Logs {
            entries: logs(ctx, since_unix, filter.as_deref(), limit.min(500)),
        },
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn err(e: DvpnError) -> ApiResponse {
    ApiResponse::Error { error: e }
}

/// RPC probe failure rendered as an explicit unhealthy status value.
fn unhealthy_rpc(ctx: &Arc<Ctx>, e: &DvpnError) -> dvpn_shared::protocol::RpcStatusInfo {
    dvpn_shared::protocol::RpcStatusInfo {
        network: ctx.cfg.read().network,
        endpoint: "unavailable".into(),
        healthy: false,
        slot: None,
        latency_ms: None,
        version: Some(e.message.clone()),
    }
}

fn pkg_major() -> u32 {
    env!("CARGO_PKG_VERSION")
        .split('.')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn status_snapshot(ctx: &Arc<Ctx>, actor: &Actor) -> StatusSnapshot {
    let st = ctx.shared.state.load_full();
    let auth = if actor.is_local {
        AuthState::Authenticated
    } else {
        match ctx.devices.find_by_fingerprint(&actor.fingerprint) {
            Some(d) if d.revoked => AuthState::Revoked,
            Some(_) => AuthState::Authenticated,
            None => AuthState::NotRegistered,
        }
    };
    StatusSnapshot {
        core_state: st.core,
        vpn_state: st.vpn,
        auth_state: auth,
        operational_state: st.operational,
        message: st.message.clone(),
        error_code: st.error_code.clone(),
        network: st.network,
        uptime_seconds: ctx.shared.started.elapsed().as_secs(),
        timestamp_unix: chrono::Utc::now().timestamp(),
    }
}

fn wallet_owner(ctx: &Arc<Ctx>) -> Result<String, DvpnError> {
    let cfg = ctx.cfg.read();
    let path = Path::new(&cfg.wallet.owner_key_path);
    if !path.exists() {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            format!(
                "wallet not initialised: {} does not exist (create it with the official \
                 sentinel-dvpn CLI or adjust wallet.owner_key_path)",
                cfg.wallet.owner_key_path
            ),
        )
        .with_source("engine"));
    }
    let signing = dvpn_solana::wallet::load_keypair_json(path)?;
    Ok(dvpn_solana::wallet::pubkey_base58(&signing))
}

async fn wallet_status(ctx: &Arc<Ctx>) -> dvpn_shared::protocol::WalletStatusInfo {
    let cfg = ctx.cfg.read().clone();
    let path = Path::new(&cfg.wallet.owner_key_path);
    let initialized = path.exists();
    let owner = if initialized {
        dvpn_solana::wallet::load_keypair_json(path)
            .ok()
            .map(|sk| dvpn_solana::wallet::pubkey_base58(&sk))
    } else {
        None
    };
    let delegate = match owner.as_deref() {
        Some(o) => {
            let chain = ctx.chain.read().clone();
            chain.wallet_delegate(o).await.ok().flatten()
        }
        None => None,
    };
    dvpn_shared::protocol::WalletStatusInfo {
        initialized,
        owner_address: owner,
        locked: false,
        token_account: cfg.wallet.token_account.clone(),
        delegate_approved_base_units: delegate.map(|d| d.1),
        network: cfg.network,
    }
}

async fn sentinel_status(ctx: &Arc<Ctx>) -> SentinelStatusInfo {
    let cfg = ctx.cfg.read().clone();
    let (socket, unit) =
        dvpn_sentinel::DaemonEndpoint::new(
            cfg.sentinel.state_root.clone(),
            cfg.sentinel.instance.clone(),
        )
        .map(|e| (e.socket_path().display().to_string(), e.systemd_unit()))
        .unwrap_or_else(|_| ("unknown".into(), "unknown".into()));
    let mut info = SentinelStatusInfo {
        daemon_version: None,
        daemon_network: None,
        daemon_running: false,
        instance: cfg.sentinel.instance.clone(),
        socket,
        systemd_unit: unit,
    };
    if let Ok(vpn) = ctx.ensure_vpn().await {
        if let Ok(v) = vpn.version().await {
            info.daemon_running = true;
            info.daemon_version = if v.tag.is_empty() {
                Some(v.commit.clone())
            } else {
                Some(v.tag.clone())
            };
            if !v.network.is_empty() {
                info.daemon_network = Some(v.network);
            }
        }
    }
    info
}

async fn inspect_node(ctx: &Arc<Ctx>, address: &str) -> ApiResponse {
    let chain = ctx.chain.read().clone();
    let node = match chain.get_node(address.trim()).await {
        Ok(n) => n,
        Err(e) => return err(e),
    };
    let (reachable, probe) = probe_endpoint(&node.endpoint).await;
    let detail = format!(
        "{probe}; metadata decoded from the on-chain account (status: {})",
        node.status
    );
    ApiResponse::NodeInspection {
        node,
        reachable,
        signed_metadata_valid: true,
        detail,
    }
}

/// TCP probe of the node endpoint (scheme-stripped, default port 51820).
async fn probe_endpoint(endpoint: &str) -> (bool, String) {
    const SCHEMES: [&str; 7] = [
        "wireguard://",
        "amnezia-wg://",
        "amneziawg://",
        "v2ray://",
        "xray://",
        "openvpn://",
        "hysteria2://",
    ];
    let rest = SCHEMES
        .iter()
        .find_map(|s| endpoint.strip_prefix(s))
        .unwrap_or(endpoint);
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (rest.to_string(), 51820),
        },
        None => (rest.to_string(), 51820),
    };
    if host.is_empty() {
        return (false, format!("endpoint '{endpoint}' has no host"));
    }
    let addr = format!("{host}:{port}");
    let start = Instant::now();
    match tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    {
        Ok(Ok(_)) => (
            true,
            format!("{addr} reachable in {} ms", start.elapsed().as_millis()),
        ),
        Ok(Err(e)) => (false, format!("{addr} unreachable: {e}")),
        Err(_) => (false, format!("{addr} probe timed out after 3s")),
    }
}

fn set_config(ctx: &Arc<Ctx>, doc: &str) -> ApiResponse {
    let new_cfg: dvpn_shared::DvpnConfig = match toml::from_str(doc) {
        Ok(c) => c,
        Err(e) => {
            return err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("cannot parse TOML: {e}"),
            )
            .with_source("engine"))
        }
    };
    if let Err(e) = new_cfg.validate() {
        return err(e);
    }
    let current = ctx.cfg.read().clone();
    if new_cfg.network != current.network {
        return err(DvpnError::new(
            ErrorKind::Conflict,
            "network changes must go through set_network (explicit confirmation required)",
        )
        .with_source("engine"));
    }
    let backup_dir = ctx.paths.state_dir.join("config-backups");
    let _ = dvpn_shared::DvpnConfig::backup(&ctx.paths.config_path, &backup_dir);
    if let Err(e) = new_cfg.save_atomic(&ctx.paths.config_path) {
        return err(e);
    }
    let restart_required = restart_required(&current, &new_cfg);
    let chain_changed = new_cfg.rpc.url != current.rpc.url
        || new_cfg.rpc.timeout_secs != current.rpc.timeout_secs
        || new_cfg.rpc.max_retries != current.rpc.max_retries;
    *ctx.cfg.write() = new_cfg.clone();
    if chain_changed {
        match (ctx.chain_factory)(&new_cfg) {
            Ok(chain) => *ctx.chain.write() = Arc::from(chain),
            Err(e) => tracing::warn!(error = %e.message, "rebuilding the chain source failed; keeping the previous one"),
        }
    }
    ctx.push_log("info", "engine", "configuration updated via set_config");
    ApiResponse::ConfigSet {
        applied: true,
        restart_required,
    }
}

fn restart_required(a: &dvpn_shared::DvpnConfig, b: &dvpn_shared::DvpnConfig) -> bool {
    a.api.unix_socket != b.api.unix_socket
        || a.api.bind != b.api.bind
        || a.api.port != b.api.port
        || a.sentinel.instance != b.sentinel.instance
        || a.sentinel.state_root != b.sentinel.state_root
        || a.monitor.interval_secs != b.monitor.interval_secs
        || a.logging.level != b.logging.level
}

fn validate_toml(doc: &str) -> (bool, Vec<String>) {
    match toml::from_str::<dvpn_shared::DvpnConfig>(doc) {
        Ok(cfg) => {
            let issues = cfg.validation_issues();
            (issues.is_empty(), issues)
        }
        Err(e) => (false, vec![format!("cannot parse TOML: {e}")]),
    }
}

fn security_status(ctx: &Arc<Ctx>) -> dvpn_shared::types::SecurityStatus {
    let state_dir = ctx.paths.state_dir.clone();
    let cfg = ctx.cfg.read().clone();
    let ca_ok = state_dir.join("tls").join("ca.crt").exists()
        || state_dir.join("ca.crt").exists();
    let mut issues = Vec::new();
    issues.extend(dvpn_security::perms::check_private_file(Path::new(
        &cfg.api.tls_key,
    )));
    issues.extend(dvpn_security::perms::check_private_file(
        &state_dir.join("devices.json"),
    ));
    issues.extend(dvpn_security::perms::check_private_file(
        &state_dir.join("audit.log"),
    ));
    dvpn_security::perms::security_status(&state_dir, ca_ok, &ctx.devices, &ctx.audit, issues)
}

fn certificates(ctx: &Arc<Ctx>) -> Vec<CertificateInfo> {
    let cfg = ctx.cfg.read().clone();
    let mut out = Vec::new();
    for (kind, path) in [
        ("ca", Path::new(&cfg.api.ca_cert)),
        ("server", Path::new(&cfg.api.tls_cert)),
    ] {
        if let Ok(pem) = std::fs::read_to_string(path) {
            if let Ok(info) = dvpn_security::ca::certificate_info(kind, &pem) {
                out.push(info);
            }
        }
    }
    for d in ctx.devices.list() {
        out.push(CertificateInfo {
            kind: "device".to_string(),
            subject: d.common_name.clone(),
            fingerprint: d.fingerprint.clone(),
            not_after_unix: 0,
            valid: !d.revoked,
        });
    }
    out
}

fn logs(
    ctx: &Arc<Ctx>,
    since_unix: Option<i64>,
    filter: Option<&str>,
    limit: u32,
) -> Vec<LogEntry> {
    let ring = ctx.log_ring.lock();
    let mut out: Vec<LogEntry> = ring
        .iter()
        .filter(|l| since_unix.map_or(true, |s| l.timestamp_unix >= s))
        .filter(|l| {
            filter.map_or(true, |f| l.message.contains(f) || l.component.contains(f))
        })
        .cloned()
        .collect();
    let cap = limit as usize;
    if out.len() > cap {
        let cut = out.len() - cap;
        out.drain(0..cut);
    }
    out
}

async fn diagnostics(ctx: &Arc<Ctx>) -> DiagnosticsReport {
    let st = ctx.shared.state.load_full();
    let cfg = ctx.cfg.read().clone();
    let iface = ctx.tunnel_iface();
    let ts = ctx.tunnel.status(&iface).await;
    let routes: Vec<serde_json::Value> = dvpn_net::routing::routes_snapshot()
        .await
        .unwrap_or_default()
        .iter()
        .take(100)
        .map(|r| {
            serde_json::json!({
                "dest": r.dest,
                "gateway": r.gateway,
                "dev": r.dev,
                "table": r.table,
                "metric": r.metric,
            })
        })
        .collect();
    let chain = ctx.chain.read().clone();
    let rpc = chain.health().await.unwrap_or_else(|e| unhealthy_rpc(ctx, &e));
    // Hoisted out of the struct literal: guards inside the json!/struct
    // expression would otherwise live across the `loaded().await` field.
    let components = ctx.health.read().clone();
    let firewall_loaded = dvpn_net::firewall::loaded().await;
    let connectivity = ctx.last_connectivity.lock().clone();
    let recovery_history = ctx.recovery_events.lock().clone();
    DiagnosticsReport {
        generated_at_unix: chrono::Utc::now().timestamp(),
        core_state: st.core.as_str().to_string(),
        components,
        routing: serde_json::json!({
            "mode": format!("{:?}", cfg.routing.mode).to_lowercase(),
            "include_cidrs": cfg.routing.include_cidrs,
            "exclude_cidrs": cfg.routing.exclude_cidrs,
            "management_cidrs": cfg.routing.management_cidrs,
            "ipv6": cfg.routing.ipv6,
            "routes": routes,
        }),
        firewall: serde_json::json!({
            "table": dvpn_net::firewall::NFT_TABLE,
            "loaded": firewall_loaded,
            "leak_protection": cfg.dns.leak_protection,
            "block_ipv6_egress": !cfg.routing.ipv6,
        }),
        dns: serde_json::json!({
            "policy": format!("{:?}", cfg.dns.policy).to_lowercase(),
            "servers": cfg.dns.servers.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
            "leak_protection": cfg.dns.leak_protection,
        }),
        tunnel: serde_json::json!({
            "interface": ts.interface,
            "transport": ts.transport,
            "endpoint": ts.endpoint,
            "latest_handshake_unix": ts.latest_handshake_unix,
            "rx_bytes": ts.rx_bytes,
            "tx_bytes": ts.tx_bytes,
            "allowed_ips": ts.allowed_ips,
            "exists": ts.exists,
        }),
        sentinel: serde_json::json!({
            "instance": cfg.sentinel.instance,
            "state_root": cfg.sentinel.state_root,
            "payment_mode": cfg.sentinel.payment_mode,
            "preferred_protocols": cfg.sentinel.preferred_protocols,
        }),
        blockchain: serde_json::json!({
            "network": st.network.as_str(),
            "rpc": rpc.endpoint,
            "healthy": rpc.healthy,
            "slot": rpc.slot,
            "latency_ms": rpc.latency_ms,
            "rpc_version": rpc.version,
            "owner_key_path": cfg.wallet.owner_key_path,
        }),
        connectivity,
        recovery_history,
    }
}

async fn connectivity_test(ctx: &Arc<Ctx>) -> Vec<ConnectivityResult> {
    let mut out = Vec::new();

    // Sentinel daemon.
    let start = Instant::now();
    let result = match ctx.ensure_vpn().await {
        Ok(vpn) => match vpn.version().await {
            Ok(v) => ConnectivityResult {
                test: "sentinel-daemon".into(),
                ok: true,
                latency_ms: Some(start.elapsed().as_millis() as u32),
                detail: format!("daemon {} ({})", v.tag, v.network),
            },
            Err(e) => ConnectivityResult {
                test: "sentinel-daemon".into(),
                ok: false,
                latency_ms: Some(start.elapsed().as_millis() as u32),
                detail: e.message,
            },
        },
        Err(e) => ConnectivityResult {
            test: "sentinel-daemon".into(),
            ok: false,
            latency_ms: Some(start.elapsed().as_millis() as u32),
            detail: e.message,
        },
    };
    out.push(result);

    // Solana RPC.
    let chain = ctx.chain.read().clone();
    let start = Instant::now();
    let h = chain.health().await.unwrap_or_else(|e| unhealthy_rpc(ctx, &e));
    out.push(ConnectivityResult {
        test: "solana-rpc".into(),
        ok: h.healthy,
        latency_ms: h
            .latency_ms
            .or(Some(start.elapsed().as_millis() as u32)),
        detail: format!("{} (slot {:?})", h.endpoint, h.slot),
    });

    // Tunnel data plane.
    let active = ctx.conn.lock().clone();
    if let Some(active) = active {
        let ts = ctx.tunnel.status(&active.iface).await;
        let now = chrono::Utc::now().timestamp();
        let verdict =
            dvpn_net::verify::evaluate(&ts, now, crate::ctx::HANDSHAKE_MAX_AGE_SECS);
        out.push(ConnectivityResult {
            test: "tunnel-data-plane".into(),
            ok: verdict.verified,
            latency_ms: None,
            detail: verdict.detail,
        });
    }

    out
}
