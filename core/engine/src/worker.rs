//! The single-writer engine worker.  Owns all mutable state; receives
//! [`EngineCmd`]s (requests + background events) and applies state
//! transitions strictly in order.
//!
//! Milestone-2 note: the dispatch below currently answers `Ping` and
//! status queries and returns an honest `conflict` for everything that
//! requires the full wiring (Sentinel client, registry, network stack).

use crate::handle::{EngineCmd, EngineEvent, EngineShared};
use crate::state::{EnginePaths, PublicState};
use arc_swap::ArcSwap;
use dvpn_shared::{ApiRequest, ApiResponse, DvpnConfig, DvpnError, ErrorKind, NetworkEnv, PROTOCOL_VERSION, StatusSnapshot};
use std::sync::Arc;
use tokio::sync::mpsc;

pub(crate) async fn run(
    mut rx: mpsc::Receiver<EngineCmd>,
    shared: Arc<EngineShared>,
    config: DvpnConfig,
    _paths: EnginePaths,
) {
    tracing::info!(network = config.network.as_str(), "engine worker started (wiring phase)");
    shared.state.store(Arc::new(PublicState {
        core: dvpn_shared::CoreState::CoreReady,
        message: "engine worker running; full subsystem wiring in progress".into(),
        network: config.network,
        ..PublicState::default()
    }));

    while let Some(cmd) = rx.recv().await {
        match cmd {
            EngineCmd::Request { req, actor: _, reply } => {
                let resp = dispatch(&shared, &config, req).await;
                let _ = reply.send(resp);
            }
            EngineCmd::Event(ev) => handle_event(&shared, ev),
            EngineCmd::Shutdown => {
                tracing::info!("engine worker shutting down");
                break;
            }
        }
    }
}

fn handle_event(shared: &Arc<EngineShared>, ev: EngineEvent) {
    match ev {
        EngineEvent::SessionUpdate { session } => {
            let st = shared.state.load_full();
            let mut next = st.as_ref().clone();
            next.session = Some(session);
            shared.state.store(Arc::new(next));
        }
        EngineEvent::SessionEnded { reason, .. } => {
            let st = shared.state.load_full();
            let mut next = st.as_ref().clone();
            next.vpn = dvpn_shared::VpnState::Failed;
            next.operational = dvpn_shared::OperationalState::SessionExpired;
            next.message = reason;
            next.session = None;
            shared.state.store(Arc::new(next));
        }
        EngineEvent::ComponentProbe { name, healthy, detail } => {
            tracing::debug!(component = %name, healthy, %detail, "probe");
        }
    }
}

async fn dispatch(
    shared: &Arc<EngineShared>,
    config: &DvpnConfig,
    req: ApiRequest,
) -> ApiResponse {
    match req {
        ApiRequest::Ping => ApiResponse::Pong {
            version: env!("CARGO_PKG_VERSION")
                    .split('.')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            protocol: PROTOCOL_VERSION,
            network: config.network,
        },
        ApiRequest::GetStatus => {
            let st = shared.state.load_full();
            ApiResponse::Status(StatusSnapshot {
                core_state: st.core,
                vpn_state: st.vpn,
                operational_state: st.operational,
                message: st.message.clone(),
                error_code: st.error_code.clone(),
                network: config.network,
                uptime_seconds: shared.started.elapsed().as_secs(),
                timestamp_unix: chrono::Utc::now().timestamp(),
                ..Default::default()
            })
        }
        other => ApiResponse::Error {
            error: DvpnError::new(
                ErrorKind::Conflict,
                format!(
                    "request `{}` requires the full engine wiring (milestone 2; see docs/STATUS.md)",
                    other.op_name()
                ),
            ),
        },
    }
}

/// Stable request name for messages (mirror of the serde tag).
trait OpName {
    fn op_name(&self) -> &'static str;
}

impl OpName for ApiRequest {
    fn op_name(&self) -> &'static str {
        match self {
            ApiRequest::Ping => "ping",
            ApiRequest::GetStatus => "get_status",
            ApiRequest::GetHealth => "get_health",
            ApiRequest::GetMetrics => "get_metrics",
            ApiRequest::GetDiagnostics => "get_diagnostics",
            ApiRequest::RunConnectivityTest => "run_connectivity_test",
            ApiRequest::GetHistory { .. } => "get_history",
            ApiRequest::ListNodes { .. } => "list_nodes",
            ApiRequest::GetNode { .. } => "get_node",
            ApiRequest::InspectNode { .. } => "inspect_node",
            ApiRequest::ListSessions => "list_sessions",
            ApiRequest::WatchSession { .. } => "watch_session",
            ApiRequest::ListChannels => "list_channels",
            ApiRequest::ListTickets => "list_tickets",
            ApiRequest::SentinelStatus => "sentinel_status",
            ApiRequest::Connect { .. } => "connect",
            ApiRequest::Disconnect { .. } => "disconnect",
            ApiRequest::Reconnect => "reconnect",
            ApiRequest::GetConnection => "get_connection",
            ApiRequest::WalletStatus => "wallet_status",
            ApiRequest::GetBalances => "get_balances",
            ApiRequest::ListTransactions { .. } => "list_transactions",
            ApiRequest::GetRpcStatus => "get_rpc_status",
            ApiRequest::SetNetwork { .. } => "set_network",
            ApiRequest::ListDevices => "list_devices",
            ApiRequest::RevokeDevice { .. } => "revoke_device",
            ApiRequest::GetConfig => "get_config",
            ApiRequest::SetConfig { .. } => "set_config",
            ApiRequest::ValidateConfig { .. } => "validate_config",
            ApiRequest::SecurityStatus => "security_status",
            ApiRequest::ListCertificates => "list_certificates",
            ApiRequest::AuditLog { .. } => "audit_log",
            ApiRequest::GetLogs { .. } => "get_logs",
        }
    }
}
