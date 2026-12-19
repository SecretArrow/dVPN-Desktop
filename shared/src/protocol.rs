//! Management protocol between components.
//!
//! Transport binding:
//! * Local (CLI on the Linux host): Unix domain socket `/run/dvpn/api.sock`
//!   (mode 0660 root:dvpn), same JSON envelope, peer identity via filesystem
//!   permissions.
//! * Remote (Windows app/service): HTTPS (TLS 1.3, mutual TLS) on the
//!   configured port, same JSON envelope, identity via client certificate.
//!
//! Rules:
//! * `version` must match `PROTOCOL_VERSION`; otherwise the server responds
//!   with a `protocol_mismatch` error before executing anything.
//! * `nonce` is a strictly increasing u64 chosen by the client; the server
//!   rejects non-increasing nonces per device (replay protection).
//! * `timestamp_ms` must be within +-90 s of server time.

use crate::states::{NetworkEnv, StatusSnapshot};
use crate::types::*;
use crate::ErrorKind;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_CLOCK_SKEW_MS: i64 = 90_000;

/// Request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEnvelope {
    pub version: u32,
    pub nonce: u64,
    pub timestamp_ms: i64,
    pub request: ApiRequest,
}

impl ApiEnvelope {
    pub fn new(request: ApiRequest, nonce: u64) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            nonce,
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            request,
        }
    }
}

/// Every operation exposed by the Linux core.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApiRequest {
    /// Liveness + version handshake (no auth required for unix socket).
    Ping,

    // ---- status / monitoring ----
    GetStatus,
    GetHealth,
    GetMetrics,
    GetDiagnostics,
    RunConnectivityTest,
    GetHistory {
        limit: u32,
    },

    // ---- sentinel ----
    ListNodes {
        limit: u32,
        country: Option<String>,
        protocol: Option<String>,
    },
    GetNode {
        address: String,
    },
    InspectNode {
        address: String,
    },
    ListSessions,
    WatchSession {
        id: String,
    },
    ListChannels,
    ListTickets,
    SentinelStatus,

    // ---- vpn ----
    Connect {
        /// Node account address; None = automatic selection.
        node: Option<String>,
        #[serde(default = "default_mode")]
        mode: PaymentMode,
        /// Escrow amount in base units for a new channel (voucher mode).
        #[serde(default = "default_escrow")]
        escrow_base_units: u64,
    },
    Disconnect {
        #[serde(default)]
        reason: Option<String>,
    },
    Reconnect,
    GetConnection,

    // ---- wallet / blockchain ----
    WalletStatus,
    GetBalances,
    ListTransactions {
        limit: u32,
    },
    GetRpcStatus,
    /// Switching network wipes cached nodes/sessions and requires
    /// `confirm: true` — financial safety.
    SetNetwork {
        network: NetworkEnv,
        confirm: bool,
    },

    // ---- devices ----
    ListDevices,
    RevokeDevice {
        device_id: String,
    },

    // ---- configuration ----
    GetConfig,
    SetConfig {
        config: toml_spanning_value::TomlSpanningValue,
    },
    ValidateConfig {
        config: toml_spanning_value::TomlSpanningValue,
    },

    // ---- security ----
    SecurityStatus,
    ListCertificates,
    AuditLog {
        limit: u32,
    },

    // ---- logs ----
    GetLogs {
        since_unix: Option<i64>,
        filter: Option<String>,
        limit: u32,
    },
}

fn default_mode() -> PaymentMode {
    PaymentMode::Voucher
}

fn default_escrow() -> u64 {
    10_000_000_000
}

/// Payment mode for new channels (maps to the Sentinel daemon terms).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PaymentMode {
    /// Pay-as-you-consume with vouchers.
    Voucher,
    /// Streaming escrow depletion.
    Stream,
}

/// All possible responses, aligned 1:1 with `ApiRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ApiResponse {
    Pong {
        version: u32,
        protocol: u32,
        network: NetworkEnv,
    },

    Status(StatusSnapshot),
    Health(Vec<ComponentHealth>),
    Metrics(MetricsSnapshot),
    Diagnostics(DiagnosticsReport),
    Connectivity(Vec<ConnectivityResult>),
    History(Vec<HistoryEntry>),

    Nodes(Vec<NodeEntry>),
    Node(NodeEntry),
    NodeInspection {
        node: NodeEntry,
        reachable: bool,
        signed_metadata_valid: bool,
        detail: String,
    },
    Sessions(Vec<SessionInfo>),
    ChannelList(Vec<ChannelInfo>),
    Tickets(Vec<TicketInfo>),
    SentinelStatus(SentinelStatusInfo),

    ConnectAccepted {
        session: SessionInfo,
    },
    Disconnected {
        kill_switch_released: bool,
        dns_reverted: bool,
    },
    Reconnected {
        session: SessionInfo,
    },
    Connection(Option<ConnectionView>),

    Wallet(WalletStatusInfo),
    Balances(BalanceInfo),
    Transactions(Vec<TransactionInfo>),
    RpcStatus(RpcStatusInfo),
    NetworkChanged {
        network: NetworkEnv,
    },

    Devices(Vec<DeviceInfo>),
    DeviceRevoked {
        device_id: String,
    },

    Config(DvpnConfigView),
    ConfigSet {
        applied: bool,
        restart_required: bool,
    },
    ConfigValidation {
        valid: bool,
        issues: Vec<String>,
    },

    Security(SecurityStatus),
    Certificates(Vec<CertificateInfo>),
    Audit(Vec<AuditEvent>),

    Logs(Vec<LogEntry>),

    /// Error response (also used for transport-level errors).
    Error {
        error: crate::DvpnError,
    },
}

/// Connection view = session + tunnel + verification combined.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionView {
    pub vpn_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<NodeEntry>,
    pub tunnel: TunnelView,
    pub traffic: TrafficStats,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelView {
    pub interface: String,
    pub transport: String,
    pub handshake_latest_unix: Option<i64>,
    pub endpoint: String,
    #[serde(default)]
    pub data_plane_verified: bool,
    #[serde(default)]
    pub public_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SentinelStatusInfo {
    /// Version info reported by the Sentinel client daemon.
    pub daemon_version: Option<String>,
    pub daemon_network: Option<String>,
    pub daemon_running: bool,
    pub instance: String,
    pub socket: String,
    /// systemd unit for the official daemon instance.
    pub systemd_unit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WalletStatusInfo {
    pub initialized: bool,
    pub owner_address: Option<String>,
    pub locked: bool,
    pub token_account: Option<String>,
    pub delegate_approved_base_units: Option<u64>,
    pub network: NetworkEnv,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RpcStatusInfo {
    pub network: NetworkEnv,
    pub endpoint: String,
    pub healthy: bool,
    pub slot: Option<u64>,
    pub latency_ms: Option<u32>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_unix: i64,
    /// Acting identity (device id or "local").
    pub actor: String,
    pub action: String,
    pub outcome: String,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp_unix: i64,
    pub level: String,
    pub component: String,
    pub message: String,
}

/// Configuration as exchanged over the API (TOML-shaped JSON).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DvpnConfigView {
    pub toml: String,
    pub version: u32,
}

/// Helper used by `SetConfig`/`ValidateConfig` to carry a TOML document as a
/// plain string while staying strongly typed at the boundary.
pub mod toml_spanning_value {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Debug, Clone)]
    pub struct TomlSpanningValue(pub String);

    impl Serialize for TomlSpanningValue {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&self.0)
        }
    }

    impl<'de> Deserialize<'de> for TomlSpanningValue {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            String::deserialize(d).map(TomlSpanningValue)
        }
    }
}

/// Stable protocol error kinds (mapped into `DvpnError` by the server).
pub const ERR_PROTOCOL_MISMATCH: ErrorKind = ErrorKind::Conflict;
