//! Value types exchanged between Linux core, CLI, Windows app and tests.

use serde::{Deserialize, Serialize};

/// A Sentinel dVPN node discovered from the on-chain registry.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeEntry {
    /// On-chain account address (base58).
    pub address: String,
    pub id: String,
    pub owner: String,
    /// e.g. "Active" / "Inactive" from the chain.
    pub status: String,
    pub live: bool,
    pub moniker: String,
    /// Transports the node serves: wireguard / amnezia-wg / v2ray / xray / hysteria2.
    #[serde(default)]
    pub protocols: Vec<String>,
    pub country: String,
    /// Node endpoint URI as published on-chain.
    pub endpoint: String,
    /// Prices in base units (9 decimals) of the DVPN token.
    #[serde(default)]
    pub prices: NodePrices,
    pub peers: u32,
    /// Filled by local probe (node inspect / health check), not by chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodePrices {
    #[serde(default)]
    pub price_per_gb_base_units: u64,
    #[serde(default)]
    pub price_per_hour_base_units: u64,
}

/// A Sentinel provider (plan seller).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProviderEntry {
    pub address: String,
    pub id: String,
    pub owner: String,
    pub status: String,
    pub nodes: u32,
    pub leases: u32,
}

/// Session as reported by the Sentinel client daemon (gRPC ClientService).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionInfo {
    pub id: String,
    pub node: String,
    pub status: String,
    pub service: String,
    #[serde(default)]
    pub usage: UsageInfo,
    /// Amount spent in base units.
    #[serde(default)]
    pub spent: u64,
    #[serde(default, with = "ts_opt")]
    pub started_at: Option<i64>,
    #[serde(default, with = "ts_opt")]
    pub ended_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsageInfo {
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub seconds: u64,
}

/// Payment channel with a node.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChannelInfo {
    pub address: String,
    pub node: String,
    /// 0 = voucher, 1 = stream.
    pub mode: u32,
    #[serde(default)]
    pub escrow: u64,
    #[serde(default)]
    pub cumulative: u64,
    #[serde(default)]
    pub opened_at: i64,
    pub status: String,
}

/// Access ticket issued by a provider.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TicketInfo {
    pub hash: String,
    pub provider: String,
    pub node: String,
    pub subscription: String,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub data_cap_bytes: u64,
}

/// A registered Windows device (client of the Linux core).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Short unique device id.
    pub device_id: String,
    /// Certificate common name / subject.
    pub common_name: String,
    /// SHA-256 fingerprint of the client certificate (hex).
    pub fingerprint: String,
    pub os: String,
    pub hostname: String,
    pub authorized_at: i64,
    #[serde(default)]
    pub last_seen: Option<i64>,
    pub revoked: bool,
    #[serde(default)]
    pub active_sessions: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Wallet balances.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BalanceInfo {
    /// SOL in lamports.
    pub sol_lamports: u64,
    /// DVPN in base units (9 decimals).
    pub dvpn_base_units: u64,
    /// dVPN token decimals (9 on both networks).
    pub dvpn_decimals: u8,
    /// Owner address (base58).
    pub owner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionInfo {
    pub signature: String,
    #[serde(default, with = "ts_opt")]
    pub block_time: Option<i64>,
    pub status: String,
    #[serde(default)]
    pub fee_lamports: u64,
    #[serde(default)]
    pub slot: u64,
    #[serde(default)]
    pub error: Option<String>,
}

/// Traffic statistics snapshot for the current/last tunnel.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default, with = "ts_opt")]
    pub since: Option<i64>,
}

/// One entry of connection history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    #[serde(default, with = "ts_opt")]
    pub started_at: Option<i64>,
    #[serde(default, with = "ts_opt")]
    pub ended_at: Option<i64>,
    pub node: String,
    pub state: String,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub reason: String,
}

/// Health of one component.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentHealth {
    pub component: String,
    pub healthy: bool,
    pub state: String,
    #[serde(default)]
    pub detail: String,
}

/// Full diagnostics report (CLI `diagnose` / GUI Diagnostics page).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiagnosticsReport {
    pub generated_at_unix: i64,
    pub core_state: String,
    #[serde(default)]
    pub components: Vec<ComponentHealth>,
    #[serde(default)]
    pub routing: serde_json::Value,
    #[serde(default)]
    pub firewall: serde_json::Value,
    #[serde(default)]
    pub dns: serde_json::Value,
    #[serde(default)]
    pub tunnel: serde_json::Value,
    #[serde(default)]
    pub sentinel: serde_json::Value,
    #[serde(default)]
    pub blockchain: serde_json::Value,
    #[serde(default)]
    pub connectivity: Vec<ConnectivityResult>,
    #[serde(default)]
    pub recovery_history: Vec<RecoveryEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectivityResult {
    pub test: String,
    pub ok: bool,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub detail: String,
}

/// One recovery action performed by the supervisor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryEvent {
    pub timestamp_unix: i64,
    pub component: String,
    pub action: String,
    pub result: String,
    #[serde(default)]
    pub attempt: u32,
}

/// Security status summary.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecurityStatus {
    pub tls_protocol: String,
    pub client_certs_valid: u32,
    pub client_certs_revoked: u32,
    pub ca_expiry_unix: i64,
    pub audit_events: u64,
    pub file_permissions_ok: bool,
    #[serde(default)]
    pub issues: Vec<String>,
}

/// Metrics snapshot (CLI `metrics` / GUI statistics page).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MetricsSnapshot {
    pub uptime_seconds: u64,
    pub cpu_percent: f32,
    pub memory_rss_kb: u64,
    #[serde(default)]
    pub tunnel: TrafficStats,
    #[serde(default)]
    pub sessions: Vec<SessionInfo>,
    pub daemon_watchdog_restarts: u64,
    pub api_requests_total: u64,
    pub api_errors_total: u64,
}

/// Configuration file permission + integrity check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigCheck {
    pub path: String,
    pub exists: bool,
    pub valid: bool,
    pub mode: String,
    pub owner_ok: bool,
    #[serde(default)]
    pub issues: Vec<String>,
}

/// Certificate summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub kind: String,
    pub subject: String,
    pub fingerprint: String,
    pub not_after_unix: i64,
    pub valid: bool,
}

/// (de)serialization of optional unix timestamps as seconds.
mod ts_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(t) => s.serialize_i64(*t),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
        Option::<i64>::deserialize(d)
    }
}
