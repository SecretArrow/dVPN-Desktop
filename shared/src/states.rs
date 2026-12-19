//! Explicit operational states required across the whole ecosystem.
//!
//! The Windows GUI and the CLI MUST display these states verbatim — never an
//! optimistic "connected" when the tunnel is not verified.

use serde::{Deserialize, Serialize};

/// Lifecycle of the Linux core itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoreState {
    /// Process/service not running or socket not reachable.
    CoreOffline,
    /// Booting; mandatory subsystems not yet verified.
    CoreStarting,
    /// Every mandatory subsystem verified operational.
    CoreReady,
    /// Alive but one or more subsystems degraded (auto-recovery active).
    CoreDegraded,
    /// Alive but a mandatory subsystem is permanently failing.
    CoreUnavailable,
}

impl Default for CoreState {
    fn default() -> Self {
        Self::CoreOffline
    }
}

impl CoreState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CoreOffline => "CORE_OFFLINE",
            Self::CoreStarting => "CORE_STARTING",
            Self::CoreReady => "CORE_READY",
            Self::CoreDegraded => "CORE_DEGRADED",
            Self::CoreUnavailable => "CORE_UNAVAILABLE",
        }
    }
}

/// VPN connection lifecycle (drives GUI + CLI + API states).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VpnState {
    Disconnected,
    /// Reserving session / establishing tunnel.
    Connecting,
    /// Tunnel up; data-plane verification in progress.
    ConnectedVerifying,
    /// Tunnel up and data-plane verified.
    Connected,
    /// Lost tunnel; automatic recovery in progress.
    Reconnecting,
    Disconnecting,
    /// Terminal failure; see attached error.
    Failed,
}

impl Default for VpnState {
    fn default() -> Self {
        Self::Disconnected
    }
}

impl VpnState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disconnected => "DISCONNECTED",
            Self::Connecting => "CONNECTING",
            Self::ConnectedVerifying => "CONNECTED_VERIFYING",
            Self::Connected => "CONNECTED",
            Self::Reconnecting => "RECONNECTING",
            Self::Disconnecting => "DISCONNECTING",
            Self::Failed => "FAILED",
        }
    }
}

/// Authentication identity state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthState {
    /// No device identity on this machine.
    NotRegistered,
    /// Registered locally, not yet approved by the Linux core.
    PendingApproval,
    Authenticated,
    /// Certificate expired or revoked.
    Revoked,
}

impl AuthState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotRegistered => "NOT_REGISTERED",
            Self::PendingApproval => "PENDING_APPROVAL",
            Self::Authenticated => "AUTHENTICATED",
            Self::Revoked => "REVOKED",
        }
    }
}

impl Default for AuthState {
    fn default() -> Self {
        Self::NotRegistered
    }
}

/// Composite state machine surfaced by `status`/dashboard.  The variants
/// required by the specification appear verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationalState {
    CoreOffline,
    CoreStarting,
    CoreReady,
    CoreDegraded,
    CoreUnavailable,
    AuthenticationFailed,
    SentinelUnavailable,
    NodeUnavailable,
    SessionExpired,
    TunnelFailed,
    NetworkUnavailable,
}

impl OperationalState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CoreOffline => "CORE_OFFLINE",
            Self::CoreStarting => "CORE_STARTING",
            Self::CoreReady => "CORE_READY",
            Self::CoreDegraded => "CORE_DEGRADED",
            Self::CoreUnavailable => "CORE_UNAVAILABLE",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::SentinelUnavailable => "SENTINEL_UNAVAILABLE",
            Self::NodeUnavailable => "NODE_UNAVAILABLE",
            Self::SessionExpired => "SESSION_EXPIRED",
            Self::TunnelFailed => "TUNNEL_FAILED",
            Self::NetworkUnavailable => "NETWORK_UNAVAILABLE",
        }
    }
}

impl Default for OperationalState {
    fn default() -> Self {
        Self::CoreOffline
    }
}

/// Aggregated status snapshot returned by the API and CLI.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatusSnapshot {
    pub core_state: CoreState,
    pub vpn_state: VpnState,
    pub auth_state: AuthState,
    pub operational_state: OperationalState,
    /// Human-readable, actionable description (never a raw stack trace).
    #[serde(default)]
    pub message: String,
    /// Stable error code when a state is a failure state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Active network environment.
    #[serde(default)]
    pub network: NetworkEnv,
    pub uptime_seconds: u64,
    pub timestamp_unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NetworkEnv {
    Devnet,
    #[default]
    Mainnet,
}

impl NetworkEnv {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::Mainnet => "mainnet",
        }
    }
}
