//! Structured error model shared by every component.
//!
//! Rules:
//! * `kind` is a STABLE string code — the CLI maps it to an exit code and the
//!   Windows GUI maps it to a user-actionable message.  Never rename codes.
//! * Never include secrets, private keys or tokens in `message` or `details`.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Linux core is not running / not reachable.
    CoreOffline,
    /// Core is booting; retry later.
    CoreStarting,
    /// Core is alive but one or more mandatory subsystems failed.
    CoreDegraded,
    /// Core is up but a required subsystem is permanently failing.
    CoreUnavailable,
    /// mTLS / device authentication failed.
    AuthenticationFailed,
    /// Device identity is unknown, revoked or duplicate.
    DeviceUnauthorized,
    /// Replay-protected request rejected.
    ReplayDetected,
    /// Rate limit exceeded.
    RateLimited,
    /// Sentinel client daemon (dvpn-sentinel) is unavailable.
    SentinelUnavailable,
    /// Solana RPC unreachable or erroring.
    RpcUnavailable,
    /// Wallet missing, locked or malformed.
    WalletUnavailable,
    /// Insufficient funds for the requested operation.
    InsufficientFunds,
    /// Sentinel node list empty / node not found.
    NodeUnavailable,
    /// On-chain session no longer valid.
    SessionExpired,
    /// Tunnel interface could not be created / died.
    TunnelFailed,
    /// Underlying host networking failed (routes, DNS, firewall).
    NetworkUnavailable,
    /// Configuration failed schema validation.
    InvalidConfig,
    /// Request was well-formed but not executable in current state.
    Conflict,
    /// Anything else.
    Internal,
}

impl ErrorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CoreOffline => "core_offline",
            Self::CoreStarting => "core_starting",
            Self::CoreDegraded => "core_degraded",
            Self::CoreUnavailable => "core_unavailable",
            Self::AuthenticationFailed => "authentication_failed",
            Self::DeviceUnauthorized => "device_unauthorized",
            Self::ReplayDetected => "replay_detected",
            Self::RateLimited => "rate_limited",
            Self::SentinelUnavailable => "sentinel_unavailable",
            Self::RpcUnavailable => "rpc_unavailable",
            Self::WalletUnavailable => "wallet_unavailable",
            Self::InsufficientFunds => "insufficient_funds",
            Self::NodeUnavailable => "node_unavailable",
            Self::SessionExpired => "session_expired",
            Self::TunnelFailed => "tunnel_failed",
            Self::NetworkUnavailable => "network_unavailable",
            Self::InvalidConfig => "invalid_config",
            Self::Conflict => "conflict",
            Self::Internal => "internal",
        }
    }

    /// Exit code used by `dvpnctl`.  0 = success, 2..n distinguishable.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::CoreOffline => 10,
            Self::CoreStarting => 11,
            Self::CoreDegraded => 12,
            Self::CoreUnavailable => 13,
            Self::AuthenticationFailed => 20,
            Self::DeviceUnauthorized => 21,
            Self::ReplayDetected => 22,
            Self::RateLimited => 23,
            Self::SentinelUnavailable => 30,
            Self::RpcUnavailable => 31,
            Self::WalletUnavailable => 32,
            Self::InsufficientFunds => 33,
            Self::NodeUnavailable => 34,
            Self::SessionExpired => 40,
            Self::TunnelFailed => 41,
            Self::NetworkUnavailable => 42,
            Self::InvalidConfig => 50,
            Self::Conflict => 60,
            Self::Internal => 1,
        }
    }
}

/// Machine-readable error exchanged over the management API and printed by
/// the CLI with `--output json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DvpnError {
    pub kind: ErrorKind,
    pub message: String,
    /// Additional structured context (never secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    /// Component that produced the error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Retryable without user action?
    #[serde(default)]
    pub retryable: bool,
}

impl DvpnError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            details: None,
            source: None,
            retryable: false,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    pub fn retryable(mut self, yes: bool) -> Self {
        self.retryable = yes;
        self
    }

    pub fn core_offline() -> Self {
        Self::new(ErrorKind::CoreOffline, "Linux core is not running")
    }
}

impl fmt::Display for DvpnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for DvpnError {}

pub type Result<T> = std::result::Result<T, DvpnError>;

impl From<std::io::Error> for DvpnError {
    fn from(e: std::io::Error) -> Self {
        DvpnError::new(ErrorKind::Internal, format!("io error: {e}")).retryable(true)
    }
}

impl From<toml::de::Error> for DvpnError {
    fn from(e: toml::de::Error) -> Self {
        DvpnError::new(ErrorKind::InvalidConfig, format!("toml parse error: {e}"))
    }
}

impl From<toml::ser::Error> for DvpnError {
    fn from(e: toml::ser::Error) -> Self {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("toml serialize error: {e}"),
        )
    }
}

impl From<serde_json::Error> for DvpnError {
    fn from(e: serde_json::Error) -> Self {
        DvpnError::new(ErrorKind::Internal, format!("json error: {e}"))
    }
}
