//! `dvpn-sentinel` — Rust gRPC client for the OFFICIAL Sentinel Solana dVPN
//! daemon plus client-instance lifecycle management.
//!
//! This crate never reimplements the Sentinel protocol: the official Go
//! daemon (`sentinel-dvpnd`, unit `sentinel-dvpnd@c<N>`) owns the protocol,
//! tunnels, payment channels and its own nftables kill-switch. We drive it
//! over its unix-socket gRPC API (`sentinel.daemon.v1`, see `proto/daemon.proto`)
//! and manage the instance lifecycle (init / systemd enable / health).
//!
//! Layout:
//! * [`DaemonEndpoint`] — instance addressing (socket path, unit, interface).
//! * [`SentinelClient`] — typed wrapper over `ClientService` + `DaemonService`
//!   returning `dvpn_shared::types` values and `DvpnError` everywhere.
//! * [`InstanceManager`] — runs the official `sentinel-dvpnd init` /
//!   `systemctl enable --now` binaries; never blocks on the daemon.
//! * [`health`] — one-shot `GetVersion` probe with a 5s timeout.
//!
//! Error contract: transport failures map to
//! [`ErrorKind::SentinelUnavailable`](dvpn_shared::ErrorKind::SentinelUnavailable)
//! (retryable), gRPC `FailedPrecondition` to `Conflict` (e.g. "a session is
//! already active"), `NotFound` to `NodeUnavailable` (start) or
//! `SessionExpired` (get/watch/stop), everything else to `Internal` with the
//! daemon message preserved. See `docs/protocol.md` for the full mapping.

pub mod convert;
pub mod endpoint;
pub mod health;
pub mod instance;
pub mod proto;

mod client;

pub use client::{SentinelClient, StopOutcome};
pub use convert::{Basis, PaymentMode, StartParams, TermsParams};
pub use endpoint::{DaemonEndpoint, DEFAULT_STATE_ROOT};
pub use health::{check, DaemonVersionInfo};

/// Default per-call gRPC timeout (mirrors the official CLI's `daemonCallTimeout`).
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 30;
/// Timeout for the one-shot health probe.
pub const HEALTH_TIMEOUT_SECS: u64 = 5;
