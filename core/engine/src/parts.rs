//! Dependency-injection seams of the engine.
//!
//! The engine talks to three external worlds: the official Sentinel client
//! daemon ([`VpnDaemon`]), the Solana chain ([`ChainSource`]) and the local
//! tunnel interface ([`TunnelSource`]).  All three are traits so the
//! engine's state machine can be exercised end-to-end with deterministic
//! fakes.  The two timing knobs (`verify_timeout`, `watch_interval`) are
//! also injectable so tests do not have to wait real-world timeouts.

use std::sync::Arc;
use std::time::Duration;

use dvpn_net::TunnelStatus;
use dvpn_shared::{DvpnConfig, DvpnError};
use futures::future::BoxFuture;

pub type BoxFut<T> = BoxFuture<'static, Result<T, DvpnError>>;

/// How long a `connect` waits for the tunnel handshake to become fresh.
pub const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll cadence of the session watch task.
pub const DEFAULT_WATCH_INTERVAL: Duration = Duration::from_secs(5);

/// Creates (and dials) a [`VpnDaemon`] on demand.  Called lazily on the
/// first session operation and after the monitor declares the daemon
/// unreachable, so a daemon that comes up later than the core still works.
pub type VpnFactory = Arc<dyn Fn() -> BoxFut<Box<dyn crate::vpn::VpnDaemon>> + Send + Sync>;

/// Builds a [`ChainSource`] for one network environment (used at startup
/// and when the operator switches devnet/mainnet).
pub type ChainFactory = Arc<
    dyn Fn(&DvpnConfig) -> Result<Box<dyn crate::chain::ChainSource>, DvpnError> + Send + Sync,
>;

/// Read-only observation of the local tunnel interface.
pub trait TunnelSource: Send + Sync + 'static {
    fn status(&self, iface: &str) -> BoxFuture<'static, TunnelStatus>;
}

impl TunnelSource for RealTunnel {
    fn status(&self, iface: &str) -> BoxFuture<'static, TunnelStatus> {
        let iface = iface.to_string();
        Box::pin(async move { dvpn_net::tunnel_status(&iface).await })
    }
}

/// Production tunnel probe: parses `ip link` / `wg show <iface> dump`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealTunnel;

/// The full set of replaceable engine dependencies.
pub struct Parts {
    pub vpn_factory: VpnFactory,
    pub chain_factory: ChainFactory,
    pub tunnel: Arc<dyn TunnelSource>,
    /// How long a `connect` waits for the tunnel handshake (tests shrink
    /// this to milliseconds).
    pub verify_timeout: Duration,
    /// Poll cadence of the session watch task.
    pub watch_interval: Duration,
}

impl Parts {
    /// Production parts: real Sentinel daemon (lazy dial), real Solana RPC
    /// reader, real local tunnel probes, real timeouts.
    pub fn real(cfg: &DvpnConfig) -> Result<Self, DvpnError> {
        Ok(Self {
            vpn_factory: crate::vpn::vpn_factory(cfg)?,
            chain_factory: crate::chain::chain_factory(),
            tunnel: Arc::new(RealTunnel),
            verify_timeout: DEFAULT_VERIFY_TIMEOUT,
            watch_interval: DEFAULT_WATCH_INTERVAL,
        })
    }
}
