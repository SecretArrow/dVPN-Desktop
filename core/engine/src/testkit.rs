//! Deterministic fakes for tests and embedders.
//!
//! [`quiet_parts`] gives a fully offline engine: a daemon that answers
//! liveness but refuses sessions and a chain that is healthy but empty.
//! The API-server test suite uses it so its round-trip tests never touch
//! the network.

use std::sync::Arc;

use dvpn_sentinel::convert::DaemonVersionInfo;
use dvpn_sentinel::{StartParams, StopOutcome};
use dvpn_shared::protocol::RpcStatusInfo;
use dvpn_shared::types::{
    BalanceInfo, ChannelInfo, NodeEntry, SessionInfo, TicketInfo, TransactionInfo,
};
use dvpn_shared::{DvpnError, ErrorKind, NetworkEnv};

use crate::chain::ChainSource;
use crate::parts::{BoxFut, Parts};
use crate::vpn::VpnDaemon;

/// Daemon that answers `GetVersion` but refuses to start sessions.
pub struct QuietVpn;

impl VpnDaemon for QuietVpn {
    fn version(&self) -> BoxFut<DaemonVersionInfo> {
        Box::pin(async move { Ok(DaemonVersionInfo::default()) })
    }

    fn start_session(&self, _params: StartParams) -> BoxFut<SessionInfo> {
        Box::pin(async move {
            Err(DvpnError::new(
                ErrorKind::Conflict,
                "the quiet test daemon refuses sessions",
            )
            .with_source("testkit"))
        })
    }

    fn stop_session(&self, _id: &str) -> BoxFut<StopOutcome> {
        Box::pin(async move {
            Ok(StopOutcome {
                session: None,
                kill_switch_released: true,
                dns_revert_failed: false,
            })
        })
    }

    fn get_session(&self, _id: &str) -> BoxFut<SessionInfo> {
        Box::pin(async move {
            Err(DvpnError::new(
                ErrorKind::Conflict,
                "the quiet test daemon has no sessions",
            )
            .with_source("testkit"))
        })
    }

    fn list_sessions(&self) -> BoxFut<Vec<SessionInfo>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn list_channels(&self) -> BoxFut<Vec<ChannelInfo>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn list_tickets(&self) -> BoxFut<Vec<TicketInfo>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

/// Chain source that is healthy but has no nodes and no wallet.
pub struct QuietChain;

impl ChainSource for QuietChain {
    fn list_nodes(
        &self,
        _limit: usize,
        _country: Option<&str>,
        _protocol: Option<&str>,
    ) -> BoxFut<Vec<NodeEntry>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn get_node(&self, _address: &str) -> BoxFut<NodeEntry> {
        Box::pin(async move {
            Err(DvpnError::new(
                ErrorKind::NodeUnavailable,
                "the quiet chain has no nodes",
            )
            .with_source("testkit"))
        })
    }

    fn health(&self) -> BoxFut<RpcStatusInfo> {
        Box::pin(async move {
            Ok(RpcStatusInfo {
                network: NetworkEnv::Devnet,
                endpoint: "quiet://rpc".into(),
                healthy: true,
                slot: Some(1),
                latency_ms: Some(1),
                version: Some("quiet".into()),
            })
        })
    }

    fn wallet_balances(&self, _owner: &str) -> BoxFut<BalanceInfo> {
        Box::pin(async move {
            Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "the quiet chain has no wallet",
            )
            .with_source("testkit"))
        })
    }

    fn wallet_delegate(&self, _owner: &str) -> BoxFut<Option<(String, u64)>> {
        Box::pin(async move { Ok(None) })
    }

    fn transactions(&self, _owner: &str, _limit: u16) -> BoxFut<Vec<TransactionInfo>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn rpc_url(&self) -> String {
        "quiet://rpc".into()
    }
}

/// Fully offline parts: sentinel healthy-but-idle, chain healthy-but-empty,
/// real (harmless: interface missing) tunnel probes.
pub fn quiet_parts() -> Parts {
    Parts {
        vpn_factory: Arc::new(|| {
            Box::pin(async move {
                Ok(Box::new(QuietVpn) as Box<dyn VpnDaemon>)
            })
        }),
        chain_factory: Arc::new(|_cfg| {
            Ok(Box::new(QuietChain) as Box<dyn ChainSource>)
        }),
        tunnel: Arc::new(crate::parts::RealTunnel),
        verify_timeout: std::time::Duration::from_millis(200),
        watch_interval: std::time::Duration::from_millis(200),
    }
}
