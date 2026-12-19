//! The VPN-daemon seam: what the engine needs from the official Sentinel
//! client daemon, expressed as a trait so tests can inject deterministic
//! fakes (see [`crate::testkit`]).
//!
//! Every method returns a boxed future because the engine holds the daemon
//! behind `Arc<dyn VpnDaemon>` and calls it from several tasks (worker,
//! probes, session watch).

use std::sync::Arc;

use dvpn_sentinel::{DaemonEndpoint, SentinelClient, StartParams, StopOutcome};
use dvpn_shared::types::{ChannelInfo, SessionInfo, TicketInfo};
use dvpn_shared::{DvpnConfig, DvpnError};
use futures::future::BoxFuture;

use crate::parts::BoxFut;

use dvpn_sentinel::DaemonVersionInfo;

/// The official Sentinel client daemon as the engine sees it.
pub trait VpnDaemon: Send + Sync + 'static {
    /// `DaemonService.GetVersion` — liveness + daemon identity.
    fn version(&self) -> BoxFut<DaemonVersionInfo>;

    /// `ClientService.StartSession` — reserve a session with a node.
    fn start_session(&self, params: StartParams) -> BoxFut<SessionInfo>;

    /// `ClientService.StopSession` — end a session; the outcome reports
    /// whether the daemon released its kill-switch and reverted DNS.
    fn stop_session(&self, id: &str) -> BoxFut<StopOutcome>;

    /// `ClientService.GetSession` — poll one session.
    fn get_session(&self, id: &str) -> BoxFut<SessionInfo>;

    /// `ClientService.GetSessions` — all sessions of this client instance.
    fn list_sessions(&self) -> BoxFut<Vec<SessionInfo>>;

    /// `ClientService.GetChannels` — payment channels.
    fn list_channels(&self) -> BoxFut<Vec<ChannelInfo>>;

    /// `ClientService.GetTickets` — access tickets.
    fn list_tickets(&self) -> BoxFut<Vec<TicketInfo>>;
}

impl VpnDaemon for SentinelClient {
    fn version(&self) -> BoxFut<DaemonVersionInfo> {
        let client = self.clone();
        Box::pin(async move { client.version().await })
    }

    fn start_session(&self, params: StartParams) -> BoxFut<SessionInfo> {
        let client = self.clone();
        Box::pin(async move { client.start_session(params).await })
    }

    fn stop_session(&self, id: &str) -> BoxFut<StopOutcome> {
        let client = self.clone();
        let id = id.to_string();
        Box::pin(async move { client.stop_session(&id).await })
    }

    fn get_session(&self, id: &str) -> BoxFut<SessionInfo> {
        let client = self.clone();
        let id = id.to_string();
        Box::pin(async move { client.get_session(&id).await })
    }

    fn list_sessions(&self) -> BoxFut<Vec<SessionInfo>> {
        let client = self.clone();
        Box::pin(async move { client.list_sessions().await })
    }

    fn list_channels(&self) -> BoxFut<Vec<ChannelInfo>> {
        let client = self.clone();
        Box::pin(async move { client.list_channels().await })
    }

    fn list_tickets(&self) -> BoxFut<Vec<TicketInfo>> {
        let client = self.clone();
        Box::pin(async move { client.list_tickets().await })
    }
}

/// Production factory: dials the official daemon over its per-instance unix
/// socket on each call.  Failures map to `SentinelUnavailable` (retryable),
/// so the engine degrades instead of dying when the daemon is momentarily
/// down.
pub fn vpn_factory(cfg: &DvpnConfig) -> Result<crate::parts::VpnFactory, DvpnError> {
    // Validate the endpoint shape eagerly so config errors surface at
    // startup rather than on the first session attempt.
    DaemonEndpoint::new(cfg.sentinel.state_root.clone(), cfg.sentinel.instance.clone())?;

    let state_root = cfg.sentinel.state_root.clone();
    let instance = cfg.sentinel.instance.clone();
    Ok(Arc::new(move || {
        let state_root = state_root.clone();
        let instance = instance.clone();
        Box::pin(async move {
            let endpoint = DaemonEndpoint::new(state_root, instance)?;
            let client = SentinelClient::connect(&endpoint).await?;
            Ok(Box::new(client) as Box<dyn VpnDaemon>)
        })
    }))
}
