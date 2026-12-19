//! Engine state types shared between the handle and the worker.

use dvpn_shared::{
    CoreState, DvpnConfig, NetworkEnv, NodeEntry, OperationalState, SessionInfo, VpnState,
};
use std::path::PathBuf;

/// Where persistent engine state lives.
#[derive(Debug, Clone)]
pub struct EnginePaths {
    /// e.g. /var/lib/dvpn
    pub state_dir: PathBuf,
    /// e.g. /etc/dvpn/config.toml
    pub config_path: PathBuf,
}

/// The public, snapshotable state (rendered into `StatusSnapshot`).
#[derive(Debug, Clone)]
pub struct PublicState {
    pub core: CoreState,
    pub vpn: VpnState,
    pub operational: OperationalState,
    pub message: String,
    pub error_code: Option<String>,
    pub session: Option<SessionInfo>,
    pub node: Option<NodeEntry>,
    pub network: NetworkEnv,
}

impl Default for PublicState {
    fn default() -> Self {
        Self {
            core: CoreState::CoreStarting,
            vpn: VpnState::Disconnected,
            operational: OperationalState::CoreStarting,
            message: String::new(),
            error_code: None,
            session: None,
            node: None,
            network: DvpnConfig::default().network,
        }
    }
}
