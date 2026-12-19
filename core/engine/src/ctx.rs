//! Worker context: every piece of mutable engine state.  Owned by the
//! single worker task; probe/watch tasks only read through the shared
//! handles or feed events back through the channel.

use std::sync::Arc;
use std::time::Duration;

use dvpn_security::{AuditLog, DeviceRegistry};
use dvpn_shared::protocol::LogEntry;
use dvpn_shared::types::{
    ComponentHealth, ConnectivityResult, NodeEntry, RecoveryEvent, SessionInfo,
};
use dvpn_shared::{CoreState, DvpnConfig, DvpnError, OperationalState, VpnState};
use parking_lot::{Mutex, RwLock};
use tokio::sync::mpsc;

use crate::chain::ChainSource;
use crate::handle::{EngineEvent, EngineShared};
use crate::history::{HistoryStore, Metrics};
use crate::parts::{ChainFactory, Parts, TunnelSource, VpnFactory};
use crate::state::EnginePaths;
use crate::vpn::VpnDaemon;

/// The active (or being-established) session with the context the engine
/// needs to manage it.
#[derive(Debug, Clone)]
pub(crate) struct ActiveSession {
    pub session: SessionInfo,
    pub node: NodeEntry,
    /// Tunnel interface owned by the Sentinel daemon (e.g. `dvpn-c0`).
    pub iface: String,
    pub started_unix: i64,
}

/// Which network-reconciliation layers the engine has applied.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct NetApplied {
    pub excludes: bool,
    pub firewall: bool,
    pub dns: bool,
}

/// Recovery supervisor state (single-flight by construction: only the
/// worker and its timers touch it, always through the worker loop).
#[derive(Debug, Default)]
pub(crate) struct RecoveryState {
    pub attempts: u32,
    pub recovering: bool,
    pub last_node: Option<String>,
}

pub(crate) struct Ctx {
    pub shared: Arc<EngineShared>,
    pub cfg: RwLock<DvpnConfig>,
    pub paths: EnginePaths,
    pub vpn_factory: VpnFactory,
    pub chain_factory: ChainFactory,
    pub tunnel: Arc<dyn TunnelSource>,
    /// How long `connect` waits for a fresh tunnel handshake.
    pub verify_timeout: Duration,
    /// Poll cadence of the session watch task.
    pub watch_interval: Duration,
    /// Lazily dialed daemon client; reset to `None` whenever the monitor
    /// sees it unreachable so the next use re-dials.
    pub vpn: RwLock<Option<Arc<dyn VpnDaemon>>>,
    pub chain: RwLock<Arc<dyn ChainSource>>,
    pub devices: Arc<DeviceRegistry>,
    pub audit: Arc<AuditLog>,
    pub history: Mutex<HistoryStore>,
    pub metrics: Arc<Metrics>,
    pub health: RwLock<Vec<ComponentHealth>>,
    pub conn: Mutex<Option<ActiveSession>>,
    pub net_applied: Mutex<NetApplied>,
    pub recovery: Mutex<RecoveryState>,
    pub recovery_events: Mutex<Vec<RecoveryEvent>>,
    pub log_ring: Mutex<Vec<LogEntry>>,
    pub last_connectivity: Mutex<Vec<ConnectivityResult>>,
    pub event_tx: mpsc::Sender<EngineEvent>,
}

impl Ctx {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        shared: Arc<EngineShared>,
        config: DvpnConfig,
        paths: EnginePaths,
        parts: Parts,
        chain: Box<dyn ChainSource>,
        devices: Arc<DeviceRegistry>,
        audit: Arc<AuditLog>,
        event_tx: mpsc::Sender<EngineEvent>,
    ) -> Self {
        let history = Mutex::new(HistoryStore::load(&paths.state_dir.join("history.json")));
        Self {
            shared,
            cfg: RwLock::new(config),
            paths,
            vpn_factory: parts.vpn_factory,
            chain_factory: parts.chain_factory,
            tunnel: parts.tunnel,
            verify_timeout: parts.verify_timeout,
            watch_interval: parts.watch_interval,
            vpn: RwLock::new(None),
            chain: RwLock::new(Arc::from(chain)),
            devices,
            audit,
            history,
            metrics: Arc::new(Metrics::new()),
            health: RwLock::new(Vec::new()),
            conn: Mutex::new(None),
            net_applied: Mutex::new(NetApplied::default()),
            recovery: Mutex::new(RecoveryState::default()),
            recovery_events: Mutex::new(Vec::new()),
            log_ring: Mutex::new(Vec::new()),
            last_connectivity: Mutex::new(Vec::new()),
            event_tx,
        }
    }

    /// Full state transition (single-writer: only call from the worker).
    pub(crate) fn set_state(
        &self,
        core: CoreState,
        vpn: VpnState,
        operational: OperationalState,
        message: &str,
        error_code: Option<&str>,
    ) {
        let session = self.conn.lock().as_ref().map(|c| c.session.clone());
        let node = self.conn.lock().as_ref().map(|c| c.node.clone());
        let network = self.cfg.read().network;
        self.shared.state.store(Arc::new(crate::state::PublicState {
            core,
            vpn,
            operational,
            message: message.to_string(),
            error_code: error_code.map(str::to_string),
            session,
            node,
            network,
        }));
        self.push_log("info", "engine", message);
        tracing::info!(?core, ?vpn, "{message}");
    }

    /// Partial transition: keep core/operational, change the VPN state.
    pub(crate) fn set_vpn(&self, vpn: VpnState, message: &str) {
        let st = self.shared.state.load_full();
        let mut next = st.as_ref().clone();
        next.vpn = vpn;
        next.message = message.to_string();
        self.shared.state.store(Arc::new(next));
        self.push_log("info", "engine", message);
    }

    /// Partial transition: keep the VPN state, change core health.
    pub(crate) fn set_core(&self, core: CoreState, message: &str) {
        let st = self.shared.state.load_full();
        let mut next = st.as_ref().clone();
        next.core = core;
        next.operational = match core {
            CoreState::CoreReady => OperationalState::CoreReady,
            CoreState::CoreDegraded => OperationalState::CoreDegraded,
            CoreState::CoreUnavailable => OperationalState::CoreUnavailable,
            CoreState::CoreOffline => OperationalState::CoreOffline,
            CoreState::CoreStarting => OperationalState::CoreStarting,
        };
        next.message = message.to_string();
        self.shared.state.store(Arc::new(next));
        self.push_log("info", "engine", message);
    }

    /// Bounded in-memory log ring surfaced by `GetLogs`.
    pub(crate) fn push_log(&self, level: &str, component: &str, message: &str) {
        let mut ring = self.log_ring.lock();
        ring.push(LogEntry {
            timestamp_unix: chrono::Utc::now().timestamp(),
            level: level.to_string(),
            component: component.to_string(),
            message: message.to_string(),
        });
        let len = ring.len();
        if len > 500 {
            ring.drain(0..len - 500);
        }
    }

    /// Feed a component probe result back into the worker loop.
    pub(crate) fn send_probe(&self, name: &str, healthy: bool, detail: String) {
        let _ = self.event_tx.try_send(EngineEvent::ComponentProbe {
            name: name.to_string(),
            healthy,
            detail,
        });
    }

    /// The tunnel interface name for the configured Sentinel instance
    /// (`dvpn-c0` for instance `c0`).
    pub(crate) fn tunnel_iface(&self) -> String {
        let cfg = self.cfg.read();
        dvpn_sentinel::DaemonEndpoint::new(
            cfg.sentinel.state_root.clone(),
            cfg.sentinel.instance.clone(),
        )
        .map(|e| e.interface())
        .unwrap_or_else(|_| "dvpn-c0".to_string())
    }

    /// Dial the daemon if we do not have a live handle.
    pub(crate) async fn ensure_vpn(&self) -> Result<Arc<dyn VpnDaemon>, DvpnError> {
        if let Some(vpn) = self.vpn.read().clone() {
            return Ok(vpn);
        }
        let factory = self.vpn_factory.clone();
        let vpn: Arc<dyn VpnDaemon> = Arc::from(factory().await?);
        *self.vpn.write() = Some(vpn.clone());
        Ok(vpn)
    }

    /// Effective escrow for a new channel: the request value wins, `0`
    /// means "use the configuration default".
    pub(crate) fn effective_escrow(&self, requested: u64) -> u64 {
        if requested > 0 {
            requested
        } else {
            self.cfg.read().sentinel.default_escrow_base_units
        }
    }

    /// Default payment mode from the configuration.
    pub(crate) fn default_mode(&self) -> dvpn_shared::protocol::PaymentMode {
        match dvpn_sentinel::PaymentMode::parse(&self.cfg.read().sentinel.payment_mode) {
            Some(dvpn_sentinel::PaymentMode::Stream) => {
                dvpn_shared::protocol::PaymentMode::Stream
            }
            _ => dvpn_shared::protocol::PaymentMode::Voucher,
        }
    }

    /// Recovery backoff for attempt N (exponential, capped at the config
    /// maximum).
    pub(crate) fn backoff_secs(&self, attempt: u32) -> u64 {
        let cfg = self.cfg.read().monitor.recovery.clone();
        let shift = attempt.saturating_sub(1).min(16);
        cfg.backoff_start_secs
            .saturating_mul(1u64 << shift)
            .min(cfg.backoff_max_secs)
    }
}

/// A handshake older than this (seconds) counts as stale.
pub(crate) const HANDSHAKE_MAX_AGE_SECS: u64 = 180;
