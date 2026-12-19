//! EngineHandle — cheap-to-clone request front-end (API/CLI entry point).

use crate::actor::Actor;
use crate::parts::Parts;
use crate::state::{EnginePaths, PublicState};
use arc_swap::ArcSwap;
use dvpn_security::{AuditLog, DeviceRegistry};
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError, ErrorKind};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};

/// Commands processed by the single engine worker task.
pub enum EngineCmd {
    /// Management-protocol request (dispatched from the API/CLI).
    Request {
        req: ApiRequest,
        actor: Actor,
        reply: oneshot::Sender<ApiResponse>,
    },
    /// Background events (session watch, monitor probes, recovery timers).
    Event(EngineEvent),
    Shutdown,
}

/// Events fed into the worker by background tasks.
pub enum EngineEvent {
    /// Session usage/status refresh from the watch task.
    SessionUpdate { session: dvpn_shared::SessionInfo },
    /// The active session ended (expired/errored/stopped).
    SessionEnded { id: String, reason: String },
    /// One component health probe result.
    ComponentProbe {
        name: String,
        healthy: bool,
        detail: String,
    },
    /// A recovery timer fired: attempt to reconnect to `node`.
    RecoveryTick { node: Option<String> },
}

pub(crate) struct EngineShared {
    pub(crate) state: ArcSwap<PublicState>,
    pub(crate) started: Instant,
}

/// Cheap-to-clone engine front-end.
#[derive(Clone)]
pub struct EngineHandle {
    tx: mpsc::Sender<EngineCmd>,
    shared: Arc<EngineShared>,
    devices: Arc<DeviceRegistry>,
    audit: Arc<AuditLog>,
}

impl EngineHandle {
    /// Production engine: real Sentinel daemon (lazy dial), Solana RPC
    /// chain source and local tunnel probes.  Must be called from within a
    /// tokio runtime.
    pub fn spawn(config: dvpn_shared::DvpnConfig, paths: EnginePaths) -> Result<Self, DvpnError> {
        let parts = Parts::real(&config)?;
        Self::spawn_with_parts(config, paths, parts)
    }

    /// Test/embedding seam: replace the Sentinel daemon, chain source and
    /// tunnel probe with the given [`Parts`].
    pub fn spawn_with_parts(
        config: dvpn_shared::DvpnConfig,
        paths: EnginePaths,
        parts: Parts,
    ) -> Result<Self, DvpnError> {
        std::fs::create_dir_all(&paths.state_dir)?;
        let chain = (parts.chain_factory)(&config)?;
        let devices = Arc::new(DeviceRegistry::load_or_init(
            &paths.state_dir.join("devices.json"),
        )?);
        let audit = Arc::new(AuditLog::new(&paths.state_dir.join("audit.log")));
        let (tx, rx) = mpsc::channel::<EngineCmd>(256);
        let (event_tx, event_rx) = mpsc::channel::<EngineEvent>(256);
        let shared = Arc::new(EngineShared {
            state: ArcSwap::from_pointee(PublicState {
                network: config.network,
                ..PublicState::default()
            }),
            started: Instant::now(),
        });
        let ctx = Arc::new(crate::ctx::Ctx::new(
            shared.clone(),
            config,
            paths,
            parts,
            chain,
            devices.clone(),
            audit.clone(),
            event_tx,
        ));
        tokio::spawn(crate::worker::run(ctx, rx, event_rx));
        Ok(Self {
            tx,
            shared,
            devices,
            audit,
        })
    }

    /// Dispatch a management-protocol request (single entry point).
    pub async fn handle_request(&self, req: ApiRequest, actor: Actor) -> ApiResponse {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .tx
            .send(EngineCmd::Request {
                req,
                actor,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return ApiResponse::Error {
                error: DvpnError::new(ErrorKind::CoreOffline, "engine worker is not running"),
            };
        }
        match reply_rx.await {
            Ok(resp) => resp,
            Err(_) => ApiResponse::Error {
                error: DvpnError::new(ErrorKind::CoreOffline, "engine worker dropped the request"),
            },
        }
    }

    /// Read-only state snapshot (fast path, no worker round-trip).
    pub fn snapshot(&self) -> PublicState {
        self.shared.state.load_full().as_ref().clone()
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.shared.started.elapsed().as_secs()
    }

    /// Shared device registry (used by the API server for mTLS identity).
    pub fn devices(&self) -> Arc<DeviceRegistry> {
        self.devices.clone()
    }

    /// Shared audit log (used by the API server).
    pub fn audit(&self) -> Arc<AuditLog> {
        self.audit.clone()
    }

    /// Stop the worker (idempotent; an active session is disconnected first).
    pub async fn shutdown(&self) {
        let _ = self.tx.send(EngineCmd::Shutdown).await;
    }
}
