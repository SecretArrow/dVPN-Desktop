//! EngineHandle — cheap-to-clone request front-end (API/CLI entry point).

use crate::actor::Actor;
use crate::state::{EnginePaths, PublicState};
use arc_swap::ArcSwap;
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError, ErrorKind};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

/// Commands processed by the single engine worker task.
pub enum EngineCmd {
    /// Management-protocol request (dispatched from the API/CLI).
    Request {
        req: ApiRequest,
        actor: Actor,
        reply: oneshot::Sender<ApiResponse>,
    },
    /// Background events (session watch, monitor, recovery).
    Event(EngineEvent),
    Shutdown,
}

/// Events fed into the worker by background tasks.
pub enum EngineEvent {
    SessionUpdate { session: dvpn_shared::SessionInfo },
    SessionEnded { id: String, reason: String },
    ComponentProbe { name: String, healthy: bool, detail: String },
}

pub(crate) struct EngineShared {
    pub(crate) state: ArcSwap<PublicState>,
    pub(crate) started: std::time::Instant,
}

#[derive(Clone)]
pub struct EngineHandle {
    tx: mpsc::Sender<EngineCmd>,
    shared: Arc<EngineShared>,
}

impl EngineHandle {
    pub(crate) fn from_parts(tx: mpsc::Sender<EngineCmd>, shared: Arc<EngineShared>) -> Self {
        Self { tx, shared }
    }
}

impl EngineHandle {
    /// Spawn the engine worker and return a handle.
    ///
    /// `paths.state_dir` is created if missing.  The worker runs until
    /// [`EngineHandle::shutdown`] or the channel closes.
    pub fn spawn(
        config: dvpn_shared::DvpnConfig,
        paths: EnginePaths,
    ) -> Result<Self, DvpnError> {
        std::fs::create_dir_all(&paths.state_dir)?;
        let (tx, rx) = mpsc::channel(64);
        let shared = Arc::new(EngineShared {
            state: ArcSwap::from_pointee(PublicState {
                network: config.network,
                ..PublicState::default()
            }),
            started: std::time::Instant::now(),
        });
        let worker_shared = shared.clone();
        tokio::spawn(async move {
            crate::worker::run(rx, worker_shared, config, paths).await;
        });
        Ok(Self { tx, shared })
    }

    /// Dispatch a management-protocol request (single entry point).
    pub async fn handle_request(&self, req: ApiRequest, actor: Actor) -> ApiResponse {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(EngineCmd::Request { req, actor, reply: reply_tx }).await.is_err() {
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

    pub async fn shutdown(&self) {
        let _ = self.tx.send(EngineCmd::Shutdown).await;
    }
}
