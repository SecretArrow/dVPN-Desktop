//! dvpn-engine — the ONLY component allowed to change VPN/core state.
//!
//! Everything else (CLI, API server, Windows app) observes or requests; the
//! engine owns the state machine, the Sentinel session lifecycle, network
//! reconciliation and recovery.  Public surface:
//! * [`EngineHandle`] — cheap-to-clone handle used by the API server and the
//!   daemon binary.
//! * `EngineHandle::handle_request` — the single dispatch entry for the whole
//!   management protocol (`dvpn_shared::ApiRequest` → `ApiResponse`).
//! * [`Parts`] / [`testkit`] — dependency-injection seams used by tests and
//!   embedders to replace the Sentinel daemon, the Solana chain source and
//!   the tunnel probe with deterministic fakes.
//!
//! Architecture: `EngineHandle` forwards requests over an mpsc channel to a
//! single worker task that owns all mutable state (single-writer, no shared
//! locks).  Background tasks (session watch, monitor probes, recovery
//! timers) feed [`EngineEvent`]s into the same channel so state transitions
//! stay serialized.

pub mod actor;
pub mod chain;
pub mod handle;
pub mod parts;
pub mod state;
pub mod testkit;
pub mod vpn;

pub(crate) mod ctx;
pub(crate) mod dispatch;
pub(crate) mod events;
pub(crate) mod history;
pub(crate) mod probe;
pub(crate) mod session;
pub(crate) mod worker;

pub use actor::Actor;
pub use handle::{EngineCmd, EngineEvent, EngineHandle};
pub use parts::{BoxFut, Parts};
pub use state::{EnginePaths, PublicState};
