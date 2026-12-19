//! dvpn-engine — the ONLY component allowed to change VPN/core state.
//!
//! Everything else (CLI, API server, Windows app) observes or requests; the
//! engine owns the state machine, the Sentinel session lifecycle, network
//! reconciliation and recovery.  Public surface:
//! * [`EngineHandle`] — cheap-to-clone handle used by the API server and the
//!   daemon binary.
//! * `EngineHandle::handle_request` — the single dispatch entry for the whole
//!   management protocol (`dvpn_shared::ApiRequest` → `ApiResponse`).
//!
//! Architecture: `EngineHandle` forwards requests over an mpsc channel to a
//! single worker task that owns all mutable state (single-writer, no shared
//! locks).  Background tasks (session watch, monitor, recovery) feed events
//! into the same channel so state transitions stay serialized.

pub mod actor;
pub mod handle;
pub mod state;
pub mod worker;

pub use actor::Actor;
pub use handle::{EngineCmd, EngineEvent, EngineHandle};
pub use state::{EnginePaths, PublicState};
