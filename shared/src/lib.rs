//! dvpn-shared — the single source of truth for cross-component contracts.
//!
//! Every crate in the workspace (Linux core, CLI, API server, Windows app and
//! Windows service) codes against the types defined here.  Changing a type in
//! this crate is an architecture-level decision and must be reflected in
//! `docs/protocol.md` and the management protocol version.

pub mod config;
pub mod error;
pub mod protocol;
pub mod states;
pub mod types;

pub use config::{DnsPolicy, DvpnConfig, RoutingMode};
pub use error::{DvpnError, ErrorKind, Result};
pub use protocol::{ApiEnvelope, ApiRequest, ApiResponse, PROTOCOL_VERSION};
pub use states::{AuthState, CoreState, NetworkEnv, OperationalState, StatusSnapshot, VpnState};
pub use types::*;
