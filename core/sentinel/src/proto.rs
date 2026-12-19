//! Generated protobuf/tonic code for `sentinel.daemon.v1`.
//!
//! Regenerated on every build by `build.rs` from `proto/daemon.proto`
//! (client stubs only). The types here are an implementation detail of this
//! crate; callers use the `dvpn_shared::types` values produced by
//! [`crate::convert`].

/// Wire-level types for the official Sentinel daemon gRPC API.
pub mod daemonv1 {
    include!(concat!(env!("OUT_DIR"), "/sentinel.daemon.v1.rs"));
}

pub use daemonv1::client_service_client::ClientServiceClient;
pub use daemonv1::daemon_service_client::DaemonServiceClient;
