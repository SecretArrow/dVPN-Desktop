//! One-shot health probe for a Sentinel daemon instance.
//!
//! `check` performs `DaemonService.GetVersion` over the instance unix socket
//! with a 5s budget and returns the daemon's build/network identity so the
//! caller can verify the daemon's network (`"devnet"`/`"mainnet"`) matches
//! the configured network before starting sessions.

use std::path::Path;

use dvpn_shared::Result;

use crate::client::SentinelClient;
pub use crate::convert::DaemonVersionInfo;
use crate::endpoint::is_valid_client_tag;

/// Probes the daemon at `socket_path` (e.g.
/// `/var/lib/sentinel-dvpn/c0/daemon.sock`) with `GetVersion`.
///
/// Fails with [`ErrorKind::SentinelUnavailable`](dvpn_shared::ErrorKind::SentinelUnavailable)
/// (retryable) when the daemon is down, unreachable, or too slow.
pub async fn check(socket_path: impl AsRef<Path>) -> Result<DaemonVersionInfo> {
    let socket = socket_path.as_ref().to_path_buf();
    let label = instance_label(socket.as_path());
    let client = SentinelClient::connect_socket(socket, label).await?;
    let version = client.version().await?;
    tracing::debug!(network = %version.network, tag = %version.tag, "sentinel daemon healthy");
    Ok(version)
}

/// Derives the diagnostics label from the socket's parent directory
/// (`<state_root>/c0/daemon.sock` -> `c0`); `"unknown"` for odd paths.
fn instance_label(socket: &Path) -> String {
    socket
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .filter(|tag| is_valid_client_tag(tag))
        .map(str::to_string)
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn check_fails_cleanly_without_daemon() {
        // Nothing listens on this socket; the connect must map to a
        // SentinelUnavailable error (not a panic) within the 5s budget.
        let err = check("/nonexistent/dvpn-sentinel-test.sock")
            .await
            .expect_err("no daemon on this socket");
        assert_eq!(err.kind, dvpn_shared::ErrorKind::SentinelUnavailable);
        assert!(err.retryable, "connect failures should be retryable");
        assert!(err.message.contains("/nonexistent/dvpn-sentinel-test.sock"));
    }

    #[test]
    fn instance_label_from_socket_path() {
        assert_eq!(
            instance_label(Path::new("/var/lib/sentinel-dvpn/c0/daemon.sock")),
            "c0"
        );
        assert_eq!(
            instance_label(Path::new("/var/lib/sentinel-dvpn/c12/daemon.sock")),
            "c12"
        );
        assert_eq!(instance_label(Path::new("/run/other.sock")), "unknown");
    }
}
