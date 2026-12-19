//! Data-plane verification for the daemon-owned tunnel.
//!
//! Per `docs/ARCHITECTURE.md` the engine moves from `ConnectedVerifying` to
//! `Connected` only when the data plane is proven alive. This module owns
//! the wireguard half of that proof: a FRESH peer handshake plus non-zero
//! byte counters. (The through-tunnel request half lives in the engine /
//! monitor layers.)

use dvpn_shared::DvpnError;

use crate::tunnel::tunnel_status;

/// Result of a data-plane verification pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DataPlaneVerification {
    /// Latest handshake is within the allowed age window.
    pub handshake_fresh: bool,
    /// At least one byte has been transferred (rx + tx > 0).
    pub traffic_seen: bool,
    /// `handshake_fresh && traffic_seen`.
    pub verified: bool,
    /// Human-readable summary (also used in diagnostics reports).
    pub detail: String,
}

/// Pure evaluation of a [`crate::tunnel::TunnelStatus`] snapshot.
///
/// * `verified = handshake_fresh && traffic_seen`;
/// * a missing interface fails every check;
/// * a handshake timestamp in the future counts as age 0 (tolerates clock
///   skew between host and node);
/// * a `None` handshake means "never handshaked" → not fresh.
pub fn evaluate(
    tunnel: &crate::tunnel::TunnelStatus,
    now_unix: i64,
    max_handshake_age_secs: u64,
) -> DataPlaneVerification {
    if !tunnel.exists {
        return DataPlaneVerification {
            handshake_fresh: false,
            traffic_seen: false,
            verified: false,
            detail: format!("tunnel interface '{}' does not exist", tunnel.interface),
        };
    }

    let mut reasons: Vec<String> = Vec::new();

    let handshake_fresh = match tunnel.latest_handshake_unix {
        None => {
            reasons.push("no peer handshake recorded yet".into());
            false
        }
        Some(handshake) => {
            let age_secs = (now_unix - handshake).max(0) as u64;
            let fresh = age_secs <= max_handshake_age_secs;
            if fresh {
                tracing::debug!(age_secs, max = max_handshake_age_secs, "handshake fresh");
            } else {
                reasons.push(format!(
                    "handshake {age_secs}s old (max {max_handshake_age_secs}s)"
                ));
            }
            fresh
        }
    };

    let traffic_seen = tunnel.rx_bytes.saturating_add(tunnel.tx_bytes) > 0;
    if traffic_seen {
        tracing::debug!(
            rx = tunnel.rx_bytes,
            tx = tunnel.tx_bytes,
            "tunnel traffic observed"
        );
    } else {
        reasons.push("no traffic transferred through the tunnel".into());
    }

    let verified = handshake_fresh && traffic_seen;
    let detail = if verified {
        format!(
            "data-plane verified: handshake fresh, rx/tx {}/{} bytes",
            tunnel.rx_bytes, tunnel.tx_bytes
        )
    } else {
        format!("data-plane NOT verified: {}", reasons.join("; "))
    };

    DataPlaneVerification {
        handshake_fresh,
        traffic_seen,
        verified,
        detail,
    }
}

/// Verify the live data plane of `iface`: observe the tunnel and evaluate
/// its handshake age and byte counters.
///
/// The observation itself never fails — a dead tunnel yields
/// `verified: false` with an explanatory `detail`, not an error. An `Err`
/// can only come from clock acquisition, which in practice cannot fail.
pub async fn verify_data_plane(
    iface: &str,
    max_handshake_age_secs: u64,
) -> Result<DataPlaneVerification, DvpnError> {
    let tunnel = tunnel_status(iface).await;
    let now_unix = unix_now();
    Ok(evaluate(&tunnel, now_unix, max_handshake_age_secs))
}

/// Current unix time in seconds (0 on clock-epoch failure).
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::TunnelStatus;

    fn status(exists: bool, handshake: Option<i64>, rx: u64, tx: u64) -> TunnelStatus {
        TunnelStatus {
            exists,
            interface: "dvpn-c0".into(),
            transport: "wireguard".into(),
            endpoint: Some("203.0.113.10:51820".into()),
            latest_handshake_unix: handshake,
            rx_bytes: rx,
            tx_bytes: tx,
            allowed_ips: vec!["0.0.0.0/0".into()],
        }
    }

    #[test]
    fn fresh_handshake_and_traffic_verifies() {
        let v = evaluate(&status(true, Some(990), 1000, 2000), 1000, 180);
        assert!(v.handshake_fresh);
        assert!(v.traffic_seen);
        assert!(v.verified);
        assert!(v.detail.contains("verified"));
    }

    #[test]
    fn stale_handshake_fails() {
        let v = evaluate(&status(true, Some(100), 1000, 2000), 1000, 180);
        assert!(!v.handshake_fresh);
        assert!(v.traffic_seen);
        assert!(!v.verified);
        assert!(v.detail.contains("900s old"));
    }

    #[test]
    fn zero_traffic_fails() {
        let v = evaluate(&status(true, Some(990), 0, 0), 1000, 180);
        assert!(v.handshake_fresh);
        assert!(!v.traffic_seen);
        assert!(!v.verified);
        assert!(v.detail.contains("no traffic"));
    }

    #[test]
    fn never_handshaked_fails() {
        let v = evaluate(&status(true, None, 500, 500), 1000, 180);
        assert!(!v.handshake_fresh);
        assert!(v.traffic_seen);
        assert!(!v.verified);
        assert!(v.detail.contains("no peer handshake"));
    }

    #[test]
    fn missing_interface_fails_everything() {
        let v = evaluate(&status(false, Some(990), 10, 10), 1000, 180);
        assert!(!v.handshake_fresh && !v.traffic_seen && !v.verified);
        assert!(v.detail.contains("does not exist"));
    }

    #[test]
    fn future_handshake_tolerated_as_fresh() {
        // clock skew: node/host clocks 60s apart
        let v = evaluate(&status(true, Some(1060), 10, 10), 1000, 180);
        assert!(v.handshake_fresh);
        assert!(v.verified);
    }

    #[test]
    fn boundary_age_is_fresh() {
        let v = evaluate(&status(true, Some(820), 10, 10), 1000, 180);
        assert!(v.handshake_fresh);
    }
}
