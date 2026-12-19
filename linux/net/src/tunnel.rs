//! Tunnel status OBSERVATION for the interface owned by the official
//! Sentinel daemon.
//!
//! The interface (`dvpn-c0`) is created, routed and torn down by
//! `sentinel-dvpnd@c0`. dvpn-net never creates or configures it — it only
//! reads `ip link show` / `wg show dump` to answer "is the tunnel up and
//! moving packets". For non-wireguard transports (amnezia/v2ray/xray/
//! hysteria2) `wg` cannot describe the interface and the transport is
//! reported as `unknown`; data-plane verification then has to rely on the
//! engine-level through-tunnel probe.

use crate::exec::run_cmd;

/// Transport value when `wg` cannot describe the interface.
pub const TRANSPORT_UNKNOWN: &str = "unknown";
/// Transport value when `wg show <iface> dump` parsed successfully.
pub const TRANSPORT_WIREGUARD: &str = "wireguard";

/// Observed state of the daemon-owned tunnel interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelStatus {
    /// `false` when `ip link show <iface>` finds no such interface.
    pub exists: bool,
    /// Interface name that was queried.
    pub interface: String,
    /// Best-effort transport label: `wireguard`, `unknown`.
    pub transport: String,
    /// Peer endpoint `host:port` from the wireguard dump, when known.
    pub endpoint: Option<String>,
    /// Unix seconds of the latest peer handshake; `None` = never / unknown.
    pub latest_handshake_unix: Option<i64>,
    /// Received bytes through the tunnel.
    pub rx_bytes: u64,
    /// Transmitted bytes through the tunnel.
    pub tx_bytes: u64,
    /// Allowed-IPs of the (first) wireguard peer.
    pub allowed_ips: Vec<String>,
}

/// Parsed fields of `wg show <iface> dump` (first peer).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgDump {
    /// Peer endpoint `host:port`.
    pub endpoint: Option<String>,
    /// Peer Allowed-IPs (one entry per CIDR).
    pub allowed_ips: Vec<String>,
    /// Unix seconds of the latest handshake; `None` = never.
    pub latest_handshake_unix: Option<i64>,
    /// Received bytes from the peer.
    pub rx_bytes: u64,
    /// Transmitted bytes to the peer.
    pub tx_bytes: u64,
}

/// Observe the tunnel interface without ever touching it.
///
/// * interface missing → `exists: false` (all counters default, transport
///   reported as [`TRANSPORT_UNKNOWN`]);
/// * interface present, `wg` missing or the transport is not wireguard →
///   `exists: true`, `transport: "unknown"`;
/// * wireguard tunnel → `transport: "wireguard"` plus endpoint, handshake
///   age, byte counters and allowed-ips from the dump.
///
/// This function never fails: any tool failure degrades to a status with
/// sensible defaults.
pub async fn tunnel_status(iface: &str) -> TunnelStatus {
    let mut status = TunnelStatus {
        interface: iface.to_string(),
        transport: TRANSPORT_UNKNOWN.to_string(),
        ..TunnelStatus::default()
    };

    let link = run_cmd(&["ip", "link", "show", iface]).await;
    if let Err(e) = link {
        tracing::debug!(iface, error = %e, "tunnel interface not present");
        return status;
    }
    status.exists = true;

    match run_cmd(&["wg", "show", iface, "dump"]).await {
        Ok(dump) => {
            if let Some(parsed) = parse_wg_dump(&dump) {
                tracing::debug!(iface, endpoint = ?parsed.endpoint, rx = parsed.rx_bytes, tx = parsed.tx_bytes, "wireguard tunnel observed");
                status.transport = TRANSPORT_WIREGUARD.to_string();
                status.endpoint = parsed.endpoint;
                status.allowed_ips = parsed.allowed_ips;
                status.latest_handshake_unix = parsed.latest_handshake_unix;
                status.rx_bytes = parsed.rx_bytes;
                status.tx_bytes = parsed.tx_bytes;
            } else {
                tracing::debug!(iface, "wg dump unparseable; transport unknown");
            }
        }
        Err(e) => {
            tracing::debug!(iface, error = %e, "wg tool unavailable or non-wireguard transport");
        }
    }
    status
}

/// Parse the TAB-separated `wg show <iface> dump` format.
///
/// Layout: line 1 is the interface record (private-key, public-key,
/// listen-port, fwmark); every following line is a peer record (public-key,
/// preshared-key, endpoint, allowed-ips, latest-handshake, rx, tx,
/// persistent-keepalive). The FIRST peer line wins — a client tunnel has
/// exactly one peer. wg encodes empty peer fields as `(none)`/`0`, which
/// map to `None`/zero here.
///
/// Returns `None` when the output is empty or the interface line does not
/// have the documented four fields.
pub fn parse_wg_dump(output: &str) -> Option<WgDump> {
    let mut lines = output.lines();
    let interface_line = lines.next()?;
    let interface_fields: Vec<&str> = interface_line.split('\t').collect();
    if interface_fields.len() < 4 {
        tracing::debug!(
            fields = interface_fields.len(),
            "wg dump interface line malformed"
        );
        return None;
    }

    for line in lines {
        let peer: Vec<&str> = line.split('\t').collect();
        if peer.len() < 7 {
            tracing::debug!(fields = peer.len(), "wg dump peer line malformed; skipping");
            continue;
        }
        return Some(WgDump {
            endpoint: optional_field(field(&peer, 2)),
            allowed_ips: parse_allowed_ips(field(&peer, 3)),
            latest_handshake_unix: parse_handshake(field(&peer, 4)),
            rx_bytes: field(&peer, 5).parse::<u64>().unwrap_or(0),
            tx_bytes: field(&peer, 6).parse::<u64>().unwrap_or(0),
        });
    }
    // Interface exists but has no peers yet.
    Some(WgDump::default())
}

/// `field(&peer, i)` with bounds-safe fallback (empty string).
fn field<'a>(record: &[&'a str], index: usize) -> &'a str {
    record.get(index).copied().unwrap_or("")
}

/// Map wg's placeholder values to `None`.
fn optional_field(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed == "(none)" {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Allowed-IPs are comma-separated inside one TAB field.
fn parse_allowed_ips(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "(none)")
        .map(str::to_string)
        .collect()
}

/// Handshake is unix seconds; wg reports `0` for "never".
fn parse_handshake(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return None;
    }
    trimmed.parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALISTIC_DUMP: &str = "6Xy8PKYcL4Wx9d2mQ1sT7vB3nJ5hK0zR8aF2eD4uG6g=\tu8Xy8PKYcL4Wx9d2mQ1sT7vB3nJ5hK0zR8aF2eD4uG6g=\t51820\t0\n\
pEerPublicKeyBase64EncodedValueNoPadding1=\t(none)\t203.0.113.10:51820\t10.14.0.2/32,0.0.0.0/0\t1719888000\t123456\t789\n";

    #[test]
    fn parses_realistic_dump() {
        let parsed = parse_wg_dump(REALISTIC_DUMP).unwrap();
        assert_eq!(parsed.endpoint.as_deref(), Some("203.0.113.10:51820"));
        assert_eq!(parsed.latest_handshake_unix, Some(1719888000));
        assert_eq!(parsed.rx_bytes, 123456);
        assert_eq!(parsed.tx_bytes, 789);
        assert_eq!(
            parsed.allowed_ips,
            vec!["10.14.0.2/32".to_string(), "0.0.0.0/0".to_string()]
        );
    }

    #[test]
    fn interface_only_dump_has_no_peer() {
        let dump = "privkey=\tpubkey=\t51820\t0\n";
        let parsed = parse_wg_dump(dump).unwrap();
        assert_eq!(parsed, WgDump::default());
    }

    #[test]
    fn placeholder_fields_map_to_none() {
        let dump = "privkey=\tpubkey=\t51820\t0\npeer=\t(none)\t(none)\t(none)\t0\t0\t0\t0\n";
        let parsed = parse_wg_dump(dump).unwrap();
        assert_eq!(parsed, WgDump::default());
    }

    #[test]
    fn empty_or_malformed_output_is_none() {
        assert!(parse_wg_dump("").is_none());
        assert!(parse_wg_dump("\n\n").is_none());
        // Interface line must have 4 TAB fields.
        assert!(parse_wg_dump("only\tthree\tfields\n").is_none());
    }

    #[test]
    fn first_peer_wins_and_short_peer_lines_are_skipped() {
        let dump = "privkey=\tpubkey=\t51820\t0\n\
short\tline\n\
peerA=\tpsA=\t198.51.100.7:51820\t10.8.0.2/32\t1719888001\t1000\t2000\t25\n";
        let parsed = parse_wg_dump(dump).unwrap();
        assert_eq!(parsed.endpoint.as_deref(), Some("198.51.100.7:51820"));
        assert_eq!(parsed.rx_bytes, 1000);
        assert_eq!(parsed.tx_bytes, 2000);
    }
}
