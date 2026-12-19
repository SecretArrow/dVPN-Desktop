//! Leak-protection firewall rules in OUR OWN nftables table.
//!
//! The official `sentinel-dvpnd` daemon creates and owns the tunnel
//! interface and its kill-switch table. This module owns a SEPARATE table
//! `inet dvpn_mgmt` and NEVER touches the daemon's table:
//!
//! * no `flush ruleset` anywhere (that would wipe the daemon's rules);
//! * the output hook chain has `policy accept` — we only APPEND specific
//!   drop rules, so deleting our table always restores plain host
//!   networking and a bug here can never wedge the host;
//! * ORDERING GUARANTEE: every accept (loopback, tunnel oifname, DHCP,
//!   link-local, management CIDRs, RPC endpoints) is rendered STRICTLY
//!   BEFORE every drop (plain-DNS block, IPv6 egress block). The
//!   `ruleset_order_safety` unit test asserts this.
//!
//! The `meta nfproto ipv6 drop` rule is correct ONLY when the tunnel
//! carries no IPv6 traffic: the engine sets `block_ipv6_egress = true`
//! only when `routing.ipv6 = false`. Because the `oifname <tunnel>`
//! accept comes first, tunnel IPv6 would still pass — with IPv6 disabled
//! there is none, so the rule blocks exactly the IPv6 leak path
//! (out the physical interface).

use std::net::IpAddr;
use std::net::ToSocketAddrs;
use std::time::Duration;

use dvpn_shared::config::parse_cidr;
use dvpn_shared::Result;

use crate::exec::{run_cmd, run_cmd_ignore_missing, run_cmd_stdin};

/// Name of OUR nftables table (never the daemon's).
pub const NFT_TABLE: &str = "dvpn_mgmt";
/// Per-hostname DNS resolution timeout.
const RESOLVE_TIMEOUT_SECS: u64 = 10;
/// Error-source tag.
const ERROR_SOURCE: &str = "dvpn-net";

/// What the management firewall must exempt (accept) and block (drop).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallSpec {
    /// Tunnel interface created by the official daemon (e.g. `dvpn-c0`).
    /// Empty → no tunnel accept rule is rendered.
    pub tunnel_iface: String,
    /// Management CIDRs always reachable (routing.management_cidrs):
    /// keeps LAN/management access alive while protected.
    pub allow_cidrs: Vec<String>,
    /// Resolved Solana RPC endpoint addresses (chain access must never be
    /// firewalled off, or recovery wedges the host).
    pub rpc_addresses: Vec<IpAddr>,
    /// Drop plain-text DNS (udp/tcp 53) outside tunnel/lo/rpc exemptions.
    pub block_plain_dns: bool,
    /// Drop IPv6 egress; ONLY set when `routing.ipv6 = false` (see module
    /// docs — the tunnel must carry no IPv6 for this to be correct).
    pub block_ipv6_egress: bool,
}

/// Render the complete `table inet dvpn_mgmt` ruleset as nftables text.
///
/// Idempotent re-apply form: the file first declares the table (a no-op
/// when it already exists) and immediately deletes it — so the `delete`
/// always succeeds — then recreates it in full from the spec.
///
/// Rule order (load-bearing, asserted by tests):
/// `policy accept` → accepts: `oif lo`, `oifname <tunnel>`, DHCP ports,
/// IPv4/IPv6 link-local, allow_cidrs, rpc_addresses → drops:
/// `udp/tcp dport 53` (only when `block_plain_dns`),
/// `meta nfproto ipv6` (only when `block_ipv6_egress`).
///
/// Invalid allow CIDRs are skipped with a warning (config validation
/// rejects them earlier); everything else renders verbatim.
pub fn render_ruleset(spec: &FirewallSpec) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("# dvpn management ruleset (table inet dvpn_mgmt) — OWNED by dvpn-net.\n");
    out.push_str("# NEVER flushes the whole ruleset: the official sentinel-dvpnd daemon\n");
    out.push_str("# owns a separate kill-switch table that must survive our re-apply.\n");
    out.push_str("# policy stays accept; we only append drop rules AFTER every accept,\n");
    out.push_str("# so `nft delete table inet dvpn_mgmt` always restores the host.\n");
    out.push_str("table inet dvpn_mgmt\ndelete table inet dvpn_mgmt\n\n");
    out.push_str("table inet dvpn_mgmt {\n\tchain output {\n");
    out.push_str("\t\ttype filter hook output priority 0; policy accept;\n\n");

    out.push_str(
        "\t\t# --- accepts: loopback / tunnel / dhcp / link-local / management / rpc ---\n",
    );
    out.push_str(
        "\t\t# --- (MUST precede every drop rule below)                             ---\n",
    );
    out.push_str("\t\toif \"lo\" accept comment \"loopback\"\n");
    if !spec.tunnel_iface.is_empty() {
        out.push_str(&format!(
            "\t\toifname \"{}\" accept comment \"tunnel egress always allowed\"\n",
            spec.tunnel_iface
        ));
    }
    out.push_str("\t\tudp dport { 67, 68, 546, 547 } accept comment \"dhcp v4 and v6\"\n");
    out.push_str("\t\tip daddr 169.254.0.0/16 accept comment \"ipv4 link-local\"\n");
    out.push_str("\t\tip6 daddr fe80::/10 accept comment \"ipv6 link-local\"\n");
    for cidr in &spec.allow_cidrs {
        match parse_cidr(cidr) {
            Some((IpAddr::V4(_), _)) => {
                out.push_str(&format!(
                    "\t\tip daddr {cidr} accept comment \"management cidr\"\n"
                ));
            }
            Some((IpAddr::V6(_), _)) => {
                out.push_str(&format!(
                    "\t\tip6 daddr {cidr} accept comment \"management cidr\"\n"
                ));
            }
            None => {
                tracing::warn!(
                    cidr = cidr.as_str(),
                    "firewall allow cidr invalid; skipping"
                );
            }
        }
    }
    for address in &spec.rpc_addresses {
        match address {
            IpAddr::V4(v4) => {
                out.push_str(&format!(
                    "\t\tip daddr {v4} accept comment \"rpc endpoint\"\n"
                ));
            }
            IpAddr::V6(v6) => {
                out.push_str(&format!(
                    "\t\tip6 daddr {v6} accept comment \"rpc endpoint\"\n"
                ));
            }
        }
    }

    if spec.block_plain_dns || spec.block_ipv6_egress {
        out.push_str("\n\t\t# --- drops: leak protection (strictly AFTER the accepts above) ---\n");
    }
    if spec.block_plain_dns {
        out.push_str(
            "\t\tudp dport 53 drop comment \"plain dns outside tunnel/lo/rpc exemptions\"\n",
        );
        out.push_str(
            "\t\ttcp dport 53 drop comment \"plain dns outside tunnel/lo/rpc exemptions\"\n",
        );
    }
    if spec.block_ipv6_egress {
        out.push_str("\t\tmeta nfproto ipv6 drop comment \"ipv6 leak protection; only valid when routing.ipv6=false\"\n");
    }

    out.push_str("\t}\n}\n");
    out
}

/// Resolve RPC hostnames to IP addresses off the async runtime
/// (`spawn_blocking` + `ToSocketAddrs`). Accepts bare hostnames, IP
/// literals, `host:port` and `scheme://host:port/path` forms. Failures and
/// timeouts skip the offending host with a warning — an unresolvable RPC
/// host must not abort firewall application.
pub async fn resolve_hosts(hosts: &[String]) -> Vec<IpAddr> {
    let mut resolved: Vec<IpAddr> = Vec::new();
    for host in hosts {
        let owned = host.clone();
        let task = tokio::task::spawn_blocking(move || resolve_host_sync(&owned));
        match tokio::time::timeout(Duration::from_secs(RESOLVE_TIMEOUT_SECS), task).await {
            Ok(Ok(ips)) => {
                for ip in ips {
                    if !resolved.contains(&ip) {
                        resolved.push(ip);
                    }
                }
            }
            Ok(Err(join_error)) => {
                tracing::warn!(host = host.as_str(), error = %join_error, "rpc host resolution task failed; skipping");
            }
            Err(_) => {
                tracing::warn!(
                    host = host.as_str(),
                    timeout_secs = RESOLVE_TIMEOUT_SECS,
                    "rpc host resolution timed out; skipping"
                );
            }
        }
    }
    resolved
}

/// Synchronous hostname → IPs for one entry (runs inside spawn_blocking).
fn resolve_host_sync(host: &str) -> Vec<IpAddr> {
    let raw = host.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return vec![ip];
    }
    let Some(name) = extract_hostname(raw) else {
        return Vec::new();
    };
    if let Ok(ip) = name.parse::<IpAddr>() {
        return vec![ip];
    }
    match (name.as_str(), 0).to_socket_addrs() {
        Ok(addrs) => addrs.map(|socket_addr| socket_addr.ip()).collect(),
        Err(e) => {
            tracing::warn!(host = name.as_str(), error = %e, "rpc host resolution failed; skipping");
            Vec::new()
        }
    }
}

/// Extract the bare hostname from URL-ish input
/// (`scheme://host:port/path`, `host:port`, `[v6]:port`).
fn extract_hostname(input: &str) -> Option<String> {
    let mut rest = input.trim();
    if let Some(scheme_end) = rest.find("://") {
        rest = &rest[scheme_end + 3..];
    }
    let path_end = rest.find('/').unwrap_or(rest.len());
    let host_port = &rest[..path_end];
    if host_port.is_empty() {
        return None;
    }
    if let Some(inner) = host_port.strip_prefix('[') {
        let close = inner.find(']')?;
        return Some(inner[..close].to_string());
    }
    if host_port.parse::<IpAddr>().is_ok() {
        return Some(host_port.to_string());
    }
    if let Some(colon) = host_port.rfind(':') {
        if !host_port[..colon].contains(':') {
            return Some(host_port[..colon].to_string());
        }
    }
    Some(host_port.to_string())
}

/// Apply the management ruleset: render and pipe it into `nft -f -`.
/// Idempotent (see [`render_ruleset`]).
pub async fn apply(spec: &FirewallSpec) -> Result<()> {
    let ruleset = render_ruleset(spec);
    run_cmd_stdin(&["nft", "-f", "-"], &ruleset)
        .await
        .map(|_| ())
        .map_err(|e| e.with_source(ERROR_SOURCE))
}

/// Remove the management table (idempotent: "No such file" from nft is
/// already-absent and fine; a host without nft is fine too).
pub async fn remove() -> Result<()> {
    match run_cmd_ignore_missing(&["nft", "delete", "table", "inet", NFT_TABLE]).await {
        Ok(_) => Ok(()),
        Err(e) => Err(e.with_source(ERROR_SOURCE)),
    }
}

/// True when `table inet dvpn_mgmt` is currently loaded
/// (`nft list table` exits 0). Never fails — any tool error maps to
/// "not loaded".
pub async fn loaded() -> bool {
    run_cmd(&["nft", "list", "table", "inet", NFT_TABLE])
        .await
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> FirewallSpec {
        FirewallSpec {
            tunnel_iface: "dvpn-c0".into(),
            allow_cidrs: vec!["10.0.0.0/8".into(), "fd00::/8".into(), "junk".into()],
            rpc_addresses: vec![
                "139.59.1.1".parse().unwrap(),
                "2001:db8::53".parse().unwrap(),
            ],
            block_plain_dns: true,
            block_ipv6_egress: true,
        }
    }

    #[test]
    fn ruleset_contains_table_idempotent_prefix_and_chains() {
        let ruleset = render_ruleset(&spec());
        assert!(ruleset.contains("table inet dvpn_mgmt"));
        assert!(ruleset.contains("table inet dvpn_mgmt\ndelete table inet dvpn_mgmt\n"));
        assert!(ruleset.contains("type filter hook output priority 0; policy accept;"));
        // NEVER a global flush (would wipe the daemon's kill-switch).
        assert!(!ruleset.contains("flush ruleset"));
    }

    #[test]
    fn ruleset_contains_required_accepts() {
        let ruleset = render_ruleset(&spec());
        assert!(ruleset.contains("oif \"lo\" accept"));
        assert!(ruleset.contains("oifname \"dvpn-c0\" accept"));
        assert!(ruleset.contains("udp dport { 67, 68, 546, 547 } accept"));
        assert!(ruleset.contains("ip daddr 169.254.0.0/16 accept"));
        assert!(ruleset.contains("ip6 daddr fe80::/10 accept"));
        // management cidrs, family-aware
        assert!(ruleset.contains("ip daddr 10.0.0.0/8 accept"));
        assert!(ruleset.contains("ip6 daddr fd00::/8 accept"));
        // rpc endpoints, family-aware
        assert!(ruleset.contains("ip daddr 139.59.1.1 accept"));
        assert!(ruleset.contains("ip6 daddr 2001:db8::53 accept"));
        // invalid cidr skipped
        assert!(!ruleset.contains("junk"));
    }

    #[test]
    fn drops_only_when_requested() {
        let mut no_blocks = spec();
        no_blocks.block_plain_dns = false;
        no_blocks.block_ipv6_egress = false;
        let ruleset = render_ruleset(&no_blocks);
        assert!(!ruleset.contains("dport 53 drop"));
        assert!(!ruleset.contains("meta nfproto ipv6 drop"));
        // No drop RULE is rendered (comments never carry ` drop comment`).
        assert!(!ruleset.contains(" drop comment"));

        let mut dns_only = spec();
        dns_only.block_ipv6_egress = false;
        let ruleset = render_ruleset(&dns_only);
        assert!(ruleset.contains("udp dport 53 drop"));
        assert!(ruleset.contains("tcp dport 53 drop"));
        assert!(!ruleset.contains("meta nfproto ipv6 drop"));
    }

    #[test]
    fn empty_tunnel_iface_renders_no_tunnel_rule() {
        let mut no_tunnel = spec();
        no_tunnel.tunnel_iface = String::new();
        let ruleset = render_ruleset(&no_tunnel);
        assert!(!ruleset.contains("oifname"));
    }

    /// SAFETY: every accept MUST be rendered BEFORE every drop, so
    /// management/recovery/RPC traffic is never caught by the leak rules.
    /// (Every rendered rule carries a trailing `comment`, so
    /// ` accept comment` / ` drop comment` match rules, never comments.)
    #[test]
    fn ruleset_order_safety() {
        let ruleset = render_ruleset(&spec());
        let first_drop = ruleset.find(" drop comment").unwrap();
        let last_accept = ruleset.rfind(" accept comment").unwrap();
        assert!(
            last_accept < first_drop,
            "accepts must precede drops:\n{ruleset}"
        );
        // And every specific exemption individually precedes the drops.
        for needle in [
            "oif \"lo\" accept",
            "oifname \"dvpn-c0\" accept",
            "udp dport { 67, 68, 546, 547 } accept",
            "ip daddr 169.254.0.0/16 accept",
            "ip6 daddr fe80::/10 accept",
            "ip daddr 10.0.0.0/8 accept",
            "ip6 daddr fd00::/8 accept",
            "ip daddr 139.59.1.1 accept",
            "ip6 daddr 2001:db8::53 accept",
        ] {
            let pos = ruleset
                .find(needle)
                .unwrap_or_else(|| panic!("ruleset missing accept rule '{needle}'"));
            assert!(pos < first_drop, "'{needle}' rendered after first drop");
        }
    }

    #[test]
    fn hostname_extraction() {
        assert_eq!(
            extract_hostname("https://api.devnet.solana.com").as_deref(),
            Some("api.devnet.solana.com")
        );
        assert_eq!(
            extract_hostname("rpc.example.com:443").as_deref(),
            Some("rpc.example.com")
        );
        assert_eq!(
            extract_hostname("[2001:db8::5]:443").as_deref(),
            Some("2001:db8::5")
        );
        assert_eq!(
            extract_hostname("host.example.com/path").as_deref(),
            Some("host.example.com")
        );
        assert_eq!(
            extract_hostname("plain.example.com").as_deref(),
            Some("plain.example.com")
        );
        assert_eq!(extract_hostname("").as_deref(), None);
    }

    #[test]
    fn resolve_host_sync_handles_literals() {
        // No DNS involved for literals.
        let ips = resolve_host_sync("139.59.1.1");
        assert_eq!(ips, vec!["139.59.1.1".parse::<IpAddr>().unwrap()]);
        let ips = resolve_host_sync("https://203.0.113.9:8899/");
        assert_eq!(ips, vec!["203.0.113.9".parse::<IpAddr>().unwrap()]);
        assert!(resolve_host_sync("").is_empty());
    }
}
