//! dvpn-net — Linux networking reconciliation layer AROUND the tunnel
//! owned by the official Sentinel daemon.
//!
//! Division of responsibility (see `docs/ARCHITECTURE.md`): the Go daemon
//! `sentinel-dvpnd@c0` CREATES and OWNS the tunnel interface `dvpn-c0`,
//! its routes, its DNS revert and its own nftables kill-switch table.
//! This crate never duplicates any of that. It observes the tunnel,
//! verifies the data plane, and reconciles the AROUND-the-tunnel policy
//! in ITS OWN nftables table ([`firewall::NFT_TABLE`] = `dvpn_mgmt` —
//! the daemon's table is never touched, and no `flush ruleset` is ever
//! emitted):
//!
//! * [`tunnel`] — `ip link show` / `wg show dump` status parsing;
//! * [`verify`] — fresh-handshake + traffic-seen data-plane verification
//!   (the `ConnectedVerifying` → `Connected` gate);
//! * [`routing`] — default-route capture, split-tunnel exclude routes
//!   (add/remove, idempotent), full route-table snapshot;
//! * [`dns`] — `DnsPolicy` application via resolvectl or a backed-up,
//!   atomically-written `/etc/resolv.conf`, with restore;
//! * [`firewall`] — leak-protection rules in `table inet dvpn_mgmt`:
//!   `policy accept` with append-only drop rules strictly AFTER every
//!   accept (loopback, tunnel, DHCP, link-local, management CIDRs, RPC
//!   endpoints), so removing the table always restores the host;
//! * [`exec`] — the shared argv-array-only async command runner.
//!
//! Every mutating operation is IDEMPOTENT (re-apply safe, removal tolerant
//! of absence) and every command failure surfaces as
//! `dvpn_shared::ErrorKind::NetworkUnavailable` with the argv[0] and the
//! tail of the combined output.

pub mod dns;
pub mod exec;
pub mod firewall;
pub mod routing;
pub mod tunnel;
pub mod verify;

pub use dns::{apply_dns, detect_backend, plan_dns_apply, restore_dns, DnsBackend, DnsPlan};
pub use exec::{run_cmd, run_cmd_ignore_missing, run_cmd_stdin};
pub use firewall::{
    apply, loaded, remove, render_ruleset, resolve_hosts, FirewallSpec, NFT_TABLE,
};
pub use routing::{
    apply_excludes, capture_default_route, parse_default_route, parse_routes, plan_excludes,
    remove_excludes, routes_snapshot, DefaultRoute, RouteEntry, RouteFamily, EXCLUDE_METRIC,
};
pub use tunnel::{
    parse_wg_dump, tunnel_status, TunnelStatus, WgDump, TRANSPORT_UNKNOWN, TRANSPORT_WIREGUARD,
};
pub use verify::{evaluate, verify_data_plane, DataPlaneVerification};
