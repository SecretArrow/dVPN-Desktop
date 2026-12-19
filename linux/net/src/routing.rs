//! Split-tunnel routing reconciliation around the daemon-owned tunnel.
//!
//! The official `sentinel-dvpnd` installs the tunnel's own routes and
//! kill-switch. dvpn-net only ADDS exclude routes (pin excluded CIDRs to
//! the physical uplink so they bypass the tunnel) and REMOVES them again on
//! rollback — every operation is idempotent: re-apply tolerates
//! "File exists", removal tolerates "No such process".
//!
//! The default route is captured BEFORE any change so excludes can be
//! re-pinned to the original uplink (interface + gateway) and restored
//! verbatim later.

use std::net::IpAddr;

use dvpn_shared::config::parse_cidr;
use dvpn_shared::{DvpnError, ErrorKind, Result};

use crate::exec::{run_cmd, run_cmd_ignore_missing};

/// Route metric pinned on every exclude route (low = preferred; daemon
/// tunnel routes carry their own metrics, ours must win for excluded nets).
pub const EXCLUDE_METRIC: u32 = 5;
/// Cap on the number of lines parsed by [`routes_snapshot`].
const ROUTES_SNAPSHOT_MAX_LINES: usize = 200;
/// Error-source tag.
const ERROR_SOURCE: &str = "dvpn-net";

/// Address family selector for [`capture_default_route`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteFamily {
    /// `ip -4 …`
    V4,
    /// `ip -6 …`
    V6,
}

impl RouteFamily {
    /// The `ip` flag selecting this family.
    pub fn flag(&self) -> &'static str {
        match self {
            Self::V4 => "-4",
            Self::V6 => "-6",
        }
    }

    /// Human label used in error messages.
    pub fn label(&self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

/// The host's default route, captured before the tunnel comes up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultRoute {
    /// Uplink interface (e.g. `eth0`, `wlan0`).
    pub iface: String,
    /// Next hop; `None` for point-to-point links with no `via`.
    pub gateway: Option<IpAddr>,
}

/// One line of `ip route show table all`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteEntry {
    /// Destination prefix (or `default`, `broadcast <addr>`, `local <addr>`, …).
    pub dest: String,
    /// `via <gw>` when present.
    pub gateway: Option<String>,
    /// `dev <iface>` when present.
    pub dev: Option<String>,
    /// `table <table>` when present.
    pub table: Option<String>,
    /// `metric <n>` when present.
    pub metric: Option<u32>,
}

/// Pure parser for `ip -4/-6 route show default` output.
///
/// Understands `default via <gw> dev <iface> proto … metric …` and the
/// gateway-less point-to-point form `default dev <iface> …`; the FIRST
/// default line wins (iproute2 prints the primary route first). Returns
/// `None` when no default route is present or the line cannot be trusted
/// (missing `dev`, unparseable `via`) — callers then simply plan nothing.
pub fn parse_default_route(output: &str) -> Option<DefaultRoute> {
    for line in output.lines() {
        let line = line.trim();
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("default") {
            continue;
        }
        let mut gateway: Option<IpAddr> = None;
        let mut iface: Option<String> = None;
        while let Some(token) = tokens.next() {
            match token {
                "via" => {
                    // An unparseable gateway means we cannot safely pin
                    // excludes → treat the whole line as unusable.
                    let value = tokens.next()?;
                    gateway = Some(value.parse::<IpAddr>().ok()?);
                }
                "dev" => {
                    if let Some(dev) = tokens.next() {
                        iface = Some(dev.to_string());
                    }
                }
                _ => {}
            }
        }
        let iface = iface?;
        return Some(DefaultRoute { iface, gateway });
    }
    None
}

/// Capture the current default route of the given family.
///
/// Errors with [`ErrorKind::NetworkUnavailable`] when the family has no
/// default route (the engine must not pin excludes to a non-existent
/// uplink).
pub async fn capture_default_route(family: RouteFamily) -> Result<DefaultRoute> {
    let output = run_cmd(&["ip", family.flag(), "route", "show", "default"]).await?;
    parse_default_route(&output).ok_or_else(|| {
        DvpnError::new(
            ErrorKind::NetworkUnavailable,
            format!("no default {} route present on this host", family.label()),
        )
        .with_source(ERROR_SOURCE)
    })
}

/// Pure planner: argv arrays for `ip route add` of every exclude CIDR,
/// pinned to the captured default route's uplink with
/// [`EXCLUDE_METRIC`].
///
/// * invalid CIDRs are skipped (they are rejected by config validation
///   anyway) with a warning;
/// * an IPv6 exclude gets `ip -6 route add …`; a gateway whose family does
///   not match the CIDR is omitted (with a warning) rather than producing
///   a route the kernel would reject;
/// * gateway `None` (point-to-point uplink) → no `via` clause.
pub fn plan_excludes(exclude_cidrs: &[String], route: &DefaultRoute) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    for cidr in exclude_cidrs {
        let (addr, _prefix) = match parse_cidr(cidr) {
            Some(parsed) => parsed,
            None => {
                tracing::warn!(cidr = cidr.as_str(), "exclude cidr invalid; skipping");
                continue;
            }
        };
        let is_v6 = matches!(addr, IpAddr::V6(_));
        let mut argv: Vec<String> = vec!["ip".into()];
        if is_v6 {
            argv.push("-6".into());
        }
        argv.push("route".into());
        argv.push("add".into());
        argv.push(cidr.clone());
        match route.gateway {
            Some(gateway) if matches!(gateway, IpAddr::V6(_)) == is_v6 => {
                argv.push("via".into());
                argv.push(gateway.to_string());
            }
            Some(_) => {
                tracing::warn!(
                    cidr = cidr.as_str(),
                    "gateway family mismatch; adding dev-only exclude route"
                );
            }
            None => {}
        }
        argv.push("dev".into());
        argv.push(route.iface.clone());
        argv.push("metric".into());
        argv.push(EXCLUDE_METRIC.to_string());
        commands.push(argv);
    }
    commands
}

/// Apply all exclude routes (idempotent: "File exists" from `ip route add`
/// means the route is already pinned and is treated as success).
///
/// Invalid CIDRs produce [`ErrorKind::InvalidConfig`] — the caller should
/// have validated configuration before applying anything.
pub async fn apply_excludes(exclude_cidrs: &[String], route: &DefaultRoute) -> Result<()> {
    for cidr in exclude_cidrs {
        if parse_cidr(cidr).is_none() {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("routing.exclude_cidrs: invalid CIDR '{cidr}'"),
            )
            .with_source(ERROR_SOURCE));
        }
    }
    for argv in plan_excludes(exclude_cidrs, route) {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        run_cmd_ignore_missing(&refs).await?;
    }
    Ok(())
}

/// Remove all exclude routes (idempotent rollback path: "No such process"
/// from `ip route del` means already absent and is fine).
///
/// Invalid CIDRs are SKIPPED with a warning instead of failing — a rollback
/// must never abort on bad config input.
pub async fn remove_excludes(exclude_cidrs: &[String]) -> Result<()> {
    for cidr in exclude_cidrs {
        if parse_cidr(cidr).is_none() {
            tracing::warn!(
                cidr = cidr.as_str(),
                "exclude cidr invalid during removal; skipping"
            );
            continue;
        }
        let is_v6 = cidr.contains(':');
        let mut argv: Vec<&str> = vec!["ip"];
        if is_v6 {
            argv.push("-6");
        }
        argv.push("route");
        argv.push("del");
        argv.push(cidr);
        run_cmd_ignore_missing(&argv).await?;
    }
    Ok(())
}

/// Pure parser for `ip route show table all` output.
///
/// Field order is free-form; recognized keys are `via`, `dev`, `table`,
/// `metric`. Lines qualifying a destination (`broadcast <addr>`,
/// `local <addr>`, `throw`, `unreachable`, …) are KEPT, with the qualifier
/// joined into `dest` so no information is lost. Unknown keys (`proto`,
/// `scope`, `src`, …) are ignored.
pub fn parse_routes(output: &str) -> Vec<RouteEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let mut dest = tokens.next().unwrap_or_default().to_string();
        if matches!(
            dest.as_str(),
            "broadcast" | "local" | "throw" | "unreachable" | "prohibit" | "blackhole"
        ) {
            if let Some(address) = tokens.next() {
                dest = format!("{dest} {address}");
            }
        }
        let mut gateway = None;
        let mut dev = None;
        let mut table = None;
        let mut metric = None;
        while let Some(token) = tokens.next() {
            match token {
                "via" => gateway = tokens.next().map(str::to_string),
                "dev" => dev = tokens.next().map(str::to_string),
                "table" => table = tokens.next().map(str::to_string),
                "metric" => {
                    if let Some(value) = tokens.next() {
                        metric = value.parse::<u32>().ok();
                    }
                }
                _ => {}
            }
        }
        entries.push(RouteEntry {
            dest,
            gateway,
            dev,
            table,
            metric,
        });
    }
    entries
}

/// Snapshot of the full routing table (all tables, first
/// [`ROUTES_SNAPSHOT_MAX_LINES`] lines) for diagnostics and leak checks.
pub async fn routes_snapshot() -> Result<Vec<RouteEntry>> {
    let output = run_cmd(&["ip", "route", "show", "table", "all"]).await?;
    let limited: String = output
        .lines()
        .take(ROUTES_SNAPSHOT_MAX_LINES)
        .collect::<Vec<&str>>()
        .join("\n");
    Ok(parse_routes(&limited))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    #[test]
    fn parse_default_route_with_via() {
        let route = parse_default_route("default via 192.168.1.1 dev eth0 proto dhcp metric 100\n")
            .unwrap();
        assert_eq!(route.iface, "eth0");
        assert_eq!(route.gateway.unwrap().to_string(), "192.168.1.1");
    }

    #[test]
    fn parse_default_route_ipv6() {
        let route =
            parse_default_route("default via fe80::1 dev eth0 proto ra metric 1024\n").unwrap();
        assert_eq!(route.iface, "eth0");
        assert_eq!(route.gateway.unwrap().to_string(), "fe80::1");
    }

    #[test]
    fn parse_default_route_point_to_point_without_via() {
        let route =
            parse_default_route("default dev ppp0 proto dhcp scope link metric 50\n").unwrap();
        assert_eq!(route.iface, "ppp0");
        assert!(route.gateway.is_none());
    }

    #[test]
    fn parse_default_route_first_line_wins_and_garbage_is_none() {
        let two =
            "default via 10.0.0.1 dev eth0 metric 100\ndefault via 10.0.0.2 dev eth1 metric 200\n";
        assert_eq!(
            parse_default_route(two)
                .unwrap()
                .gateway
                .unwrap()
                .to_string(),
            "10.0.0.1"
        );
        assert!(parse_default_route("192.168.1.0/24 dev eth0 proto kernel scope link\n").is_none());
        assert!(parse_default_route("").is_none());
        // Untrustworthy gateway → None (plan nothing rather than wedge).
        assert!(parse_default_route("default via not-an-ip dev eth0\n").is_none());
    }

    #[test]
    fn plan_excludes_argv_with_gateway() {
        let route = DefaultRoute {
            iface: "eth0".into(),
            gateway: Some("192.168.1.1".parse().unwrap()),
        };
        let plan = plan_excludes(&["10.10.0.0/16".into(), "bogus".into()], &route);
        assert_eq!(
            plan,
            vec![s(&[
                "ip",
                "route",
                "add",
                "10.10.0.0/16",
                "via",
                "192.168.1.1",
                "dev",
                "eth0",
                "metric",
                "5"
            ])]
        );
    }

    #[test]
    fn plan_excludes_without_gateway_and_ipv6() {
        let route = DefaultRoute {
            iface: "wlan0".into(),
            gateway: None,
        };
        let plan = plan_excludes(&["fd00::/8".into()], &route);
        assert_eq!(
            plan,
            vec![s(&[
                "ip", "-6", "route", "add", "fd00::/8", "dev", "wlan0", "metric", "5"
            ])]
        );
    }

    #[test]
    fn plan_excludes_omits_mismatched_gateway_family() {
        let route = DefaultRoute {
            iface: "eth0".into(),
            gateway: Some("192.168.1.1".parse().unwrap()),
        };
        let plan = plan_excludes(&["2001:db8::/32".into()], &route);
        // v6 exclude with v4 gateway → dev-only route (kernel would reject a v4 via).
        assert_eq!(
            plan,
            vec![s(&[
                "ip",
                "-6",
                "route",
                "add",
                "2001:db8::/32",
                "dev",
                "eth0",
                "metric",
                "5"
            ])]
        );
    }

    #[test]
    fn parse_routes_full_sample() {
        let sample = "\
default via 192.168.1.1 dev eth0 proto dhcp metric 100
10.0.0.0/8 dev dvpn-c0 scope link metric 5
10.14.0.2 dev dvpn-c0 proto kernel scope link src 10.14.0.1
broadcast 10.14.0.255 dev dvpn-c0 proto kernel scope link src 10.14.0.1 table local
local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1
fe80::/64 dev eth0 proto kernel metric 256
unreachable default dev lo table 100 metric 4294967295
";
        let routes = parse_routes(sample);
        assert_eq!(routes.len(), 7);

        assert_eq!(
            routes[0],
            RouteEntry {
                dest: "default".into(),
                gateway: Some("192.168.1.1".into()),
                dev: Some("eth0".into()),
                table: None,
                metric: Some(100),
            }
        );
        assert_eq!(
            routes[1],
            RouteEntry {
                dest: "10.0.0.0/8".into(),
                gateway: None,
                dev: Some("dvpn-c0".into()),
                table: None,
                metric: Some(5),
            }
        );
        // src/proto/scope unknown keys ignored
        assert_eq!(routes[2].dest, "10.14.0.2");
        assert_eq!(routes[2].dev.as_deref(), Some("dvpn-c0"));
        // qualified destinations kept with their address
        assert_eq!(routes[3].dest, "broadcast 10.14.0.255");
        assert_eq!(routes[3].table.as_deref(), Some("local"));
        assert_eq!(routes[4].dest, "local 127.0.0.1");
        assert_eq!(routes[4].dev.as_deref(), Some("lo"));
        // v6 + unreachable qualifier
        assert_eq!(routes[5].dest, "fe80::/64");
        assert_eq!(routes[5].metric, Some(256));
        assert_eq!(routes[6].dest, "unreachable default");
        assert_eq!(routes[6].table.as_deref(), Some("100"));
        assert_eq!(routes[6].metric, Some(4294967295));
    }

    #[test]
    fn parse_routes_empty_output() {
        assert!(parse_routes("").is_empty());
        assert!(parse_routes("\n \n").is_empty());
    }

    #[test]
    fn route_family_flags() {
        assert_eq!(RouteFamily::V4.flag(), "-4");
        assert_eq!(RouteFamily::V6.flag(), "-6");
        assert_eq!(RouteFamily::V4.label(), "ipv4");
        assert_eq!(RouteFamily::V6.label(), "ipv6");
    }
}
