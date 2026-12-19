//! Sentinel-related commands: `nodes`, `node`, `inspect`, `sentinel`.

use crate::api::Ctl;
use crate::cmd::{kv, line, to_json, unexpected, Output};
use crate::fmt::{fmt_base_units, fmt_ms, fmt_table, opt_dash, or_dash, truncate_mid, yes_no};
use dvpn_shared::protocol::SentinelStatusInfo;
use dvpn_shared::types::NodeEntry;
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError, NetworkEnv};

pub async fn nodes(
    ctl: &Ctl,
    limit: u32,
    country: Option<&str>,
    protocol: Option<&str>,
) -> Result<Output, DvpnError> {
    match ctl
        .request(ApiRequest::ListNodes {
            limit,
            country: country.map(str::to_string),
            protocol: protocol.map(str::to_string),
        })
        .await?
    {
        ApiResponse::Nodes { nodes: list } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&list)?));
            }
            if list.is_empty() {
                let mut msg = format!("no nodes matched (network: {})", network_of(ctl).as_str());
                if let Some(c) = country {
                    msg.push_str(&format!(", country: {c}"));
                }
                if let Some(p) = protocol {
                    msg.push_str(&format!(", protocol: {p}"));
                }
                return Ok(Output::plain(format!("{msg}\n")));
            }
            let mut rows = vec![vec![
                "ADDRESS".into(),
                "COUNTRY".into(),
                "LIVE".into(),
                "PROTOCOLS".into(),
                "PRICE/GB".into(),
                "PRICE/HOUR".into(),
                "LATENCY".into(),
            ]];
            for n in &list {
                rows.push(vec![
                    truncate_mid(&n.address, 8, 8),
                    n.country.clone(),
                    yes_no(n.live),
                    if n.protocols.is_empty() {
                        "—".to_string()
                    } else {
                        n.protocols.join(",")
                    },
                    fmt_base_units(n.prices.price_per_gb_base_units),
                    fmt_base_units(n.prices.price_per_hour_base_units),
                    fmt_ms(n.latency_ms.map(u64::from)),
                ]);
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("nodes", &other)),
    }
}

fn network_of(ctl: &Ctl) -> NetworkEnv {
    ctl.config().network
}

pub async fn node(ctl: &Ctl, address: &str) -> Result<Output, DvpnError> {
    match ctl
        .request(ApiRequest::GetNode {
            address: address.to_string(),
        })
        .await?
    {
        ApiResponse::Node(n) => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&n)?));
            }
            Ok(Output::plain(dump_node(&n)))
        }
        other => Err(unexpected("node", &other)),
    }
}

pub async fn inspect(ctl: &Ctl, address: &str) -> Result<Output, DvpnError> {
    match ctl
        .request(ApiRequest::InspectNode {
            address: address.to_string(),
        })
        .await?
    {
        ApiResponse::NodeInspection {
            node,
            reachable,
            signed_metadata_valid,
            detail,
        } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&serde_json::json!({
                    "node": node,
                    "reachable": reachable,
                    "signed_metadata_valid": signed_metadata_valid,
                    "detail": detail,
                }))?));
            }
            let mut out = dump_node(&node);
            line(&mut out, "");
            kv(&mut out, "reachable:", yes_no(reachable));
            kv(&mut out, "signed metadata:", yes_no(signed_metadata_valid));
            kv(&mut out, "detail:", or_dash(&detail));
            Ok(Output::plain(out))
        }
        other => Err(unexpected("inspect", &other)),
    }
}

/// Full field dump of one node.
fn dump_node(n: &NodeEntry) -> String {
    let mut out = String::new();
    kv(&mut out, "address:", &n.address);
    kv(&mut out, "id:", or_dash(&n.id));
    kv(&mut out, "owner:", or_dash(&n.owner));
    kv(&mut out, "moniker:", or_dash(&n.moniker));
    kv(&mut out, "status:", or_dash(&n.status));
    kv(&mut out, "live:", yes_no(n.live));
    kv(
        &mut out,
        "protocols:",
        if n.protocols.is_empty() {
            "—".to_string()
        } else {
            n.protocols.join(", ")
        },
    );
    kv(&mut out, "country:", or_dash(&n.country));
    kv(&mut out, "endpoint:", or_dash(&n.endpoint));
    kv(&mut out, "peers:", n.peers);
    kv(
        &mut out,
        "price/GB:",
        fmt_base_units(n.prices.price_per_gb_base_units),
    );
    kv(
        &mut out,
        "price/hour:",
        fmt_base_units(n.prices.price_per_hour_base_units),
    );
    kv(&mut out, "latency:", fmt_ms(n.latency_ms.map(u64::from)));
    kv(
        &mut out,
        "verified:",
        match n.verified {
            None => "—".to_string(),
            Some(v) => yes_no(v),
        },
    );
    out
}

pub async fn sentinel(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::SentinelStatus).await? {
        ApiResponse::SentinelStatus(s) => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&s)?));
            }
            Ok(Output::plain(render_sentinel(&s)))
        }
        other => Err(unexpected("sentinel", &other)),
    }
}

fn render_sentinel(s: &SentinelStatusInfo) -> String {
    let mut out = String::new();
    kv(&mut out, "daemon running:", yes_no(s.daemon_running));
    kv(&mut out, "daemon version:", opt_dash(&s.daemon_version));
    kv(&mut out, "daemon network:", opt_dash(&s.daemon_network));
    kv(&mut out, "instance:", or_dash(&s.instance));
    kv(&mut out, "socket:", or_dash(&s.socket));
    kv(&mut out, "systemd unit:", or_dash(&s.systemd_unit));
    out
}
