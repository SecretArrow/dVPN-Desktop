//! VPN session commands: `sessions`, `channels`, `tickets`, `connect`,
//! `disconnect`, `reconnect`, `connection`.

use crate::api::Ctl;
use crate::cmd::{line, to_json, unexpected, Output};
use crate::fmt::{
    chip, fmt_age, fmt_base_units, fmt_bytes, fmt_table, fmt_ts, or_dash, truncate_mid, yes_no,
};
use dvpn_shared::protocol::{ConnectionView, PaymentMode};
use dvpn_shared::types::{SessionInfo, TrafficStats};
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError};

pub async fn sessions(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::ListSessions).await? {
        ApiResponse::Sessions { sessions: list } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&list)?));
            }
            if list.is_empty() {
                return Ok(Output::plain("no sessions\n"));
            }
            let mut rows = vec![vec![
                "ID".into(),
                "NODE".into(),
                "STATUS".into(),
                "RX+TX".into(),
                "SPENT".into(),
                "STARTED".into(),
                "ENDED".into(),
            ]];
            for s in &list {
                rows.push(vec![
                    truncate_mid(&s.id, 8, 8),
                    truncate_mid(&s.node, 8, 8),
                    chip(&s.status),
                    fmt_bytes(s.usage.rx_bytes.saturating_add(s.usage.tx_bytes)),
                    fmt_base_units(s.spent),
                    fmt_ts(s.started_at),
                    fmt_ts(s.ended_at),
                ]);
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("sessions", &other)),
    }
}

pub async fn channels(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::ListChannels).await? {
        ApiResponse::ChannelList { channels: list } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&list)?));
            }
            if list.is_empty() {
                return Ok(Output::plain("no channels\n"));
            }
            let mut rows = vec![vec![
                "ADDRESS".into(),
                "NODE".into(),
                "MODE".into(),
                "ESCROW".into(),
                "CUMULATIVE".into(),
                "OPENED".into(),
                "STATUS".into(),
            ]];
            for c in &list {
                rows.push(vec![
                    truncate_mid(&c.address, 8, 8),
                    truncate_mid(&c.node, 8, 8),
                    match c.mode {
                        0 => "voucher".to_string(),
                        1 => "stream".to_string(),
                        other => format!("mode {other}"),
                    },
                    fmt_base_units(c.escrow),
                    fmt_base_units(c.cumulative),
                    fmt_ts(Some(c.opened_at)),
                    chip(&c.status),
                ]);
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("channels", &other)),
    }
}

pub async fn tickets(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::ListTickets).await? {
        ApiResponse::Tickets { tickets: list } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&list)?));
            }
            if list.is_empty() {
                return Ok(Output::plain("no tickets\n"));
            }
            let mut rows = vec![vec![
                "HASH".into(),
                "PROVIDER".into(),
                "NODE".into(),
                "SUBSCRIPTION".into(),
                "EXPIRES".into(),
                "DATA CAP".into(),
            ]];
            for t in &list {
                rows.push(vec![
                    truncate_mid(&t.hash, 8, 8),
                    truncate_mid(&t.provider, 8, 8),
                    truncate_mid(&t.node, 8, 8),
                    truncate_mid(&t.subscription, 8, 8),
                    fmt_ts(Some(t.expires_at)),
                    fmt_bytes(t.data_cap_bytes),
                ]);
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("tickets", &other)),
    }
}

/// Connect to `node` (None = automatic selection).
pub async fn connect(
    ctl: &Ctl,
    node: Option<&str>,
    mode: PaymentMode,
    escrow_base_units: u64,
) -> Result<Output, DvpnError> {
    match ctl
        .request(ApiRequest::Connect {
            node: node.map(str::to_string),
            mode,
            escrow_base_units,
        })
        .await?
    {
        ApiResponse::ConnectAccepted { session } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&session)?));
            }
            let mut out = String::from("session accepted\n");
            out.push_str(&session_summary(&session));
            line(&mut out, "");
            line(
                &mut out,
                "hint: run `dvpnctl connection` to watch verification",
            );
            Ok(Output::plain(out))
        }
        other => Err(unexpected("connect", &other)),
    }
}

pub async fn disconnect(ctl: &Ctl, reason: Option<&str>) -> Result<Output, DvpnError> {
    match ctl
        .request(ApiRequest::Disconnect {
            reason: reason.map(str::to_string),
        })
        .await?
    {
        ApiResponse::Disconnected {
            kill_switch_released,
            dns_reverted,
        } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&serde_json::json!({
                    "kill_switch_released": kill_switch_released,
                    "dns_reverted": dns_reverted,
                }))?));
            }
            let mut out = String::from("disconnected\n");
            line(
                &mut out,
                format!("kill switch released: {}", yes_no(kill_switch_released)),
            );
            line(
                &mut out,
                format!("dns reverted:         {}", yes_no(dns_reverted)),
            );
            let mut output = Output::plain(out);
            if !kill_switch_released {
                output = output.with_stderr(
                    "WARNING: daemon kill-switch may still be active; retry disconnect",
                );
            }
            Ok(output)
        }
        other => Err(unexpected("disconnect", &other)),
    }
}

pub async fn reconnect(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::Reconnect).await? {
        ApiResponse::Reconnected { session } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&session)?));
            }
            let mut out = String::from("reconnected\n");
            out.push_str(&session_summary(&session));
            Ok(Output::plain(out))
        }
        other => Err(unexpected("reconnect", &other)),
    }
}

pub async fn connection(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetConnection).await? {
        ApiResponse::Connection { connection: None } => {
            if ctl.json() {
                return Ok(Output::plain("null\n"));
            }
            let mut out = String::new();
            line(&mut out, format!("vpn:           {}", chip("DISCONNECTED")));
            line(&mut out, "no active connection");
            Ok(Output::plain(out))
        }
        ApiResponse::Connection {
            connection: Some(view),
        } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&view)?));
            }
            Ok(Output::plain(render_connection(&view)))
        }
        other => Err(unexpected("connection", &other)),
    }
}

/// Compact session block shared by connect/reconnect output.
fn session_summary(s: &SessionInfo) -> String {
    let mut out = String::new();
    line(&mut out, format!("  id:       {}", or_dash(&s.id)));
    line(&mut out, format!("  node:     {}", or_dash(&s.node)));
    line(&mut out, format!("  status:   {}", chip(&s.status)));
    line(&mut out, format!("  service:  {}", or_dash(&s.service)));
    line(
        &mut out,
        format!(
            "  usage:    {} rx / {} tx / {}s",
            fmt_bytes(s.usage.rx_bytes),
            fmt_bytes(s.usage.tx_bytes),
            s.usage.seconds
        ),
    );
    line(&mut out, format!("  spent:    {}", fmt_base_units(s.spent)));
    line(&mut out, format!("  started:  {}", fmt_ts(s.started_at)));
    line(&mut out, format!("  ended:    {}", fmt_ts(s.ended_at)));
    if let Some(err) = &s.error {
        line(&mut out, format!("  error:    {err}"));
    }
    out
}

fn render_connection(v: &ConnectionView) -> String {
    use crate::cmd::kv;
    let mut out = String::new();
    kv(&mut out, "vpn:", chip(&v.vpn_state));

    if let Some(s) = &v.session {
        line(&mut out, "session:");
        out.push_str(&session_summary(s));
    } else {
        line(&mut out, "session:       —");
    }

    if let Some(n) = &v.node {
        line(&mut out, "node:");
        kv(&mut out, "  address:", &n.address);
        kv(&mut out, "  country:", or_dash(&n.country));
        kv(
            &mut out,
            "  protocols:",
            if n.protocols.is_empty() {
                "—".to_string()
            } else {
                n.protocols.join(", ")
            },
        );
        kv(&mut out, "  endpoint:", or_dash(&n.endpoint));
    } else {
        line(&mut out, "node:          —");
    }

    line(&mut out, "tunnel:");
    kv(&mut out, "  interface:", or_dash(&v.tunnel.interface));
    kv(&mut out, "  transport:", or_dash(&v.tunnel.transport));
    kv(&mut out, "  endpoint:", or_dash(&v.tunnel.endpoint));
    kv(
        &mut out,
        "  handshake:",
        fmt_age(v.tunnel.handshake_latest_unix),
    );
    kv(
        &mut out,
        "  verified:",
        yes_no(v.tunnel.data_plane_verified),
    );
    kv(
        &mut out,
        "  public ip:",
        v.tunnel.public_ip.as_deref().map(or_dash).unwrap_or("—"),
    );

    line(&mut out, "traffic:");
    push_traffic(&mut out, &v.traffic, "  ");
    out
}

fn push_traffic(out: &mut String, t: &TrafficStats, indent: &str) {
    line(out, format!("{indent}rx:    {}", fmt_bytes(t.rx_bytes)));
    line(out, format!("{indent}tx:    {}", fmt_bytes(t.tx_bytes)));
    line(out, format!("{indent}since: {}", fmt_ts(t.since)));
}
