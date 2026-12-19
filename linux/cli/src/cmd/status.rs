//! Status / monitoring commands: `status`, `health`, `metrics`,
//! `diagnostics`, `connectivity-test`, `history`, `logs`.

use crate::api::Ctl;
use crate::cmd::{kv, line, to_json, unexpected, Output};
use crate::fmt::{chip, fmt_bytes, fmt_ms, fmt_table, fmt_ts, fmt_uptime, mark, or_dash};
use dvpn_shared::protocol::LogEntry;
use dvpn_shared::states::StatusSnapshot;
use dvpn_shared::types::{
    ComponentHealth, ConnectivityResult, DiagnosticsReport, HistoryEntry, MetricsSnapshot,
};
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError};

pub async fn status(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetStatus).await? {
        ApiResponse::Status(s) => render_status(&s, ctl.json()),
        other => Err(unexpected("status", &other)),
    }
}

fn render_status(s: &StatusSnapshot, json: bool) -> Result<Output, DvpnError> {
    if json {
        return Ok(Output::plain(to_json(s)?));
    }
    let mut out = String::new();
    kv(&mut out, "core:", chip(s.core_state.as_str()));
    kv(&mut out, "vpn:", chip(s.vpn_state.as_str()));
    kv(&mut out, "operational:", s.operational_state.as_str());
    kv(&mut out, "auth:", s.auth_state.as_str());
    kv(&mut out, "network:", format!("[{}]", s.network.as_str()));
    kv(&mut out, "uptime:", fmt_uptime(s.uptime_seconds));
    kv(&mut out, "message:", or_dash(&s.message));
    kv(
        &mut out,
        "error_code:",
        or_dash(s.error_code.as_deref().unwrap_or("")),
    );
    kv(&mut out, "timestamp:", fmt_ts(Some(s.timestamp_unix)));
    Ok(Output::plain(out))
}

pub async fn health(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetHealth).await? {
        ApiResponse::Health { components: cs } => render_health(&cs, ctl.json()),
        other => Err(unexpected("health", &other)),
    }
}

fn render_health(cs: &[ComponentHealth], json: bool) -> Result<Output, DvpnError> {
    if json {
        return Ok(Output::plain(to_json(cs)?));
    }
    if cs.is_empty() {
        return Ok(Output::plain("no components reported\n"));
    }
    let mut rows = Vec::with_capacity(cs.len() + 1);
    rows.push(vec![
        "COMPONENT".into(),
        "HEALTHY".into(),
        "STATE".into(),
        "DETAIL".into(),
    ]);
    for c in cs {
        rows.push(vec![
            c.component.clone(),
            mark(c.healthy),
            chip(&c.state),
            or_dash(&c.detail).to_string(),
        ]);
    }
    Ok(Output::plain(fmt_table(rows)))
}

pub async fn metrics(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetMetrics).await? {
        ApiResponse::Metrics(m) => render_metrics(&m, ctl.json()),
        other => Err(unexpected("metrics", &other)),
    }
}

fn render_metrics(m: &MetricsSnapshot, json: bool) -> Result<Output, DvpnError> {
    if json {
        return Ok(Output::plain(to_json(m)?));
    }
    let mut out = String::new();
    kv(&mut out, "uptime:", fmt_uptime(m.uptime_seconds));
    kv(&mut out, "cpu:", format!("{:.1}%", m.cpu_percent));
    kv(
        &mut out,
        "memory rss:",
        fmt_bytes(m.memory_rss_kb.saturating_mul(1024)),
    );
    kv(&mut out, "api requests:", m.api_requests_total);
    kv(&mut out, "api errors:", m.api_errors_total);
    kv(
        &mut out,
        "watchdog:",
        format!("{} restarts", m.daemon_watchdog_restarts),
    );
    kv(&mut out, "sessions:", m.sessions.len());
    kv(&mut out, "tunnel rx:", fmt_bytes(m.tunnel.rx_bytes));
    kv(&mut out, "tunnel tx:", fmt_bytes(m.tunnel.tx_bytes));
    kv(&mut out, "tunnel since:", fmt_ts(m.tunnel.since));
    Ok(Output::plain(out))
}

pub async fn diagnostics(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetDiagnostics).await? {
        ApiResponse::Diagnostics(d) => render_diagnostics(&d, ctl.json()),
        other => Err(unexpected("diagnostics", &other)),
    }
}

fn render_diagnostics(d: &DiagnosticsReport, json: bool) -> Result<Output, DvpnError> {
    if json {
        return Ok(Output::plain(to_json(d)?));
    }
    let mut out = String::new();
    kv(&mut out, "core:", chip(&d.core_state));
    kv(&mut out, "generated:", fmt_ts(Some(d.generated_at_unix)));

    if !d.components.is_empty() {
        line(&mut out, "\ncomponents");
        let mut rows = vec![vec![
            "COMPONENT".into(),
            "HEALTHY".into(),
            "STATE".into(),
            "DETAIL".into(),
        ]];
        for c in &d.components {
            rows.push(vec![
                c.component.clone(),
                mark(c.healthy),
                chip(&c.state),
                or_dash(&c.detail).to_string(),
            ]);
        }
        out.push_str(&fmt_table(rows));
    }

    for (name, value) in [
        ("routing", &d.routing),
        ("firewall", &d.firewall),
        ("dns", &d.dns),
        ("tunnel", &d.tunnel),
        ("sentinel", &d.sentinel),
        ("blockchain", &d.blockchain),
    ] {
        line(&mut out, format!("\n{name}"));
        push_json_section(&mut out, value);
    }

    if !d.connectivity.is_empty() {
        line(&mut out, "\nconnectivity");
        out.push_str(&connectivity_table(&d.connectivity));
    }

    if !d.recovery_history.is_empty() {
        line(&mut out, "\nrecovery history");
        let mut rows = vec![vec![
            "TIME".into(),
            "COMPONENT".into(),
            "ACTION".into(),
            "RESULT".into(),
            "ATTEMPT".into(),
        ]];
        for e in &d.recovery_history {
            rows.push(vec![
                fmt_ts(Some(e.timestamp_unix)),
                e.component.clone(),
                e.action.clone(),
                e.result.clone(),
                e.attempt.to_string(),
            ]);
        }
        out.push_str(&fmt_table(rows));
    }
    Ok(Output::plain(out))
}

/// Indents a pretty-printed JSON section under its heading.
fn push_json_section(out: &mut String, value: &serde_json::Value) {
    let rendered = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into());
    for l in rendered.lines() {
        line(out, format!("  {l}"));
    }
}

pub async fn connectivity_test(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::RunConnectivityTest).await? {
        ApiResponse::Connectivity { results: cs } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&cs)?));
            }
            if cs.is_empty() {
                return Ok(Output::plain("no connectivity results\n"));
            }
            Ok(Output::plain(connectivity_table(&cs)))
        }
        other => Err(unexpected("connectivity-test", &other)),
    }
}

fn connectivity_table(results: &[ConnectivityResult]) -> String {
    let mut rows = vec![vec![
        "TEST".into(),
        "OK".into(),
        "LATENCY".into(),
        "DETAIL".into(),
    ]];
    for r in results {
        rows.push(vec![
            r.test.clone(),
            mark(r.ok),
            fmt_ms(r.latency_ms.map(u64::from)),
            or_dash(&r.detail).to_string(),
        ]);
    }
    fmt_table(rows)
}

pub async fn history(ctl: &Ctl, limit: u32) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetHistory { limit }).await? {
        ApiResponse::History { entries: h } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&h)?));
            }
            if h.is_empty() {
                return Ok(Output::plain("no connection history\n"));
            }
            let mut rows = vec![vec![
                "STARTED".into(),
                "ENDED".into(),
                "NODE".into(),
                "STATE".into(),
                "RX".into(),
                "TX".into(),
                "REASON".into(),
            ]];
            for e in &h {
                rows.push(history_row(e));
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("history", &other)),
    }
}

fn history_row(e: &HistoryEntry) -> Vec<String> {
    vec![
        fmt_ts(e.started_at),
        fmt_ts(e.ended_at),
        or_dash(&e.node).to_string(),
        chip(&e.state),
        fmt_bytes(e.rx_bytes),
        fmt_bytes(e.tx_bytes),
        or_dash(&e.reason).to_string(),
    ]
}

pub async fn logs(
    ctl: &Ctl,
    limit: u32,
    since: Option<i64>,
    filter: Option<String>,
) -> Result<Output, DvpnError> {
    match ctl
        .request(ApiRequest::GetLogs {
            since_unix: since,
            filter,
            limit,
        })
        .await?
    {
        ApiResponse::Logs { entries } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&entries)?));
            }
            if entries.is_empty() {
                return Ok(Output::plain("no log entries\n"));
            }
            let mut rows = vec![vec![
                "TIME".into(),
                "LEVEL".into(),
                "COMPONENT".into(),
                "MESSAGE".into(),
            ]];
            for e in &entries {
                rows.push(log_row(e));
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("logs", &other)),
    }
}

fn log_row(e: &LogEntry) -> Vec<String> {
    vec![
        fmt_ts(Some(e.timestamp_unix)),
        chip(&e.level),
        e.component.clone(),
        e.message.clone(),
    ]
}
