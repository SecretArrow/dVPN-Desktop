//! Security commands: `security`, `certs`, `audit`.

use crate::api::Ctl;
use crate::cmd::{line, kv, to_json, unexpected, Output};
use crate::fmt::{fmt_table, fmt_ts, mark, or_dash, truncate_mid, yes_no};
use dvpn_shared::types::SecurityStatus;
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError};

pub async fn security(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::SecurityStatus).await? {
        ApiResponse::Security(s) => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&s)?));
            }
            Ok(Output::plain(render_security(&s)))
        }
        other => Err(unexpected("security", &other)),
    }
}

fn render_security(s: &SecurityStatus) -> String {
    let mut out = String::new();
    kv(&mut out, "tls protocol:", or_dash(&s.tls_protocol));
    kv(
        &mut out,
        "client certs:",
        format!("{} valid / {} revoked", s.client_certs_valid, s.client_certs_revoked),
    );
    kv(&mut out, "ca expiry:", fmt_ts(Some(s.ca_expiry_unix)));
    kv(&mut out, "audit events:", s.audit_events);
    kv(&mut out, "file perms:", yes_no(s.file_permissions_ok));
    if !s.issues.is_empty() {
        line(&mut out, "issues:");
        for issue in &s.issues {
            line(&mut out, format!("  - {issue}"));
        }
    }
    out
}

pub async fn certs(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::ListCertificates).await? {
        ApiResponse::Certificates { certificates: list } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&list)?));
            }
            if list.is_empty() {
                return Ok(Output::plain("no certificates\n"));
            }
            let mut rows = vec![vec![
                "KIND".into(),
                "SUBJECT".into(),
                "FINGERPRINT".into(),
                "NOT AFTER".into(),
                "VALID".into(),
            ]];
            for c in &list {
                rows.push(vec![
                    c.kind.clone(),
                    c.subject.clone(),
                    truncate_mid(&c.fingerprint, 8, 8),
                    fmt_ts(Some(c.not_after_unix)),
                    mark(c.valid),
                ]);
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("certs", &other)),
    }
}

pub async fn audit(ctl: &Ctl, limit: u32) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::AuditLog { limit }).await? {
        ApiResponse::Audit { events } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&events)?));
            }
            if events.is_empty() {
                return Ok(Output::plain("no audit events\n"));
            }
            let mut rows = vec![vec![
                "TIME".into(),
                "ACTOR".into(),
                "ACTION".into(),
                "OUTCOME".into(),
                "TARGET".into(),
            ]];
            for e in &events {
                rows.push(vec![
                    fmt_ts(Some(e.timestamp_unix)),
                    e.actor.clone(),
                    e.action.clone(),
                    crate::fmt::chip(&e.outcome),
                    e.target
                        .as_deref()
                        .map(or_dash)
                        .unwrap_or("—")
                        .to_string(),
                ]);
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("audit", &other)),
    }
}
