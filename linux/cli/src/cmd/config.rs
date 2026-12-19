//! Configuration and device commands: `config get|validate|set`,
//! `devices [revoke]`.

use std::io::Read;
use std::path::Path;

use crate::api::Ctl;
use crate::cmd::{line, kv, to_json, unexpected, Output};
use crate::fmt::{fmt_table, fmt_ts, truncate_mid, yes_no};
use dvpn_shared::protocol::toml_spanning_value::TomlSpanningValue;
use dvpn_shared::types::DeviceInfo;
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError, ErrorKind};

pub async fn config_get(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetConfig).await? {
        ApiResponse::Config(view) => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&view)?));
            }
            // plain TOML, no pager (deliberate: scripts consume this)
            Ok(Output::plain(format!("{}\n", view.toml)))
        }
        other => Err(unexpected("config get", &other)),
    }
}

pub async fn config_validate(ctl: &Ctl, file: &str) -> Result<Output, DvpnError> {
    let body = read_input(file)?;
    match ctl
        .request(ApiRequest::ValidateConfig {
            config: TomlSpanningValue(body),
        })
        .await?
    {
        ApiResponse::ConfigValidation { valid, issues } => {
            if ctl.json() {
                return Ok(Output::plain(
                    to_json(&serde_json::json!({ "valid": valid, "issues": issues }))? + "\n",
                ));
            }
            let mut out = String::new();
            kv(&mut out, "valid:", if valid { "yes" } else { "no" });
            if !issues.is_empty() {
                line(&mut out, "issues:");
                for issue in issues {
                    line(&mut out, format!("  - {issue}"));
                }
            }
            Ok(Output::plain(out))
        }
        other => Err(unexpected("config validate", &other)),
    }
}

pub async fn config_set(ctl: &Ctl, file: &str) -> Result<Output, DvpnError> {
    let body = read_input(file)?;
    match ctl
        .request(ApiRequest::SetConfig {
            config: TomlSpanningValue(body),
        })
        .await?
    {
        ApiResponse::ConfigSet {
            applied,
            restart_required,
        } => {
            if ctl.json() {
                return Ok(Output::plain(
                    to_json(&serde_json::json!({
                        "applied": applied,
                        "restart_required": restart_required,
                    }))? + "\n",
                ));
            }
            let mut out = String::new();
            kv(&mut out, "applied:", yes_no(applied));
            let mut output = Output::plain(out);
            if restart_required {
                output = output.with_stderr(
                    "WARNING: restart dvpn-core.service to apply api/sentinel/monitor settings",
                );
            }
            Ok(output)
        }
        other => Err(unexpected("config set", &other)),
    }
}

/// Reads `file`, or all of stdin when `file` is "-".
fn read_input(file: &str) -> Result<String, DvpnError> {
    if file == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| config_io_error("stdin", e))?;
        Ok(buf)
    } else {
        std::fs::read_to_string(Path::new(file)).map_err(|e| config_io_error(file, e))
    }
}

fn config_io_error(what: &str, e: std::io::Error) -> DvpnError {
    DvpnError::new(
        ErrorKind::InvalidConfig,
        format!("cannot read {what}: {e}"),
    )
    .with_source("dvpnctl")
}

pub async fn devices(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::ListDevices).await? {
        ApiResponse::Devices { devices: list } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&list)?));
            }
            if list.is_empty() {
                return Ok(Output::plain("no devices registered\n"));
            }
            let mut rows = vec![vec![
                "ID".into(),
                "COMMON NAME".into(),
                "OS".into(),
                "HOSTNAME".into(),
                "AUTHORIZED".into(),
                "LAST SEEN".into(),
                "SESSIONS".into(),
                "REVOKED".into(),
                "FINGERPRINT".into(),
            ]];
            for d in &list {
                rows.push(device_row(d));
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("devices", &other)),
    }
}

fn device_row(d: &DeviceInfo) -> Vec<String> {
    vec![
        d.device_id.clone(),
        d.common_name.clone(),
        d.os.clone(),
        d.hostname.clone(),
        fmt_ts(Some(d.authorized_at)),
        fmt_ts(d.last_seen),
        d.active_sessions.to_string(),
        yes_no(d.revoked),
        truncate_mid(&d.fingerprint, 8, 8),
    ]
}

/// `devices revoke <device_id>` — asks "y" on stdin unless `--yes`.
pub async fn devices_revoke(ctl: &Ctl, device_id: &str, yes: bool) -> Result<Output, DvpnError> {
    if !yes && !confirm(device_id) {
        return Ok(Output::plain(String::new()).with_stderr("aborted"));
    }
    match ctl
        .request(ApiRequest::RevokeDevice {
            device_id: device_id.to_string(),
        })
        .await?
    {
        ApiResponse::DeviceRevoked { device_id } => Ok(Output::plain(format!(
            "revoked: {device_id}\n"
        ))),
        other => Err(unexpected("devices revoke", &other)),
    }
}

/// Prompt on stderr + read "y" from stdin.
fn confirm(device_id: &str) -> bool {
    use std::io::BufRead;
    eprint!("revoke device {device_id}? type y to confirm: ");
    let mut answer = String::new();
    let ok = std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map(|n| n > 0)
        .unwrap_or(false);
    ok && answer.trim().eq_ignore_ascii_case("y")
}
