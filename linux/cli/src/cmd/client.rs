//! `client register` — local device certificate issuance (no API call).
//!
//! Uses the per-installation CA (`<state-dir>/tls`) to issue a device
//! certificate, registers it in the device registry
//! (`<state-dir>/devices.json`) and writes `<prefix>.crt` / `<prefix>.key`
//! with mode 0600.  The resulting files are meant to be copied to the
//! Windows machine and pointed at from the app's Settings page.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::cmd::{line, to_json, Output};
use dvpn_security::{CertificateAuthority, DeviceRegistry};
use dvpn_shared::{DvpnError, ErrorKind};

/// Days of validity for the installation CA.
const CA_DAYS: u32 = 3650;
/// Default device certificate lifetime.
pub const DEFAULT_DEVICE_DAYS: u32 = 397;

/// Arguments of `client register`.
#[derive(Debug, Clone)]
pub struct RegisterArgs {
    /// Common name of the new device certificate.
    pub cn: String,
    /// Output file prefix; default `./<cn>`.
    pub out: Option<String>,
    /// Device certificate lifetime in days.
    pub days: u32,
    /// Engine state directory holding the CA + registry.
    pub state_dir: PathBuf,
    /// `--json` output.
    pub json: bool,
}

/// Issues and registers a device certificate locally.
pub fn register_device(args: &RegisterArgs) -> Result<Output, DvpnError> {
    let state = &args.state_dir;
    let ca = CertificateAuthority::init(&state.join("tls"), CA_DAYS).map_err(hint_root)?;
    let issued = ca.issue_device(&args.cn, args.days).map_err(hint_root)?;
    let registry = DeviceRegistry::load_or_init(&state.join("devices.json")).map_err(hint_root)?;
    let device = registry
        .register(&issued, "windows", &hostname())
        .map_err(hint_root)?;

    let prefix = args.out.clone().unwrap_or_else(|| format!("./{}", args.cn));
    let crt_path = PathBuf::from(format!("{prefix}.crt"));
    let key_path = PathBuf::from(format!("{prefix}.key"));
    write_private(&crt_path, issued.cert_pem.as_bytes()).map_err(hint_root)?;
    write_private(&key_path, issued.key_pem.as_bytes()).map_err(hint_root)?;

    // The API server audits every mutating request; local issuance bypasses
    // the API, so the audit trail is appended here (same JSONL format).
    append_audit_sync(
        &state.join("audit.log"),
        &dvpn_shared::protocol::AuditEvent {
            timestamp_unix: chrono::Utc::now().timestamp(),
            actor: "local".to_string(),
            action: "client.register".to_string(),
            outcome: "ok".to_string(),
            target: Some(issued.fingerprint.clone()),
        },
    );

    if args.json {
        return Ok(Output::plain(
            to_json(&serde_json::json!({
                "device_id": device.device_id,
                "common_name": device.common_name,
                "fingerprint": issued.fingerprint,
                "not_after_unix": issued.not_after_unix,
                "certificate": crt_path.display().to_string(),
                "private_key": key_path.display().to_string(),
                "ca": state.join("tls").display().to_string(),
            }))? + "\n",
        ));
    }

    let mut out = String::from("device registered\n");
    line(&mut out, format!("  device id:    {}", device.device_id));
    line(&mut out, format!("  common name:  {}", device.common_name));
    line(&mut out, format!("  fingerprint:  {}", issued.fingerprint));
    line(
        &mut out,
        format!(
            "  not after:    {}",
            crate::fmt::fmt_ts(Some(issued.not_after_unix))
        ),
    );
    line(&mut out, format!("  certificate:  {}", crt_path.display()));
    line(&mut out, format!("  private key:  {}", key_path.display()));
    line(
        &mut out,
        format!("  ca:           {}", state.join("tls").display()),
    );
    line(&mut out, "");
    line(
        &mut out,
        "copy the certificate and key to the Windows machine and fill in",
    );
    line(&mut out, "Settings -> device certificate / key paths.");
    Ok(Output::plain(out))
}

/// Appends one audit event (best-effort, same format as
/// `dvpn_security::AuditLog::append`: one JSON object per line).
fn append_audit_sync(path: &Path, event: &dvpn_shared::protocol::AuditEvent) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        if let Ok(line) = serde_json::to_string(event) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Writes a new file with mode 0600; existing files are never overwritten.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), DvpnError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!("cannot create {}: {e}", path.display()),
            )
            .with_source("dvpnctl")
        })?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Appends the "must run as root" hint to permission errors (the default
/// state dir `/var/lib/dvpn` is root-owned).
fn hint_root(e: DvpnError) -> DvpnError {
    if e.message.contains("denied") || e.message.contains("Permission") {
        let mut hinted = e.clone();
        hinted.message = format!(
            "{} — writing the CA/registry under the state dir usually requires root; \
             rerun with sudo or pass --state-dir <dir>",
            hinted.message
        );
        hinted
    } else {
        e
    }
}

/// Best-effort local hostname (env, then /etc/hostname, then "unknown").
fn hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        let h = h.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            return h.to_string();
        }
    }
    "unknown".to_string()
}
