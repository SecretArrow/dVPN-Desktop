//! File-permission checks and the security status aggregator.
//!
//! The Linux core runs as root and stores its private material (CA key,
//! TLS keys, device registry, audit log) under `/var/lib/dvpn`. This module
//! verifies that none of those files leak to group/other users and
//! aggregates the overall [`SecurityStatus`] surfaced by the management
//! API.

use std::fs;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use dvpn_shared::SecurityStatus;

use crate::audit::AuditLog;
use crate::ca::{certificate_info, CA_CERT_FILE};
use crate::registry::DeviceRegistry;

/// Checks one file that must stay private (owner-only).
///
/// Returns a list of human-readable issues (empty when the file is fine):
/// * missing / unreadable,
/// * accessible by group or others (`mode & 0o077 != 0`),
/// * not owned by root while the process runs as root (euid 0).
pub fn check_private_file(path: &Path) -> Vec<String> {
    let mut issues = Vec::new();
    let metadata = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            issues.push(format!("{}: not found", path.display()));
            return issues;
        }
        Err(e) => {
            issues.push(format!("{}: cannot read metadata: {e}", path.display()));
            return issues;
        }
    };
    if !metadata.is_file() {
        issues.push(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            issues.push(format!(
                "{}: readable by group/others (mode {:o})",
                path.display(),
                mode & 0o777
            ));
        }
        let euid = unsafe { libc::geteuid() };
        if euid == 0 && metadata.uid() != 0 {
            issues.push(format!(
                "{}: not owned by root (uid {})",
                path.display(),
                metadata.uid()
            ));
        }
    }
    #[cfg(not(unix))]
    {
        // Windows has no POSIX modes; file ACLs are the OS/installer's job.
        // The existence and regular-file checks above still apply.
        let _ = &metadata;
    }
    issues
}

/// Aggregates the security posture into one [`SecurityStatus`].
///
/// * `state_dir` — directory holding `ca.crt` (either directly or in a
///   `tls/` subdirectory); its expiry is parsed with [`certificate_info`].
/// * `ca_ok` — whether the CA initialised successfully; when false the
///   expiry is reported as 0 and an issue is added.
/// * `issues` — pre-collected issues (typically the union of
///   [`check_private_file`] results); `file_permissions_ok` is true only
///   when the final issue list is empty.
///
/// Synchronous on purpose (called from a status handler); the audit count
/// is read with `std::fs` instead of [`AuditLog::count`] to avoid an async
/// context here.
pub fn security_status(
    state_dir: &Path,
    ca_ok: bool,
    registry: &DeviceRegistry,
    audit: &AuditLog,
    issues: Vec<String>,
) -> SecurityStatus {
    let mut all_issues = issues;
    let (client_certs_valid, client_certs_revoked) = registry.counts();

    let ca_expiry_unix = if !ca_ok {
        all_issues.push("certificate authority not initialised".to_string());
        0
    } else {
        ca_expiry_unix(state_dir, &mut all_issues)
    };

    let audit_events = match fs::read_to_string(audit.path()) {
        Ok(data) => data.lines().filter(|l| !l.trim().is_empty()).count() as u64,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => {
            all_issues.push(format!("cannot read audit log: {e}"));
            0
        }
    };

    SecurityStatus {
        tls_protocol: "TLS 1.3".to_string(),
        client_certs_valid,
        client_certs_revoked,
        ca_expiry_unix,
        audit_events,
        file_permissions_ok: all_issues.is_empty(),
        issues: all_issues,
    }
}

/// Reads the CA certificate under `state_dir` (or `state_dir/tls`) and
/// returns its `notAfter`; failures become issues and 0.
fn ca_expiry_unix(state_dir: &Path, issues: &mut Vec<String>) -> i64 {
    let direct = state_dir.join(CA_CERT_FILE);
    let nested = state_dir.join("tls").join(CA_CERT_FILE);
    let pem = fs::read_to_string(&direct)
        .or_else(|_| fs::read_to_string(&nested))
        .map_err(|e| {
            format!(
                "cannot read {} (or {}): {e}",
                direct.display(),
                nested.display()
            )
        });
    let pem = match pem {
        Ok(pem) => pem,
        Err(issue) => {
            issues.push(issue);
            return 0;
        }
    };
    match certificate_info("ca", &pem) {
        Ok(info) => {
            if !info.valid {
                issues.push("CA certificate expired or not yet valid".to_string());
            }
            info.not_after_unix
        }
        Err(e) => {
            issues.push(format!("cannot parse CA certificate: {e}"));
            0
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::ca::CertificateAuthority;
    use crate::registry::DeviceRegistry;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn check_private_file_detects_world_readable() {
        let dir = TempDir::new().unwrap();
        let strict = dir.path().join("strict.key");
        let loose = dir.path().join("loose.key");
        fs::write(&strict, b"material").unwrap();
        fs::write(&loose, b"material").unwrap();
        fs::set_permissions(&strict, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(check_private_file(&strict).is_empty(), "0600 file is fine");
        let issues = check_private_file(&loose);
        assert_eq!(
            issues.len(),
            1,
            "world-readable must be flagged: {issues:?}"
        );
        assert!(issues[0].contains("group/others"));

        let missing = check_private_file(&dir.path().join("nope.key"));
        assert_eq!(missing.len(), 1);
        assert!(missing[0].contains("not found"));
    }

    #[tokio::test]
    async fn security_status_aggregates_everything() {
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let issued = ca.issue_device("win-01", 30).unwrap();
        let registry = DeviceRegistry::load_or_init(&dir.path().join("devices.json")).unwrap();
        registry.register(&issued, "windows", "WIN-01").unwrap();

        let audit_path = dir.path().join("audit").join("audit.jsonl");
        let audit = AuditLog::new(&audit_path);
        let log = AuditLog::new(&audit_path);
        let mut ev = dvpn_shared::protocol::AuditEvent {
            timestamp_unix: 1,
            actor: "local".into(),
            action: "device.register".into(),
            outcome: "ok".into(),
            target: None,
        };
        log.append(&ev).await.unwrap();

        // Note: security_status is sync; the audit file already exists.
        let status = security_status(&dir.path().join("tls"), true, &registry, &audit, vec![]);
        assert_eq!(status.tls_protocol, "TLS 1.3");
        assert_eq!(status.client_certs_valid, 1);
        assert_eq!(status.client_certs_revoked, 0);
        assert!(status.ca_expiry_unix > chrono::Utc::now().timestamp());
        assert_eq!(status.audit_events, 1);
        assert!(status.file_permissions_ok);
        assert!(status.issues.is_empty());

        // second event
        ev.action = "device.revoke".into();
        log.append(&ev).await.unwrap();
        let status = security_status(dir.path(), true, &registry, &audit, vec!["x is bad".into()]);
        // state_dir here has ca.crt nested under tls/
        assert!(status.ca_expiry_unix > 0, "nested tls/ layout is supported");
        assert_eq!(status.audit_events, 2);
        assert!(!status.file_permissions_ok);
        assert_eq!(status.issues, vec!["x is bad".to_string()]);

        // CA missing / not ok
        let status = security_status(dir.path(), false, &registry, &audit, vec![]);
        assert_eq!(status.ca_expiry_unix, 0);
        assert!(status.issues.iter().any(|i| i.contains("not initialised")));
    }
}
