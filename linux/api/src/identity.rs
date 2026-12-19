//! Server identity provisioning for the mTLS listener.
//!
//! [`ensure_server_identity`] makes sure the Linux core has usable TLS
//! material before the TCP listener starts:
//!
//! * the per-installation CA is initialised (or loaded) in the directory
//!   holding the configured `api.tls_cert` (default `/var/lib/dvpn/tls`,
//!   i.e. `state_dir/tls`), valid for [`CA_VALIDITY_DAYS`] days;
//! * if the configured server certificate/key pair is missing (or not
//!   parseable PEM), a fresh server certificate is issued for
//!   `localhost` + the host's primary local IP and written to the
//!   configured paths with mode 0600;
//! * the CA certificate is copied to the configured `api.ca_cert` path
//!   (read-only client material, mode 0644) whenever it differs from the
//!   CA's own location.
//!
//! Everything here is offline: the "primary local IP" probe only performs a
//! UDP `connect()` (no packets are sent) to learn the default-route source
//! address, and falls back to `localhost` when there is no route.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use dvpn_security::ca::{CertificateAuthority, CA_CERT_FILE};
use dvpn_shared::{DvpnConfig, DvpnError, ErrorKind};

/// Root CA validity in days (10 years, per architecture doc).
pub const CA_VALIDITY_DAYS: u32 = 3650;

/// Server certificate validity in days (~13 months).
pub const SERVER_CERT_DAYS: u32 = 397;

/// Ensures the CA, server certificate, server key and CA-cert copy exist.
///
/// Returns `(server_cert_pem, server_key_pem, ca_cert_pem)`.  Idempotent: an
/// existing CA and an existing parseable certificate pair are reused.
pub fn ensure_server_identity(cfg: &DvpnConfig) -> Result<(String, String, String), DvpnError> {
    let cert_path = PathBuf::from(&cfg.api.tls_cert);
    let key_path = PathBuf::from(&cfg.api.tls_key);
    let ca_copy_path = PathBuf::from(&cfg.api.ca_cert);

    // The CA lives next to the server certificate: with the default
    // configuration that is <state_dir>/tls.
    let ca_dir = cert_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let ca = CertificateAuthority::init(&ca_dir, CA_VALIDITY_DAYS)?;

    let (cert_pem, key_pem) = match load_stored_pair(&cert_path, &key_path) {
        Some(pair) => pair,
        None => {
            let hosts = server_hosts();
            let host_refs: Vec<&str> = hosts.iter().map(|s| s.as_str()).collect();
            tracing::info!(?hosts, "issuing new server certificate");
            let issued = ca.issue_server(&host_refs, SERVER_CERT_DAYS)?;
            write_private(&cert_path, issued.cert_pem.as_bytes())?;
            write_private(&key_path, issued.key_pem.as_bytes())?;
            (issued.cert_pem, issued.key_pem)
        }
    };

    let ca_pem = ca.ca_cert_pem().to_string();
    ensure_ca_copy(&ca_copy_path, &ca_dir, &ca_pem)?;

    Ok((cert_pem, key_pem, ca_pem))
}

/// Reads a stored certificate/key pair, rejecting anything that is not
/// parseable PEM (a half-written or corrupt pair is re-issued instead of
/// failing the listener).
fn load_stored_pair(cert_path: &Path, key_path: &Path) -> Option<(String, String)> {
    let cert = fs::read_to_string(cert_path).ok()?;
    let key = fs::read_to_string(key_path).ok()?;
    if !pem_has_certificate(&cert) || !pem_has_private_key(&key) {
        tracing::warn!(
            cert = %cert_path.display(),
            key = %key_path.display(),
            "stored TLS material is not parseable PEM; re-issuing"
        );
        return None;
    }
    Some((cert, key))
}

fn pem_has_certificate(pem: &str) -> bool {
    let mut cursor = pem.as_bytes();
    let found = rustls_pemfile::certs(&mut cursor).any(|r| r.is_ok());
    found
}

fn pem_has_private_key(pem: &str) -> bool {
    let mut cursor = pem.as_bytes();
    let found = matches!(rustls_pemfile::private_key(&mut cursor), Ok(Some(_)));
    found
}

/// SANs for the server certificate: `localhost` plus the primary local IP.
fn server_hosts() -> Vec<String> {
    let mut hosts = vec!["localhost".to_string()];
    match primary_local_ip() {
        Some(ip) => hosts.push(ip),
        None => tracing::debug!("no default route; server certificate covers localhost only"),
    }
    hosts
}

/// Primary local IP via a UDP connect to a public resolver address.
///
/// `UdpSocket::connect` only selects the default route — no packets leave
/// the host — so this works (and returns None) even when offline.
fn primary_local_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), DvpnError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Copies the CA certificate to `ca_path` when it is a different file than
/// the CA's own location and the copy is missing or outdated.
fn ensure_ca_copy(ca_path: &Path, ca_dir: &Path, ca_pem: &str) -> Result<(), DvpnError> {
    let source = ca_dir.join(CA_CERT_FILE);
    if ca_path == source.as_path() {
        return Ok(());
    }
    let needs_write = match fs::read_to_string(ca_path) {
        Ok(existing) => existing != ca_pem,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("cannot read CA certificate copy {}: {e}", ca_path.display()),
            )
            .with_source("api"));
        }
    };
    if needs_write {
        if let Some(parent) = ca_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        // Public material: 0644 so unprivileged clients can read it.
        fs::write(ca_path, ca_pem.as_bytes())?;
        fs::set_permissions(ca_path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn cfg_in(dir: &Path) -> DvpnConfig {
        let mut cfg = DvpnConfig::default();
        cfg.api.tls_cert = dir.join("tls").join("server.crt").display().to_string();
        cfg.api.tls_key = dir.join("tls").join("server.key").display().to_string();
        cfg.api.ca_cert = dir.join("pub").join("ca.crt").display().to_string();
        cfg
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn issues_material_then_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let cfg = cfg_in(dir.path());

        let (cert, key, ca) = ensure_server_identity(&cfg).unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("BEGIN PRIVATE KEY"));
        assert!(ca.contains("BEGIN CERTIFICATE"));

        let cert_path = Path::new(&cfg.api.tls_cert);
        let key_path = Path::new(&cfg.api.tls_key);
        assert!(cert_path.is_file());
        assert!(key_path.is_file());
        assert_eq!(
            mode_of(cert_path),
            0o600,
            "server key material stays private"
        );
        assert_eq!(mode_of(key_path), 0o600);

        // CA is created in the tls directory next to the server cert.
        assert!(dir.path().join("tls").join("ca.crt").is_file());
        assert!(dir.path().join("tls").join("ca.key").is_file());

        // A copy is placed at the configured (different) ca_cert path.
        let ca_copy = dir.path().join("pub").join("ca.crt");
        assert_eq!(fs::read_to_string(&ca_copy).unwrap(), ca);
        assert_eq!(mode_of(&ca_copy), 0o644, "the CA copy is public material");

        // Second run reuses the stored CA and certificate pair.
        let (cert2, key2, ca2) = ensure_server_identity(&cfg).unwrap();
        assert_eq!(cert, cert2, "server certificate must be reused");
        assert_eq!(key, key2);
        assert_eq!(ca, ca2);
    }

    #[test]
    fn reissues_when_pair_is_corrupt() {
        let dir = TempDir::new().unwrap();
        let cfg = cfg_in(dir.path());
        let (cert, _, _) = ensure_server_identity(&cfg).unwrap();
        // Corrupt the certificate; the pair must be re-issued.
        fs::write(Path::new(&cfg.api.tls_cert), "not a pem").unwrap();
        let (cert2, _, _) = ensure_server_identity(&cfg).unwrap();
        assert!(cert2.contains("BEGIN CERTIFICATE"));
        assert_ne!(cert, cert2, "a fresh certificate must be issued");
        assert!(
            pem_has_certificate(&cert2)
                && pem_has_private_key(&fs::read_to_string(&cfg.api.tls_key).unwrap())
        );
    }

    #[test]
    fn ca_copy_is_refreshed_when_stale() {
        let dir = TempDir::new().unwrap();
        let cfg = cfg_in(dir.path());
        let (_, _, ca) = ensure_server_identity(&cfg).unwrap();
        let ca_copy = dir.path().join("pub").join("ca.crt");
        fs::write(&ca_copy, "stale").unwrap();
        ensure_server_identity(&cfg).unwrap();
        assert_eq!(fs::read_to_string(&ca_copy).unwrap(), ca);
    }
}
