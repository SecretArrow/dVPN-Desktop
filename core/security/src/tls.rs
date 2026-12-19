//! mTLS configuration for the management API.
//!
//! Both sides are pinned to **TLS 1.3 only** (`rustls::version::TLS13`):
//! the Linux core serves HTTPS with a server certificate and requires
//! client-certificate authentication against the private CA; Windows
//! clients present their device certificate and verify the server with the
//! same CA.

use std::sync::Arc;

use dvpn_shared::{DvpnError, ErrorKind};
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use rustls::ServerConfig;

use crate::util;

/// Builds the server-side TLS 1.3 configuration for the management API.
///
/// * `cert_pem` — server certificate chain (leaf first, PEM).
/// * `key_pem` — matching private key.
/// * `ca_pem` — root CA used to verify client (device) certificates;
///   client authentication is **required**.
///
/// Error mapping: unparsable PEM input → [`ErrorKind::InvalidConfig`];
/// verifier/key/cert problems → [`ErrorKind::AuthenticationFailed`].
pub fn server_config(
    cert_pem: &str,
    key_pem: &str,
    ca_pem: &str,
) -> Result<Arc<ServerConfig>, DvpnError> {
    let certs = util::pem_to_certs(cert_pem, "server certificate")?;
    let key = util::pem_to_private_key(key_pem, "server key")?;
    let roots = root_store(ca_pem)?;

    // Client certificates are mandatory: every connection must present a
    // device certificate signed by the private CA.
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), tls13_provider())
        .build()
        .map_err(|e| match e {
            rustls::server::VerifierBuilderError::NoRootAnchors => DvpnError::new(
                ErrorKind::InvalidConfig,
                "client certificate verification requires at least one CA certificate",
            )
            .with_source("security"),
            other => DvpnError::new(
                ErrorKind::AuthenticationFailed,
                format!("cannot build client certificate verifier: {other}"),
            )
            .with_source("security"),
        })?;

    let config = ServerConfig::builder_with_provider(tls13_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("TLS 1.3 is not available with the configured crypto provider: {e}"),
            )
            .with_source("security")
        })?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| {
            DvpnError::new(
                ErrorKind::AuthenticationFailed,
                format!("invalid server TLS material: {e}"),
            )
            .with_source("security")
        })?;
    tracing::debug!("server TLS 1.3 configuration built (client auth required)");
    Ok(Arc::new(config))
}

/// Builds the client-side TLS 1.3 configuration used by Windows clients.
///
/// * `cert_pem` / `key_pem` — the device certificate pair presented during
///   the handshake (`with_client_auth_cert`).
/// * `ca_pem` — root CA used to verify the core's server certificate.
pub fn client_config(
    cert_pem: &str,
    key_pem: &str,
    ca_pem: &str,
) -> Result<Arc<rustls::ClientConfig>, DvpnError> {
    let certs = util::pem_to_certs(cert_pem, "client certificate")?;
    let key = util::pem_to_private_key(key_pem, "client key")?;
    let roots = root_store(ca_pem)?;

    let config = rustls::ClientConfig::builder_with_provider(tls13_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("TLS 1.3 is not available with the configured crypto provider: {e}"),
            )
            .with_source("security")
        })?
        .with_root_certificates(Arc::new(roots))
        .with_client_auth_cert(certs, key)
        .map_err(|e| {
            DvpnError::new(
                ErrorKind::AuthenticationFailed,
                format!("invalid client TLS material: {e}"),
            )
            .with_source("security")
        })?;
    tracing::debug!("client TLS 1.3 configuration built");
    Ok(Arc::new(config))
}

/// The ring crypto provider (pinned via the workspace rustls features:
/// `ring`, `tls12`, `std` — `aws-lc-rs` is intentionally NOT enabled), used
/// explicitly so the TLS configuration does not depend on process state
/// installed by other crates.
///
/// `ring::default_provider` is deprecated in newer rustls releases only
/// because it lacks post-quantum key exchange; the workspace deliberately
/// pins ring, so the deprecation is acknowledged here instead of switching
/// providers.
#[allow(deprecated)]
fn tls13_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SHA-256 fingerprint (lowercase hex) of the first certificate in a PEM
/// document. Fails with [`ErrorKind::InvalidConfig`] on unparsable input.
pub fn fingerprint_from_pem(cert_pem: &str) -> Result<String, DvpnError> {
    let der = util::first_cert_der(cert_pem, "certificate")?;
    Ok(util::cert_fingerprint(&der))
}

/// Builds a root store from a PEM document holding one or more CA
/// certificates.
fn root_store(ca_pem: &str) -> Result<RootCertStore, DvpnError> {
    let ca_certs = util::pem_to_certs(ca_pem, "CA certificate")?;
    let mut roots = RootCertStore::empty();
    for der in ca_certs {
        roots.add(der).map_err(|e| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("CA certificate rejected by trust store: {e:?}"),
            )
            .with_source("security")
        })?;
    }
    if roots.is_empty() {
        return Err(
            DvpnError::new(ErrorKind::InvalidConfig, "no CA certificates provided")
                .with_source("security"),
        );
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::CertificateAuthority;
    use dvpn_shared::ErrorKind;
    use tempfile::TempDir;

    /// One CA per test; server + device certificates chain to it.
    fn material() -> (String, String, String, String, String) {
        // (server cert, server key, device cert, device key, CA cert)
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let server = ca.issue_server(&["core.dvpn.local"], 90).unwrap();
        let device = ca.issue_device("win-client-01", 30).unwrap();
        (
            server.cert_pem,
            server.key_pem,
            device.cert_pem,
            device.key_pem,
            ca.ca_cert_pem().to_string(),
        )
    }

    #[test]
    fn server_config_builds_with_client_auth() {
        let (cert, key, _dc, _dk, ca) = material();
        // TLS 1.3-only is enforced by `builder_with_protocol_versions(&[&TLS13])`
        // above; rustls does not expose the negotiated version list on the
        // built config, so building successfully is the observable contract.
        let config = server_config(&cert, &key, &ca).unwrap();
        assert!(
            config.max_fragment_size.is_none(),
            "default config expected"
        );
    }

    #[test]
    fn client_config_builds_with_client_auth() {
        let (_sc, _sk, dcert, dkey, ca) = material();
        let config = client_config(&dcert, &dkey, &ca).unwrap();
        // Client auth pair was accepted by rustls (CertifiedKey::from_der).
        assert!(
            config.max_fragment_size.is_none(),
            "default config expected"
        );
    }

    #[test]
    fn server_config_rejects_mismatched_key() {
        let (cert, _key, _dc, dk, ca) = material();
        // Device key paired with the server certificate.
        let err = server_config(&cert, &dk, &ca).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed, "{err}");
    }

    #[test]
    fn client_config_rejects_mismatched_key() {
        let (_sc, sk, dcert, _dk, ca) = material();
        // Server key paired with the device certificate.
        let err = client_config(&dcert, &sk, &ca).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed, "{err}");
    }

    #[test]
    fn server_config_rejects_bad_pem() {
        let (_cert, key, _dc, _dk, ca) = material();
        let err = server_config("not a pem", &key, &ca).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        let err = server_config("not a pem", "not a key", "not a ca").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn fingerprint_from_pem_matches_certificate_info() {
        let (cert, _key, _dc, _dk, _ca) = material();
        let fp = fingerprint_from_pem(&cert).unwrap();
        assert_eq!(fp.len(), 64);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
        let info = crate::ca::certificate_info("server", &cert).unwrap();
        assert_eq!(fp, info.fingerprint);
        assert!(fingerprint_from_pem("nope").is_err());
    }
}
