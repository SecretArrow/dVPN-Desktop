//! Private certificate authority (CA) for a dVPN installation.
//!
//! The Linux core owns a per-installation root CA persisted as `ca.crt` /
//! `ca.key` inside a private state directory. Windows clients authenticate
//! with device certificates signed by that CA; the management API itself is
//! served with a server certificate signed by the same CA, so the whole
//! mTLS trust chain originates here.
//!
//! Signing uses rcgen 0.13: a new certificate is built from
//! [`rcgen::CertificateParams`] and signed with
//! `params.signed_by(&leaf_key, &ca_certificate, &ca_key)` — note that 0.13
//! takes the leaf public key as the first argument, unlike 0.12.

use std::fs;
use std::path::{Path, PathBuf};

use dvpn_shared::{CertificateInfo, DvpnError, ErrorKind};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, Ia5String,
    IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use x509_parser::extensions::ParsedExtension;

use crate::util;

/// File name of the CA certificate inside the CA directory.
pub const CA_CERT_FILE: &str = "ca.crt";
/// File name of the CA private key inside the CA directory.
pub const CA_KEY_FILE: &str = "ca.key";
/// Subject common name of the generated root certificate.
pub const CA_COMMON_NAME: &str = "dvpn root ca";

/// Hours a freshly issued certificate is back-dated, to tolerate client
/// clock skew.
const BACKDATE_HOURS: i64 = 1;

/// A certificate issued by [`CertificateAuthority`].
#[derive(Debug, Clone)]
pub struct IssuedCert {
    /// Common name (subject CN) of the certificate.
    pub common_name: String,
    /// Certificate in PEM form (public material, safe to store or send).
    pub cert_pem: String,
    /// Private key in PEM form — never log or audit this value.
    pub key_pem: String,
    /// Lowercase hex SHA-256 fingerprint of the certificate DER.
    pub fingerprint: String,
    /// UNIX timestamp of the `notAfter` field.
    pub not_after_unix: i64,
}

/// A loaded or freshly generated private certificate authority.
///
/// The CA certificate and key are persisted in `dir` as `ca.crt` / `ca.key`
/// (both mode 0600, directory 0700). `issue_*` methods sign new certificates
/// with the CA key; see [`CertificateAuthority::init`].
pub struct CertificateAuthority {
    ca_cert_pem: String,
    ca_key: KeyPair,
    /// rcgen signing handle: carries the issuer distinguished name and key
    /// identifier method used when signing leaves. On the "generate" path it
    /// is the CA certificate itself; on the "load" path it is an equivalent
    /// handle rebuilt from the parsed certificate (the leaf signature only
    /// depends on these parameters and the CA key, so issued leaves chain to
    /// the persisted `ca.crt`).
    ca_issuer: Certificate,
    dir: PathBuf,
}

// Manual impl: never expose the private key through Debug formatting.
impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("dir", &self.dir)
            .field("ca_cert_pem", &"<ca certificate>")
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Initialises (or loads) the CA stored in `dir`.
    ///
    /// * If `ca.crt` and `ca.key` already exist they are loaded and
    ///   verified: both must parse, and the key must match the certificate's
    ///   public key (else [`ErrorKind::AuthenticationFailed`]).
    /// * Otherwise a new root CA is generated (CN `dvpn root ca`,
    ///   `BasicConstraints: CA, unconstrained`, valid for `ca_days` days) and
    ///   persisted with mode 0600 (atomic temp+rename, directory 0700).
    ///
    /// The call is idempotent: re-running `init` on an existing directory
    /// keeps the same CA certificate.
    pub fn init(dir: &Path, ca_days: u32) -> Result<CertificateAuthority, DvpnError> {
        let cert_path = dir.join(CA_CERT_FILE);
        let key_path = dir.join(CA_KEY_FILE);

        let loaded = match (
            fs::read_to_string(&cert_path),
            fs::read_to_string(&key_path),
        ) {
            (Ok(cert_pem), Ok(key_pem)) => Some((cert_pem, key_pem)),
            (Err(e), _) | (_, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            (Err(e), _) | (_, Err(e)) => {
                return Err(DvpnError::new(
                    ErrorKind::InvalidConfig,
                    format!("cannot read CA material in {}: {e}", dir.display()),
                )
                .with_source("security"));
            }
        };

        let authority = match loaded {
            Some((cert_pem, key_pem)) => {
                tracing::debug!(dir = %dir.display(), "loading existing CA");
                let ca = Self::load(cert_pem, key_pem, dir)?;
                tracing::debug!(dir = %dir.display(), "CA loaded and verified");
                ca
            }
            None => {
                tracing::info!(dir = %dir.display(), days = ca_days, "generating new CA");
                let ca = Self::generate(dir, ca_days)?;
                tracing::info!(dir = %dir.display(), "new CA generated");
                ca
            }
        };
        Ok(authority)
    }

    /// CA certificate in PEM form (public material).
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Directory the CA is persisted in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Generates and persists a new root CA.
    fn generate(dir: &Path, ca_days: u32) -> Result<CertificateAuthority, DvpnError> {
        let key = KeyPair::generate().map_err(ca_error("CA key generation failed"))?;
        let mut params = CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(DnType::CommonName, CA_COMMON_NAME);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let (nb_y, nb_m, nb_d) = util::ymd_now_minus_hours(BACKDATE_HOURS);
        params.not_before = rcgen::date_time_ymd(nb_y, nb_m, nb_d);
        let (na_y, na_m, na_d) = util::ymd_now_plus_days(i64::from(ca_days));
        params.not_after = rcgen::date_time_ymd(na_y, na_m, na_d);

        // rcgen 0.13: `self_signed(key)` consumes the params and signs the
        // certificate with `key`.
        let cert = params
            .self_signed(&key)
            .map_err(ca_error("CA self-signing failed"))?;

        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        util::write_private_file_atomic(&dir.join(CA_CERT_FILE), cert_pem.as_bytes())?;
        util::write_private_file_atomic(&dir.join(CA_KEY_FILE), key_pem.as_bytes())?;

        Ok(CertificateAuthority {
            ca_cert_pem: cert_pem,
            ca_key: key,
            ca_issuer: cert,
            dir: dir.to_path_buf(),
        })
    }

    /// Loads an existing CA from PEM material and verifies key ownership.
    fn load(
        cert_pem: String,
        key_pem: String,
        dir: &Path,
    ) -> Result<CertificateAuthority, DvpnError> {
        let key = KeyPair::from_pem(&key_pem).map_err(|e| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("cannot parse {}: {e}", CA_KEY_FILE),
            )
            .with_source("security")
        })?;
        let der = util::first_cert_der(&cert_pem, CA_CERT_FILE)?;
        let (_, x509) = x509_parser::parse_x509_certificate(der.as_ref()).map_err(|e| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("cannot parse {}: {e:?}", CA_CERT_FILE),
            )
            .with_source("security")
        })?;

        // Key/certificate match: the certificate's subject public key info
        // (raw DER) must equal the key pair's SPKI encoding.
        if x509.public_key().raw != key.public_key_der().as_slice() {
            return Err(DvpnError::new(
                ErrorKind::AuthenticationFailed,
                format!("{CA_KEY_FILE} does not match {CA_CERT_FILE}"),
            )
            .with_source("security"));
        }

        let issuer = Self::issuer_handle(&key, &x509, dir)?;
        Ok(CertificateAuthority {
            ca_cert_pem: cert_pem,
            ca_key: key,
            ca_issuer: issuer,
            dir: dir.to_path_buf(),
        })
    }

    /// Builds the rcgen signing handle for a loaded CA.
    ///
    /// The handle needs exactly the fields rcgen copies into signed leaves:
    /// the issuer distinguished name and the key identifier method (taken
    /// from the certificate's `SubjectKeyIdentifier` extension when present,
    /// so leaf AKI values chain to the persisted CA). The handle itself is
    /// signed by the CA key but is never persisted.
    fn issuer_handle(
        key: &KeyPair,
        x509: &x509_parser::certificate::X509Certificate<'_>,
        dir: &Path,
    ) -> Result<Certificate, DvpnError> {
        let cn = x509
            .subject()
            .iter_common_name()
            .filter_map(|atv| atv.as_str().ok())
            .next()
            .unwrap_or(CA_COMMON_NAME)
            .to_string();

        let mut params = CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        if let Some(ski) = x509
            .iter_extensions()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
                _ => None,
            })
        {
            params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(ski);
        }
        params.self_signed(key).map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!(
                    "cannot rebuild CA signing handle from {}: {e}",
                    dir.join(CA_CERT_FILE).display()
                ),
            )
            .with_source("security")
        })
    }

    /// Issues a client (device) certificate signed by the CA.
    ///
    /// The certificate has CN = `cn`, `extendedKeyUsage: clientAuth`, is
    /// valid for `days` days and is intended for mTLS authentication of a
    /// Windows device against the management API.
    pub fn issue_device(&self, cn: &str, days: u32) -> Result<IssuedCert, DvpnError> {
        self.issue_leaf(cn, &[], days, false)
    }

    /// Issues a server certificate signed by the CA.
    ///
    /// The certificate has CN = first host, one `subjectAltName dNSName`
    /// entry per host, `extendedKeyUsage: serverAuth` and is valid for
    /// `days` days.
    pub fn issue_server(&self, hosts: &[&str], days: u32) -> Result<IssuedCert, DvpnError> {
        let cn = hosts.first().ok_or_else(|| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                "server certificate needs at least one host name",
            )
            .with_source("security")
        })?;
        self.issue_leaf(cn, hosts, days, true)
    }

    /// Shared leaf issuance path for device and server certificates.
    fn issue_leaf(
        &self,
        cn: &str,
        hosts: &[&str],
        days: u32,
        server: bool,
    ) -> Result<IssuedCert, DvpnError> {
        if days == 0 {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "certificate lifetime must be at least one day",
            )
            .with_source("security"));
        }
        tracing::debug!(cn, days, server, "issuing certificate");

        let key = KeyPair::generate().map_err(ca_error("leaf key generation failed"))?;
        let mut params = CertificateParams::default();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![if server {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        params.use_authority_key_identifier_extension = true;
        for host in hosts {
            let name = Ia5String::try_from(*host).map_err(|e| {
                DvpnError::new(
                    ErrorKind::InvalidConfig,
                    format!("invalid host name {host:?} for subject alternative name: {e:?}"),
                )
                .with_source("security")
            })?;
            params.subject_alt_names.push(SanType::DnsName(name));
        }
        let (nb_y, nb_m, nb_d) = util::ymd_now_minus_hours(BACKDATE_HOURS);
        params.not_before = rcgen::date_time_ymd(nb_y, nb_m, nb_d);
        let (na_y, na_m, na_d) = util::ymd_now_plus_days(i64::from(days));
        params.not_after = rcgen::date_time_ymd(na_y, na_m, na_d);

        // rcgen 0.13 signing API: `signed_by(leaf_public_key, issuer_certificate, issuer_key)`.
        let cert = params
            .signed_by(&key, &self.ca_issuer, &self.ca_key)
            .map_err(ca_error("leaf signing failed"))?;

        let cert_pem = cert.pem();
        let info = certificate_info(if server { "server" } else { "device" }, &cert_pem)?;
        Ok(IssuedCert {
            common_name: cn.to_string(),
            cert_pem,
            key_pem: key.serialize_pem(),
            fingerprint: info.fingerprint,
            not_after_unix: info.not_after_unix,
        })
    }
}

/// Parses a PEM certificate into a summary for status/CLI output.
///
/// `kind` is a free-form label carried through unchanged ("ca", "server",
/// "device", ...). Fails with [`ErrorKind::InvalidConfig`] when the PEM
/// contains no certificate or the DER does not parse as X.509.
///
/// Implementation note: parsing uses `x509-parser` (a direct dependency of
/// this crate) rather than rcgen's own optional `x509-parser` feature, so
/// the workspace rcgen build stays at its pinned feature set.
pub fn certificate_info(kind: &str, cert_pem: &str) -> Result<CertificateInfo, DvpnError> {
    let der = util::first_cert_der(cert_pem, "certificate")?;
    let (_, x509) = x509_parser::parse_x509_certificate(der.as_ref()).map_err(|e| {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("cannot parse certificate DER: {e:?}"),
        )
        .with_source("security")
    })?;
    let now = chrono::Utc::now().timestamp();
    let not_before = x509.validity().not_before.timestamp();
    let not_after = x509.validity().not_after.timestamp();
    Ok(CertificateInfo {
        kind: kind.to_string(),
        subject: x509.subject().to_string(),
        fingerprint: util::cert_fingerprint(&der),
        not_after_unix: not_after,
        valid: now >= not_before && now <= not_after,
    })
}

fn ca_error(context: &'static str) -> impl Fn(rcgen::Error) -> DvpnError {
    move |e| {
        DvpnError::new(ErrorKind::Internal, format!("{context}: {e:?}"))
            .with_source("security")
            .retryable(true)
    }
}

/// Test-only access to the CA key PEM (used to build negative cases).
#[cfg(test)]
impl CertificateAuthority {
    fn ca_key_pem_for_test(&self) -> String {
        self.ca_key.serialize_pem()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dvpn_shared::ErrorKind;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn ca_init_creates_private_files() {
        let dir = TempDir::new().unwrap();
        let ca_dir = dir.path().join("tls");
        let ca = CertificateAuthority::init(&ca_dir, 365).unwrap();
        assert_eq!(ca.dir(), ca_dir.as_path());
        assert_eq!(mode_of(&ca_dir), 0o700);
        let cert = ca_dir.join(CA_CERT_FILE);
        let key = ca_dir.join(CA_KEY_FILE);
        assert!(cert.is_file());
        assert!(key.is_file());
        assert_eq!(mode_of(&cert), 0o600);
        assert_eq!(mode_of(&key), 0o600);
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn ca_init_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let ca_dir = dir.path().join("tls");
        let first = CertificateAuthority::init(&ca_dir, 365).unwrap();
        let fp1 = certificate_info("ca", first.ca_cert_pem())
            .unwrap()
            .fingerprint;
        let pem1 = first.ca_cert_pem().to_string();

        let second = CertificateAuthority::init(&ca_dir, 999).unwrap();
        let fp2 = certificate_info("ca", second.ca_cert_pem())
            .unwrap()
            .fingerprint;
        assert_eq!(fp1, fp2, "re-init must keep the same CA certificate");
        assert_eq!(pem1, second.ca_cert_pem().to_string());

        // The reloaded CA (rebuilt signing handle) must still issue leaf
        // certificates that verify against the persisted CA certificate.
        let device = second.issue_device("reload-check", 10).unwrap();
        let leaf = util::first_cert_der(&device.cert_pem, "device cert").unwrap();
        let (_, leaf_x509) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
        let ca_der = util::first_cert_der(second.ca_cert_pem(), "ca cert").unwrap();
        let (_, ca_x509) = x509_parser::parse_x509_certificate(ca_der.as_ref()).unwrap();
        leaf_x509
            .verify_signature(Some(ca_x509.public_key()))
            .expect("leaf issued by the reloaded CA must verify against it");
    }

    #[test]
    fn ca_init_rejects_mismatched_key() {
        let dir = TempDir::new().unwrap();
        let ca_dir = dir.path().join("tls");
        let _ca = CertificateAuthority::init(&ca_dir, 365).unwrap();
        // Overwrite the key with a different CA's key.
        let other = CertificateAuthority::init(&dir.path().join("other"), 365).unwrap();
        util::write_private_file_atomic(
            &ca_dir.join(CA_KEY_FILE),
            other.ca_key_pem_for_test().as_bytes(),
        )
        .unwrap();
        let err = CertificateAuthority::init(&ca_dir, 365).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed, "{err}");
    }

    #[test]
    fn issue_device_certificate_info_roundtrip() {
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let issued = ca.issue_device("win-laptop-01", 30).unwrap();
        assert_eq!(issued.common_name, "win-laptop-01");

        let info = certificate_info("device", &issued.cert_pem).unwrap();
        assert_eq!(info.fingerprint, issued.fingerprint);
        assert_eq!(info.kind, "device");
        assert!(info.valid, "freshly issued certificate must be valid now");
        assert!(info.not_after_unix > chrono::Utc::now().timestamp());
        assert!(
            issued.not_after_unix > chrono::Utc::now().timestamp(),
            "not_after must be in the future"
        );
        assert!(issued.key_pem.contains("BEGIN PRIVATE KEY"));
        // Two issuances must produce different certificates.
        let again = ca.issue_device("win-laptop-02", 30).unwrap();
        assert_ne!(issued.fingerprint, again.fingerprint);
    }

    #[test]
    fn issue_server_has_san_and_chains_to_ca() {
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let issued = ca
            .issue_server(&["core.dvpn.local", "backup.dvpn.local"], 90)
            .unwrap();
        assert_eq!(issued.common_name, "core.dvpn.local");

        let der = util::first_cert_der(&issued.cert_pem, "server cert").unwrap();
        let (_, x509) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
        let sans: Vec<String> = x509
            .subject_alternative_name()
            .unwrap()
            .map(|ext| {
                ext.value
                    .general_names
                    .iter()
                    .map(|g| g.to_string())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(sans.len(), 2, "both hosts must be SANs: {sans:?}");
        assert!(sans.iter().any(|s| s.contains("core.dvpn.local")));
        assert!(sans.iter().any(|s| s.contains("backup.dvpn.local")));

        // The server certificate must be issued by the CA subject.
        let ca_der = util::first_cert_der(ca.ca_cert_pem(), "ca cert").unwrap();
        let (_, ca_x509) = x509_parser::parse_x509_certificate(ca_der.as_ref()).unwrap();
        assert_eq!(
            x509.issuer().to_string(),
            ca_x509.subject().to_string(),
            "leaf issuer DN must be the CA subject DN"
        );
        // The leaf signature must verify with the CA public key, and the CA
        // must be self-signed.
        x509.verify_signature(Some(ca_x509.public_key()))
            .expect("leaf signature must verify against the CA public key");
        ca_x509
            .verify_signature(None)
            .expect("CA must be self-signed");

        let info = certificate_info("server", &issued.cert_pem).unwrap();
        assert!(info.valid);
        assert!(info.not_after_unix > chrono::Utc::now().timestamp());
    }

    #[test]
    fn issue_server_without_hosts_is_invalid_config() {
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let err = ca.issue_server(&[], 30).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn certificate_info_rejects_bad_pem() {
        let err = certificate_info("ca", "garbage").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }
}
