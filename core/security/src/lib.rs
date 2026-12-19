//! Security foundation of the dVPN Linux core.
//!
//! This crate owns everything the management API needs to be trustworthy:
//!
//! * [`CertificateAuthority`] — the per-installation private CA (persisted
//!   as `ca.crt`/`ca.key`, mode 0600) that issues device and server
//!   certificates ([`ca`] module).
//! * [`DeviceRegistry`] — the persisted list of authorized (and revoked)
//!   Windows devices, keyed by certificate fingerprint
//!   ([`registry`] module).
//! * [`tls::server_config`] / [`tls::client_config`] — TLS 1.3-only mTLS
//!   configuration for the API server and its Windows clients ([`tls`]
//!   module).
//! * [`AuditLog`] — the append-only JSONL audit trail ([`audit`] module).
//! * [`check_private_file`] / [`security_status`] — permission hardening
//!   checks and the aggregated [`dvpn_shared::SecurityStatus`] ([`perms`]
//!   module).
//!
//! Conventions: every fallible operation returns
//! [`dvpn_shared::DvpnError`] with a stable [`dvpn_shared::ErrorKind`]
//! (TLS-material failures → `AuthenticationFailed`, registry identity
//! problems → `DeviceUnauthorized`, bad PEM/paths → `InvalidConfig`,
//! anything else → `Internal`); private keys and passphrases are never
//! logged — use [`audit::redact`] before emitting user-controlled text.

pub mod audit;
pub mod ca;
pub mod perms;
pub mod registry;
pub mod tls;

mod util;

pub use audit::{redact, AuditLog};
pub use ca::{
    certificate_info, CertificateAuthority, IssuedCert, CA_CERT_FILE, CA_COMMON_NAME, CA_KEY_FILE,
};
pub use perms::{check_private_file, security_status};
pub use registry::DeviceRegistry;
pub use tls::{client_config, fingerprint_from_pem, server_config};
