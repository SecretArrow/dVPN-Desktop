//! Internal helpers shared by the security modules: PEM decoding, SHA-256
//! fingerprints and private-file persistence (atomic writes, 0600 files,
//! 0700 directories). Nothing in this module is part of the public API.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use dvpn_shared::{DvpnError, ErrorKind};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest as _, Sha256};

/// Reads every `CERTIFICATE` block of a PEM document.
///
/// Fails with [`ErrorKind::InvalidConfig`] when the input contains no
/// certificate at all or cannot be read as PEM.
pub(crate) fn pem_to_certs(
    pem: &str,
    what: &str,
) -> Result<Vec<CertificateDer<'static>>, DvpnError> {
    let mut cursor = pem.as_bytes();
    let certs: Result<Vec<_>, _> = rustls_pemfile::certs(&mut cursor).collect();
    let certs = certs.map_err(|e| invalid_pem(what, format!("read error: {e}")))?;
    if certs.is_empty() {
        return Err(invalid_pem(what, "no CERTIFICATE block found".to_string()));
    }
    Ok(certs)
}

/// Reads the first `CERTIFICATE` block of a PEM document.
pub(crate) fn first_cert_der(pem: &str, what: &str) -> Result<CertificateDer<'static>, DvpnError> {
    pem_to_certs(pem, what)?
        .into_iter()
        .next()
        .ok_or_else(|| invalid_pem(what, "no CERTIFICATE block found".to_string()))
}

/// Reads the first `PRIVATE KEY` block of a PEM document.
///
/// Accepts PKCS#1, PKCS#8 and SEC1 encodings, whichever `rustls-pemfile`
/// recognises first.
pub(crate) fn pem_to_private_key(
    pem: &str,
    what: &str,
) -> Result<PrivateKeyDer<'static>, DvpnError> {
    let mut cursor = pem.as_bytes();
    match rustls_pemfile::private_key(&mut cursor) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err(invalid_pem(what, "no PRIVATE KEY block found".to_string())),
        Err(e) => Err(invalid_pem(what, format!("read error: {e}"))),
    }
}

/// Lowercase hex SHA-256 digest of `bytes` (used for certificate
/// fingerprints).
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// SHA-256 fingerprint (hex) of a DER-encoded certificate.
pub(crate) fn cert_fingerprint(der: &CertificateDer<'_>) -> String {
    sha256_hex(der.as_ref())
}

/// (year, month, day) in UTC of `now + days`, for rcgen validity dates.
pub(crate) fn ymd_now_plus_days(days: i64) -> (i32, u8, u8) {
    ymd(chrono::Utc::now() + chrono::Duration::days(days))
}

/// (year, month, day) in UTC of `now - hours`, for rcgen back-dating.
pub(crate) fn ymd_now_minus_hours(hours: i64) -> (i32, u8, u8) {
    ymd(chrono::Utc::now() - chrono::Duration::hours(hours))
}

fn ymd(at: chrono::DateTime<chrono::Utc>) -> (i32, u8, u8) {
    use chrono::Datelike as _;
    // rcgen's date helper only accepts calendar dates, so the time of day is
    // truncated on purpose (validity is quantized to UTC midnight).
    (at.year(), at.month() as u8, at.day() as u8)
}

/// Creates `dir` (and missing parents) and tightens the leaf directory to
/// mode 0700.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), DvpnError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Atomically writes `bytes` to `path` with mode 0600.
///
/// The data is written to a unique temporary file in the same directory and
/// renamed into place, so readers never observe a half-written file. The
/// parent directory is created with mode 0700 if missing.
pub(crate) fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), DvpnError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp = temp_path(path);
    {
        let mut options = fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = options.open(&tmp).map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!("cannot create {}: {e}", tmp.display()),
            )
            .retryable(true)
        })?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        DvpnError::new(
            ErrorKind::Internal,
            format!("cannot rename {} to {}: {e}", tmp.display(), path.display()),
        )
        .retryable(true)
    })?;
    // fsync the parent directory so the rename itself is durable across a
    // power loss (the temp file was already fsynced above).
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Unique sibling path used as the temporary file for atomic writes.
fn temp_path(path: &Path) -> PathBuf {
    use rand::RngCore as _;
    let mut suffix = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut suffix);
    let name = format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        hex::encode(suffix)
    );
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn invalid_pem(what: &str, why: String) -> DvpnError {
    DvpnError::new(ErrorKind::InvalidConfig, format!("invalid {what}: {why}"))
        .with_source("security")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_known_vector() {
        // sha256("abc")
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn temp_path_is_sibling() {
        let p = Path::new("/tmp/x/ca.crt");
        let t = temp_path(p);
        assert_eq!(t.parent(), p.parent());
        assert!(t
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(".ca.crt."));
    }

    #[test]
    fn pem_errors_are_invalid_config() {
        let e = first_cert_der("not a pem", "certificate").unwrap_err();
        assert_eq!(e.kind, ErrorKind::InvalidConfig);
        let e = pem_to_private_key("-----BEGIN FOO-----\n", "key").unwrap_err();
        assert_eq!(e.kind, ErrorKind::InvalidConfig);
    }
}
