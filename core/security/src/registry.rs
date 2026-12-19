//! Device registry: the persisted list of Windows devices authorized to use
//! the Linux core's management API.
//!
//! The registry is a single JSON document (`{"version":1,"devices":[...]}`)
//! written with mode 0600 via an atomic temp+rename; the parent directory is
//! created with mode 0700. Every mutation re-reads the file, so the registry
//! stays consistent even when several processes touch it sequentially.

use std::fs;
use std::path::{Path, PathBuf};

use dvpn_shared::{DeviceInfo, DvpnError, ErrorKind};
use serde::{Deserialize, Serialize};

use crate::ca::IssuedCert;
use crate::util;

/// On-disk format version of the registry file.
const REGISTRY_VERSION: u32 = 1;
/// Attempts to find a non-colliding short device id before falling back to
/// the full 32-character uuid.
const ID_ATTEMPTS: usize = 16;

/// Persisted device registry.
///
/// Construct with [`DeviceRegistry::load_or_init`]; every method re-reads
/// the backing file, so instances are cheap stateless handles.
pub struct DeviceRegistry {
    path: PathBuf,
}

impl std::fmt::Debug for DeviceRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceRegistry")
            .field("path", &self.path)
            .finish()
    }
}

/// On-disk representation.
#[derive(Debug, Serialize, Deserialize)]
struct RegistryFile {
    version: u32,
    devices: Vec<DeviceInfo>,
}

impl Default for RegistryFile {
    fn default() -> Self {
        Self {
            version: REGISTRY_VERSION,
            devices: Vec::new(),
        }
    }
}

impl DeviceRegistry {
    /// Loads the registry at `path`, creating an empty one when missing.
    ///
    /// Fails with [`ErrorKind::InvalidConfig`] when the file exists but does
    /// not parse as a registry document.
    pub fn load_or_init(path: &Path) -> Result<Self, DvpnError> {
        tracing::debug!(path = %path.display(), "loading device registry");
        if !path.exists() {
            let empty = RegistryFile::default();
            util::write_private_file_atomic(path, &serde_json::to_vec_pretty(&empty)?)?;
            tracing::info!(path = %path.display(), "device registry created");
        } else {
            // Fail fast on a corrupt file instead of surprising callers
            // later with an empty list.
            let reg = Self::read_file(path)?;
            tracing::debug!(
                path = %path.display(),
                devices = reg.devices.len(),
                "device registry loaded"
            );
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Path of the backing JSON file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Registers a newly issued device certificate.
    ///
    /// * `issued` supplies the certificate identity (common name +
    ///   fingerprint, which must be unique).
    /// * Duplicate fingerprint → [`ErrorKind::Conflict`] (the exact
    ///   certificate is already known).
    /// * Duplicate common name → [`ErrorKind::DeviceUnauthorized`] with
    ///   "duplicate identity" (one CN = one device, even across revocations).
    ///
    /// The new device gets a short (8 hex chars) random uuid-v4-derived id.
    pub fn register(
        &self,
        issued: &IssuedCert,
        os: &str,
        hostname: &str,
    ) -> Result<DeviceInfo, DvpnError> {
        let mut reg = self.read()?;
        if reg
            .devices
            .iter()
            .any(|d| d.fingerprint == issued.fingerprint)
        {
            return Err(DvpnError::new(
                ErrorKind::Conflict,
                "device certificate already registered",
            )
            .with_details(serde_json::json!({ "fingerprint": issued.fingerprint }))
            .with_source("security"));
        }
        if reg
            .devices
            .iter()
            .any(|d| d.common_name == issued.common_name)
        {
            return Err(DvpnError::new(
                ErrorKind::DeviceUnauthorized,
                format!(
                    "duplicate identity: {} is already registered",
                    issued.common_name
                ),
            )
            .with_source("security"));
        }
        let device = DeviceInfo {
            device_id: short_device_id(&reg.devices),
            common_name: issued.common_name.clone(),
            fingerprint: issued.fingerprint.clone(),
            os: os.to_string(),
            hostname: hostname.to_string(),
            authorized_at: chrono::Utc::now().timestamp(),
            last_seen: None,
            revoked: false,
            active_sessions: 0,
            note: None,
        };
        reg.devices.push(device.clone());
        self.write(&reg)?;
        tracing::info!(
            device_id = %device.device_id,
            common_name = %device.common_name,
            "device registered"
        );
        Ok(device)
    }

    /// Lists all devices (valid and revoked), oldest first.
    pub fn list(&self) -> Vec<DeviceInfo> {
        self.read().map(|reg| reg.devices).unwrap_or_default()
    }

    /// Revokes a device by id.
    ///
    /// Unknown id → [`ErrorKind::DeviceUnauthorized`]; already revoked →
    /// [`ErrorKind::Conflict`]. Returns the updated device on success.
    pub fn revoke(&self, device_id: &str) -> Result<DeviceInfo, DvpnError> {
        let mut reg = self.read()?;
        let device = reg
            .devices
            .iter_mut()
            .find(|d| d.device_id == device_id)
            .ok_or_else(|| {
                DvpnError::new(
                    ErrorKind::DeviceUnauthorized,
                    format!("unknown device: {device_id}"),
                )
                .with_source("security")
            })?;
        if device.revoked {
            return Err(DvpnError::new(
                ErrorKind::Conflict,
                format!("device {device_id} is already revoked"),
            )
            .with_source("security"));
        }
        device.revoked = true;
        let updated = device.clone();
        self.write(&reg)?;
        tracing::info!(device_id = %device_id, "device revoked");
        Ok(updated)
    }

    /// Finds a device by certificate fingerprint (valid or revoked).
    pub fn find_by_fingerprint(&self, fingerprint: &str) -> Option<DeviceInfo> {
        self.read()
            .ok()?
            .devices
            .into_iter()
            .find(|d| d.fingerprint == fingerprint)
    }

    /// Updates `last_seen` of a device; unknown ids are ignored (logged at
    /// debug level) so connection probes never fail hard.
    pub fn touch(&self, device_id: &str, t_unix: i64) {
        let mut reg = match self.read() {
            Ok(reg) => reg,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read device registry for touch");
                return;
            }
        };
        match reg.devices.iter_mut().find(|d| d.device_id == device_id) {
            Some(device) => device.last_seen = Some(t_unix),
            None => {
                tracing::debug!(device_id = %device_id, "touch on unknown device ignored");
                return;
            }
        }
        if let Err(e) = self.write(&reg) {
            tracing::warn!(error = %e, "cannot persist device registry after touch");
        }
    }

    /// Adds `delta` to the device's active session counter, saturating at 0.
    /// Unknown ids are ignored (logged at debug level).
    pub fn adjust_sessions(&self, device_id: &str, delta: i32) {
        let mut reg = match self.read() {
            Ok(reg) => reg,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read device registry for session update");
                return;
            }
        };
        let delta = i64::from(delta);
        let changed = reg
            .devices
            .iter_mut()
            .find(|d| d.device_id == device_id)
            .map(|device| {
                let next =
                    (i64::from(device.active_sessions) + delta).clamp(0, i64::from(u32::MAX));
                if next != i64::from(device.active_sessions) {
                    device.active_sessions = next as u32;
                    true
                } else {
                    false
                }
            })
            .unwrap_or_else(|| {
                tracing::debug!(device_id = %device_id, "session update on unknown device ignored");
                false
            });
        if changed {
            if let Err(e) = self.write(&reg) {
                tracing::warn!(error = %e, "cannot persist device registry after session update");
            }
        }
    }

    /// Returns `(valid, revoked)` device counts.
    pub fn counts(&self) -> (u32, u32) {
        let devices = self.list();
        let revoked = devices.iter().filter(|d| d.revoked).count() as u32;
        let valid = devices.len() as u32 - revoked;
        (valid, revoked)
    }

    /// Reads the registry file; a missing file is tolerated (empty).
    fn read(&self) -> Result<RegistryFile, DvpnError> {
        Self::read_file(&self.path)
    }

    fn read_file(path: &Path) -> Result<RegistryFile, DvpnError> {
        match fs::read_to_string(path) {
            Ok(data) => serde_json::from_str(&data).map_err(|e| {
                DvpnError::new(
                    ErrorKind::InvalidConfig,
                    format!("device registry {} is corrupt: {e}", path.display()),
                )
                .with_source("security")
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RegistryFile::default()),
            Err(e) => Err(DvpnError::new(
                ErrorKind::Internal,
                format!("cannot read device registry {}: {e}", path.display()),
            )
            .retryable(true)
            .with_source("security")),
        }
    }

    /// Persists the registry atomically with mode 0600.
    fn write(&self, reg: &RegistryFile) -> Result<(), DvpnError> {
        let bytes = serde_json::to_vec_pretty(reg)?;
        util::write_private_file_atomic(&self.path, &bytes)
    }
}

/// Generates a short device id: the leading 8 hex characters of a random
/// uuid v4. Falls back to the full 32-character form when every short
/// candidate collides (practically impossible).
fn short_device_id(existing: &[DeviceInfo]) -> String {
    use rand::RngCore as _;

    let mut last = String::new();
    for _ in 0..ID_ATTEMPTS {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        // uuid v4 marker bits.
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let full = hex::encode(bytes);
        let short = full[..8].to_string();
        last = full;
        if !existing.iter().any(|d| d.device_id == short) {
            return short;
        }
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::CertificateAuthority;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn setup() -> (TempDir, CertificateAuthority, DeviceRegistry) {
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let registry = DeviceRegistry::load_or_init(&dir.path().join("registry.json")).unwrap();
        (dir, ca, registry)
    }

    fn issue(cn: &str, ca: &CertificateAuthority) -> IssuedCert {
        ca.issue_device(cn, 30).unwrap()
    }

    #[test]
    fn load_or_init_creates_private_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state").join("devices.json");
        let registry = DeviceRegistry::load_or_init(&path).unwrap();
        assert!(path.is_file());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(registry.list().is_empty());
        // Idempotent.
        DeviceRegistry::load_or_init(&path).unwrap();
    }

    #[test]
    fn register_list_revoke_flow() {
        let (_dir, ca, registry) = setup();
        let issued = issue("win-desktop-01", &ca);
        let device = registry.register(&issued, "windows", "DESKTOP-01").unwrap();
        assert_eq!(device.common_name, "win-desktop-01");
        assert_eq!(device.os, "windows");
        assert_eq!(device.hostname, "DESKTOP-01");
        assert!(!device.revoked);
        assert_eq!(device.active_sessions, 0);
        assert!(device.last_seen.is_none());
        assert!(device.authorized_at > 0);
        assert_eq!(device.device_id.len(), 8);
        assert!(device.device_id.chars().all(|c| c.is_ascii_hexdigit()));

        let listed = registry.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].device_id, device.device_id);
        assert_eq!(
            registry
                .find_by_fingerprint(&issued.fingerprint)
                .unwrap()
                .device_id,
            device.device_id
        );
        assert_eq!(registry.counts(), (1, 0));

        // touch + adjust_sessions
        registry.touch(&device.device_id, 1_700_000_000);
        let seen = registry.list()[0].last_seen;
        assert_eq!(seen, Some(1_700_000_000));
        registry.adjust_sessions(&device.device_id, 1);
        registry.adjust_sessions(&device.device_id, 1);
        assert_eq!(registry.list()[0].active_sessions, 2);
        registry.adjust_sessions(&device.device_id, -1);
        assert_eq!(registry.list()[0].active_sessions, 1);
        registry.adjust_sessions(&device.device_id, -5);
        assert_eq!(registry.list()[0].active_sessions, 0, "saturates at zero");
        // unknown ids are no-ops
        registry.touch("nope", 1);
        registry.adjust_sessions("nope", 1);
        assert_eq!(registry.list().len(), 1);

        // revoke
        let revoked = registry.revoke(&device.device_id).unwrap();
        assert!(revoked.revoked);
        assert_eq!(registry.counts(), (0, 1));
        let err = registry.revoke(&device.device_id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict);
        let err = registry.revoke("ghost").unwrap_err();
        assert_eq!(err.kind, ErrorKind::DeviceUnauthorized);

        // find still works for revoked devices
        assert!(registry.find_by_fingerprint(&issued.fingerprint).is_some());
    }

    #[test]
    fn duplicate_fingerprint_is_conflict() {
        let (_dir, ca, registry) = setup();
        let issued = issue("win-laptop-01", &ca);
        registry.register(&issued, "windows", "LAPTOP-01").unwrap();
        let err = registry
            .register(&issued, "windows", "LAPTOP-01")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict);
        assert_eq!(registry.list().len(), 1);
    }

    #[test]
    fn duplicate_common_name_is_device_unauthorized() {
        let (_dir, ca, registry) = setup();
        registry
            .register(&issue("win-laptop-01", &ca), "windows", "LAPTOP-01")
            .unwrap();
        // Same CN but a brand-new certificate.
        let err = registry
            .register(&issue("win-laptop-01", &ca), "windows", "LAPTOP-02")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::DeviceUnauthorized, "{err}");
        assert!(err.message.contains("duplicate identity"));
        assert_eq!(registry.list().len(), 1);
    }

    #[test]
    fn registry_survives_reload() {
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let path = dir.path().join("registry.json");
        let registry = DeviceRegistry::load_or_init(&path).unwrap();
        registry
            .register(&issue("win-box-01", &ca), "windows", "BOX-01")
            .unwrap();
        let reloaded = DeviceRegistry::load_or_init(&path).unwrap();
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.counts(), (1, 0));
    }

    #[test]
    fn corrupt_registry_is_invalid_config() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("registry.json");
        fs::write(&path, "not json").unwrap();
        let err = DeviceRegistry::load_or_init(&path).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn short_device_ids_are_unique() {
        let (_dir, ca, registry) = setup();
        for i in 0..50 {
            registry
                .register(&issue(&format!("dev-{i:02}"), &ca), "windows", "H")
                .unwrap();
        }
        let ids: Vec<String> = registry.list().into_iter().map(|d| d.device_id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids.len(), sorted.len(), "device ids must be unique");
    }
}
