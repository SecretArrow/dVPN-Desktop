//! Persisted Windows-side settings (TOML under the ProgramData config dir).
//!
//! The file lives at `ProgramData\dvpn\config.toml` and holds the Linux
//! core endpoint plus the paths of the device mTLS material issued during
//! device registration.  It is shared by the desktop app and the service.

use std::path::{Path, PathBuf};

use dvpn_shared::{DvpnError, ErrorKind};

use crate::coreclient::CoreClient;

/// File name of the settings file inside the config directory.
pub const CONFIG_FILE: &str = "config.toml";

/// Desktop/service configuration.
///
/// Default paths point at the shared `ProgramData\dvpn` directory; the
/// device certificate/key only exist after this device has been registered
/// with the Linux core.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct WinSettings {
    /// Linux core host (DNS name or IP address).
    pub core_host: String,
    /// Linux core management-API port (mTLS HTTPS).
    pub core_port: u16,
    /// PEM file with the root CA of the installation.
    pub ca_path: String,
    /// PEM file with this device's client certificate.
    pub device_cert_path: String,
    /// PEM file with this device's private key.
    pub device_key_path: String,
    /// UI theme hint (`"dark"` / `"light"`).
    pub theme: String,
}

impl Default for WinSettings {
    fn default() -> Self {
        let dir = config_dir();
        Self {
            core_host: "127.0.0.1".to_string(),
            core_port: 7443,
            ca_path: dir.join("ca.pem").to_string_lossy().into_owned(),
            device_cert_path: dir.join("device.crt").to_string_lossy().into_owned(),
            device_key_path: dir.join("device.key").to_string_lossy().into_owned(),
            theme: "dark".to_string(),
        }
    }
}

impl WinSettings {
    /// Loads the settings from the default config directory.
    ///
    /// Missing or unparsable file → defaults (logged, never fatal: the GUI
    /// must always be able to start and show the settings page).
    pub fn load() -> WinSettings {
        Self::load_from(&config_dir())
    }

    /// Saves the settings atomically (temp file + rename) to the default
    /// config directory, creating it if needed.
    pub fn save(&self) -> Result<(), DvpnError> {
        self.save_to(&config_dir())
    }

    /// Loads settings from an explicit directory (test seam).
    pub fn load_from(dir: &Path) -> WinSettings {
        let path = dir.join(CONFIG_FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => match toml::from_str(&text) {
                Ok(settings) => settings,
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "invalid Windows settings file; using defaults"
                    );
                    WinSettings::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => WinSettings::default(),
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "cannot read Windows settings file; using defaults"
                );
                WinSettings::default()
            }
        }
    }

    /// Saves the settings atomically into an explicit directory (test seam).
    ///
    /// The write goes to a per-process temp file first and is then renamed
    /// over the target, so a crash never leaves a half-written config.
    pub fn save_to(&self, dir: &Path) -> Result<(), DvpnError> {
        self.validate()?;
        std::fs::create_dir_all(dir)?;
        let text = toml::to_string_pretty(self)?;
        let path = dir.join(CONFIG_FILE);
        let tmp = dir.join(format!("{CONFIG_FILE}.tmp-{}", std::process::id()));
        if let Err(e) = std::fs::write(&tmp, text.as_bytes()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(DvpnError::from(e));
        }
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(DvpnError::from(e));
        }
        Ok(())
    }

    /// Basic sanity checks before the settings are persisted or used.
    pub fn validate(&self) -> Result<(), DvpnError> {
        if self.core_host.trim().is_empty() {
            return Err(
                DvpnError::new(ErrorKind::InvalidConfig, "core host must not be empty")
                    .with_source("wincommon"),
            );
        }
        if self.core_port == 0 {
            return Err(
                DvpnError::new(ErrorKind::InvalidConfig, "core port must not be 0")
                    .with_source("wincommon"),
            );
        }
        if self.ca_path.trim().is_empty()
            || self.device_cert_path.trim().is_empty()
            || self.device_key_path.trim().is_empty()
        {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "CA, device certificate and device key paths must all be set",
            )
            .with_source("wincommon"));
        }
        Ok(())
    }

    /// Builds a [`CoreClient`] from these settings.
    ///
    /// Reads the device certificate, device key and CA PEM files; a missing
    /// file yields `ErrorKind::InvalidConfig` with a message telling the
    /// user to register the device first.  TLS material problems are
    /// reported by [`crate::coreclient::CoreClient::new`].
    pub fn build_client(&self) -> Result<CoreClient, DvpnError> {
        self.validate()?;
        let cert = read_pem(&self.device_cert_path, "device certificate")?;
        let key = read_pem(&self.device_key_path, "device private key")?;
        let ca = read_pem(&self.ca_path, "CA certificate")?;
        CoreClient::new(&self.core_host, self.core_port, &cert, &key, &ca)
    }
}

/// Config directory: `ProgramData\dvpn` (the env var with a hardcoded
/// fallback so the crate also behaves on non-Windows test machines).
pub fn config_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
    base.join("dvpn")
}

fn read_pem(path: &str, what: &str) -> Result<String, DvpnError> {
    std::fs::read_to_string(path).map_err(|e| {
        let message = if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "{what} file {path:?} not found — register this device with the \
                 Linux core before connecting"
            )
        } else {
            format!("cannot read {what} file {path:?}: {e}")
        };
        DvpnError::new(ErrorKind::InvalidConfig, message).with_source("wincommon")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample() -> WinSettings {
        WinSettings {
            core_host: "192.168.1.20".to_string(),
            core_port: 8443,
            ca_path: "/tmp/ca.pem".to_string(),
            device_cert_path: "/tmp/device.crt".to_string(),
            device_key_path: "/tmp/device.key".to_string(),
            theme: "light".to_string(),
        }
    }

    #[test]
    fn defaults_match_the_spec() {
        let d = WinSettings::default();
        assert_eq!(d.core_host, "127.0.0.1");
        assert_eq!(d.core_port, 7443);
        assert_eq!(d.theme, "dark");
        assert!(d.ca_path.replace('\\', "/").ends_with("dvpn/ca.pem"));
        assert!(d
            .device_cert_path
            .replace('\\', "/")
            .ends_with("dvpn/device.crt"));
        assert!(d
            .device_key_path
            .replace('\\', "/")
            .ends_with("dvpn/device.key"));
    }

    #[test]
    fn roundtrip_in_tempdir() {
        let dir = TempDir::new().unwrap();
        let original = sample();
        original.save_to(dir.path()).unwrap();

        let loaded = WinSettings::load_from(dir.path());
        assert_eq!(loaded, original);
        // Exactly one config file, no temp leftovers.
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec![CONFIG_FILE.to_string()]);
    }

    #[test]
    fn overwrite_replaces_the_file() {
        let dir = TempDir::new().unwrap();
        sample().save_to(dir.path()).unwrap();
        let changed = WinSettings {
            core_host: "core.dvpn.local".to_string(),
            core_port: 9443,
            ..sample()
        };
        changed.save_to(dir.path()).unwrap();
        assert_eq!(WinSettings::load_from(dir.path()), changed);
    }

    #[test]
    fn missing_file_yields_defaults() {
        let dir = TempDir::new().unwrap();
        assert_eq!(WinSettings::load_from(dir.path()), WinSettings::default());
    }

    #[test]
    fn partial_file_merges_with_defaults() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(CONFIG_FILE), b"core_host = \"10.0.0.5\"\n").unwrap();
        let loaded = WinSettings::load_from(dir.path());
        assert_eq!(loaded.core_host, "10.0.0.5");
        assert_eq!(loaded.core_port, 7443);
        assert_eq!(loaded.theme, "dark");
    }

    #[test]
    fn invalid_file_yields_defaults() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(CONFIG_FILE), b"not [ valid toml").unwrap();
        assert_eq!(WinSettings::load_from(dir.path()), WinSettings::default());
    }

    #[test]
    fn validation_rejects_empty_host_and_zero_port() {
        let mut s = sample();
        s.core_host = "  ".to_string();
        assert_eq!(s.validate().unwrap_err().kind, ErrorKind::InvalidConfig);
        s.core_host = "127.0.0.1".to_string();
        s.core_port = 0;
        assert_eq!(s.validate().unwrap_err().kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn build_client_reports_missing_registration() {
        let dir = TempDir::new().unwrap();
        // Device material exists (contents irrelevant: the CA read fails
        // first), the CA file does not.
        std::fs::write(dir.path().join("device.crt"), b"dummy cert pem").unwrap();
        std::fs::write(dir.path().join("device.key"), b"dummy key pem").unwrap();
        let mut s = sample();
        s.device_cert_path = dir.path().join("device.crt").to_string_lossy().into_owned();
        s.device_key_path = dir.path().join("device.key").to_string_lossy().into_owned();
        s.ca_path = dir
            .path()
            .join("missing-ca.pem")
            .to_string_lossy()
            .into_owned();
        let err = s.build_client().unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig, "{err}");
        assert!(
            err.message.contains("register"),
            "error must tell the user to register: {err}"
        );
        assert!(err.message.contains("CA certificate"), "{err}");
    }
}
