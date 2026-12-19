//! Instance addressing for the official Sentinel daemon.
//!
//! Mirrors `sentinel-go-sdk/daemon/instance/instance.go`:
//! * client instances are tags `c<N>` (tag pattern `^[cnp](0|[1-9][0-9]{0,8})$`);
//! * the gRPC endpoint on unix is `<state_root>/<tag>/daemon.sock`;
//! * the systemd unit is `sentinel-dvpnd@<tag>`;
//! * the tunnel interface is `dvpn-<tag>`;
//! * the unit's `EnvironmentFile` is `/etc/sentinel-dvpn/<tag>.env` (fixed
//!   path, independent of the state root — see `Tag.EnvPath()`).

use std::path::{Path, PathBuf};

use dvpn_shared::{DvpnError, ErrorKind, Result};

/// Linux state root of the official daemon (instance.go `StateRoot`).
pub const DEFAULT_STATE_ROOT: &str = "/var/lib/sentinel-dvpn";
/// Daemon binary name of the official distribution.
pub const DAEMON_BINARY_NAME: &str = "sentinel-dvpnd";
/// Prefix shared by all client-instance tags.
const CLIENT_TAG_PREFIX: char = 'c';
/// Name of the gRPC socket file inside an instance state dir.
const SOCKET_FILE_NAME: &str = "daemon.sock";
/// System-wide environment file directory used by the unit.
const ENV_FILE_DIR: &str = "/etc/sentinel-dvpn";

/// Addresses a client instance of the official Sentinel daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonEndpoint {
    /// Daemon state root (default `/var/lib/sentinel-dvpn`).
    pub state_root: PathBuf,
    /// Instance tag, e.g. `c0`.
    pub instance: String,
}

impl DaemonEndpoint {
    /// Creates an endpoint, validating the tag against the official pattern
    /// (`c0`, `c17`, ... — a `c` followed by 1-9 digits without a leading zero).
    pub fn new(state_root: impl Into<PathBuf>, instance: impl AsRef<str>) -> Result<Self> {
        let instance = instance.as_ref().to_string();
        if !is_valid_client_tag(&instance) {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "invalid sentinel instance tag '{instance}': must match c<N> (no leading zero, max 9 digits)"
                ),
            ));
        }
        Ok(Self {
            state_root: state_root.into(),
            instance,
        })
    }

    /// Endpoint for instance `c0` under `state_root`.
    pub fn c0(state_root: impl Into<PathBuf>) -> Result<Self> {
        Self::new(state_root, "c0")
    }

    /// Instance state directory: `<state_root>/<instance>`.
    pub fn state_dir(&self) -> PathBuf {
        self.state_root.join(&self.instance)
    }

    /// gRPC unix domain socket: `<state_root>/<instance>/daemon.sock`.
    pub fn socket_path(&self) -> PathBuf {
        self.state_dir().join(SOCKET_FILE_NAME)
    }

    /// systemd unit (service) name: `sentinel-dvpnd@c0`.
    pub fn systemd_unit(&self) -> String {
        format!("{DAEMON_BINARY_NAME}@{}", self.instance)
    }

    /// Tunnel interface name created by the daemon: `dvpn-c0`.
    pub fn interface(&self) -> String {
        format!("dvpn-{}", self.instance)
    }

    /// Unit `EnvironmentFile` (fixed location, `Tag.EnvPath()`):
    /// `/etc/sentinel-dvpn/c0.env`.
    pub fn env_file(&self) -> PathBuf {
        Path::new(ENV_FILE_DIR).join(format!("{}.env", self.instance))
    }

    /// Path of the instance config written by `sentinel-dvpnd init`:
    /// `<state_root>/<instance>/config.toml`.
    pub fn config_path(&self) -> PathBuf {
        self.state_dir().join("config.toml")
    }
}

/// `true` when `tag` matches the official client tag pattern
/// `^c(0|[1-9][0-9]{0,8})$`.
pub fn is_valid_client_tag(tag: &str) -> bool {
    let mut chars = tag.chars();
    if chars.next() != Some(CLIENT_TAG_PREFIX) {
        return false;
    }
    let digits: String = chars.collect();
    if digits.is_empty() || digits.len() > 9 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    // `0` alone is fine; `0x` with a leading zero is rejected, as in Go.
    digits.len() == 1 || !digits.starts_with('0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_path_derivation_c0() {
        let ep = DaemonEndpoint::new("/var/lib/sentinel-dvpn", "c0").expect("c0 is valid");
        assert_eq!(
            ep.socket_path(),
            PathBuf::from("/var/lib/sentinel-dvpn/c0/daemon.sock")
        );
        assert_eq!(ep.state_dir(), PathBuf::from("/var/lib/sentinel-dvpn/c0"));
        assert_eq!(ep.systemd_unit(), "sentinel-dvpnd@c0");
        assert_eq!(ep.interface(), "dvpn-c0");
        assert_eq!(ep.env_file(), PathBuf::from("/etc/sentinel-dvpn/c0.env"));
        assert_eq!(
            ep.config_path(),
            PathBuf::from("/var/lib/sentinel-dvpn/c0/config.toml")
        );
    }

    #[test]
    fn custom_state_root_is_honored() {
        let ep = DaemonEndpoint::new("/srv/sentinel", "c1").expect("c1 is valid");
        assert_eq!(
            ep.socket_path(),
            PathBuf::from("/srv/sentinel/c1/daemon.sock")
        );
        assert_eq!(ep.systemd_unit(), "sentinel-dvpnd@c1");
        // The env file stays at the official fixed location.
        assert_eq!(ep.env_file(), PathBuf::from("/etc/sentinel-dvpn/c1.env"));
    }

    #[test]
    fn rejects_invalid_tags() {
        for bad in [
            "",
            "c",
            "C0",
            "x9",
            "n0",
            "c01",
            "c-1",
            "c1x",
            "p2",
            "c1234567890",
        ] {
            assert!(
                !is_valid_client_tag(bad),
                "tag {bad:?} should be rejected (DaemonEndpoint::new error)"
            );
            assert!(
                DaemonEndpoint::new(DEFAULT_STATE_ROOT, bad).is_err(),
                "tag {bad:?}"
            );
        }
    }

    #[test]
    fn accepts_valid_client_tags() {
        for good in ["c0", "c1", "c17", "c999999999"] {
            assert!(is_valid_client_tag(good), "tag {good:?} should be valid");
            assert!(DaemonEndpoint::new(DEFAULT_STATE_ROOT, good).is_ok());
        }
    }
}
