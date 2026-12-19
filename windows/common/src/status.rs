//! Service status file exchanged between the Windows service and the
//! desktop app / tooling.
//!
//! `DVPNCoreSvc` writes `ProgramData\dvpn\service-status.json` after every
//! core check (default: every 30 s) so the GUI and installers can show the
//! core state without speaking mTLS themselves.  Writes are atomic
//! (temp file + rename) so readers never observe a torn JSON document.

use std::path::Path;

use dvpn_shared::DvpnError;
use serde::{Deserialize, Serialize};

/// Default file name of the status file inside the config directory.
pub const STATUS_FILE: &str = "service-status.json";

/// Last known core state as observed by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Could the service reach the core at all (transport + mTLS)?
    pub core_reachable: bool,
    /// UNIX time (seconds) of the last check.
    pub last_check_unix: i64,
    /// Core lifecycle state, e.g. `CORE_READY` (verbatim `CoreState` string).
    pub core_state: Option<String>,
    /// Active network environment, e.g. `mainnet`.
    pub network: Option<String>,
    /// Human-readable failure reason (never a raw stack trace).
    pub error: Option<String>,
}

impl ServiceStatus {
    /// Convenience constructor for an unreachable core.
    pub fn offline(last_check_unix: i64, error: impl Into<String>) -> Self {
        Self {
            core_reachable: false,
            last_check_unix,
            core_state: Some("CORE_OFFLINE".to_string()),
            network: None,
            error: Some(error.into()),
        }
    }
}

/// Atomically writes the status JSON to `path`.
///
/// Missing parent directories are created; the write goes through a
/// sibling temp file renamed into place.
pub fn write(path: &Path, status: &ServiceStatus) -> Result<(), DvpnError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let data = serde_json::to_vec_pretty(status)?;
    let tmp = path.with_extension("json.tmp");
    if let Err(e) = std::fs::write(&tmp, &data) {
        let _ = std::fs::remove_file(&tmp);
        return Err(DvpnError::from(e));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(DvpnError::from(e));
    }
    Ok(())
}

/// Reads the status file; `None` when missing, empty or unparsable
/// (a corrupt file is treated as "no status", never as a crash).
pub fn read(path: &Path) -> Option<ServiceStatus> {
    let data = std::fs::read(path).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Path of the status file inside `dir` (config directory).
pub fn path_in(dir: &Path) -> std::path::PathBuf {
    dir.join(STATUS_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = path_in(dir.path());
        let status = ServiceStatus {
            core_reachable: true,
            last_check_unix: 1_700_000_000,
            core_state: Some("CORE_READY".to_string()),
            network: Some("mainnet".to_string()),
            error: None,
        };
        write(&path, &status).unwrap();
        assert_eq!(read(&path), Some(status));
    }

    #[test]
    fn offline_helper_shape() {
        let s = ServiceStatus::offline(123, "no route to host");
        assert!(!s.core_reachable);
        assert_eq!(s.core_state.as_deref(), Some("CORE_OFFLINE"));
        assert_eq!(s.error.as_deref(), Some("no route to host"));
    }

    #[test]
    fn write_creates_parent_directories() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nested/deeper").join(STATUS_FILE);
        write(&path, &ServiceStatus::offline(5, "x")).unwrap();
        assert!(read(&path).is_some());
    }

    #[test]
    fn missing_file_is_none() {
        let dir = TempDir::new().unwrap();
        assert!(read(&path_in(dir.path())).is_none());
    }

    #[test]
    fn garbage_file_is_none() {
        let dir = TempDir::new().unwrap();
        let path = path_in(dir.path());
        std::fs::write(&path, b"{not json").unwrap();
        assert!(read(&path).is_none());
    }

    #[test]
    fn write_leaves_no_temp_file() {
        let dir = TempDir::new().unwrap();
        let path = path_in(dir.path());
        write(&path, &ServiceStatus::offline(9, "y")).unwrap();
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![STATUS_FILE.to_string()]);
    }
}
