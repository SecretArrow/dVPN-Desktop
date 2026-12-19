//! Core monitoring loop of `DVPNCoreSvc`.
//!
//! Every [`CHECK_INTERVAL`] the service rebuilds a [`CoreClient`] from the
//! saved [`WinSettings`], performs a `Ping` + `GetStatus` round trip and
//! atomically publishes a [`ServiceStatus`] JSON file inside the config
//! directory.  The desktop app and installers read that file to render the
//! core state without speaking mTLS themselves.
//!
//! Logging goes to `config_dir()/winsvc.log` (append; truncated at startup
//! when it grows past 5 MiB — "rotating-ish" by design, no extra deps).

use std::path::Path;
use std::time::Duration;

use dvpn_shared::{DvpnError, StatusSnapshot};
use dvpn_wincommon::settings::WinSettings;
use dvpn_wincommon::status::{self, ServiceStatus};
use tokio::sync::watch;
use tokio::time::sleep;

/// Interval between two core checks.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Log file name inside the config directory.
pub const LOG_FILE: &str = "winsvc.log";
/// Truncate the log at startup once it exceeds this size.
const LOG_TRUNCATE_BYTES: u64 = 5 * 1024 * 1024;

/// One monitoring cycle: check the core and return the status to publish.
pub async fn check_once(settings: &WinSettings) -> ServiceStatus {
    let now = chrono::Utc::now().timestamp();
    match run_check(settings).await {
        Ok(snapshot) => ServiceStatus {
            core_reachable: true,
            last_check_unix: now,
            core_state: Some(snapshot.core_state.as_str().to_string()),
            network: Some(snapshot.network.as_str().to_string()),
            error: if snapshot.message.is_empty() {
                None
            } else {
                Some(snapshot.message)
            },
        },
        Err(e) => ServiceStatus::offline(now, e.to_string()),
    }
}

async fn run_check(settings: &WinSettings) -> Result<StatusSnapshot, DvpnError> {
    let client = settings.build_client()?;
    // Cheap transport/protocol handshake first, then the full status.
    client.ping().await?;
    client.get_status().await
}

/// Loads settings, runs one check and publishes the status file.
pub async fn cycle(config_dir: &Path) {
    let settings = WinSettings::load();
    let status = check_once(&settings).await;
    let path = status::path_in(config_dir);
    if let Err(e) = status::write(&path, &status) {
        tracing::error!(path = %path.display(), error = %e, "cannot write the service status file");
    } else {
        tracing::info!(
            reachable = status.core_reachable,
            core_state = status.core_state.as_deref().unwrap_or("-"),
            network = status.network.as_deref().unwrap_or("-"),
            "core check published"
        );
    }
}

/// Runs the monitoring loop until `shutdown` is signalled, then publishes a
/// final "service stopped" status so consumers never keep stale data.
pub async fn run_loop(mut shutdown: watch::Receiver<bool>, config_dir: &Path) {
    loop {
        cycle(config_dir).await;
        tokio::select! {
            _ = sleep(CHECK_INTERVAL) => {}
            _ = shutdown.changed() => break,
        }
    }
    let final_status = ServiceStatus::offline(
        chrono::Utc::now().timestamp(),
        "DVPNCoreSvc stopped; core state is no longer monitored",
    );
    let path = status::path_in(config_dir);
    if let Err(e) = status::write(&path, &final_status) {
        tracing::error!(path = %path.display(), error = %e, "cannot write the final service status");
    }
}

/// Initialises `tracing` to append to `config_dir/winsvc.log`.
///
/// Called once from the service entry point (or `console`).  Failure is
/// not fatal: the caller falls back to stderr, which is invisible for a
/// real service but useful in `console` mode.
pub fn init_logging(config_dir: &Path) -> Result<(), DvpnError> {
    std::fs::create_dir_all(config_dir)?;
    let path = config_dir.join(LOG_FILE);
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > LOG_TRUNCATE_BYTES {
            let _ = std::fs::write(&path, b"");
        }
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::sync::Mutex::new(file))
        .try_init()
        .map_err(|e| {
            DvpnError::new(ErrorKind::Internal, format!("cannot init logging: {e:?}"))
                .with_source("winsvc")
        })?;
    Ok(())
}

// Import kept for the error construction above.
use dvpn_shared::ErrorKind;

#[cfg(test)]
mod tests {
    use super::*;
    use dvpn_security::ca::CertificateAuthority;
    use tempfile::TempDir;

    fn unregistered_settings(dir: &Path) -> WinSettings {
        WinSettings {
            core_host: "127.0.0.1".to_string(),
            core_port: 7443,
            ca_path: dir.join("nope-ca.pem").to_string_lossy().into_owned(),
            device_cert_path: dir.join("nope-device.crt").to_string_lossy().into_owned(),
            device_key_path: dir.join("nope-device.key").to_string_lossy().into_owned(),
            theme: "dark".to_string(),
        }
    }

    #[tokio::test]
    async fn check_once_without_registration_is_offline_with_hint() {
        let dir = TempDir::new().unwrap();
        let status = check_once(&unregistered_settings(dir.path())).await;
        assert!(!status.core_reachable);
        assert_eq!(status.core_state.as_deref(), Some("CORE_OFFLINE"));
        let error = status.error.unwrap_or_default();
        assert!(error.contains("register"), "hint missing: {error}");
        assert!(status.last_check_unix > 0);
    }

    #[tokio::test]
    async fn check_once_with_dead_core_reports_offline() {
        // Full device material, but nothing listening on the port.
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let device = ca.issue_device("svc-test", 90).unwrap();
        std::fs::write(dir.path().join("device.crt"), &device.cert_pem).unwrap();
        std::fs::write(dir.path().join("device.key"), &device.key_pem).unwrap();
        std::fs::write(dir.path().join("ca.pem"), ca.ca_cert_pem()).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let settings = WinSettings {
            core_host: "127.0.0.1".to_string(),
            core_port: port,
            ca_path: dir.path().join("ca.pem").to_string_lossy().into_owned(),
            device_cert_path: dir.path().join("device.crt").to_string_lossy().into_owned(),
            device_key_path: dir.path().join("device.key").to_string_lossy().into_owned(),
            theme: "dark".to_string(),
        };
        let status = check_once(&settings).await;
        assert!(!status.core_reachable);
        assert_eq!(status.core_state.as_deref(), Some("CORE_OFFLINE"));
        assert!(status.error.is_some());
    }

    #[tokio::test]
    async fn cycle_publishes_a_status_file() {
        let dir = TempDir::new().unwrap();
        // Settings with missing material: the cycle must still publish.
        let config = dir.path().join("cfg");
        std::fs::create_dir_all(&config).unwrap();
        std::env::set_var("ProgramData", dir.path()); // used by WinSettings::load()
        cycle(&config).await;
        std::env::remove_var("ProgramData");
        let published = status::read(&status::path_in(&config));
        assert!(
            published.is_some(),
            "cycle must publish service-status.json"
        );
        assert!(!published.unwrap().core_reachable);
    }
}
