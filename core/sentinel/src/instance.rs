//! Client-instance lifecycle management for the official `sentinel-dvpnd`.
//!
//! This manager only PREPARES an instance: it runs the official `init`
//! binary and enables the systemd unit. It never blocks on or talks to the
//! running daemon — runtime interaction is [`crate::SentinelClient`].
//!
//! Verified against the official sources:
//! * `sentinel-dvpnd/cmd/sentinel-dvpnd/init.go` — `init --instance <tag>
//!   --owner <PUBKEY>` writes `<state_root>/<tag>/config.toml` (plus
//!   per-service configs and the operator key under `keys/`) and prints a
//!   JSON result with `dir`, `tag`, `role`, `key_name`, `public_key`;
//! * `sentinel-dvpnd/cmd/sentinel-dvpnd/systemd.go` — the unit template runs
//!   `ExecStart=<binary> run --instance %i` with
//!   `EnvironmentFile=-/etc/sentinel-dvpn/%i.env` and the socket unit
//!   listens on the daemon unix socket;
//! * `sentinel-dvpnd/internal/config/config.go` — the encrypted operator key
//!   is unlocked either via `key.passphrase_file` in `config.toml` or the
//!   `SENTINEL_DVPND_PASSPHRASE` environment variable.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use dvpn_shared::{DvpnError, ErrorKind, Result};
use tokio::process::Command;

use crate::endpoint::{
    is_valid_client_tag, DaemonEndpoint, DAEMON_BINARY_NAME, DEFAULT_STATE_ROOT,
};

/// Environment variable the official daemon reads the key passphrase from.
pub const PASSPHRASE_ENV: &str = "SENTINEL_DVPND_PASSPHRASE";

/// Timeout for `sentinel-dvpnd init` (key generation + config write).
const INIT_TIMEOUT: Duration = Duration::from_secs(120);
/// Timeout for `systemctl enable --now`.
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(60);
/// Error source tag.
const ERROR_SOURCE: &str = "dvpn-sentinel";

/// Outcome of a successful `sentinel-dvpnd init` run.
#[derive(Debug, Clone, Default)]
pub struct InitOutcome {
    /// Instance tag that was initialized.
    pub instance: String,
    /// Instance state directory (contains `config.toml`, `keys/`, service dirs).
    pub state_dir: PathBuf,
    /// Public key of the generated operator key, when reported by the daemon.
    pub public_key: Option<String>,
    /// Name of the operator key inside `<state_dir>/keys/`, when reported.
    pub key_name: Option<String>,
}

/// Runs the official daemon binary / systemctl to prepare a client instance.
#[derive(Debug, Clone)]
pub struct InstanceManager {
    daemon_binary: PathBuf,
    systemctl_binary: PathBuf,
    state_root: PathBuf,
    /// Passphrase forwarded to `init` via `SENTINEL_DVPND_PASSPHRASE` for the
    /// operator key. Never logged.
    passphrase: Option<String>,
}

impl Default for InstanceManager {
    fn default() -> Self {
        Self {
            daemon_binary: PathBuf::from(DAEMON_BINARY_NAME),
            systemctl_binary: PathBuf::from("systemctl"),
            state_root: PathBuf::from(DEFAULT_STATE_ROOT),
            passphrase: None,
        }
    }
}

impl InstanceManager {
    /// New manager with default binary names (`sentinel-dvpnd` resolved via
    /// `PATH`, `systemctl`) and the default state root.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the daemon binary path.
    pub fn with_daemon_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.daemon_binary = binary.into();
        self
    }

    /// Overrides the systemctl binary path.
    pub fn with_systemctl_binary(mut self, binary: impl Into<PathBuf>) -> Self {
        self.systemctl_binary = binary.into();
        self
    }

    /// Overrides the daemon state root.
    pub fn with_state_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.state_root = root.into();
        self
    }

    /// Sets the passphrase handed to `init` via the official
    /// `SENTINEL_DVPND_PASSPHRASE` environment variable (used to encrypt the
    /// operator key when `--plain-key` is not passed).
    pub fn with_passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.passphrase = Some(passphrase.into());
        self
    }

    /// `true` when `<state_root>/<instance>/config.toml` exists, i.e. the
    /// instance was initialized by the official `init` command.
    pub fn is_initialized(&self, instance: &str) -> Result<bool> {
        let endpoint = self.endpoint_for(instance)?;
        Ok(endpoint.config_path().exists())
    }

    /// Runs the official `sentinel-dvpnd init --instance <tag> --owner <PUBKEY>`.
    ///
    /// Fails with [`ErrorKind::Conflict`] when the instance is already
    /// initialized (the official binary refuses to overwrite without
    /// `--force`, which we never pass automatically). On success returns the
    /// daemon's reported key name/public key.
    pub async fn init(&self, instance: &str, owner_pubkey: &str) -> Result<InitOutcome> {
        let endpoint = self.endpoint_for(instance)?;
        if endpoint.config_path().exists() {
            return Err(DvpnError::new(
                ErrorKind::Conflict,
                format!(
                    "sentinel instance '{instance}' is already initialized at {}",
                    endpoint.config_path().display()
                ),
            )
            .with_source(ERROR_SOURCE));
        }
        if owner_pubkey.trim().is_empty() {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "owner public key must not be empty",
            )
            .with_source(ERROR_SOURCE));
        }

        let mut command = Command::new(&self.daemon_binary);
        command
            .arg("init")
            .arg("--instance")
            .arg(&endpoint.instance)
            .arg("--owner")
            .arg(owner_pubkey.trim())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(passphrase) = &self.passphrase {
            // Never logged; only forwarded to the child process.
            command.env(PASSPHRASE_ENV, passphrase);
        }
        tracing::debug!(
            binary = %self.daemon_binary.display(),
            instance = %endpoint.instance,
            "running sentinel-dvpnd init"
        );

        let output = run_with_timeout(command, INIT_TIMEOUT, "sentinel-dvpnd init").await?;
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let (public_key, key_name) = parse_init_stdout(&stdout);
        if public_key.is_none() {
            tracing::warn!(instance = %endpoint.instance, "init did not report a public_key");
        }
        Ok(InitOutcome {
            instance: endpoint.instance.clone(),
            state_dir: endpoint.state_dir(),
            public_key,
            key_name,
        })
    }

    /// Runs `systemctl enable --now <unit>` for the daemon instance.
    ///
    /// The unit files themselves are installed by the official
    /// `sentinel-dvpnd service install` (systemd.go); this only enables and
    /// starts them. Fails with [`ErrorKind::Internal`] (clear message) when
    /// `systemctl` is not available on the host.
    pub async fn ensure_systemd_enabled(&self, unit: &str) -> Result<()> {
        if !self.systemctl_available() {
            return Err(DvpnError::new(
                ErrorKind::Internal,
                format!(
                    "systemctl not found at '{}'; cannot enable {unit} \
                     (install systemd or enable the unit manually)",
                    self.systemctl_binary.display()
                ),
            )
            .with_source(ERROR_SOURCE));
        }
        let mut command = Command::new(&self.systemctl_binary);
        command
            .arg("enable")
            .arg("--now")
            .arg(unit)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        tracing::debug!(unit = %unit, "systemctl enable --now");
        run_with_timeout(command, SYSTEMCTL_TIMEOUT, "systemctl enable --now").await?;
        Ok(())
    }

    /// `true` when the configured systemctl binary exists on the host
    /// (absolute path present, or resolvable via `PATH`).
    pub fn systemctl_available(&self) -> bool {
        binary_exists(&self.systemctl_binary)
    }

    /// `true` when the configured daemon binary exists on the host.
    pub fn daemon_binary_available(&self) -> bool {
        binary_exists(&self.daemon_binary)
    }

    /// Builds a validated endpoint for `instance` under this manager's root.
    fn endpoint_for(&self, instance: &str) -> Result<DaemonEndpoint> {
        if !is_valid_client_tag(instance) {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "invalid sentinel instance tag '{instance}': must match c<N> (no leading zero, max 9 digits)"
                ),
            )
            .with_source(ERROR_SOURCE));
        }
        Ok(DaemonEndpoint {
            state_root: self.state_root.clone(),
            instance: instance.to_string(),
        })
    }
}

/// Runs `command`, enforcing `timeout`; non-zero exit becomes
/// [`ErrorKind::Internal`] with the captured stderr tail (never the env,
/// which may carry the key passphrase).
async fn run_with_timeout(
    mut command: Command,
    timeout: Duration,
    what: &'static str,
) -> Result<std::process::Output> {
    match tokio::time::timeout(timeout, command.output()).await {
        Err(_) => Err(DvpnError::new(
            ErrorKind::Internal,
            format!("{what} timed out after {}s", timeout.as_secs()),
        )
        .retryable(true)
        .with_source(ERROR_SOURCE)),
        Ok(Err(e)) => Err(DvpnError::new(
            ErrorKind::Internal,
            format!("failed to spawn {what}: {e}"),
        )
        .retryable(true)
        .with_source(ERROR_SOURCE)),
        Ok(Ok(output)) => {
            if output.status.success() {
                Ok(output)
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(DvpnError::new(
                    ErrorKind::Internal,
                    format!(
                        "{what} failed (exit {:?}): {}",
                        output.status.code(),
                        stderr.trim()
                    ),
                )
                .with_source(ERROR_SOURCE))
            }
        }
    }
}

/// Extracts `public_key` / `key_name` from the JSON the official init prints.
/// Returns `(None, None)` for unexpected output instead of failing — the
/// instance is still initialized on disk.
fn parse_init_stdout(stdout: &str) -> (Option<String>, Option<String>) {
    let value: serde_json::Value = match serde_json::from_str(stdout.trim()) {
        Ok(value) => value,
        Err(e) => {
            tracing::debug!(error = %e, "init stdout is not JSON");
            return (None, None);
        }
    };
    let pick = |field: &str| -> Option<String> {
        value
            .get(field)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    (pick("public_key"), pick("key_name"))
}

/// `true` when `binary` is an absolute existing path or resolvable via `PATH`.
fn binary_exists(binary: &Path) -> bool {
    if binary.as_os_str().is_empty() {
        return false;
    }
    if binary.is_absolute() {
        return binary.exists();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(binary).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_target_official_layout() {
        let m = InstanceManager::new();
        assert_eq!(m.state_root, PathBuf::from("/var/lib/sentinel-dvpn"));
        assert_eq!(m.daemon_binary, PathBuf::from("sentinel-dvpnd"));
        assert_eq!(m.systemctl_binary, PathBuf::from("systemctl"));
        assert!(m.passphrase.is_none());
    }

    #[test]
    fn is_initialized_follows_config_toml() {
        let dir = std::env::temp_dir().join(format!("dvpn-sentinel-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("c0")).expect("create c0 dir");
        let m = InstanceManager::new().with_state_root(&dir);
        assert!(!m.is_initialized("c0").expect("no io error"));
        std::fs::write(dir.join("c0").join("config.toml"), "# stub").expect("write config");
        assert!(m.is_initialized("c0").expect("no io error"));
        assert!(!m.is_initialized("c7").expect("no io error"));
        // Invalid tags error out instead of guessing.
        assert!(m.is_initialized("x9").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn init_rejects_invalid_input_before_spawning() {
        let m = InstanceManager::new();
        let err = m
            .init("n0", "SomePubKey")
            .await
            .expect_err("non-client tag rejected");
        assert_eq!(err.kind, ErrorKind::InvalidConfig);

        let dir = std::env::temp_dir().join(format!("dvpn-sentinel-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("c0")).expect("create c0 dir");
        std::fs::write(dir.join("c0").join("config.toml"), "").expect("write config");
        let m = m.with_state_root(&dir);
        let err = m
            .init("c0", "SomePubKey")
            .await
            .expect_err("already initialized");
        assert_eq!(err.kind, ErrorKind::Conflict);
        let _ = std::fs::remove_dir_all(&dir);

        let err = m.init("c1", "  ").await.expect_err("empty owner");
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[tokio::test]
    async fn ensure_systemd_enabled_requires_systemctl() {
        // Point at a binary that certainly does not exist.
        let m = InstanceManager::new().with_systemctl_binary("/nonexistent/systemctl");
        assert!(!m.systemctl_available());
        let err = m
            .ensure_systemd_enabled("sentinel-dvpnd@c0")
            .await
            .expect_err("missing systemctl must fail");
        assert_eq!(err.kind, ErrorKind::Internal);
        assert!(
            err.message.contains("systemctl"),
            "message: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn ensure_systemd_enabled_reports_command_failure() {
        // `/bin/false` exists but always exits non-zero.
        let m = InstanceManager::new().with_systemctl_binary("/bin/false");
        assert!(m.systemctl_available());
        let err = m
            .ensure_systemd_enabled("sentinel-dvpnd@c0")
            .await
            .expect_err("failing systemctl must surface an error");
        assert_eq!(err.kind, ErrorKind::Internal);
    }

    #[tokio::test]
    async fn init_reports_binary_failure() {
        let dir =
            std::env::temp_dir().join(format!("dvpn-sentinel-initbin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let m = InstanceManager::new()
            .with_daemon_binary("/bin/false")
            .with_state_root(&dir);
        let err = m
            .init("c0", "OwnerPubKey123")
            .await
            .expect_err("failing init must error");
        assert_eq!(err.kind, ErrorKind::Internal);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_init_stdout_extracts_json_fields() {
        let stdout = r#"{"dir":"/var/lib/sentinel-dvpn/c0","key_name":"operator","public_key":"Pub321","role":"client","tag":"c0"}"#;
        let (pk, kn) = parse_init_stdout(stdout);
        assert_eq!(pk.as_deref(), Some("Pub321"));
        assert_eq!(kn.as_deref(), Some("operator"));
        let (pk, kn) = parse_init_stdout("not json");
        assert_eq!(pk, None);
        assert_eq!(kn, None);
    }
}
