//! The `Ctl` helper: management socket resolution + request wrapper.

use std::path::{Path, PathBuf};

use dvpn_api::ApiUnixClient;
use dvpn_shared::config::{DvpnConfig, DEFAULT_CONFIG_PATH};
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError};

/// Environment variable overriding the config file path.
pub const CONFIG_ENV: &str = "DVPN_CONFIG";
/// Environment variable overriding the management socket path.
pub const SOCKET_ENV: &str = "DVPN_API_SOCKET";

/// CLI-side management API handle.
///
/// Resolves the socket with the documented precedence
/// (`--socket` > [`SOCKET_ENV`] > `api.unix_socket` from the loaded config >
/// `/run/dvpn/api.sock`) and wraps [`ApiUnixClient`].  The config itself is
/// loaded with [`DvpnConfig::load_or_default`], so a missing file falls back
/// to defaults instead of failing.
pub struct Ctl {
    client: ApiUnixClient,
    config: DvpnConfig,
    socket: PathBuf,
    json: bool,
}

impl Ctl {
    /// Builds the handle from the CLI flags.
    ///
    /// * `config_path` — `--config`; `None` falls back to [`CONFIG_ENV`],
    ///   then `/etc/dvpn/config.toml`.
    /// * `socket` — `--socket`; `None` falls back to [`SOCKET_ENV`], then
    ///   `api.unix_socket` of the loaded config (whose default is
    ///   `/run/dvpn/api.sock`).
    pub fn resolve(
        config_path: Option<&Path>,
        socket: Option<&str>,
        json: bool,
    ) -> Result<Self, DvpnError> {
        let cfg_path = config_path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os(CONFIG_ENV).map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
        let config = DvpnConfig::load_or_default(&cfg_path)?;
        let socket_path = socket
            .map(str::to_string)
            .or_else(|| std::env::var(SOCKET_ENV).ok())
            .unwrap_or_else(|| config.api.unix_socket.clone());
        let socket = PathBuf::from(socket_path);
        let client = ApiUnixClient::new(socket.display().to_string());
        Ok(Self {
            client,
            config,
            socket,
            json,
        })
    }

    /// The socket path this handle dials.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The effective configuration (used for display defaults).
    pub fn config(&self) -> &DvpnConfig {
        &self.config
    }

    /// Whether `--json` was requested.
    pub fn json(&self) -> bool {
        self.json
    }

    /// Sends one request; non-200 responses surface as the error envelope.
    pub async fn request(&self, r: ApiRequest) -> Result<ApiResponse, DvpnError> {
        self.client.request(r).await
    }
}
