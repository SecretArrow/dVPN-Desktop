//! Tauri commands exposed to the desktop UI (EXACT contract — the UI team
//! builds against these names and shapes).
//!
//! Rules:
//! * Every command is async and returns `Result<T, String>`.
//! * Every error string is the JSON serialization of a [`DvpnError`] so the
//!   UI can `JSON.parse` it and read `kind` + `message`.
//! * Commands build their [`CoreClient`] from the CURRENT saved
//!   [`WinSettings`] on disk; `cmd_save_settings`, `cmd_get_settings` and
//!   `cmd_test_connection` operate on the settings passed in.
//! * `#[tauri::command(rename_all = "snake_case")]` keeps the JS-side
//!   argument keys identical to the Rust parameter names (e.g.
//!   `invoke('cmd_revoke_device', { device_id: ... })`).

use dvpn_shared::protocol::{RpcStatusInfo, WalletStatusInfo};
use dvpn_shared::{
    BalanceInfo, DeviceInfo, DiagnosticsReport, DvpnError, ErrorKind, NetworkEnv, NodeEntry,
    SessionInfo, StatusSnapshot, TransactionInfo,
};
use dvpn_wincommon::coreclient::CoreClient;
use dvpn_wincommon::settings::WinSettings;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct SavedAck {
    pub saved: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TestConnectionResult {
    pub ok: bool,
    pub core_state: String,
    pub network: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisconnectAck {
    pub kill_switch_released: bool,
    pub dns_reverted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkAck {
    pub network: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigAck {
    pub toml: String,
}

/// Serializes the error so the UI can `JSON.parse` it (fallback: Display).
fn err_string(e: DvpnError) -> String {
    serde_json::to_string(&e).unwrap_or_else(|_| e.to_string())
}

/// Client built from the settings currently on disk.
fn client() -> Result<CoreClient, DvpnError> {
    WinSettings::load().build_client()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_get_settings() -> Result<WinSettings, String> {
    Ok(WinSettings::load())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_save_settings(settings: WinSettings) -> Result<SavedAck, String> {
    settings.save().map_err(err_string)?;
    Ok(SavedAck { saved: true })
}

/// Tests the GIVEN settings (used by the settings page before saving):
/// builds a client, pings, then fetches the status snapshot.
#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_test_connection(settings: WinSettings) -> Result<TestConnectionResult, String> {
    let outcome = async {
        let client = settings.build_client()?;
        client.ping().await?;
        client.get_status().await
    }
    .await;
    match outcome {
        Ok(snapshot) => Ok(TestConnectionResult {
            ok: true,
            core_state: snapshot.core_state.as_str().to_string(),
            network: snapshot.network.as_str().to_string(),
            error: if snapshot.message.is_empty() {
                None
            } else {
                Some(snapshot.message)
            },
        }),
        Err(e) => Ok(TestConnectionResult {
            ok: false,
            core_state: "CORE_OFFLINE".to_string(),
            network: String::new(),
            error: Some(e.to_string()),
        }),
    }
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_get_status() -> Result<StatusSnapshot, String> {
    client()
        .map_err(err_string)?
        .get_status()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_get_connection() -> Result<Option<dvpn_shared::protocol::ConnectionView>, String> {
    client()
        .map_err(err_string)?
        .get_connection()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_connect(node: Option<String>) -> Result<SessionInfo, String> {
    client()
        .map_err(err_string)?
        .connect(node.as_deref())
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_disconnect() -> Result<DisconnectAck, String> {
    let outcome = client()
        .map_err(err_string)?
        .disconnect()
        .await
        .map_err(err_string)?;
    Ok(DisconnectAck {
        kill_switch_released: outcome.kill_switch_released,
        dns_reverted: outcome.dns_reverted,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_reconnect() -> Result<SessionInfo, String> {
    client()
        .map_err(err_string)?
        .reconnect()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_list_nodes(
    limit: u32,
    country: Option<String>,
    protocol: Option<String>,
) -> Result<Vec<NodeEntry>, String> {
    client()
        .map_err(err_string)?
        .list_nodes(limit, country.as_deref(), protocol.as_deref())
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_get_node(address: String) -> Result<Option<NodeEntry>, String> {
    let node = client()
        .map_err(err_string)?
        .get_node(&address)
        .await
        .map_err(err_string)?;
    Ok(Some(node))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_inspect_node(
    address: String,
) -> Result<dvpn_wincommon::NodeInspectionInfo, String> {
    client()
        .map_err(err_string)?
        .inspect_node(&address)
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_list_sessions() -> Result<Vec<SessionInfo>, String> {
    client()
        .map_err(err_string)?
        .list_sessions()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_wallet_status() -> Result<WalletStatusInfo, String> {
    client()
        .map_err(err_string)?
        .wallet_status()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_balances() -> Result<BalanceInfo, String> {
    client()
        .map_err(err_string)?
        .balances()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_list_transactions(limit: u32) -> Result<Vec<TransactionInfo>, String> {
    client()
        .map_err(err_string)?
        .list_transactions(limit)
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_rpc_status() -> Result<RpcStatusInfo, String> {
    client()
        .map_err(err_string)?
        .rpc_status()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_set_network(network: String, confirm: bool) -> Result<NetworkAck, String> {
    let env: NetworkEnv =
        serde_json::from_value(serde_json::Value::String(network)).map_err(|_| {
            err_string(
                DvpnError::new(
                    ErrorKind::InvalidConfig,
                    "network must be \"mainnet\" or \"devnet\"",
                )
                .with_source("desktop"),
            )
        })?;
    let applied = client()
        .map_err(err_string)?
        .set_network(env, confirm)
        .await
        .map_err(err_string)?;
    Ok(NetworkAck {
        network: applied.as_str().to_string(),
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_list_devices() -> Result<Vec<DeviceInfo>, String> {
    client()
        .map_err(err_string)?
        .list_devices()
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_revoke_device(device_id: String) -> Result<String, String> {
    client()
        .map_err(err_string)?
        .revoke_device(&device_id)
        .await
        .map_err(err_string)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_get_config() -> Result<ConfigAck, String> {
    let view = client()
        .map_err(err_string)?
        .get_config()
        .await
        .map_err(err_string)?;
    Ok(ConfigAck { toml: view.toml })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn cmd_get_diagnostics() -> Result<DiagnosticsReport, String> {
    client()
        .map_err(err_string)?
        .get_diagnostics()
        .await
        .map_err(err_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn save_settings_rejects_empty_host() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut settings = WinSettings::default();
        settings.core_host = "  ".to_string();
        let err = settings.save_to(dir.path()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn err_string_is_json_with_kind_and_message() {
        let e = DvpnError::new(ErrorKind::CoreOffline, "down").retryable(true);
        let json = err_string(e);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["kind"], "core_offline");
        assert_eq!(v["message"], "down");
        assert_eq!(v["retryable"], true);
    }
}
