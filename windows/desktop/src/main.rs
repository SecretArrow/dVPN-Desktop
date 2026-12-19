// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! dvpn-desktop — the Windows GUI of the Decentralized VPN.
//!
//! Tauri 2 shell: the UI (window/desktop/ui) calls the `cmd_*` commands in
//! [`commands`], which talk to the Linux core over the mTLS management
//! protocol via [`dvpn_wincommon`].

mod commands;

fn main() {
    // Basic tracing init: stderr + RUST_LOG, harmless in a GUI process.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "starting dvpn desktop app"
    );

    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::cmd_get_settings,
            commands::cmd_save_settings,
            commands::cmd_test_connection,
            commands::cmd_get_status,
            commands::cmd_get_connection,
            commands::cmd_connect,
            commands::cmd_disconnect,
            commands::cmd_reconnect,
            commands::cmd_list_nodes,
            commands::cmd_get_node,
            commands::cmd_inspect_node,
            commands::cmd_list_sessions,
            commands::cmd_wallet_status,
            commands::cmd_balances,
            commands::cmd_list_transactions,
            commands::cmd_rpc_status,
            commands::cmd_set_network,
            commands::cmd_list_devices,
            commands::cmd_revoke_device,
            commands::cmd_get_config,
            commands::cmd_get_diagnostics,
        ])
        .run(tauri::generate_context!())
        .expect("failed to run dvpn desktop app");
}
