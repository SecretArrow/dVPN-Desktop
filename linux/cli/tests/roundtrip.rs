//! Round-trip integration test: a real engine (offline `quiet_parts`) +
//! `ApiServer::start_unix` on a tempdir socket, driven through the CLI's
//! own `Ctl` + command renderers.  No network, no root.

use std::sync::Arc;
use std::time::Duration;

use dvpn_api::{ApiServer, Gatekeeper};
use dvpn_engine::{EngineHandle, EnginePaths};
use dvpn_security::{AuditLog, DeviceRegistry};
use dvpn_shared::DvpnConfig;
use tempfile::TempDir;
use tokio::sync::watch;

#[tokio::test]
async fn cli_roundtrip_status_and_nodes() {
    let dir = TempDir::new().unwrap();
    let mut cfg = DvpnConfig::default();
    cfg.api.unix_socket = dir.path().join("api.sock").display().to_string();

    let engine = EngineHandle::spawn_with_parts(
        cfg.clone(),
        EnginePaths {
            state_dir: dir.path().join("state"),
            config_path: dir.path().join("config.toml"),
        },
        dvpn_engine::testkit::quiet_parts(),
    )
    .unwrap();

    let registry = DeviceRegistry::load_or_init(&dir.path().join("devices.json")).unwrap();
    let audit = AuditLog::new(dir.path().join("audit.jsonl"));
    let gate = Arc::new(Gatekeeper::new(registry, audit, 120));
    let server = ApiServer::new(engine, cfg, gate, None);

    let (shutdown, mut shutdown_rx) = watch::channel(false);
    let srv = server.clone();
    tokio::spawn(async move {
        let _ = srv.start_unix(&mut shutdown_rx).await;
    });

    // Wait for the socket to appear (pattern from linux/api client tests).
    let socket_path = dir.path().join("api.sock");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(md) = std::fs::metadata(&socket_path) {
            use std::os::unix::fs::FileTypeExt;
            if md.file_type().is_socket() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The CLI code path: socket flag wins over the (missing) config file.
    let ctl = dvpnctl::api::Ctl::resolve(
        Some(&dir.path().join("missing-config.toml")),
        Some(&socket_path.display().to_string()),
        false,
    )
    .unwrap();
    assert_eq!(ctl.socket(), socket_path.as_path());

    // status renders a CORE_* state chip.
    let out = dvpnctl::cmd::status(&ctl).await.unwrap();
    assert!(
        out.stdout.contains("CORE_"),
        "status output must contain the core state, got:\n{}",
        out.stdout
    );
    assert!(out.stdout.contains("network:"));
    assert!(out.stdout.contains("uptime:"));

    // nodes on the quiet (empty) chain prints the empty-table state without
    // erroring.
    let out = dvpnctl::cmd::nodes(&ctl, 20, None, None).await.unwrap();
    assert!(
        out.stdout.contains("no nodes"),
        "nodes output must contain the empty state, got:\n{}",
        out.stdout
    );

    // A filtered query also stays on the empty-state path.
    let out = dvpnctl::cmd::nodes(&ctl, 20, Some("DE"), Some("wireguard"))
        .await
        .unwrap();
    assert!(out.stdout.contains("no nodes"));
    assert!(out.stdout.contains("country: DE"));

    // connection is None on the quiet daemon and must not error.
    let out = dvpnctl::cmd::connection(&ctl).await.unwrap();
    assert!(out.stdout.contains("no active connection"));

    shutdown.send(true).unwrap();
}
