//! dvpn-api — the management API server of the dVPN Linux core.
//!
//! Serves the JSON management protocol ([`ApiEnvelope`](dvpn_shared::ApiEnvelope)
//! in, [`ApiResponse`](dvpn_shared::ApiResponse) out) over two transports:
//!
//! * a **unix domain socket** (`api.unix_socket`, default
//!   `/run/dvpn/api.sock`, mode 0660) for the local CLI — identity is
//!   [`Actor::local`](dvpn_engine::Actor::local), authorization via
//!   filesystem permissions;
//! * a **TCP endpoint with TLS 1.3 mutual authentication** on
//!   `api.bind:api.port` for the Windows app/service — identity is the
//!   client certificate (SHA-256 fingerprint -> device registry lookup;
//!   unknown/revoked devices get a 401 plus an audit event).
//!
//! HTTP/1.1 is implemented by hand ([`http`]) because the API is a single
//! POST endpoint; no framework is involved.  Envelope validation (version,
//! clock skew, replay nonces, rate limits) and auditing live in [`auth`]
//! ([`Gatekeeper`]); TLS material provisioning lives in [`identity`].
//! The normal entry point is [`serve`], which starts both listeners and
//! joins them until shutdown.

pub mod auth;
pub mod client;
pub mod http;
pub mod identity;
pub mod server;

pub use auth::Gatekeeper;
pub use client::ApiUnixClient;
pub use http::{HttpRequest, HttpResponse};
pub use identity::ensure_server_identity;
pub use server::ApiServer;

use std::sync::Arc;

use dvpn_engine::EngineHandle;
use dvpn_security::tls;
use dvpn_security::{AuditLog, DeviceRegistry};
use dvpn_shared::{DvpnConfig, DvpnError, ErrorKind};
use tokio::sync::watch;

/// Starts both transports and serves until `shutdown_rx` flips to `true`.
///
/// * The unix listener always starts.
/// * The mTLS TCP listener starts when the server identity can be
///   provisioned (see [`ensure_server_identity`]) and a TLS configuration
///   can be built from it.  If provisioning fails the error is logged and
///   only the unix socket is served (remote clients fail to connect, which
///   is visible, instead of the whole API going down).
///
/// Returns when both listeners have stopped.
pub async fn serve(
    cfg: DvpnConfig,
    engine: EngineHandle,
    registry: DeviceRegistry,
    audit: AuditLog,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), DvpnError> {
    let gate = Arc::new(Gatekeeper::new(
        registry,
        audit,
        cfg.api.rate_limit_per_minute,
    ));
    let tls_config = match provision_tls(&cfg) {
        Ok(config) => Some(config),
        Err(e) => {
            tracing::error!(error = %e, "mTLS provisioning failed; serving the unix socket only");
            None
        }
    };
    let server = ApiServer::new(engine, cfg, gate, tls_config.clone());

    let mut unix_rx = shutdown_rx.clone();
    let unix_server = server.clone();
    let unix_task = tokio::spawn(async move { unix_server.start_unix(&mut unix_rx).await });

    let tcp_task = if tls_config.is_some() {
        let mut tcp_rx = shutdown_rx;
        let tcp_server = server;
        Some(tokio::spawn(async move {
            tcp_server.start_tcp(&mut tcp_rx).await
        }))
    } else {
        None
    };

    let unix_result = match unix_task.await {
        Ok(result) => result,
        Err(e) => Err(join_error("unix listener", e)),
    };
    let tcp_result = match tcp_task {
        Some(task) => match task.await {
            Ok(result) => result,
            Err(e) => Err(join_error("mTLS listener", e)),
        },
        None => Ok(()),
    };

    unix_result?;
    tcp_result?;
    Ok(())
}

/// Builds the mTLS server configuration, provisioning material as needed.
fn provision_tls(cfg: &DvpnConfig) -> Result<Arc<rustls::ServerConfig>, DvpnError> {
    let (cert_pem, key_pem, ca_pem) = identity::ensure_server_identity(cfg)?;
    let config = tls::server_config(&cert_pem, &key_pem, &ca_pem)?;
    Ok(config)
}

fn join_error(what: &str, e: tokio::task::JoinError) -> DvpnError {
    DvpnError::new(
        ErrorKind::Internal,
        format!("management API {what} task failed: {e}"),
    )
    .retryable(true)
    .with_source("api")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileTypeExt;

    use super::*;
    use dvpn_engine::EnginePaths;
    use dvpn_shared::{ApiEnvelope, ApiRequest, ApiResponse, PROTOCOL_VERSION};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// End-to-end through `serve()`: the unix socket answers Ping, and
    /// both listeners stop on shutdown.
    #[tokio::test]
    async fn serve_runs_unix_and_stops() {
        let dir = TempDir::new().unwrap();
        let mut cfg = DvpnConfig::default();
        cfg.api.unix_socket = dir
            .path()
            .join("run")
            .join("api.sock")
            .display()
            .to_string();
        // Point the TLS material at a tempdir so provisioning never touches
        // the real state directories.
        cfg.api.tls_cert = dir
            .path()
            .join("tls")
            .join("server.crt")
            .display()
            .to_string();
        cfg.api.tls_key = dir
            .path()
            .join("tls")
            .join("server.key")
            .display()
            .to_string();
        cfg.api.ca_cert = dir.path().join("pub").join("ca.crt").display().to_string();
        cfg.api.bind = "127.0.0.1".into();
        cfg.api.port = 0;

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
        let audit = AuditLog::new(dir.path().join("audit").join("audit.jsonl"));
        let (shutdown, shutdown_rx) = watch::channel(false);

        let serve_cfg = cfg.clone();
        let serve_task =
            tokio::spawn(
                async move { serve(serve_cfg, engine, registry, audit, shutdown_rx).await },
            );

        // Wait for the unix socket to appear (it must be a real socket).
        let socket_path = std::path::PathBuf::from(&cfg.api.unix_socket);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if let Ok(md) = std::fs::metadata(&socket_path) {
                if md.file_type().is_socket() {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // One request through serve(): Ping -> Pong.
        let envelope = ApiEnvelope::new(ApiRequest::Ping, 1);
        let body = serde_json::to_vec(&envelope).unwrap();
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::UnixStream::connect(&socket_path),
        )
        .await
        .unwrap()
        .unwrap();
        let req = format!("POST / HTTP/1.1\r\ncontent-length: {}\r\n\r\n", body.len());
        let mut raw = req.into_bytes();
        raw.extend_from_slice(&body);
        stream.write_all(&raw).await.unwrap();
        let mut resp_bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut resp_bytes),
        )
        .await
        .unwrap()
        .unwrap();
        let split = resp_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header block");
        let head = String::from_utf8_lossy(&resp_bytes[..split]).to_string();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let resp: ApiResponse = serde_json::from_slice(&resp_bytes[split + 4..]).unwrap();
        match resp {
            ApiResponse::Pong { protocol, .. } => assert_eq!(protocol, PROTOCOL_VERSION),
            other => panic!("expected Pong, got {other:?}"),
        }

        // Shutdown stops serve().
        shutdown.send(true).unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), serve_task)
            .await
            .expect("serve must stop")
            .unwrap()
            .unwrap();
        assert_eq!(result, ());
    }
}
