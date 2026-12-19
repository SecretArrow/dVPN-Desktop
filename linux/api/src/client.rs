//! Minimal management-protocol client over the unix domain socket.
//!
//! Used by `dvpnctl` and the `dvpn-core monitor` watchdog.  One request per
//! connection (`connection: close`, matching the server), JSON envelope
//! with a random strictly-increasing nonce.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dvpn_shared::protocol::{ApiEnvelope, ApiRequest, ApiResponse};
use dvpn_shared::{DvpnError, ErrorKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Client for the local management API (unix socket).
pub struct ApiUnixClient {
    socket: PathBuf,
    nonce: AtomicU64,
}

impl ApiUnixClient {
    /// Connect to `socket_path` (e.g. `/run/dvpn/api.sock`).
    pub fn new(socket_path: impl Into<String>) -> Self {
        // Time-based base: every CLI invocation is a NEW process and the
        // server requires strictly-increasing nonces per actor ("local" for
        // all unix-socket clients).  A random base collides with the
        // previous invocation ~50% of the time; wall-clock milliseconds
        // increase across processes by construction.  Same-millisecond
        // collisions are resolved by the bounded replay retry in
        // [`Self::request`].
        let base = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1)
            .max(1);
        Self::with_base(socket_path, base)
    }

    /// Test seam: force the nonce base (simulates same-millisecond
    /// processes).
    #[doc(hidden)]
    pub fn with_base(socket_path: impl Into<String>, base: u64) -> Self {
        Self {
            socket: PathBuf::from(socket_path.into()),
            nonce: AtomicU64::new(base),
        }
    }

    /// Build a client from the `api.unix_socket` setting.
    pub fn from_config(cfg: &dvpn_shared::DvpnConfig) -> Self {
        Self::new(cfg.api.unix_socket.clone())
    }

    /// The socket path this client dials.
    pub fn socket(&self) -> &std::path::Path {
        &self.socket
    }

    /// Send one request.  Non-200 responses are returned as the `Err`
    /// value of the error envelope the server sent.
    ///
    /// One bounded retry when the server rejects the nonce as a replay: a
    /// concurrent CLI invocation created in the same millisecond can
    /// submit an equal nonce; jumping the base forward past it always
    /// succeeds.
    pub async fn request(&self, request: ApiRequest) -> Result<ApiResponse, DvpnError> {
        let mut attempt = 0u8;
        loop {
            attempt += 1;
            match self.request_once(request.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(e) if attempt < 2 && e.kind == ErrorKind::ReplayDetected => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(1);
                    let mut cur = self.nonce.load(Ordering::Relaxed);
                    while cur < now + 1 {
                        match self.nonce.compare_exchange(
                            cur,
                            now + 1,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn request_once(&self, request: ApiRequest) -> Result<ApiResponse, DvpnError> {
        let nonce = self.nonce.fetch_add(1, Ordering::Relaxed);
        let envelope = ApiEnvelope::new(request, nonce);
        let body = serde_json::to_vec(&envelope)?;

        let mut stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::UnixStream::connect(&self.socket),
        )
        .await
        .map_err(|_| core_offline("connect timed out"))?
        .map_err(|e| core_offline(format!("cannot connect to {}: {e}", self.socket.display())))?;

        let head = format!(
            "POST /api HTTP/1.1\r\nhost: dvpn\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let mut raw = head.into_bytes();
        raw.extend_from_slice(&body);

        let write_and_read = async {
            stream.write_all(&raw).await?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await?;
            Ok::<Vec<u8>, std::io::Error>(response)
        };
        let response = tokio::time::timeout(RESPONSE_TIMEOUT, write_and_read)
            .await
            .map_err(|_| {
                DvpnError::new(ErrorKind::CoreOffline, "management API response timed out")
                    .retryable(true)
                    .with_source("api-client")
            })?
            .map_err(|e| core_offline(format!("connection error: {e}")))?;

        parse_response(&response)
    }

    /// Liveness check (`ping`).
    pub async fn ping(&self) -> Result<ApiResponse, DvpnError> {
        self.request(ApiRequest::Ping).await
    }
}

fn core_offline(why: impl Into<String>) -> DvpnError {
    DvpnError::new(ErrorKind::CoreOffline, why.into())
        .retryable(true)
        .with_source("api-client")
}

/// Parse `HTTP/1.1 <status> ...\r\n<headers>\r\n\r\n<json body>`.
fn parse_response(raw: &[u8]) -> Result<ApiResponse, DvpnError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            DvpnError::new(
                ErrorKind::Internal,
                "malformed management API response (no header block)",
            )
            .with_source("api-client")
        })?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let resp: ApiResponse = serde_json::from_slice(&raw[split + 4..]).map_err(|e| {
        DvpnError::new(
            ErrorKind::Internal,
            format!("malformed management API response body: {e}"),
        )
        .with_source("api-client")
    })?;
    if status == 200 {
        Ok(resp)
    } else {
        match resp {
            ApiResponse::Error { error } => Err(error),
            other => Err(DvpnError::new(
                ErrorKind::Internal,
                format!("unexpected non-200 ({status}) response: {other:?}"),
            )
            .with_source("api-client")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Gatekeeper;
    use crate::server::ApiServer;
    use dvpn_engine::{EngineHandle, EnginePaths};
    use dvpn_security::{AuditLog, DeviceRegistry};
    use dvpn_shared::protocol::{PaymentMode, PROTOCOL_VERSION};
    use dvpn_shared::{CoreState, ErrorKind};
    use std::os::unix::fs::FileTypeExt;
    use std::sync::Arc;
    use tempfile::TempDir;
    use tokio::sync::watch;

    #[tokio::test]
    async fn unix_client_roundtrip_and_error_mapping() {
        let dir = TempDir::new().unwrap();
        let mut cfg = dvpn_shared::DvpnConfig::default();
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

        // Wait for the socket to appear.
        let socket_path = dir.path().join("api.sock");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if let Ok(md) = std::fs::metadata(&socket_path) {
                if md.file_type().is_socket() {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let client = ApiUnixClient::new(socket_path.display().to_string());

        // Ping -> Pong.
        match client.ping().await {
            Ok(ApiResponse::Pong { protocol, .. }) => {
                assert_eq!(protocol, PROTOCOL_VERSION);
            }
            other => panic!("expected Pong, got {other:?}"),
        }

        // Status round-trips.
        match client.request(ApiRequest::GetStatus).await {
            Ok(ApiResponse::Status(s)) => {
                assert!(matches!(
                    s.core_state,
                    CoreState::CoreStarting | CoreState::CoreReady | CoreState::CoreDegraded
                ));
            }
            other => panic!("expected Status, got {other:?}"),
        }

        // The quiet chain has no nodes: node selection fails before the
        // daemon is ever dialed; the 409 error envelope is surfaced as Err
        // by the client.
        let err = client
            .request(ApiRequest::Connect {
                node: Some("some-node".into()),
                mode: PaymentMode::Voucher,
                escrow_base_units: 0,
            })
            .await
            .expect_err("the quiet chain has no nodes");
        assert_eq!(err.kind, ErrorKind::NodeUnavailable, "{err}");

        shutdown.send(true).unwrap();
    }

    #[tokio::test]
    async fn two_client_processes_recover_from_nonce_collision() {
        // Two ApiUnixClient instances with the SAME forced base simulate two
        // dvpnctl processes created within the same millisecond: the second
        // one's first nonce is rejected as a replay and the bounded retry
        // must recover.
        let dir = TempDir::new().unwrap();
        let mut cfg = dvpn_shared::DvpnConfig::default();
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
        let socket_path = dir.path().join("api.sock");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if let Ok(md) = std::fs::metadata(&socket_path) {
                if md.file_type().is_socket() {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let first = ApiUnixClient::with_base(socket_path.display().to_string(), 1_000_000);
        assert!(matches!(first.ping().await, Ok(ApiResponse::Pong { .. })));

        let second = ApiUnixClient::with_base(socket_path.display().to_string(), 1_000_000);
        match second.ping().await {
            Ok(ApiResponse::Pong { .. }) => {}
            other => panic!("second client must recover via the replay retry: {other:?}"),
        }
        shutdown.send(true).unwrap();
    }

    #[tokio::test]
    async fn unix_client_reports_offline_core() {
        let dir = TempDir::new().unwrap();
        let client = ApiUnixClient::new(dir.path().join("missing.sock").display().to_string());
        let err = client.ping().await.expect_err("socket does not exist");
        assert_eq!(err.kind, ErrorKind::CoreOffline, "{err}");
        assert!(err.retryable, "{err}");
    }
}
