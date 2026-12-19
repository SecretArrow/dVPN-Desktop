//! The management API server: one JSON protocol over two transports.
//!
//! * **Unix domain socket** (`api.unix_socket`, default `/run/dvpn/api.sock`)
//!   — the local CLI path.  Identity is `Actor::local()`; authorization is
//!   filesystem permissions (the socket is created with mode 0660 after
//!   bind, so only owner/group — root:dvpn — can reach it).
//! * **TCP + mTLS** (`api.bind:api.port`, TLS 1.3, client certificate
//!   required) — the Windows path.  Identity comes from the client
//!   certificate: the peer certificate DER is fingerprinted (SHA-256, hex)
//!   and looked up in the device registry; unknown or revoked devices get
//!   a 401 plus an audit event.
//!
//! Both transports funnel into [`ApiServer::handle_http`]: parse the JSON
//! [`ApiEnvelope`](dvpn_shared::ApiEnvelope), validate it via the
//! [`Gatekeeper`](crate::auth::Gatekeeper), dispatch to the engine and
//! serialize the [`ApiResponse`](dvpn_shared::ApiResponse).  Every request
//! is traced (method, path, status, actor) — request bodies are never
//! logged.

use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dvpn_engine::{Actor, EngineHandle};
use dvpn_shared::{ApiEnvelope, ApiRequest, ApiResponse, DvpnConfig, DvpnError, ErrorKind};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::auth::{is_read_only_action, Gatekeeper};
use crate::http::{self, HttpRequest, HttpResponse};

/// Maximum accepted request body (the largest legitimate envelope is a
/// `SetConfig` carrying a TOML document; 1 MiB is far above that).
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Timeout applied to writing a response (a client that stops reading must
/// not pin a connection task forever).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// The management API server.  Cheap to clone: every field is a cheap
/// handle or an `Arc`.
#[derive(Clone)]
pub struct ApiServer {
    engine: EngineHandle,
    cfg: DvpnConfig,
    gate: Arc<Gatekeeper>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
}

impl ApiServer {
    /// Builds a server dispatching to `engine`.
    ///
    /// `tls_config` is the mTLS server configuration (TLS 1.3, client
    /// authentication required, built by
    /// [`dvpn_security::tls::server_config`]).  When `None`, only the unix
    /// transport can be started.
    pub fn new(
        engine: EngineHandle,
        cfg: DvpnConfig,
        gate: Arc<Gatekeeper>,
        tls_config: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        Self {
            engine,
            cfg,
            gate,
            tls_config,
        }
    }

    /// Serves the unix domain socket until `shutdown` flips to `true`.
    ///
    /// A stale socket file is removed first, parent directories are
    /// created, and the fresh socket is chmod 0660 after bind.
    pub async fn start_unix(&self, shutdown: &mut watch::Receiver<bool>) -> Result<(), DvpnError> {
        let path = PathBuf::from(&self.cfg.api.unix_socket);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        remove_stale_socket(&path).await?;
        // Close the bind->chmod window: create the socket under a restrictive
        // umask so it never briefly exists with default permissions.
        let previous_umask = unsafe { libc::umask(0o117) };
        let listener = UnixListener::bind(&path).map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!("cannot bind unix socket {}: {e}", path.display()),
            )
            .retryable(true)
            .with_source("api")
        })?;
        // SAFETY: umask is restored immediately after the bind; the window
        // is single-threaded and no other file is created in between.
        unsafe { libc::umask(previous_umask) };
        std::fs::set_permissions(&path, fs_permissions(0o660)).map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!("cannot set socket permissions on {}: {e}", path.display()),
            )
            .retryable(true)
            .with_source("api")
        })?;
        tracing::info!(path = %path.display(), "unix management API listening");

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    tracing::info!("unix management API stopping");
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let server = self.clone();
                            tokio::spawn(async move {
                                server.serve_unix_conn(stream).await;
                            });
                        }
                        Err(e) => tracing::warn!(error = %e, "unix socket accept failed"),
                    }
                }
            }
        }
        // Best-effort cleanup so restarts never see their own socket.
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    /// Serves the mTLS TCP endpoint at `api.bind:api.port` until `shutdown`
    /// flips to `true`.  Requires a TLS configuration.
    pub async fn start_tcp(&self, shutdown: &mut watch::Receiver<bool>) -> Result<(), DvpnError> {
        let tls = self.require_tls()?;
        let addr = bind_addr(&self.cfg.api.bind, self.cfg.api.port).await?;
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!("cannot bind mTLS listener on {addr}: {e}"),
            )
            .retryable(true)
            .with_source("api")
        })?;
        tracing::info!(%addr, "mTLS management API listening");
        let acceptor = TlsAcceptor::from(tls);
        self.tcp_accept_loop(listener, acceptor, shutdown).await;
        Ok(())
    }

    /// Binds `addr` (use port 0 for an ephemeral port), spawns the accept
    /// loop and returns the actually bound address immediately.
    ///
    /// This is the entry point for tests and embedders that need to
    /// discover the bound port before serving.
    pub async fn start_tcp_on(
        &self,
        addr: SocketAddr,
        shutdown: watch::Receiver<bool>,
    ) -> Result<SocketAddr, DvpnError> {
        let tls = self.require_tls()?;
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!("cannot bind mTLS listener on {addr}: {e}"),
            )
            .retryable(true)
            .with_source("api")
        })?;
        let bound = listener.local_addr().map_err(|e| {
            DvpnError::new(
                ErrorKind::Internal,
                format!("cannot inspect bound address: {e}"),
            )
            .retryable(true)
            .with_source("api")
        })?;
        let acceptor = TlsAcceptor::from(tls);
        let server = self.clone();
        let mut shutdown = shutdown;
        tokio::spawn(async move {
            server
                .tcp_accept_loop(listener, acceptor, &mut shutdown)
                .await;
        });
        tracing::info!(%bound, "mTLS management API listening");
        Ok(bound)
    }

    fn require_tls(&self) -> Result<Arc<rustls::ServerConfig>, DvpnError> {
        self.tls_config.clone().ok_or_else(|| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                "the TCP listener requires a TLS configuration (none provided)",
            )
            .with_source("api")
        })
    }

    async fn tcp_accept_loop(
        &self,
        listener: TcpListener,
        acceptor: TlsAcceptor,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    tracing::info!("mTLS management API stopping");
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let server = self.clone();
                            let acceptor = acceptor.clone();
                            tokio::spawn(async move {
                                server.serve_tls_conn(acceptor, stream, peer).await;
                            });
                        }
                        Err(e) => tracing::warn!(error = %e, "tcp accept failed"),
                    }
                }
            }
        }
    }

    /// One unix connection: local actor, one request, one response.
    async fn serve_unix_conn(self, mut stream: UnixStream) {
        let actor = Actor::local();
        let req = match http::read_request(&mut stream, MAX_BODY_BYTES).await {
            Ok(req) => req,
            Err(e) => {
                tracing::warn!(actor = "local", error = %e, "unix api transport error");
                write_response_timed(&mut stream, error_response(&e)).await;
                return;
            }
        };
        let resp = self.handle_http(req, Ok(actor)).await;
        write_response_timed(&mut stream, resp).await;
    }

    /// One mTLS connection: handshake, fingerprint, device resolution, one
    /// request, one response.
    async fn serve_tls_conn(self, acceptor: TlsAcceptor, stream: TcpStream, peer: SocketAddr) {
        let mut stream = match acceptor.accept(stream).await {
            Ok(tls) => tls,
            Err(e) => {
                // No identity exists before the handshake completes: the
                // peer certificate itself was rejected by the CA verifier.
                // Certificate contents are never logged.
                tracing::warn!(%peer, error = %e, "mTLS handshake rejected");
                return;
            }
        };
        let fingerprint = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|der| hex::encode(Sha256::digest(der.as_ref())));

        let req = match http::read_request(&mut stream, MAX_BODY_BYTES).await {
            Ok(req) => req,
            Err(e) => {
                tracing::warn!(%peer, error = %e, "mTLS api transport error");
                write_response_timed(&mut stream, error_response(&e)).await;
                // Graceful TLS close: without close_notify the client's
                // read-to-end fails with UnexpectedEof even though the
                // response was delivered.
                let _ = stream.shutdown().await;
                return;
            }
        };

        let actor = match fingerprint {
            Some(fp) => match self.gate.resolve_device(&fp) {
                Ok(device_id) => {
                    self.gate.touch_device(&device_id);
                    Ok(Actor::device(&device_id, &fp))
                }
                Err(e) => {
                    tracing::warn!(%peer, error = %e, "device certificate rejected");
                    self.gate
                        .audit_request(&Actor::device("unknown", &fp), "auth", "denied")
                        .await;
                    Err(e)
                }
            },
            None => Err(DvpnError::new(
                ErrorKind::AuthenticationFailed,
                "no client certificate presented",
            )
            .with_source("api")),
        };
        let resp = self.handle_http(req, actor).await;
        write_response_timed(&mut stream, resp).await;
        // Send TLS close_notify so the client sees a clean EOF after the
        // response instead of an UnexpectedEof error.
        let _ = stream.shutdown().await;
    }

    /// Processes one parsed HTTP request end to end and returns the
    /// response to write.  `actor` is `Err` when transport-level
    /// authentication already failed (401).
    async fn handle_http(&self, req: HttpRequest, actor: Result<Actor, DvpnError>) -> HttpResponse {
        let actor = match actor {
            Ok(actor) => actor,
            Err(e) => {
                let status = http_status_for(&e);
                return respond(
                    &req,
                    "unauthenticated",
                    status,
                    &ApiResponse::Error { error: e },
                );
            }
        };

        let env: ApiEnvelope = match serde_json::from_slice(&req.body) {
            Ok(env) => env,
            Err(e) => {
                let err = DvpnError::new(
                    ErrorKind::InvalidConfig,
                    format!("malformed request envelope: {e}"),
                )
                .with_source("api");
                return respond(&req, &actor.id, 400, &ApiResponse::Error { error: err });
            }
        };

        if let Err(e) = self.gate.validate_envelope(&actor, &env) {
            let status = http_status_for(&e);
            return respond(&req, &actor.id, status, &ApiResponse::Error { error: e });
        }

        let action = op_name(&env.request);
        let resp = self.engine.handle_request(env.request, actor.clone()).await;

        if !is_read_only_action(action) {
            let outcome = if matches!(resp, ApiResponse::Error { .. }) {
                "error"
            } else {
                "ok"
            };
            self.gate.audit_request(&actor, action, outcome).await;
        }

        let status = match &resp {
            ApiResponse::Error { error } => http_status_for(error),
            _ => 200,
        };
        respond(&req, &actor.id, status, &resp)
    }
}

/// Serializes `resp`, traces the request (method, path, status, actor —
/// never the body) and returns the HTTP response.
fn respond(req: &HttpRequest, actor: &str, status: u16, resp: &ApiResponse) -> HttpResponse {
    tracing::info!(
        method = %req.method, path = %req.path, status, actor,
        "management api request"
    );
    let body = serde_json::to_vec(resp).unwrap_or_else(|_| error_fallback_body());
    HttpResponse { status, body }
}

/// HTTP status for a protocol error.
///
/// Transport-level rejections raised by [`crate::http`] are recognised by
/// their stable message prefixes (405 method not allowed, 413 payload too
/// large); everything else maps by error kind.
fn http_status_for(err: &DvpnError) -> u16 {
    if err.message.starts_with(http::METHOD_NOT_ALLOWED) {
        return 405;
    }
    if err.message.starts_with(http::BODY_TOO_LARGE) {
        return 413;
    }
    match err.kind {
        ErrorKind::AuthenticationFailed | ErrorKind::DeviceUnauthorized => 401,
        ErrorKind::RateLimited => 429,
        ErrorKind::ReplayDetected | ErrorKind::Conflict => 409,
        ErrorKind::CoreOffline
        | ErrorKind::CoreStarting
        | ErrorKind::CoreDegraded
        | ErrorKind::CoreUnavailable => 503,
        ErrorKind::InvalidConfig => 400,
        _ => 500,
    }
}

fn error_response(err: &DvpnError) -> HttpResponse {
    let status = http_status_for(err);
    let body = serde_json::to_vec(&ApiResponse::Error { error: err.clone() })
        .unwrap_or_else(|_| error_fallback_body());
    HttpResponse { status, body }
}

/// Minimal hand-rolled error body used only if serializing an
/// [`ApiResponse`] fails (which cannot happen with well-formed values).
fn error_fallback_body() -> Vec<u8> {
    b"{\"op\":\"error\",\"error\":{\"kind\":\"internal\",\"message\":\"response serialization failed\",\"retryable\":false}}"
        .to_vec()
}

async fn write_response_timed<W: AsyncWrite + Unpin>(w: &mut W, resp: HttpResponse) {
    match tokio::time::timeout(WRITE_TIMEOUT, http::write_response(w, resp)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(error = %e, "failed to write management api response"),
        Err(_) => tracing::warn!("timed out writing management api response"),
    }
}

/// Removes whatever sits at the socket path so the bind cannot fail on a
/// stale file.  A socket that ANSWERS a probe is live (another core is
/// running): refusing to steal it is safer than silently replacing it.
async fn remove_stale_socket(path: &Path) -> Result<(), DvpnError> {
    match std::fs::metadata(path) {
        Ok(md) => {
            if md.file_type().is_socket() {
                match tokio::time::timeout(
                    Duration::from_millis(750),
                    tokio::net::UnixStream::connect(path),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        return Err(DvpnError::new(
                            ErrorKind::Conflict,
                            format!(
                                "another management API is already serving {}; refusing to \
                                 steal the socket — is dvpn-core already running?",
                                path.display()
                            ),
                        )
                        .with_source("api"));
                    }
                    _ => {} // refused/unreachable: genuinely stale
                }
                tracing::info!(path = %path.display(), "removing stale api socket");
            } else {
                tracing::warn!(
                    path = %path.display(),
                    "replacing non-socket file at api socket path"
                );
            }
            std::fs::remove_file(path).map_err(|e| {
                DvpnError::new(
                    ErrorKind::Internal,
                    format!("cannot remove stale socket {}: {e}", path.display()),
                )
                .retryable(true)
                .with_source("api")
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DvpnError::new(
            ErrorKind::Internal,
            format!("cannot inspect socket path {}: {e}", path.display()),
        )
        .retryable(true)
        .with_source("api")),
    }
}

fn fs_permissions(mode: u32) -> std::fs::Permissions {
    std::fs::Permissions::from_mode(mode)
}

/// Resolves `bind` (IP or hostname, without port) plus `port` to one
/// socket address.
async fn bind_addr(bind: &str, port: u16) -> Result<SocketAddr, DvpnError> {
    if let Ok(ip) = bind.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let target = format!("{bind}:{port}");
    let mut addrs = tokio::net::lookup_host(&target).await.map_err(|e| {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("cannot resolve api bind address '{target}': {e}"),
        )
        .with_source("api")
    })?;
    addrs.next().ok_or_else(|| {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("api bind address '{target}' resolved to nothing"),
        )
        .with_source("api")
    })
}

/// Stable request name (mirror of the serde tag used by `ApiRequest`).
fn op_name(req: &ApiRequest) -> &'static str {
    match req {
        ApiRequest::Ping => "ping",
        ApiRequest::GetStatus => "get_status",
        ApiRequest::GetHealth => "get_health",
        ApiRequest::GetMetrics => "get_metrics",
        ApiRequest::GetDiagnostics => "get_diagnostics",
        ApiRequest::RunConnectivityTest => "run_connectivity_test",
        ApiRequest::GetHistory { .. } => "get_history",
        ApiRequest::ListNodes { .. } => "list_nodes",
        ApiRequest::GetNode { .. } => "get_node",
        ApiRequest::InspectNode { .. } => "inspect_node",
        ApiRequest::ListSessions => "list_sessions",
        ApiRequest::WatchSession { .. } => "watch_session",
        ApiRequest::ListChannels => "list_channels",
        ApiRequest::ListTickets => "list_tickets",
        ApiRequest::SentinelStatus => "sentinel_status",
        ApiRequest::Connect { .. } => "connect",
        ApiRequest::Disconnect { .. } => "disconnect",
        ApiRequest::Reconnect => "reconnect",
        ApiRequest::GetConnection => "get_connection",
        ApiRequest::WalletStatus => "wallet_status",
        ApiRequest::GetBalances => "get_balances",
        ApiRequest::ListTransactions { .. } => "list_transactions",
        ApiRequest::GetRpcStatus => "get_rpc_status",
        ApiRequest::SetNetwork { .. } => "set_network",
        ApiRequest::ListDevices => "list_devices",
        ApiRequest::RevokeDevice { .. } => "revoke_device",
        ApiRequest::GetConfig => "get_config",
        ApiRequest::SetConfig { .. } => "set_config",
        ApiRequest::ValidateConfig { .. } => "validate_config",
        ApiRequest::SecurityStatus => "security_status",
        ApiRequest::ListCertificates => "list_certificates",
        ApiRequest::AuditLog { .. } => "audit_log",
        ApiRequest::GetLogs { .. } => "get_logs",
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;
    use dvpn_security::ca::CertificateAuthority;
    use dvpn_security::tls;
    use dvpn_security::{AuditLog, DeviceRegistry};
    use dvpn_shared::{CoreState, PROTOCOL_VERSION};
    use tempfile::TempDir;
    use tokio::io::{AsyncRead, AsyncReadExt};
    use tokio_rustls::TlsConnector;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    async fn wait_for_socket(path: &Path) {
        let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
        while tokio::time::Instant::now() < deadline {
            if let Ok(md) = std::fs::metadata(path) {
                if md.file_type().is_socket() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("unix socket {} did not appear", path.display());
    }

    /// Sends one envelope over a duplex stream and returns
    /// `(status, deserialized ApiResponse)`.
    async fn send<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        envelope: &ApiEnvelope,
    ) -> (u16, ApiResponse) {
        let body = serde_json::to_vec(envelope).unwrap();
        let head = format!("POST / HTTP/1.1\r\ncontent-length: {}\r\n\r\n", body.len());
        let mut req = head.into_bytes();
        req.extend_from_slice(&body);
        let raw = write_and_read(stream, &req).await;
        parse_response(&raw)
    }

    async fn write_and_read<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        req: &[u8],
    ) -> Vec<u8> {
        tokio::time::timeout(TEST_TIMEOUT, async {
            stream.write_all(req).await.unwrap();
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.unwrap();
            raw
        })
        .await
        .expect("roundtrip must not time out")
    }

    fn parse_response(raw: &[u8]) -> (u16, ApiResponse) {
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("response must have a header block");
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let resp: ApiResponse = serde_json::from_slice(&raw[split + 4..]).unwrap();
        (status, resp)
    }

    // ------------------------------------------------------------------
    // ROUNDTRIP 1 — unix socket with the real engine.
    // ------------------------------------------------------------------

    fn unix_fixture(rate_limit: u32) -> (TempDir, ApiServer, watch::Sender<bool>, PathBuf) {
        let dir = TempDir::new().unwrap();
        let mut cfg = DvpnConfig::default();
        let socket_path = dir.path().join("run").join("api.sock");
        cfg.api.unix_socket = socket_path.display().to_string();
        cfg.api.rate_limit_per_minute = rate_limit;
        let paths = dvpn_engine::EnginePaths {
            state_dir: dir.path().join("state"),
            config_path: dir.path().join("config.toml"),
        };
        let parts = dvpn_engine::testkit::quiet_parts();
        let engine = EngineHandle::spawn_with_parts(cfg.clone(), paths, parts).unwrap();
        let registry = DeviceRegistry::load_or_init(&dir.path().join("devices.json")).unwrap();
        let audit = AuditLog::new(dir.path().join("audit").join("audit.jsonl"));
        let gate = Arc::new(Gatekeeper::new(registry, audit, rate_limit));
        let server = ApiServer::new(engine, cfg, gate, None);
        let (shutdown, _) = watch::channel(false);
        (dir, server, shutdown, socket_path)
    }

    #[tokio::test]
    async fn unix_roundtrip_ping_and_status() {
        let (dir, server, shutdown, socket_path) = unix_fixture(120);
        // A stale plain file at the socket path must be replaced by the
        // real socket. Its parent directory does not exist yet (the server
        // creates it at bind time), so create it first.
        std::fs::create_dir_all(socket_path.parent().expect("socket parent")).unwrap();
        std::fs::write(&socket_path, b"stale").unwrap();

        let mut shutdown_rx = shutdown.subscribe();
        let srv = server.clone();
        tokio::spawn(async move {
            srv.start_unix(&mut shutdown_rx).await.unwrap();
        });
        wait_for_socket(&socket_path).await;

        // Socket permissions: 0660 after bind.
        let mode = std::fs::metadata(&socket_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o660, "the unix socket must be group-accessible");

        // Ping -> Pong.
        let mut stream = tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
            .await
            .unwrap()
            .unwrap();
        let (status, resp) = send(&mut stream, &ApiEnvelope::new(ApiRequest::Ping, 1)).await;
        assert_eq!(status, 200);
        match resp {
            ApiResponse::Pong {
                version,
                protocol,
                network: _,
            } => {
                assert_eq!(protocol, PROTOCOL_VERSION);
                assert!(version < 100, "engine version must be sane: {version}");
            }
            other => panic!("expected Pong, got {other:?}"),
        }

        // GetStatus -> Status with a core state.
        let mut stream = tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
            .await
            .unwrap()
            .unwrap();
        let (status, resp) = send(&mut stream, &ApiEnvelope::new(ApiRequest::GetStatus, 2)).await;
        assert_eq!(status, 200);
        match resp {
            ApiResponse::Status(s) => {
                assert_eq!(s.core_state, CoreState::CoreReady);
                assert!(s.uptime_seconds < 60, "uptime must be sane");
            }
            other => panic!("expected Status, got {other:?}"),
        }

        shutdown.send(true).unwrap();
        drop(dir);
    }

    #[tokio::test]
    async fn unix_rejects_malformed_json_get_and_replay() {
        let (dir, server, shutdown, socket_path) = unix_fixture(120);
        let mut shutdown_rx = shutdown.subscribe();
        let srv = server.clone();
        tokio::spawn(async move {
            srv.start_unix(&mut shutdown_rx).await.unwrap();
        });
        wait_for_socket(&socket_path).await;

        // Malformed JSON body -> 400 invalid_config.
        let body = b"not json at all";
        let mut req =
            format!("POST / HTTP/1.1\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
        // The announced body must actually be sent, otherwise the server
        // legitimately waits for the missing bytes (up to its read timeout).
        req.extend_from_slice(body);
        let raw = write_and_read(
            &mut tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
                .await
                .unwrap()
                .unwrap(),
            &req,
        )
        .await;
        let (status, resp) = parse_response(&raw);
        assert_eq!(status, 400);
        match resp {
            ApiResponse::Error { error } => {
                assert_eq!(error.kind, ErrorKind::InvalidConfig, "{error}");
                assert!(
                    error.message.contains("malformed request envelope"),
                    "{error}"
                );
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // GET -> 405 with an error envelope body.
        let raw = write_and_read(
            &mut tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
                .await
                .unwrap()
                .unwrap(),
            b"GET / HTTP/1.1\r\n\r\n",
        )
        .await;
        let (status, resp) = parse_response(&raw);
        assert_eq!(status, 405);
        match resp {
            ApiResponse::Error { error } => {
                assert!(
                    error.message.starts_with(http::METHOD_NOT_ALLOWED),
                    "{error}"
                );
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // Replay: the same nonce twice -> 409 replay_detected.
        let replay = ApiEnvelope::new(ApiRequest::Ping, 7);
        let mut stream = tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
            .await
            .unwrap()
            .unwrap();
        let (status, resp) = send(&mut stream, &replay).await;
        assert_eq!(status, 200);
        assert!(matches!(resp, ApiResponse::Pong { .. }));
        let mut stream = tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
            .await
            .unwrap()
            .unwrap();
        let (status, resp) = send(&mut stream, &replay).await;
        assert_eq!(status, 409);
        match resp {
            ApiResponse::Error { error } => {
                assert_eq!(error.kind, ErrorKind::ReplayDetected, "{error}");
            }
            other => panic!("expected Error, got {other:?}"),
        }

        shutdown.send(true).unwrap();
        drop(dir);
    }

    #[tokio::test]
    async fn unix_rate_limit_returns_429() {
        let (dir, server, shutdown, socket_path) = unix_fixture(3);
        let mut shutdown_rx = shutdown.subscribe();
        let srv = server.clone();
        tokio::spawn(async move {
            srv.start_unix(&mut shutdown_rx).await.unwrap();
        });
        wait_for_socket(&socket_path).await;

        for nonce in 1..=3u64 {
            let mut stream = tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
                .await
                .unwrap()
                .unwrap();
            let (status, resp) =
                send(&mut stream, &ApiEnvelope::new(ApiRequest::Ping, nonce)).await;
            assert_eq!(status, 200, "request {nonce} must pass");
            assert!(matches!(resp, ApiResponse::Pong { .. }));
        }
        let mut stream = tokio::time::timeout(TEST_TIMEOUT, UnixStream::connect(&socket_path))
            .await
            .unwrap()
            .unwrap();
        let (status, resp) = send(&mut stream, &ApiEnvelope::new(ApiRequest::Ping, 4)).await;
        assert_eq!(status, 429);
        match resp {
            ApiResponse::Error { error } => {
                assert_eq!(error.kind, ErrorKind::RateLimited, "{error}");
            }
            other => panic!("expected Error, got {other:?}"),
        }

        shutdown.send(true).unwrap();
        drop(dir);
    }

    // ------------------------------------------------------------------
    // ROUNDTRIP 2 — TCP with mTLS and the real engine.
    // ------------------------------------------------------------------

    struct MtlsFixture {
        dir: TempDir,
        server: ApiServer,
        shutdown: watch::Sender<bool>,
        device_cert: String,
        device_key: String,
        ca_pem: String,
    }

    fn mtls_fixture() -> MtlsFixture {
        let dir = TempDir::new().unwrap();
        let ca_dir = dir.path().join("ca");
        let ca = CertificateAuthority::init(&ca_dir, 365).unwrap();
        let server_cert = ca.issue_server(&["localhost"], 90).unwrap();
        let device = ca.issue_device("win-roundtrip-01", 30).unwrap();
        let ca_pem = ca.ca_cert_pem().to_string();

        let mut cfg = DvpnConfig::default();
        cfg.api.rate_limit_per_minute = 120;
        let engine = EngineHandle::spawn_with_parts(
            cfg.clone(),
            dvpn_engine::EnginePaths {
                state_dir: dir.path().join("state"),
                config_path: dir.path().join("config.toml"),
            },
            dvpn_engine::testkit::quiet_parts(),
        )
        .unwrap();
        let registry = DeviceRegistry::load_or_init(&dir.path().join("devices.json")).unwrap();
        registry.register(&device, "windows", "ROUNDTRIP").unwrap();
        let audit = AuditLog::new(dir.path().join("audit").join("audit.jsonl"));
        let gate = Arc::new(Gatekeeper::new(registry, audit, 120));
        let tls_config =
            tls::server_config(&server_cert.cert_pem, &server_cert.key_pem, &ca_pem).unwrap();
        let server = ApiServer::new(engine, cfg, gate, Some(tls_config));
        let (shutdown, _) = watch::channel(false);
        MtlsFixture {
            dir,
            server,
            shutdown,
            device_cert: device.cert_pem,
            device_key: device.key_pem,
            ca_pem,
        }
    }

    async fn tls_client(
        addr: SocketAddr,
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &str,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let config = tls::client_config(cert_pem, key_pem, ca_pem).unwrap();
        let connector = TlsConnector::from(config);
        let tcp = tokio::time::timeout(TEST_TIMEOUT, TcpStream::connect(addr))
            .await
            .unwrap()?;
        let name = rustls::pki_types::ServerName::try_from("localhost")
            .expect("localhost is a valid server name");
        tokio::time::timeout(TEST_TIMEOUT, connector.connect(name, tcp))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn mtls_roundtrip_ping_status_and_replay() {
        let fx = mtls_fixture();
        let addr = fx
            .server
            .start_tcp_on("127.0.0.1:0".parse().unwrap(), fx.shutdown.subscribe())
            .await
            .unwrap();
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
        assert_ne!(addr.port(), 0, "an ephemeral port must be reported");

        // Valid registered device: Ping -> Pong.
        let mut stream = tls_client(addr, &fx.device_cert, &fx.device_key, &fx.ca_pem)
            .await
            .expect("mTLS handshake with a registered device must succeed");
        let (status, resp) = send(&mut stream, &ApiEnvelope::new(ApiRequest::Ping, 1)).await;
        assert_eq!(status, 200);
        match resp {
            ApiResponse::Pong { protocol, .. } => assert_eq!(protocol, PROTOCOL_VERSION),
            other => panic!("expected Pong, got {other:?}"),
        }

        // GetStatus over mTLS.
        let mut stream = tls_client(addr, &fx.device_cert, &fx.device_key, &fx.ca_pem)
            .await
            .unwrap();
        let (status, resp) = send(&mut stream, &ApiEnvelope::new(ApiRequest::GetStatus, 2)).await;
        assert_eq!(status, 200);
        match resp {
            ApiResponse::Status(s) => assert_eq!(s.core_state, CoreState::CoreReady),
            other => panic!("expected Status, got {other:?}"),
        }

        // Replay: the same envelope again -> 409 replay_detected.
        let replay = ApiEnvelope::new(ApiRequest::Ping, 2);
        let mut stream = tls_client(addr, &fx.device_cert, &fx.device_key, &fx.ca_pem)
            .await
            .unwrap();
        let (status, resp) = send(&mut stream, &replay).await;
        assert_eq!(status, 409);
        match resp {
            ApiResponse::Error { error } => {
                assert_eq!(error.kind, ErrorKind::ReplayDetected, "{error}");
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // The device's last_seen was touched.
        let registry = DeviceRegistry::load_or_init(&fx.dir.path().join("devices.json")).unwrap();
        let devices = registry.list();
        assert!(
            devices[0].last_seen.is_some(),
            "an authenticated connection must touch last_seen"
        );

        fx.shutdown.send(true).unwrap();
    }

    #[tokio::test]
    async fn mtls_rejects_certificate_from_foreign_ca() {
        let fx = mtls_fixture();
        let addr = fx
            .server
            .start_tcp_on("127.0.0.1:0".parse().unwrap(), fx.shutdown.subscribe())
            .await
            .unwrap();

        // A device certificate signed by a DIFFERENT CA; the client still
        // trusts the real CA for server verification, so the failure is the
        // server rejecting the client identity.
        //
        // TLS 1.3 subtlety: the client's handshake completes before the
        // server has verified the client certificate, so connect() may
        // return Ok. The rejection surfaces on the FIRST application-data
        // exchange (the server aborts with an alert / closes without ever
        // answering) — that is what must be observed here.
        let dir = TempDir::new().unwrap();
        let rogue_ca = CertificateAuthority::init(&dir.path().join("rogue-ca"), 365).unwrap();
        let rogue = rogue_ca.issue_device("rogue-01", 30).unwrap();
        let rejected = match tls_client(addr, &rogue.cert_pem, &rogue.key_pem, &fx.ca_pem).await {
            Err(_) => true,
            Ok(mut stream) => {
                let body = serde_json::to_vec(&ApiEnvelope::new(ApiRequest::Ping, 1)).unwrap();
                let mut raw = format!("POST / HTTP/1.1\r\ncontent-length: {}\r\n\r\n", body.len())
                    .into_bytes();
                raw.extend_from_slice(&body);
                let exchange_failed = match stream.write_all(&raw).await {
                    Err(_) => true,
                    Ok(()) => {
                        let mut got = Vec::new();
                        match stream.read_to_end(&mut got).await {
                            Err(_) => true,
                            Ok(_) => got.is_empty(),
                        }
                    }
                };
                exchange_failed
            }
        };
        assert!(
            rejected,
            "a foreign client certificate must be rejected (at handshake or first exchange)"
        );

        fx.shutdown.send(true).unwrap();
    }

    #[tokio::test]
    async fn mtls_rejects_unregistered_device_with_401() {
        let fx = mtls_fixture();
        let addr = fx
            .server
            .start_tcp_on("127.0.0.1:0".parse().unwrap(), fx.shutdown.subscribe())
            .await
            .unwrap();

        // A certificate signed by the fixture CA but never registered: the
        // handshake succeeds (the chain is trusted), the registry lookup
        // fails -> 401 plus an audit event.  `CertificateAuthority::init`
        // is idempotent, so this reloads the same CA.
        let ca = CertificateAuthority::init(&fx.dir.path().join("ca"), 365).unwrap();
        let ghost = ca.issue_device("win-ghost-01", 30).unwrap();
        let mut stream = tls_client(addr, &ghost.cert_pem, &ghost.key_pem, &fx.ca_pem)
            .await
            .expect("the handshake itself must succeed (trusted chain)");
        let (status, resp) = send(&mut stream, &ApiEnvelope::new(ApiRequest::Ping, 1)).await;
        assert_eq!(status, 401);
        match resp {
            ApiResponse::Error { error } => {
                assert_eq!(error.kind, ErrorKind::AuthenticationFailed, "{error}");
                assert!(error.message.contains("no device registered"), "{error}");
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // The denial is audited.
        let audit_path = fx.dir.path().join("audit").join("audit.jsonl");
        let audit = AuditLog::new(audit_path);
        let events = audit.tail(10).await.unwrap();
        assert_eq!(events.len(), 1, "one denial event expected");
        assert_eq!(events[0].action, "auth");
        assert_eq!(events[0].outcome, "denied");

        fx.shutdown.send(true).unwrap();
    }
}
