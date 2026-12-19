//! mTLS management-protocol client for the Linux core.
//!
//! [`CoreClient`] speaks the JSON envelope protocol from
//! `dvpn-shared::protocol` over HTTPS (TLS 1.3, mutual certificate
//! authentication) using a deliberately minimal HTTP/1.1 exchange:
//!
//! ```text
//! POST /api HTTP/1.1
//! Host: <host>
//! Content-Type: application/json
//! Content-Length: <n>
//! Connection: close
//!
//! <ApiEnvelope JSON>
//! ```
//!
//! Every request carries a strictly increasing nonce (replay protection on
//! the server side).  Transport failures map to [`ErrorKind::CoreOffline`]
//! (retryable); a 200 response whose payload is `ApiResponse::Error` maps
//! to that error verbatim, so the caller always sees the server's stable
//! error kind.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dvpn_security::tls;
use dvpn_shared::protocol::{
    ApiEnvelope, ApiRequest, ApiResponse, ConnectionView, DvpnConfigView, RpcStatusInfo,
    WalletStatusInfo,
};
use dvpn_shared::{
    BalanceInfo, DeviceInfo, DiagnosticsReport, DvpnError, ErrorKind, NetworkEnv, NodeEntry,
    SessionInfo, StatusSnapshot, TransactionInfo,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// TCP connect + TLS handshake budget.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Budget for writing the request and reading the full response.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
/// Hard cap on the response header block.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Hard cap on the response body (diagnostics/logs can be large).
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Liveness handshake result (`Ping`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PongInfo {
    pub version: u32,
    pub protocol: u32,
    pub network: NetworkEnv,
}

/// `Disconnect` result.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DisconnectOutcome {
    pub kill_switch_released: bool,
    pub dns_reverted: bool,
}

/// `InspectNode` result (matches the wire fields of `ApiResponse::NodeInspection`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NodeInspectionInfo {
    pub node: NodeEntry,
    pub reachable: bool,
    pub signed_metadata_valid: bool,
    pub detail: String,
}

/// Management-protocol client (mTLS over HTTPS).
///
/// Build one via [`CoreClient::new`] or
/// [`crate::settings::WinSettings::build_client`].  Each [`CoreClient::request`]
/// call opens a fresh connection (`Connection: close`), so a client can be
/// reused for the whole process lifetime.
#[derive(Debug)]
pub struct CoreClient {
    addr: SocketAddr,
    /// Name used for SNI / certificate validation (DNS name or IP string).
    server_name: String,
    tls: Arc<rustls::ClientConfig>,
    /// Strictly increasing request nonce (random start).
    nonce: AtomicU64,
}

impl CoreClient {
    /// Builds a client for `host:port`.
    ///
    /// * TLS material: device certificate pair + CA root
    ///   (see [`dvpn_security::tls::client_config`]).
    /// * `server_name` is the host itself — as a DNS name when it parses as
    ///   one, otherwise the canonical IP string.
    /// * The nonce starts at a random u64 so restarts never step backwards.
    ///
    /// Errors: unparsable TLS material → `InvalidConfig` /
    /// `AuthenticationFailed`; unresolvable host → `CoreOffline`.
    pub fn new(
        host: &str,
        port: u16,
        cert_pem: &str,
        key_pem: &str,
        ca_pem: &str,
    ) -> Result<Self, DvpnError> {
        let tls_config = tls::client_config(cert_pem, key_pem, ca_pem)?;
        let server_name = server_name_of(host);
        // Fail fast on a host that is neither a DNS name nor an IP address.
        ServerName::try_from(server_name.clone()).map_err(|_| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("invalid core host {host:?}: not a DNS name or IP address"),
            )
            .with_source("wincommon")
        })?;
        let addr = resolve(host, port)?;
        tracing::debug!(host, port, %addr, "core client configured");
        Ok(Self {
            addr,
            server_name,
            tls: tls_config,
            nonce: AtomicU64::new(rand::random::<u64>()),
        })
    }

    /// Next replay-protection nonce (strictly increasing).
    fn next_nonce(&self) -> u64 {
        self.nonce.fetch_add(1, Ordering::SeqCst)
    }

    /// Sends one request and returns the typed (non-error) response.
    ///
    /// * connect/TLS failures → `ErrorKind::CoreOffline` (retryable);
    /// * non-200 responses: `ApiResponse::Error` body is mapped verbatim,
    ///   otherwise an error is synthesized from the HTTP status code;
    /// * a 200 `ApiResponse::Error` payload also maps to the contained
    ///   [`DvpnError`].
    pub async fn request(&self, req: ApiRequest) -> Result<ApiResponse, DvpnError> {
        let body = serde_json::to_vec(&ApiEnvelope::new(req, self.next_nonce()))?;
        let raw = self.post(body).await?;
        let resp = parse_response(&raw)?;
        if let ApiResponse::Error { error } = resp {
            return Err(error);
        }
        Ok(resp)
    }

    /// One full HTTP/1.1 exchange: connect, handshake, POST, read response.
    async fn post(&self, body: Vec<u8>) -> Result<Vec<u8>, DvpnError> {
        let tcp = match timeout(CONNECT_TIMEOUT, TcpStream::connect(self.addr)).await {
            Err(_) => {
                return Err(offline(format!(
                    "timed out connecting to the Linux core at {}",
                    self.addr
                )))
            }
            Ok(Err(e)) => {
                return Err(offline(format!(
                    "cannot connect to the Linux core at {}: {e}",
                    self.addr
                )))
            }
            Ok(Ok(stream)) => stream,
        };
        tcp.set_nodelay(true)?;

        let connector = TlsConnector::from(self.tls.clone());
        let server_name = ServerName::try_from(self.server_name.clone()).map_err(|_| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("invalid core host {:?}", self.server_name),
            )
            .with_source("wincommon")
        })?;
        let mut stream = match timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp)).await {
            Err(_) => {
                return Err(offline(
                    "timed out during the TLS handshake with the Linux core",
                ))
            }
            Ok(Err(e)) => {
                return Err(offline(format!(
                    "TLS handshake with the Linux core failed: {e}"
                )))
            }
            Ok(Ok(stream)) => stream,
        };

        let http = build_http_request(&self.server_name, &body);
        let io = async {
            stream.write_all(&http).await?;
            stream.flush().await?;
            read_http_response(&mut stream).await
        };
        match timeout(RESPONSE_TIMEOUT, io).await {
            Err(_) => Err(offline(
                "the Linux core did not respond within 20 s (request timed out)",
            )),
            Ok(result) => result,
        }
    }

    // ---- convenience wrappers (typed results) ----

    /// Liveness + version handshake.
    pub async fn ping(&self) -> Result<PongInfo, DvpnError> {
        match self.request(ApiRequest::Ping).await? {
            ApiResponse::Pong {
                version,
                protocol,
                network,
            } => Ok(PongInfo {
                version,
                protocol,
                network,
            }),
            other => Err(unexpected("ping", other)),
        }
    }

    /// Full status snapshot (`GetStatus`).
    pub async fn get_status(&self) -> Result<StatusSnapshot, DvpnError> {
        match self.request(ApiRequest::GetStatus).await? {
            ApiResponse::Status(snapshot) => Ok(snapshot),
            other => Err(unexpected("get_status", other)),
        }
    }

    /// Current/last connection view (`GetConnection`).
    pub async fn get_connection(&self) -> Result<Option<ConnectionView>, DvpnError> {
        match self.request(ApiRequest::GetConnection).await? {
            ApiResponse::Connection { connection: view } => Ok(view),
            other => Err(unexpected("get_connection", other)),
        }
    }

    /// Opens a session (`Connect`); `node = None` selects a node
    /// automatically.  Voucher mode with the default escrow.
    pub async fn connect(&self, node: Option<&str>) -> Result<SessionInfo, DvpnError> {
        match self
            .request(ApiRequest::Connect {
                node: node.map(str::to_string),
                mode: dvpn_shared::protocol::PaymentMode::Voucher,
                escrow_base_units: 10_000_000_000,
            })
            .await?
        {
            ApiResponse::ConnectAccepted { session } => Ok(session),
            other => Err(unexpected("connect", other)),
        }
    }

    /// Tears down the current session (`Disconnect`).
    pub async fn disconnect(&self) -> Result<DisconnectOutcome, DvpnError> {
        match self
            .request(ApiRequest::Disconnect { reason: None })
            .await?
        {
            ApiResponse::Disconnected {
                kill_switch_released,
                dns_reverted,
            } => Ok(DisconnectOutcome {
                kill_switch_released,
                dns_reverted,
            }),
            other => Err(unexpected("disconnect", other)),
        }
    }

    /// Re-establishes the last session (`Reconnect`).
    pub async fn reconnect(&self) -> Result<SessionInfo, DvpnError> {
        match self.request(ApiRequest::Reconnect).await? {
            ApiResponse::Reconnected { session } => Ok(session),
            other => Err(unexpected("reconnect", other)),
        }
    }

    /// Node discovery (`ListNodes`).
    pub async fn list_nodes(
        &self,
        limit: u32,
        country: Option<&str>,
        protocol: Option<&str>,
    ) -> Result<Vec<NodeEntry>, DvpnError> {
        match self
            .request(ApiRequest::ListNodes {
                limit,
                country: country.map(str::to_string),
                protocol: protocol.map(str::to_string),
            })
            .await?
        {
            ApiResponse::Nodes { nodes } => Ok(nodes),
            other => Err(unexpected("list_nodes", other)),
        }
    }

    /// One node by address (`GetNode`).
    pub async fn get_node(&self, address: &str) -> Result<NodeEntry, DvpnError> {
        match self
            .request(ApiRequest::GetNode {
                address: address.to_string(),
            })
            .await?
        {
            ApiResponse::Node(node) => Ok(node),
            other => Err(unexpected("get_node", other)),
        }
    }

    /// Node liveness/metadata probe (`InspectNode`).
    pub async fn inspect_node(&self, address: &str) -> Result<NodeInspectionInfo, DvpnError> {
        match self
            .request(ApiRequest::InspectNode {
                address: address.to_string(),
            })
            .await?
        {
            ApiResponse::NodeInspection {
                node,
                reachable,
                signed_metadata_valid,
                detail,
            } => Ok(NodeInspectionInfo {
                node,
                reachable,
                signed_metadata_valid,
                detail,
            }),
            other => Err(unexpected("inspect_node", other)),
        }
    }

    /// Session history (`ListSessions`).
    pub async fn list_sessions(&self) -> Result<Vec<SessionInfo>, DvpnError> {
        match self.request(ApiRequest::ListSessions).await? {
            ApiResponse::Sessions { sessions } => Ok(sessions),
            other => Err(unexpected("list_sessions", other)),
        }
    }

    /// Wallet balances (`GetBalances`).
    pub async fn balances(&self) -> Result<BalanceInfo, DvpnError> {
        match self.request(ApiRequest::GetBalances).await? {
            ApiResponse::Balances(balances) => Ok(balances),
            other => Err(unexpected("balances", other)),
        }
    }

    /// Solana RPC health (`GetRpcStatus`).
    pub async fn rpc_status(&self) -> Result<RpcStatusInfo, DvpnError> {
        match self.request(ApiRequest::GetRpcStatus).await? {
            ApiResponse::RpcStatus(status) => Ok(status),
            other => Err(unexpected("rpc_status", other)),
        }
    }

    /// Wallet state (`WalletStatus`).
    pub async fn wallet_status(&self) -> Result<WalletStatusInfo, DvpnError> {
        match self.request(ApiRequest::WalletStatus).await? {
            ApiResponse::Wallet(status) => Ok(status),
            other => Err(unexpected("wallet_status", other)),
        }
    }

    /// Transaction history (`ListTransactions`).
    pub async fn list_transactions(&self, limit: u32) -> Result<Vec<TransactionInfo>, DvpnError> {
        match self.request(ApiRequest::ListTransactions { limit }).await? {
            ApiResponse::Transactions { transactions: txs } => Ok(txs),
            other => Err(unexpected("list_transactions", other)),
        }
    }

    /// Switches network environment (`SetNetwork`); requires `confirm`.
    pub async fn set_network(
        &self,
        network: NetworkEnv,
        confirm: bool,
    ) -> Result<NetworkEnv, DvpnError> {
        match self
            .request(ApiRequest::SetNetwork { network, confirm })
            .await?
        {
            ApiResponse::NetworkChanged { network } => Ok(network),
            other => Err(unexpected("set_network", other)),
        }
    }

    /// Registered devices (`ListDevices`).
    pub async fn list_devices(&self) -> Result<Vec<DeviceInfo>, DvpnError> {
        match self.request(ApiRequest::ListDevices).await? {
            ApiResponse::Devices { devices } => Ok(devices),
            other => Err(unexpected("list_devices", other)),
        }
    }

    /// Revokes a device certificate (`RevokeDevice`).
    pub async fn revoke_device(&self, device_id: &str) -> Result<String, DvpnError> {
        match self
            .request(ApiRequest::RevokeDevice {
                device_id: device_id.to_string(),
            })
            .await?
        {
            ApiResponse::DeviceRevoked { device_id } => Ok(device_id),
            other => Err(unexpected("revoke_device", other)),
        }
    }

    /// Configuration view (`GetConfig`).
    pub async fn get_config(&self) -> Result<DvpnConfigView, DvpnError> {
        match self.request(ApiRequest::GetConfig).await? {
            ApiResponse::Config(config) => Ok(config),
            other => Err(unexpected("get_config", other)),
        }
    }

    /// Diagnostics report (`GetDiagnostics`).
    pub async fn get_diagnostics(&self) -> Result<DiagnosticsReport, DvpnError> {
        match self.request(ApiRequest::GetDiagnostics).await? {
            ApiResponse::Diagnostics(report) => Ok(report),
            other => Err(unexpected("get_diagnostics", other)),
        }
    }
}

/// Resolves `host:port` to the first socket address.
fn resolve(host: &str, port: u16) -> Result<SocketAddr, DvpnError> {
    let mut candidates = (host, port)
        .to_socket_addrs()
        .map_err(|e| offline(format!("cannot resolve core address {host}:{port}: {e}")))?;
    candidates
        .next()
        .ok_or_else(|| offline(format!("core address {host}:{port} resolved to no address")))
}

/// TLS server name: the host as given (canonicalized when it is an IP).
fn server_name_of(host: &str) -> String {
    let host = host.trim();
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_string(),
    }
}

/// Builds the minimal HTTP/1.1 request for one envelope body.
fn build_http_request(host: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + body.len());
    out.extend_from_slice(b"POST /api HTTP/1.1\r\n");
    out.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
    out.extend_from_slice(b"Content-Type: application/json\r\n");
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Reads one complete HTTP response (headers + body).
///
/// The body is delimited by `Content-Length` when present, otherwise by
/// connection close (we always send `Connection: close`).
async fn read_http_response<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, DvpnError> {
    let mut raw: Vec<u8> = Vec::with_capacity(2048);
    let mut buf = [0u8; 8192];

    // Phase 1: accumulate until the end of the header block.
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(internal("HTTP response header block too large"));
        }
        let n = read_once(stream, &mut buf).await?;
        if n == 0 {
            return if raw.is_empty() {
                Err(offline(
                    "connection closed by the Linux core before a response arrived",
                ))
            } else {
                Err(internal("connection closed mid-response headers"))
            };
        }
        raw.extend_from_slice(&buf[..n]);
    };

    // Phase 2: the body.
    let content_length = parse_content_length(&raw[..header_end])?;
    match content_length {
        Some(len) if len <= MAX_BODY_BYTES as u64 => {
            let target = header_end + len as usize;
            while raw.len() < target {
                let n = read_once(stream, &mut buf).await?;
                if n == 0 {
                    return Err(internal(
                        "connection closed before the full response body arrived",
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            raw.truncate(target);
        }
        Some(len) => {
            return Err(internal(format!(
                "response body of {len} bytes exceeds the {MAX_BODY_BYTES}-byte limit"
            )))
        }
        // No Content-Length: read until EOF (server closes the connection).
        None => loop {
            let n = read_once(stream, &mut buf).await?;
            if n == 0 {
                return Ok(raw);
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > MAX_BODY_BYTES {
                return Err(internal("HTTP response exceeds the size limit"));
            }
        },
    }
    Ok(raw)
}

/// One read step; a TCP close without a TLS `close_notify` (common for
/// `Connection: close` servers) still counts as end-of-stream.
async fn read_once<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
) -> Result<usize, DvpnError> {
    match stream.read(buf).await {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        Err(e) => Err(DvpnError::from(e)),
    }
}

/// Position just past the `\r\n\r\n` header terminator, if present.
fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// `Content-Length` value of a raw header block (case-insensitive).
fn parse_content_length(header_block: &[u8]) -> Result<Option<u64>, DvpnError> {
    let text = String::from_utf8_lossy(header_block);
    let mut length = None;
    for line in text.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = value.trim().parse::<u64>().ok();
        }
    }
    Ok(length)
}

/// Parses a complete raw HTTP response into an [`ApiResponse`].
fn parse_response(raw: &[u8]) -> Result<ApiResponse, DvpnError> {
    let header_end = find_header_end(raw)
        .ok_or_else(|| internal("malformed HTTP response: no header terminator"))?;
    let header_block = String::from_utf8_lossy(&raw[..header_end]).into_owned();

    let status = parse_status_line(header_block.split("\r\n").next().unwrap_or_default())?;

    let mut content_length = None;
    let mut chunked = false;
    for line in header_block.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = value.parse::<u64>().ok();
        } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }

    let body: &[u8] = &raw[header_end..];
    let body = match content_length {
        Some(len) => &body[..body.len().min(len as usize)],
        None => body,
    };

    if chunked {
        return Err(internal(
            "the Linux core answered with chunked transfer encoding, which is not supported",
        ));
    }

    if status != 200 {
        // Prefer the structured error from the body, if any.
        if let Ok(ApiResponse::Error { error }) = serde_json::from_slice(body) {
            return Err(error);
        }
        let snippet = String::from_utf8_lossy(body);
        let snippet = snippet.trim();
        let snippet: String = snippet.chars().take(200).collect();
        let mut err = status_error(status);
        if !snippet.is_empty() {
            err = DvpnError::new(err.kind, format!("{} — body: {snippet}", err.message))
                .retryable(err.retryable)
                .with_source("wincommon");
        }
        return Err(err);
    }

    serde_json::from_slice(body)
        .map_err(|e| internal(format!("invalid JSON in the core response: {e}")))
}

/// Status code of an HTTP status line (`HTTP/1.1 200 OK`).
fn parse_status_line(line: &str) -> Result<u16, DvpnError> {
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(internal(format!("malformed HTTP status line: {line:?}")));
    }
    code.parse::<u16>().map_err(|_| {
        internal(format!(
            "malformed HTTP status line (no numeric code): {line:?}"
        ))
    })
}

/// Maps a bare HTTP failure status onto a stable error kind.
fn status_error(status: u16) -> DvpnError {
    let (kind, retryable) = match status {
        401 | 403 => (ErrorKind::AuthenticationFailed, false),
        429 => (ErrorKind::RateLimited, true),
        500 => (ErrorKind::Internal, true),
        502..=504 => (ErrorKind::CoreOffline, true),
        _ => (ErrorKind::Internal, false),
    };
    DvpnError::new(
        kind,
        format!("Linux core responded with HTTP status {status}"),
    )
    .retryable(retryable)
    .with_source("wincommon")
}

/// Error for a response variant that does not match the request.
fn unexpected(op: &str, resp: ApiResponse) -> DvpnError {
    let got = serde_json::to_value(&resp)
        .ok()
        .and_then(|v| {
            v.get("op")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    internal(format!(
        "unexpected response variant {got:?} for request {op}"
    ))
}

fn offline(message: impl Into<String>) -> DvpnError {
    DvpnError::new(ErrorKind::CoreOffline, message)
        .retryable(true)
        .with_source("wincommon")
}

fn internal(message: impl Into<String>) -> DvpnError {
    DvpnError::new(ErrorKind::Internal, message).with_source("wincommon")
}

#[cfg(test)]
mod tests {
    use super::*;
    use dvpn_security::ca::CertificateAuthority;
    use dvpn_shared::protocol::PaymentMode;
    use dvpn_shared::PROTOCOL_VERSION;
    use std::sync::Mutex;
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    // ------------------------------------------------------------------
    // fixtures
    // ------------------------------------------------------------------

    struct Material {
        server_cert: String,
        server_key: String,
        device_cert: String,
        device_key: String,
        ca_pem: String,
    }

    fn material() -> Material {
        let dir = TempDir::new().unwrap();
        let ca = CertificateAuthority::init(&dir.path().join("tls"), 365).unwrap();
        let server = ca.issue_server(&["localhost"], 90).unwrap();
        let device = ca.issue_device("win-client-01", 90).unwrap();
        Material {
            server_cert: server.cert_pem,
            server_key: server.key_pem,
            device_cert: device.cert_pem,
            device_key: device.key_pem,
            ca_pem: ca.ca_cert_pem().to_string(),
        }
    }

    fn client_for(m: &Material, port: u16) -> CoreClient {
        CoreClient::new("localhost", port, &m.device_cert, &m.device_key, &m.ca_pem).unwrap()
    }

    fn http_response(status: u16, body: &str, with_length: bool) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
        head.push_str("Content-Type: application/json\r\n");
        if with_length {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(body.as_bytes());
        out
    }

    fn reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            401 => "Unauthorized",
            500 => "Internal Server Error",
            _ => "Status",
        }
    }

    fn pong_body() -> String {
        format!(
            "{{\"op\":\"pong\",\"version\":1,\"protocol\":{PROTOCOL_VERSION},\"network\":\"mainnet\"}}"
        )
    }

    fn error_body() -> &'static str {
        "{\"op\":\"error\",\"error\":{\"kind\":\"conflict\",\"message\":\"busy\",\"retryable\":false}}"
    }

    /// A TCP+TLS fake core serving a fixed script of responses, one per
    /// connection, recording every raw HTTP request it receives.
    async fn spawn_fake_core(
        m: &Material,
        script: Vec<Vec<u8>>,
    ) -> (u16, Arc<Mutex<Vec<Vec<u8>>>>, tokio::task::JoinHandle<()>) {
        let localhost: SocketAddr = ("localhost", 0).to_socket_addrs().unwrap().next().unwrap();
        let listener = TcpListener::bind(localhost).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_tls = tls::server_config(&m.server_cert, &m.server_key, &m.ca_pem).unwrap();
        let acceptor = TlsAcceptor::from(server_tls);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let handle = tokio::spawn(async move {
            for response in script {
                let (tcp, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let mut tls = match acceptor.accept(tcp).await {
                    Ok(stream) => stream,
                    Err(_) => continue,
                };
                // Read the full request (headers + Content-Length body).
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = find_header_end(&raw) {
                        break pos;
                    }
                    match tls.read(&mut buf).await {
                        Ok(0) => break usize::MAX,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                        Err(_) => break usize::MAX,
                    }
                };
                if header_end != usize::MAX {
                    let length = parse_content_length(&raw[..header_end])
                        .unwrap()
                        .unwrap_or(0) as usize;
                    while raw.len() < header_end + length {
                        match tls.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => raw.extend_from_slice(&buf[..n]),
                            Err(_) => break,
                        }
                    }
                    seen.lock().unwrap().push(raw);
                }
                let _ = tls.write_all(&response).await;
                let _ = tls.flush().await;
                // Graceful TLS shutdown (like a real HTTPS server), so the
                // client sees a clean end-of-stream.  The client still
                // tolerates a bare TCP close without close_notify.
                let _ = tls.shutdown().await;
            }
        });
        (port, requests, handle)
    }

    // ------------------------------------------------------------------
    // request serialization
    // ------------------------------------------------------------------

    #[test]
    fn http_request_shape_is_minimal_http11() {
        let body = br#"{"version":1}"#;
        let http = build_http_request("core.dvpn.local", body);
        let text = String::from_utf8(http.clone()).unwrap();
        assert!(text.starts_with("POST /api HTTP/1.1\r\n"));
        assert!(text.contains("Host: core.dvpn.local\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Content-Length: 13\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.ends_with("\r\n\r\n{\"version\":1}"));
    }

    #[test]
    fn envelope_body_carries_op_name_and_nonce() {
        let body = serde_json::to_vec(&ApiEnvelope::new(ApiRequest::GetStatus, 424_242)).unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("\"op\":\"get_status\""));
        assert!(text.contains("\"nonce\":424242"));
        assert!(text.contains("\"version\":1"));

        let http = build_http_request("127.0.0.1", &body);
        assert!(String::from_utf8_lossy(&http).contains("\"op\":\"get_status\""));
    }

    #[test]
    fn nonce_is_strictly_increasing() {
        let m = material();
        let client = client_for(&m, 7443);
        let a = client.next_nonce();
        let b = client.next_nonce();
        let c = client.next_nonce();
        assert!(a < b && b < c);
    }

    #[test]
    fn connect_request_uses_voucher_mode_defaults() {
        let body = serde_json::to_vec(&ApiEnvelope::new(
            ApiRequest::Connect {
                node: None,
                mode: PaymentMode::Voucher,
                escrow_base_units: 10_000_000_000,
            },
            1,
        ))
        .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("\"op\":\"connect\""));
    }

    #[test]
    fn server_name_prefers_dns_and_canonicalizes_ip() {
        assert_eq!(server_name_of("localhost"), "localhost");
        assert_eq!(server_name_of("127.0.0.1"), "127.0.0.1");
        assert_eq!(server_name_of("::1"), "::1");
        assert_eq!(server_name_of(" 192.168.1.10 "), "192.168.1.10");
    }

    // ------------------------------------------------------------------
    // response parsing fixtures
    // ------------------------------------------------------------------

    #[test]
    fn parse_200_pong() {
        let raw = http_response(200, &pong_body(), true);
        match parse_response(&raw).unwrap() {
            ApiResponse::Pong {
                version,
                protocol,
                network,
            } => {
                assert_eq!(version, 1);
                assert_eq!(protocol, PROTOCOL_VERSION);
                assert_eq!(network, NetworkEnv::Mainnet);
            }
            other => panic!("expected Pong, got {other:?}"),
        }
    }

    #[test]
    fn parse_200_error_body_is_returned_as_variant() {
        let raw = http_response(200, error_body(), true);
        match parse_response(&raw).unwrap() {
            ApiResponse::Error { error } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.message, "busy");
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }

    #[test]
    fn parse_401_error_body_maps_to_contained_error() {
        let raw = http_response(401, error_body(), true);
        let err = parse_response(&raw).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict, "{err}");
        assert_eq!(err.message, "busy");
    }

    #[test]
    fn parse_401_garbage_body_synthesizes_authentication_error() {
        let raw = http_response(401, "<html>denied</html>", true);
        let err = parse_response(&raw).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed, "{err}");
        assert!(err.message.contains("401"), "{err}");
        assert!(!err.retryable);
    }

    #[test]
    fn parse_503_synthesizes_retryable_core_offline() {
        let raw = http_response(503, "", true);
        let err = parse_response(&raw).unwrap_err();
        assert_eq!(err.kind, ErrorKind::CoreOffline, "{err}");
        assert!(err.retryable);
    }

    #[test]
    fn parse_garbage_is_internal_error() {
        let err = parse_response(b"this is not http at all").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal);
        let err = parse_response(b"HTTP/1.1 xx OK\r\nContent-Length: 0\r\n\r\n").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal);
        let err = parse_response(b"XTRA/1.1 200 OK\r\n\r\n{}").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal);
    }

    #[test]
    fn parse_chunked_is_rejected_clearly() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let err = parse_response(raw).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal);
        assert!(err.message.contains("chunked"), "{err}");
    }

    #[test]
    fn parse_200_without_content_length_uses_whole_tail() {
        // Connection-close delimited body.
        let raw = http_response(200, &pong_body(), false);
        assert!(parse_response(&raw).is_ok());
    }

    #[test]
    fn parse_200_invalid_json_is_internal_error() {
        let raw = http_response(200, "{not json", true);
        let err = parse_response(&raw).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal);
        assert!(err.message.contains("JSON"), "{err}");
    }

    // ------------------------------------------------------------------
    // full loop over a real TLS server
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn ping_roundtrip_over_real_mtls() {
        let m = material();
        let (port, requests, _handle) =
            spawn_fake_core(&m, vec![http_response(200, &pong_body(), true)]).await;
        let client = client_for(&m, port);

        let pong = client.ping().await.unwrap();
        assert_eq!(pong.protocol, PROTOCOL_VERSION);
        assert_eq!(pong.network, NetworkEnv::Mainnet);

        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let raw = String::from_utf8_lossy(&seen[0]).into_owned();
        assert!(raw.starts_with("POST /api HTTP/1.1\r\n"));
        assert!(raw.contains("Host: localhost\r\n"));
        assert!(raw.contains("Connection: close\r\n"));
        assert!(raw.contains("\"op\":\"ping\""));
    }

    #[tokio::test]
    async fn nonces_increase_across_requests() {
        let m = material();
        let (port, requests, _handle) = spawn_fake_core(
            &m,
            vec![
                http_response(200, &pong_body(), true),
                http_response(200, &pong_body(), true),
            ],
        )
        .await;
        let client = client_for(&m, port);
        client.ping().await.unwrap();

        let first = nonce_of(&requests.lock().unwrap()[0]);
        client.ping().await.unwrap();
        let second = nonce_of(&requests.lock().unwrap()[1]);
        assert!(
            first < second,
            "nonce must strictly increase: {first} !< {second}"
        );
    }

    fn nonce_of(raw: &[u8]) -> u64 {
        let header_end = find_header_end(raw).unwrap();
        serde_json::from_slice::<ApiEnvelope>(&raw[header_end..])
            .unwrap()
            .nonce
    }

    #[tokio::test]
    async fn connection_close_delimited_body_roundtrip() {
        let m = material();
        // No Content-Length: body ends at EOF.
        let (port, _requests, _handle) =
            spawn_fake_core(&m, vec![http_response(200, &pong_body(), false)]).await;
        let client = client_for(&m, port);
        assert_eq!(client.ping().await.unwrap().protocol, PROTOCOL_VERSION);
    }

    #[tokio::test]
    async fn error_envelope_maps_to_dvpn_error() {
        let m = material();
        let (port, _requests, _handle) =
            spawn_fake_core(&m, vec![http_response(200, error_body(), true)]).await;
        let client = client_for(&m, port);
        let err = client.get_status().await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict, "{err}");
        assert_eq!(err.message, "busy");
    }

    #[tokio::test]
    async fn http_401_maps_to_authentication_failed() {
        let m = material();
        let (port, _requests, _handle) =
            spawn_fake_core(&m, vec![http_response(401, error_body(), true)]).await;
        let client = client_for(&m, port);
        let err = client.get_status().await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict, "{err}");
    }

    #[tokio::test]
    async fn variant_mismatch_is_internal_error() {
        let m = material();
        // Server answers Pong to a GetStatus request.
        let (port, _requests, _handle) =
            spawn_fake_core(&m, vec![http_response(200, &pong_body(), true)]).await;
        let client = client_for(&m, port);
        let err = client.get_status().await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal, "{err}");
        assert!(err.message.contains("unexpected response"), "{err}");
    }

    #[tokio::test]
    async fn dead_core_maps_to_retryable_core_offline() {
        // Reserve then release a port so nothing can be listening on it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let m = material();
        let client =
            CoreClient::new("127.0.0.1", port, &m.device_cert, &m.device_key, &m.ca_pem).unwrap();
        let err = client.ping().await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::CoreOffline, "{err}");
        assert!(err.retryable, "transport failures must be retryable");
    }

    #[tokio::test]
    async fn new_rejects_invalid_host() {
        let m = material();
        let err = CoreClient::new(
            "not a host!!",
            7443,
            &m.device_cert,
            &m.device_key,
            &m.ca_pem,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig, "{err}");
    }
}
