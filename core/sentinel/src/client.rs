//! Typed gRPC client for the official Sentinel daemon (`ClientService` +
//! `DaemonService`) over the instance unix domain socket.
//!
//! Transport follows the official CLI (`sentinel-dvpn/internal/cli/cli_unix.go`):
//! a plain h2c channel dialed over the unix socket. Connect failures map to
//! [`ErrorKind::SentinelUnavailable`]; per-call errors are mapped from the
//! gRPC status the daemon produces via `daemonv1.ToStatus`
//! (`sentinel-go-sdk/daemon/v1/daemon.go`).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use dvpn_shared::types::{ChannelInfo, SessionInfo, TicketInfo};
use dvpn_shared::{DvpnError, ErrorKind, Result};
use futures::StreamExt;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Status};
use tower::service_fn;

use crate::convert::{DaemonVersionInfo, StartParams};
use crate::endpoint::DaemonEndpoint;
use crate::proto::daemonv1 as pb;
use crate::proto::{ClientServiceClient, DaemonServiceClient};
use crate::{DEFAULT_CALL_TIMEOUT_SECS, HEALTH_TIMEOUT_SECS};

/// Source tag attached to every error produced by this client.
const ERROR_SOURCE: &str = "dvpn-sentinel";

/// Result of `StopSession`: the final session state plus the two safety flags
/// the daemon reports (`internal/client/grpc.go` `StopSession`).
#[derive(Debug, Clone)]
pub struct StopOutcome {
    /// Final session snapshot; `None` when the daemon had no session to report.
    pub session: Option<SessionInfo>,
    /// `true` when the daemon's kill-switch ruleset was removed on stop.
    /// `false` means the firewall may still be locked down — the engine must
    /// NOT report a clean disconnect (repeated StopSession retries it).
    pub kill_switch_released: bool,
    /// `true` when reverting the DNS configuration failed (resolv.conf /
    /// resolvectl state may be stale and needs host-side repair).
    pub dns_revert_failed: bool,
}

/// gRPC client for one Sentinel client-daemon instance.
#[derive(Debug, Clone)]
pub struct SentinelClient {
    daemon: DaemonServiceClient<Channel>,
    client: ClientServiceClient<Channel>,
    socket: PathBuf,
    instance: String,
    call_timeout: Duration,
}

impl SentinelClient {
    /// Connects to the instance described by `endpoint` over its unix socket.
    ///
    /// Fails with [`ErrorKind::SentinelUnavailable`] (retryable) when the
    /// socket is missing or the daemon does not accept the connection.
    pub async fn connect(endpoint: &DaemonEndpoint) -> Result<Self> {
        Self::connect_socket(endpoint.socket_path(), endpoint.instance.clone()).await
    }

    /// Connects to an explicit socket path (used by [`crate::health`]);
    /// `instance` is only a diagnostics label.
    pub(crate) async fn connect_socket(socket: PathBuf, instance: String) -> Result<Self> {
        tracing::debug!(instance = %instance, socket = %socket.display(), "connecting to sentinel daemon");
        let connector_path = socket.clone();
        let channel = Endpoint::from_shared("http://localhost")
            .map_err(|e| {
                DvpnError::new(
                    ErrorKind::Internal,
                    format!("invalid internal endpoint URI: {e}"),
                )
            })?
            .connect_timeout(Duration::from_secs(HEALTH_TIMEOUT_SECS))
            .connect_with_connector(service_fn(move |_: http::Uri| {
                let path = connector_path.clone();
                async move {
                    // TokioIo adapts the tokio UnixStream to hyper's read/write
                    // traits required by the channel connector.
                    tokio::net::UnixStream::connect(path)
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await
            .map_err(|e| {
                DvpnError::new(
                    ErrorKind::SentinelUnavailable,
                    format!(
                        "cannot connect to sentinel daemon at {}: {e}",
                        socket.display()
                    ),
                )
                .retryable(true)
            })?;

        tracing::debug!(instance = %instance, "connected to sentinel daemon");
        Ok(Self {
            daemon: DaemonServiceClient::new(channel.clone()),
            client: ClientServiceClient::new(channel),
            socket,
            instance,
            call_timeout: Duration::from_secs(DEFAULT_CALL_TIMEOUT_SECS),
        })
    }

    /// Overrides the per-call timeout (default 30s, like the official CLI).
    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout;
        self
    }

    /// Instance tag this client is bound to.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Socket path this client is bound to.
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// `DaemonService.GetVersion` with the short health timeout.
    pub async fn version(&self) -> Result<DaemonVersionInfo> {
        tracing::debug!(instance = self.instance(), "GetVersion");
        let mut daemon = self.daemon.clone();
        let response = self
            .timed("GetVersion", ErrorKind::Internal, async move {
                daemon.get_version(pb::GetVersionRequest {}).await
            })
            .await?;
        let version = response
            .into_inner()
            .version
            .ok_or_else(|| missing_field("GetVersion", "version"))?;
        Ok(version.into())
    }

    /// `ClientService.StartSession` — opens (or reuses) a payment channel and
    /// connects to the node.
    ///
    /// `FailedPrecondition` from the daemon (e.g. "a session is already
    /// active") surfaces as [`ErrorKind::Conflict`]; `NotFound` as
    /// [`ErrorKind::NodeUnavailable`].
    pub async fn start_session(&self, params: StartParams) -> Result<SessionInfo> {
        let node = params.node.clone();
        tracing::debug!(instance = self.instance(), node = %node, "StartSession");
        let mut client = self.client.clone();
        let request = params.to_request();
        let response = self
            .timed("StartSession", ErrorKind::NodeUnavailable, async move {
                client.start_session(request).await
            })
            .await?;
        let session = response
            .into_inner()
            .session
            .ok_or_else(|| missing_field("StartSession", "session"))?;
        Ok(session.into())
    }

    /// `ClientService.StopSession` — stops the active session (or the one
    /// with the given id) and reports kill-switch / DNS teardown results.
    ///
    /// `NotFound` (no active session) surfaces as [`ErrorKind::SessionExpired`].
    pub async fn stop_session(&self, id: &str) -> Result<StopOutcome> {
        tracing::debug!(instance = self.instance(), id = %id, "StopSession");
        let mut client = self.client.clone();
        let request = pb::StopSessionRequest { id: id.to_string() };
        let response = self
            .timed("StopSession", ErrorKind::SessionExpired, async move {
                client.stop_session(request).await
            })
            .await?;
        let inner = response.into_inner();
        Ok(StopOutcome {
            session: inner.session.map(Into::into),
            kill_switch_released: inner.kill_switch_released,
            dns_revert_failed: inner.dns_revert_failed,
        })
    }

    /// `ClientService.GetSession`.
    ///
    /// `NotFound` (unknown id) surfaces as [`ErrorKind::SessionExpired`].
    pub async fn get_session(&self, id: &str) -> Result<SessionInfo> {
        tracing::debug!(instance = self.instance(), id = %id, "GetSession");
        let mut client = self.client.clone();
        let request = pb::GetSessionRequest { id: id.to_string() };
        let response = self
            .timed("GetSession", ErrorKind::SessionExpired, async move {
                client.get_session(request).await
            })
            .await?;
        let session = response
            .into_inner()
            .session
            .ok_or_else(|| missing_field("GetSession", "session"))?;
        Ok(session.into())
    }

    /// `ClientService.WatchSession` — server stream of session updates.
    ///
    /// The stream ends (cleanly, `Ok` end-of-stream) once the watched session
    /// reaches the `Ended` status; an unknown id surfaces as
    /// [`ErrorKind::SessionExpired`] before any item is produced.
    pub async fn watch_session(
        &self,
        id: &str,
    ) -> Result<impl futures::Stream<Item = Result<SessionInfo>> + Send> {
        tracing::debug!(instance = self.instance(), id = %id, "WatchSession");
        let mut client = self.client.clone();
        let request = pb::WatchSessionRequest { id: id.to_string() };
        let response = client
            .watch_session(request)
            .await
            .map_err(|status| status_error(status, ErrorKind::SessionExpired, "WatchSession"))?;
        let stream = response.into_inner().map(|item| {
            let response = item.map_err(|status| {
                status_error(status, ErrorKind::SessionExpired, "WatchSession")
            })?;
            let session = response
                .session
                .ok_or_else(|| missing_field("WatchSession", "session"))?;
            Ok::<SessionInfo, DvpnError>(session.into())
        });
        Ok(stream)
    }

    /// `ClientService.ListSessions` — up to 200 sessions, newest first
    /// (`internal/client/grpc.go` `listSessionsLimit`).
    pub async fn list_sessions(&self) -> Result<Vec<SessionInfo>> {
        tracing::debug!(instance = self.instance(), "ListSessions");
        let mut client = self.client.clone();
        let response = self
            .timed("ListSessions", ErrorKind::Internal, async move {
                client.list_sessions(pb::ListSessionsRequest {}).await
            })
            .await?;
        Ok(response
            .into_inner()
            .sessions
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// `ClientService.ListChannels` — payment channels known to the daemon.
    pub async fn list_channels(&self) -> Result<Vec<ChannelInfo>> {
        tracing::debug!(instance = self.instance(), "ListChannels");
        let mut client = self.client.clone();
        let response = self
            .timed("ListChannels", ErrorKind::Internal, async move {
                client.list_channels(pb::ListChannelsRequest {}).await
            })
            .await?;
        Ok(response
            .into_inner()
            .channels
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// `ClientService.ListTickets` — access tickets held by the daemon.
    pub async fn list_tickets(&self) -> Result<Vec<TicketInfo>> {
        tracing::debug!(instance = self.instance(), "ListTickets");
        let mut client = self.client.clone();
        let response = self
            .timed("ListTickets", ErrorKind::Internal, async move {
                client.list_tickets(pb::ListTicketsRequest {}).await
            })
            .await?;
        Ok(response
            .into_inner()
            .tickets
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Runs `fut` under the per-call timeout and maps a gRPC [`Status`] to a
    /// [`DvpnError`]. `not_found_kind` selects the error kind used when the
    /// daemon answers `NotFound` (call-dependent: node vs. session).
    async fn timed<T, F>(
        &self,
        method: &'static str,
        not_found_kind: ErrorKind,
        fut: F,
    ) -> Result<T>
    where
        F: Future<Output = std::result::Result<T, Status>>,
    {
        match tokio::time::timeout(self.call_timeout, fut).await {
            Err(_) => Err(DvpnError::new(
                ErrorKind::SentinelUnavailable,
                format!("{method} timed out after {}s", self.call_timeout.as_secs()),
            )
            .retryable(true)
            .with_source(ERROR_SOURCE)),
            Ok(Err(status)) => Err(status_error(status, not_found_kind, method)),
            Ok(Ok(value)) => Ok(value),
        }
    }
}

/// Maps a gRPC status produced by the daemon to the shared error model.
///
/// The daemon's `daemonv1.ToStatus` maps: `InvalidArgument`,
/// `FailedPrecondition`, `NotFound`, `Unavailable`, `Canceled`,
/// `DeadlineExceeded`, default `Internal`. We translate:
/// * `Unavailable` / `DeadlineExceeded` → `SentinelUnavailable` (retryable);
/// * `NotFound` → `not_found_kind` (caller-chosen);
/// * `FailedPrecondition` → `Conflict` (e.g. session already active);
/// * `Unimplemented` → `Conflict` (role not served by this instance);
/// * `InvalidArgument` → `InvalidConfig` (our request was malformed);
/// * anything else → `Internal`.
fn status_error(status: Status, not_found_kind: ErrorKind, method: &'static str) -> DvpnError {
    let message = if status.message().is_empty() {
        format!("{method} failed: {:?}", status.code())
    } else {
        format!("{method} failed: {}", status.message())
    };
    let grpc_code = format!("{:?}", status.code());
    let details = serde_json::json!({
        "grpc_code": grpc_code,
        "method": method,
    });
    let base = match status.code() {
        Code::Unavailable | Code::DeadlineExceeded => {
            DvpnError::new(ErrorKind::SentinelUnavailable, message).retryable(true)
        }
        Code::NotFound => DvpnError::new(not_found_kind, message).retryable(false),
        Code::FailedPrecondition => DvpnError::new(ErrorKind::Conflict, message),
        // The instance exists but does not serve the requested role
        // (cf. `wrapCallError` in the official CLI).
        Code::Unimplemented => DvpnError::new(ErrorKind::Conflict, message),
        Code::InvalidArgument => DvpnError::new(ErrorKind::InvalidConfig, message),
        _ => DvpnError::new(ErrorKind::Internal, message),
    };
    base.with_source(ERROR_SOURCE).with_details(details)
}

/// Error for a response message that lacks a mandatory sub-message.
fn missing_field(method: &'static str, field: &'static str) -> DvpnError {
    DvpnError::new(
        ErrorKind::Internal,
        format!("daemon returned {method} response without '{field}'"),
    )
    .with_source(ERROR_SOURCE)
}
