//! End-to-end engine tests with deterministic fakes: no network, no root,
//! no real tunnel.  The state machine — connect → verify → connected, watch,
//! bounded recovery, network switching and configuration — is exercised
//! through the public `EngineHandle::handle_request` surface.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dvpn_engine::chain::ChainSource;
use dvpn_engine::parts::TunnelSource;
use dvpn_engine::vpn::VpnDaemon;
use dvpn_engine::{Actor, BoxFut, EngineHandle, EnginePaths, Parts};
use dvpn_sentinel::convert::DaemonVersionInfo;
use dvpn_sentinel::{StartParams, StopOutcome};
use dvpn_shared::protocol::toml_spanning_value::TomlSpanningValue;
use dvpn_shared::protocol::{PaymentMode, RpcStatusInfo};
use dvpn_shared::types::{
    BalanceInfo, ChannelInfo, NodeEntry, SessionInfo, TicketInfo, TransactionInfo,
};
use dvpn_shared::{ApiRequest, ApiResponse, CoreState, DvpnError, ErrorKind, NetworkEnv, VpnState};
use parking_lot::Mutex;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// fakes
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct FakeVpnState {
    starts: u32,
    sessions: HashMap<String, SessionInfo>,
    fail_start: bool,
}

/// Programmable Sentinel daemon double (state is shared across clones).
#[derive(Default, Clone)]
struct FakeVpn(Arc<Mutex<FakeVpnState>>);

impl FakeVpn {
    /// Simulate the daemon reporting the session as ended.
    fn mark_ended(&self, id: &str, status: &str) {
        let mut st = self.0.lock();
        if let Some(s) = st.sessions.get_mut(id) {
            s.status = status.to_string();
            s.ended_at = Some(chrono::Utc::now().timestamp());
            s.error = Some(status.to_string());
        }
    }

    fn fail_starts(&self, fail: bool) {
        self.0.lock().fail_start = fail;
    }

    fn starts(&self) -> u32 {
        self.0.lock().starts
    }
}

impl VpnDaemon for FakeVpn {
    fn version(&self) -> BoxFut<DaemonVersionInfo> {
        Box::pin(async move {
            Ok(DaemonVersionInfo {
                tag: "fake-1.0".into(),
                network: "devnet".into(),
                ..DaemonVersionInfo::default()
            })
        })
    }

    fn start_session(&self, params: StartParams) -> BoxFut<SessionInfo> {
        let this = self.clone();
        Box::pin(async move {
            let mut st = this.0.lock();
            if st.fail_start {
                return Err(DvpnError::new(
                    ErrorKind::NodeUnavailable,
                    "fake daemon: start refused (injected failure)",
                ));
            }
            st.starts += 1;
            let id = format!("fake-{}", st.starts);
            let session = SessionInfo {
                id: id.clone(),
                node: params.node,
                status: "StartedStatusPending".into(),
                service: "wireguard".into(),
                started_at: Some(chrono::Utc::now().timestamp()),
                ..SessionInfo::default()
            };
            st.sessions.insert(id, session.clone());
            Ok(session)
        })
    }

    fn stop_session(&self, _id: &str) -> BoxFut<StopOutcome> {
        Box::pin(async move {
            Ok(StopOutcome {
                session: None,
                kill_switch_released: true,
                dns_revert_failed: false,
            })
        })
    }

    fn get_session(&self, id: &str) -> BoxFut<SessionInfo> {
        let this = self.clone();
        let id = id.to_string();
        Box::pin(async move {
            let st = this.0.lock();
            let stored = st.sessions.get(&id).cloned();
            drop(st);
            stored.ok_or_else(|| {
                DvpnError::new(
                    ErrorKind::Conflict,
                    format!("fake daemon: unknown session {id}"),
                )
            })
        })
    }

    fn list_sessions(&self) -> BoxFut<Vec<SessionInfo>> {
        let this = self.clone();
        Box::pin(async move {
            let st = this.0.lock();
            Ok(st.sessions.values().cloned().collect())
        })
    }

    fn list_channels(&self) -> BoxFut<Vec<ChannelInfo>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn list_tickets(&self) -> BoxFut<Vec<TicketInfo>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

/// Programmable chain source (nodes shared across clones).
#[derive(Clone)]
struct FakeChain {
    nodes: Arc<Vec<NodeEntry>>,
    fail_health: bool,
}

impl ChainSource for FakeChain {
    fn list_nodes(
        &self,
        _limit: usize,
        _country: Option<&str>,
        _protocol: Option<&str>,
    ) -> BoxFut<Vec<NodeEntry>> {
        let this = self.clone();
        Box::pin(async move { Ok(this.nodes.as_ref().clone()) })
    }

    fn get_node(&self, address: &str) -> BoxFut<NodeEntry> {
        let this = self.clone();
        let address = address.to_string();
        Box::pin(async move {
            this.nodes
                .iter()
                .find(|n| n.address == address)
                .cloned()
                .ok_or_else(|| {
                    DvpnError::new(
                        ErrorKind::NodeUnavailable,
                        format!("fake chain: node {address} not found"),
                    )
                })
        })
    }

    fn health(&self) -> BoxFut<RpcStatusInfo> {
        let this = self.clone();
        Box::pin(async move {
            Ok(RpcStatusInfo {
                network: NetworkEnv::Devnet,
                endpoint: "fake://rpc".into(),
                healthy: !this.fail_health,
                slot: Some(42),
                latency_ms: Some(5),
                version: Some("fake".into()),
            })
        })
    }

    fn wallet_balances(&self, owner: &str) -> BoxFut<BalanceInfo> {
        let owner = owner.to_string();
        Box::pin(async move {
            Ok(BalanceInfo {
                sol_lamports: 1_000_000_000,
                dvpn_base_units: 2_000_000_000,
                dvpn_decimals: 9,
                owner,
            })
        })
    }

    fn wallet_delegate(&self, _owner: &str) -> BoxFut<Option<(String, u64)>> {
        Box::pin(async move { Ok(None) })
    }

    fn transactions(&self, _owner: &str, _limit: u16) -> BoxFut<Vec<TransactionInfo>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn rpc_url(&self) -> String {
        "fake://rpc".into()
    }
}

/// Programmable tunnel probe.
#[derive(Default, Clone)]
struct FakeTunnel(Arc<Mutex<HashMap<String, dvpn_net::TunnelStatus>>>);

impl FakeTunnel {
    fn fresh(iface: &str) -> Self {
        let mut map = HashMap::new();
        map.insert(
            iface.to_string(),
            dvpn_net::TunnelStatus {
                exists: true,
                interface: iface.to_string(),
                transport: "wireguard".into(),
                endpoint: Some("10.99.0.1:51820".into()),
                latest_handshake_unix: Some(chrono::Utc::now().timestamp()),
                rx_bytes: 1024,
                tx_bytes: 512,
                allowed_ips: vec!["0.0.0.0/0".into()],
            },
        );
        Self(Arc::new(Mutex::new(map)))
    }

    fn kill(&self, iface: &str) {
        self.0.lock().remove(iface);
    }
}

impl TunnelSource for FakeTunnel {
    fn status(&self, iface: &str) -> futures::future::BoxFuture<'static, dvpn_net::TunnelStatus> {
        let this = self.clone();
        let iface = iface.to_string();
        Box::pin(async move {
            let guard = this.0.lock();
            guard
                .get(&iface)
                .cloned()
                .unwrap_or(dvpn_net::TunnelStatus {
                    exists: false,
                    interface: iface.clone(),
                    transport: "unknown".into(),
                    endpoint: None,
                    latest_handshake_unix: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    allowed_ips: Vec::new(),
                })
        })
    }
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

fn node_fixture(address: &str) -> NodeEntry {
    NodeEntry {
        address: address.to_string(),
        id: "1".into(),
        owner: "owner".into(),
        status: "Active".into(),
        live: true,
        moniker: "test-node".into(),
        protocols: vec!["wireguard".into()],
        country: "DE".into(),
        endpoint: "wireguard://10.99.0.1:51820".into(),
        peers: 1,
        ..NodeEntry::default()
    }
}

fn fake_parts(vpn: FakeVpn, chain: FakeChain, tunnel: FakeTunnel) -> Parts {
    let vpn_for_factory = vpn.clone();
    let chain_for_factory = chain.clone();
    Parts {
        vpn_factory: Arc::new(move || {
            let vpn = vpn_for_factory.clone();
            Box::pin(async move { Ok(Box::new(vpn) as Box<dyn VpnDaemon>) })
        }),
        chain_factory: Arc::new(move |_cfg| {
            Ok(Box::new(chain_for_factory.clone()) as Box<dyn ChainSource>)
        }),
        tunnel: Arc::new(tunnel),
        verify_timeout: Duration::from_millis(300),
        watch_interval: Duration::from_millis(100),
    }
}

fn test_cfg() -> dvpn_shared::DvpnConfig {
    let mut cfg = dvpn_shared::DvpnConfig::default();
    cfg.sentinel.state_root = "/tmp/dvpn-engine-test-sentinel".into();
    cfg.monitor.recovery.backoff_start_secs = 1;
    cfg.monitor.recovery.max_retries = 3;
    cfg
}

async fn spawn_engine(parts: Parts) -> (EngineHandle, TempDir) {
    let dir = TempDir::new().unwrap();
    let handle = EngineHandle::spawn_with_parts(
        test_cfg(),
        EnginePaths {
            state_dir: dir.path().to_path_buf(),
            config_path: dir.path().join("config.toml"),
        },
        parts,
    )
    .unwrap();
    (handle, dir)
}

async fn req(handle: &EngineHandle, request: ApiRequest) -> ApiResponse {
    handle.handle_request(request, Actor::local()).await
}

async fn poll_vpn(handle: &EngineHandle, want: VpnState, budget: Duration) -> VpnState {
    let deadline = Instant::now() + budget;
    let mut last = VpnState::Disconnected;
    while Instant::now() < deadline {
        if let ApiResponse::Status(s) = req(handle, ApiRequest::GetStatus).await {
            last = s.vpn_state;
            if last == want {
                return last;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("vpn state never reached {want:?}, last was {last:?}");
}

async fn poll_core(handle: &EngineHandle, want: CoreState, budget: Duration) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if let ApiResponse::Status(s) = req(handle, ApiRequest::GetStatus).await {
            if s.core_state == want {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("core state never reached {want:?}");
}

fn connect_request(node: Option<&str>) -> ApiRequest {
    ApiRequest::Connect {
        node: node.map(str::to_string),
        mode: PaymentMode::Voucher,
        escrow_base_units: 0,
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn engine_reaches_core_ready_and_answers_ping() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![node_fixture("nodeA")]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::default();
    let (handle, _dir) = spawn_engine(fake_parts(vpn.clone(), chain.clone(), tunnel.clone())).await;

    poll_core(&handle, CoreState::CoreReady, Duration::from_secs(3)).await;

    match req(&handle, ApiRequest::Ping).await {
        ApiResponse::Pong { protocol, .. } => assert_eq!(protocol, dvpn_shared::PROTOCOL_VERSION),
        other => panic!("expected Pong, got {other:?}"),
    }
    match req(&handle, ApiRequest::GetHealth).await {
        ApiResponse::Health { components: h } => assert!(h.iter().all(|c| c.healthy), "{h:?}"),
        other => panic!("expected Health, got {other:?}"),
    }
}

#[tokio::test]
async fn connect_verifies_data_plane_and_sets_connected() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![node_fixture("nodeA"), node_fixture("nodeB")]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (handle, _dir) = spawn_engine(fake_parts(vpn.clone(), chain.clone(), tunnel.clone())).await;

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { session } => {
            assert_eq!(session.node, "nodeA");
            assert_eq!(session.status, "StartedStatusPending");
        }
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    match req(&handle, ApiRequest::GetConnection).await {
        ApiResponse::Connection {
            connection: Some(view),
        } => {
            assert_eq!(view.tunnel.interface, "dvpn-c0");
            assert!(view.tunnel.data_plane_verified, "handshake is fresh");
            assert_eq!(view.session.expect("session").node, "nodeA");
            assert_eq!(view.node.expect("node").address, "nodeA");
        }
        other => panic!("expected Connection, got {other:?}"),
    }

    match req(&handle, ApiRequest::GetHistory { limit: 10 }).await {
        ApiResponse::History { entries: h } => assert_eq!(h.len(), 1, "one open history entry"),
        other => panic!("expected History, got {other:?}"),
    }

    // A second connect while connected must be rejected.
    match req(&handle, connect_request(Some("nodeB"))).await {
        ApiResponse::Error { error } => assert_eq!(error.kind, ErrorKind::Conflict),
        other => panic!("expected Conflict, got {other:?}"),
    }

    // Disconnect rolls everything back.
    match req(&handle, ApiRequest::Disconnect { reason: None }).await {
        ApiResponse::Disconnected {
            kill_switch_released,
            dns_reverted,
        } => {
            assert!(kill_switch_released);
            assert!(dns_reverted);
        }
        other => panic!("expected Disconnected, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Disconnected, Duration::from_secs(3)).await;

    // Idempotent: disconnecting again succeeds.
    match req(&handle, ApiRequest::Disconnect { reason: None }).await {
        ApiResponse::Disconnected { .. } => {}
        other => panic!("expected Disconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn connect_fails_without_fresh_handshake() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![node_fixture("nodeA")]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::default(); // no tunnel at all
    let (handle, _dir) = spawn_engine(fake_parts(vpn.clone(), chain.clone(), tunnel.clone())).await;

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::Error { error } => {
            assert_eq!(error.kind, ErrorKind::TunnelFailed, "{error}");
        }
        other => panic!("expected TunnelFailed, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(3)).await;

    match req(&handle, ApiRequest::GetStatus).await {
        ApiResponse::Status(s) => {
            assert_eq!(s.error_code.as_deref(), Some("TUNNEL_FAILED"));
        }
        other => panic!("expected Status, got {other:?}"),
    }
}

#[tokio::test]
async fn recovery_reconnects_after_session_end() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![node_fixture("nodeA")]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (handle, _dir) = spawn_engine(fake_parts(vpn.clone(), chain.clone(), tunnel.clone())).await;

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { session } => {
            assert_eq!(session.id, "fake-1");
        }
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    // The session ends (expired); recovery must reconnect within the budget.
    // Poll the fake daemon's start counter — the engine state may still read
    // Connected from the first session until the watch notices the end.
    vpn.mark_ended("fake-1", "EndedStatusExpired");
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if vpn.starts() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(vpn.starts(), 2, "recovery must have started a new session");
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    match req(&handle, ApiRequest::GetConnection).await {
        ApiResponse::Connection {
            connection: Some(view),
        } => {
            assert_eq!(view.session.expect("session").id, "fake-2");
        }
        other => panic!("expected Connection, got {other:?}"),
    }

    // The recovery timeline is visible in diagnostics.
    match req(&handle, ApiRequest::GetDiagnostics).await {
        ApiResponse::Diagnostics(report) => {
            assert!(
                report.recovery_history.len() >= 2,
                "expected scheduled+reconnected events, got {:?}",
                report.recovery_history
            );
        }
        other => panic!("expected Diagnostics, got {other:?}"),
    }
}

#[tokio::test]
async fn recovery_gives_up_after_budget() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![node_fixture("nodeA")]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    // Bounded budget for the test.
    let mut cfg = test_cfg();
    cfg.monitor.recovery.max_retries = 1;
    let dir = TempDir::new().unwrap();
    let handle = EngineHandle::spawn_with_parts(
        cfg,
        EnginePaths {
            state_dir: dir.path().to_path_buf(),
            config_path: dir.path().join("config.toml"),
        },
        fake_parts(vpn.clone(), chain, tunnel),
    )
    .unwrap();

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    // Every further start now fails; the one allowed retry exhausts.
    vpn.fail_starts(true);
    vpn.mark_ended("fake-1", "EndedStatusExpired");
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(8)).await;

    match req(&handle, ApiRequest::GetStatus).await {
        ApiResponse::Status(s) => {
            assert_eq!(s.error_code.as_deref(), Some("SESSION_ENDED"));
        }
        other => panic!("expected Status, got {other:?}"),
    }
}

#[tokio::test]
async fn set_network_requires_confirmation_and_switches() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::default();
    let (handle, _dir) = spawn_engine(fake_parts(vpn.clone(), chain.clone(), tunnel.clone())).await;

    match req(
        &handle,
        ApiRequest::SetNetwork {
            network: NetworkEnv::Mainnet,
            confirm: false,
        },
    )
    .await
    {
        ApiResponse::Error { error } => assert_eq!(error.kind, ErrorKind::Conflict),
        other => panic!("expected Conflict, got {other:?}"),
    }

    match req(
        &handle,
        ApiRequest::SetNetwork {
            network: NetworkEnv::Mainnet,
            confirm: true,
        },
    )
    .await
    {
        ApiResponse::NetworkChanged { network } => assert_eq!(network, NetworkEnv::Mainnet),
        other => panic!("expected NetworkChanged, got {other:?}"),
    }
    match req(&handle, ApiRequest::GetStatus).await {
        ApiResponse::Status(s) => assert_eq!(s.network, NetworkEnv::Mainnet),
        other => panic!("expected Status, got {other:?}"),
    }
}

#[tokio::test]
async fn config_get_set_validate_roundtrip() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::default();
    let (handle, dir) = spawn_engine(fake_parts(vpn.clone(), chain.clone(), tunnel.clone())).await;

    let original = match req(&handle, ApiRequest::GetConfig).await {
        ApiResponse::Config(view) => view.toml,
        other => panic!("expected Config, got {other:?}"),
    };
    assert!(original.contains("instance = \"c0\""));

    // Invalid TOML is reported, not applied.
    match req(
        &handle,
        ApiRequest::ValidateConfig {
            config: TomlSpanningValue("nonsense =".to_string()),
        },
    )
    .await
    {
        ApiResponse::ConfigValidation { valid, issues } => {
            assert!(!valid);
            assert!(!issues.is_empty());
        }
        other => panic!("expected ConfigValidation, got {other:?}"),
    }

    // Network changes must go through set_network.
    let mut with_mainnet = original.clone();
    with_mainnet = with_mainnet.replace("network = \"devnet\"", "network = \"mainnet\"");
    match req(
        &handle,
        ApiRequest::SetConfig {
            config: TomlSpanningValue(with_mainnet),
        },
    )
    .await
    {
        ApiResponse::Error { error } => assert_eq!(error.kind, ErrorKind::Conflict),
        other => panic!("expected Conflict, got {other:?}"),
    }

    // A valid non-network change applies and persists.
    let modified = original.replace("timeout_secs = 30", "timeout_secs = 45");
    assert_ne!(modified, original);
    match req(
        &handle,
        ApiRequest::SetConfig {
            config: TomlSpanningValue(modified),
        },
    )
    .await
    {
        ApiResponse::ConfigSet {
            applied,
            restart_required,
        } => {
            assert!(applied);
            assert!(!restart_required);
        }
        other => panic!("expected ConfigSet, got {other:?}"),
    }
    let persisted = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
    assert!(persisted.contains("timeout_secs = 45"), "{persisted}");
}

#[tokio::test]
async fn wallet_operations_require_initialised_wallet() {
    let vpn = FakeVpn::default();
    let chain = FakeChain {
        nodes: Arc::new(vec![]),
        fail_health: false,
    };
    let tunnel = FakeTunnel::default();
    let (handle, _dir) = spawn_engine(fake_parts(vpn.clone(), chain.clone(), tunnel.clone())).await;

    match req(&handle, ApiRequest::WalletStatus).await {
        ApiResponse::Wallet(w) => {
            assert!(!w.initialized);
            assert!(w.owner_address.is_none());
        }
        other => panic!("expected Wallet, got {other:?}"),
    }
    match req(&handle, ApiRequest::GetBalances).await {
        ApiResponse::Error { error } => {
            assert_eq!(error.kind, ErrorKind::InvalidConfig, "{error}");
            assert!(error.message.contains("wallet not initialised"));
        }
        other => panic!("expected Error, got {other:?}"),
    }
}
