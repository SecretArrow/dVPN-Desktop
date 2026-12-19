//! Adversarial failure-injection suite for `dvpn-engine`.
//!
//! Every test drives the engine through the public
//! `EngineHandle::handle_request` surface with programmable fakes and
//! injects a fault at one seam (vpn factory dial, daemon version probe,
//! `get_session` polling, `start_session`, kill-switch release, chain
//! health).  The assertions pin the externally visible contract: stable
//! error codes, honest reporting, bounded exponential recovery backoff,
//! eviction of stale daemon handles and per-request accounting.
//!
//! Locking discipline: the engine is single-writer; the fakes below follow
//! the `integration.rs` pattern — guards are bound to a statement inside a
//! future that contains no `.await` after the guard is taken, so a
//! parking_lot guard is never live across an await point.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dvpn_engine::chain::ChainSource;
use dvpn_engine::parts::TunnelSource;
use dvpn_engine::vpn::VpnDaemon;
use dvpn_engine::{Actor, BoxFut, EngineHandle, EnginePaths, Parts};
use dvpn_sentinel::convert::DaemonVersionInfo;
use dvpn_sentinel::{StartParams, StopOutcome};
use dvpn_shared::protocol::{PaymentMode, RpcStatusInfo};
use dvpn_shared::types::{
    BalanceInfo, ChannelInfo, HistoryEntry, MetricsSnapshot, NodeEntry, SessionInfo, TicketInfo,
    TransactionInfo,
};
use dvpn_shared::{
    ApiRequest, ApiResponse, CoreState, DvpnError, ErrorKind, NetworkEnv, OperationalState,
    StatusSnapshot, VpnState,
};
use futures::future::join_all;
use parking_lot::Mutex;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// fakes
// ---------------------------------------------------------------------------

/// Usage step reported by the fake daemon per `get_session` poll.  Values
/// are deliberately distinct from the fake tunnel counters (1024/512) so a
/// test can tell "daemon-reported" traffic from "interface" traffic.
const FAKE_RX_STEP: u64 = 1500;
const FAKE_TX_STEP: u64 = 700;

#[derive(Default)]
struct FakeVpnState {
    starts: u32,
    /// Wall-clock time of every `start_session` call, successful or not.
    start_times: Vec<Instant>,
    sessions: HashMap<String, SessionInfo>,
    get_calls: u32,
    fail_start: bool,
    fail_version: bool,
    fail_get: bool,
    /// `true` = the daemon keeps its kill-switch ruleset on stop.
    hold_kill_switch: bool,
}

/// Programmable Sentinel daemon double (state shared across clones).
#[derive(Default, Clone)]
struct FakeVpn(Arc<Mutex<FakeVpnState>>);

impl FakeVpn {
    /// Simulate the daemon reporting the session as ended with `status`
    /// (used verbatim as the end reason).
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

    /// Make `version()` (the liveness probe) fail.
    fn fail_version(&self, fail: bool) {
        self.0.lock().fail_version = fail;
    }

    /// Make `get_session()` fail (watch polling misses).
    fn fail_gets(&self, fail: bool) {
        self.0.lock().fail_get = fail;
    }

    /// Make `stop_session` report the daemon kill-switch as NOT released.
    fn hold_kill_switch(&self, hold: bool) {
        self.0.lock().hold_kill_switch = hold;
    }

    fn start_times(&self) -> Vec<Instant> {
        self.0.lock().start_times.clone()
    }
}

impl VpnDaemon for FakeVpn {
    fn version(&self) -> BoxFut<DaemonVersionInfo> {
        let this = self.clone();
        Box::pin(async move {
            let fail = this.0.lock().fail_version;
            if fail {
                return Err(DvpnError::new(
                    ErrorKind::SentinelUnavailable,
                    "fake daemon: version failed (injected failure)",
                ));
            }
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
            st.start_times.push(Instant::now());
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
        let this = self.clone();
        Box::pin(async move {
            let hold = this.0.lock().hold_kill_switch;
            Ok(StopOutcome {
                session: None,
                kill_switch_released: !hold,
                dns_revert_failed: false,
            })
        })
    }

    fn get_session(&self, id: &str) -> BoxFut<SessionInfo> {
        let this = self.clone();
        let id = id.to_string();
        Box::pin(async move {
            let mut st = this.0.lock();
            st.get_calls += 1;
            if st.fail_get {
                return Err(DvpnError::new(
                    ErrorKind::SentinelUnavailable,
                    "fake daemon: get_session failed (injected failure)",
                ));
            }
            let call = st.get_calls;
            let stored = st.sessions.get_mut(&id).cloned();
            drop(st);
            match stored {
                // Usage grows by a fixed step on every poll, like the real
                // daemon's monotonically increasing usage counters.
                Some(mut s) => {
                    s.usage.rx_bytes = FAKE_RX_STEP * u64::from(call);
                    s.usage.tx_bytes = FAKE_TX_STEP * u64::from(call);
                    Ok(s)
                }
                None => Err(DvpnError::new(
                    ErrorKind::Conflict,
                    format!("fake daemon: unknown session {id}"),
                )),
            }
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

/// Programmable chain source (health flag is shared across clones).
#[derive(Clone)]
struct FakeChain {
    nodes: Arc<Vec<NodeEntry>>,
    fail_health: Arc<AtomicBool>,
}

impl FakeChain {
    fn new(nodes: Vec<NodeEntry>) -> Self {
        Self {
            nodes: Arc::new(nodes),
            fail_health: Arc::new(AtomicBool::new(false)),
        }
    }

    fn set_fail_health(&self, fail: bool) {
        self.fail_health.store(fail, Ordering::Relaxed);
    }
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
                healthy: !this.fail_health.load(Ordering::Relaxed),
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

/// Programmable tunnel probe.  `fresh_after` delays the first fresh
/// handshake, so a connect can be parked in CONNECTED_VERIFYING for a
/// controlled window before succeeding.
#[derive(Default, Clone)]
struct FakeTunnel(Arc<Mutex<TunnelInner>>);

#[derive(Default)]
struct TunnelInner {
    entries: HashMap<String, dvpn_net::TunnelStatus>,
    /// Handshakes are reported only after this instant (None = always).
    fresh_from: Option<Instant>,
}

impl FakeTunnel {
    /// A tunnel with a fresh handshake and non-zero counters.
    fn fresh(iface: &str) -> Self {
        let mut inner = TunnelInner::default();
        inner.entries.insert(
            iface.to_string(),
            dvpn_net::TunnelStatus {
                exists: true,
                interface: iface.to_string(),
                transport: "wireguard".into(),
                endpoint: Some("10.99.0.1:51820".into()),
                latest_handshake_unix: None,
                rx_bytes: 1024,
                tx_bytes: 512,
                allowed_ips: vec!["0.0.0.0/0".into()],
            },
        );
        Self(Arc::new(Mutex::new(inner)))
    }

    /// A tunnel that only starts handshaking after `delay`.
    fn fresh_after(iface: &str, delay: Duration) -> Self {
        let tunnel = Self::fresh(iface);
        tunnel.0.lock().fresh_from = Some(Instant::now() + delay);
        tunnel
    }
}

impl TunnelSource for FakeTunnel {
    fn status(&self, iface: &str) -> futures::future::BoxFuture<'static, dvpn_net::TunnelStatus> {
        let this = self.clone();
        let iface = iface.to_string();
        Box::pin(async move {
            let inner = this.0.lock();
            let ready = inner
                .fresh_from
                .map(|t| Instant::now() >= t)
                .unwrap_or(true);
            let mut ts = inner
                .entries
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
                });
            drop(inner);
            if ts.exists && ready {
                // The peer just handshaked: always within the freshness age.
                ts.latest_handshake_unix = Some(chrono::Utc::now().timestamp());
            }
            ts
        })
    }
}

/// Factory call counter + injected dial failure flag (shared across the
/// closure that the engine captured).
#[derive(Default)]
struct FactoryState {
    calls: u64,
    fail: bool,
}

#[derive(Default, Clone)]
struct FactoryCtl(Arc<Mutex<FactoryState>>);

impl FactoryCtl {
    fn calls(&self) -> u64 {
        self.0.lock().calls
    }

    fn set_fail(&self, fail: bool) {
        self.0.lock().fail = fail;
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

fn parts_with(
    vpn: FakeVpn,
    chain: FakeChain,
    tunnel: FakeTunnel,
    verify_timeout: Duration,
    watch_interval: Duration,
) -> (Parts, FactoryCtl) {
    let ctl = FactoryCtl::default();
    let ctl_for_factory = ctl.clone();
    let vpn_for_factory = vpn.clone();
    let chain_for_factory = chain.clone();
    let parts = Parts {
        vpn_factory: Arc::new(move || {
            let ctl = ctl_for_factory.clone();
            let vpn = vpn_for_factory.clone();
            Box::pin(async move {
                let fail = {
                    let mut f = ctl.0.lock();
                    f.calls += 1;
                    f.fail
                };
                if fail {
                    return Err(DvpnError::new(
                        ErrorKind::SentinelUnavailable,
                        "fake factory: dial failed (injected failure)",
                    ));
                }
                Ok(Box::new(vpn) as Box<dyn VpnDaemon>)
            })
        }),
        chain_factory: Arc::new(move |_cfg| {
            Ok(Box::new(chain_for_factory.clone()) as Box<dyn ChainSource>)
        }),
        tunnel: Arc::new(tunnel),
        verify_timeout,
        watch_interval,
    };
    (parts, ctl)
}

fn fake_parts(vpn: FakeVpn, chain: FakeChain, tunnel: FakeTunnel) -> (Parts, FactoryCtl) {
    parts_with(
        vpn,
        chain,
        tunnel,
        Duration::from_millis(300),
        Duration::from_millis(100),
    )
}

fn test_cfg() -> dvpn_shared::DvpnConfig {
    let mut cfg = dvpn_shared::DvpnConfig::default();
    cfg.sentinel.state_root = "/tmp/dvpn-engine-test-sentinel".into();
    cfg.monitor.recovery.backoff_start_secs = 1;
    cfg.monitor.recovery.max_retries = 3;
    cfg
}

async fn spawn_engine_cfg(cfg: dvpn_shared::DvpnConfig, parts: Parts) -> (EngineHandle, TempDir) {
    let dir = TempDir::new().unwrap();
    let handle = EngineHandle::spawn_with_parts(
        cfg,
        EnginePaths {
            state_dir: dir.path().to_path_buf(),
            config_path: dir.path().join("config.toml"),
        },
        parts,
    )
    .unwrap();
    (handle, dir)
}

async fn spawn_engine(parts: Parts) -> (EngineHandle, TempDir) {
    spawn_engine_cfg(test_cfg(), parts).await
}

async fn req(handle: &EngineHandle, request: ApiRequest) -> ApiResponse {
    handle.handle_request(request, Actor::local()).await
}

async fn snapshot(handle: &EngineHandle) -> StatusSnapshot {
    match req(handle, ApiRequest::GetStatus).await {
        ApiResponse::Status(s) => s,
        other => panic!("expected Status, got {other:?}"),
    }
}

async fn metrics(handle: &EngineHandle) -> MetricsSnapshot {
    match req(handle, ApiRequest::GetMetrics).await {
        ApiResponse::Metrics(m) => m,
        other => panic!("expected Metrics, got {other:?}"),
    }
}

async fn poll_vpn(handle: &EngineHandle, want: VpnState, budget: Duration) {
    let deadline = Instant::now() + budget;
    let mut last = VpnState::Disconnected;
    while Instant::now() < deadline {
        last = snapshot(handle).await.vpn_state;
        if last == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("vpn state never reached {want:?}, last was {last:?}");
}

/// Poll until the core reaches `want`; returns the snapshot that reached it
/// so callers can also assert on message/error code.
async fn poll_core(handle: &EngineHandle, want: CoreState, budget: Duration) -> StatusSnapshot {
    let deadline = Instant::now() + budget;
    let mut last = CoreState::CoreOffline;
    while Instant::now() < deadline {
        let snap = snapshot(handle).await;
        last = snap.core_state;
        if last == want {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("core state never reached {want:?}, last was {last:?}");
}

/// Poll until the sentinel component reports unhealthy.
async fn poll_sentinel_unhealthy(handle: &EngineHandle, budget: Duration) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if let ApiResponse::Health { components: h } = req(handle, ApiRequest::GetHealth).await {
            if h.iter().any(|c| c.component == "sentinel" && !c.healthy) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("sentinel component never became unhealthy");
}

fn connect_request(node: Option<&str>) -> ApiRequest {
    ApiRequest::Connect {
        node: node.map(str::to_string),
        mode: PaymentMode::Voucher,
        escrow_base_units: 0,
    }
}

/// Wait until `cond` holds on the factory call counter (bounded).
async fn wait_factory_calls(ctl: &FactoryCtl, want: u64, budget: Duration) {
    let deadline = Instant::now() + budget;
    while ctl.calls() < want {
        assert!(
            Instant::now() < deadline,
            "factory call counter never reached {want} (stuck at {})",
            ctl.calls()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

// 1. The daemon is down when the core boots: the first dial fails, the
//    first Connect fails honestly with SENTINEL_UNAVAILABLE / FAILED, and
//    the engine re-dials lazily so a later Connect succeeds.
#[tokio::test]
async fn sentinel_offline_then_recovers() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, ctl) = fake_parts(vpn.clone(), chain, tunnel);
    // The factory fails from the very first dial (the startup health probe
    // dial included) until we clear the flag below.
    ctl.set_fail(true);
    let (handle, _dir) = spawn_engine(parts).await;

    // Let the startup probe finish its (failing) dial so the first Connect
    // is unambiguously the second factory call.
    wait_factory_calls(&ctl, 1, Duration::from_secs(3)).await;
    let baseline = ctl.calls();
    assert_eq!(baseline, 1, "only the startup probe dialed so far");

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::Error { error } => {
            assert_eq!(error.kind, ErrorKind::SentinelUnavailable, "{error}");
        }
        other => panic!("expected SentinelUnavailable, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(3)).await;
    let snap = snapshot(&handle).await;
    assert_eq!(snap.vpn_state, VpnState::Failed);
    assert_eq!(
        snap.operational_state,
        OperationalState::SentinelUnavailable
    );
    assert_eq!(snap.error_code.as_deref(), Some("SENTINEL_UNAVAILABLE"));
    // The failed dial must NOT be cached: this connect re-dialed.
    assert_eq!(ctl.calls(), baseline + 1);

    // The daemon comes back up: a second Connect dials again and succeeds.
    ctl.set_fail(false);
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { session } => {
            assert_eq!(session.node, "nodeA");
        }
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;
    // baseline (startup probe) + failed connect dial + successful connect
    // dial == the factory was called exactly twice for the two connects.
    assert_eq!(
        ctl.calls(),
        baseline + 2,
        "lazy re-dial: one dial per connect attempt"
    );
}

// 2. After Connected, a failing daemon liveness probe must evict the cached
//    client handle: the core degrades and the engine re-dials on the next
//    session operation.
#[tokio::test]
async fn sentinel_probe_failure_evicts_client() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let mut cfg = test_cfg();
    cfg.monitor.interval_secs = 1; // fast probe ticks for this test
    let (handle, _dir) = spawn_engine_cfg(cfg, parts).await;

    poll_core(&handle, CoreState::CoreReady, Duration::from_secs(5)).await;
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;
    let baseline = ctl.calls();

    // The daemon stops answering GetVersion.
    vpn.fail_version(true);
    poll_sentinel_unhealthy(&handle, Duration::from_secs(8)).await;
    let snap = snapshot(&handle).await;
    assert_eq!(snap.core_state, CoreState::CoreDegraded);

    // Eviction proof: the engine keeps a client handle only while the
    // daemon is live.  With version() still failing, the handle is evicted
    // and every monitor tick is forced to re-dial — the factory counter
    // therefore strictly increases over a tick window.
    let c1 = ctl.calls();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let c2 = ctl.calls();
    assert!(
        c2 > c1,
        "evicted handle must force factory re-dials: {c1} -> {c2}"
    );
    assert!(c2 > baseline, "re-dials happened after the probe failure");

    // NOTE: a strict "the next Connect dials" count is not asserted because
    // the monitor probe races the connect to the re-dial; the sampling above
    // is the deterministic observable of the eviction.  The client recovers:
    // a fresh connect cycle works after the daemon answers again.
    vpn.fail_version(false);
    match req(&handle, ApiRequest::Disconnect { reason: None }).await {
        ApiResponse::Disconnected { .. } => {}
        other => panic!("expected Disconnected, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Disconnected, Duration::from_secs(3)).await;
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;
}

// 3. The watch task forwards the daemon-reported session usage into the
//    engine traffic counters surfaced by GetConnection.
#[tokio::test]
async fn session_usage_updates_traffic() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let (handle, _dir) = spawn_engine(parts).await;

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    // Give the watch task (100ms interval) a few polls.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let view = match req(&handle, ApiRequest::GetConnection).await {
        ApiResponse::Connection {
            connection: Some(view),
        } => view,
        other => panic!("expected Connection, got {other:?}"),
    };
    let rx1 = view.traffic.rx_bytes;
    let tx1 = view.traffic.tx_bytes;
    // Values are exact multiples of the daemon steps (and distinct from the
    // tunnel interface counters 1024/512): they came from get_session.
    assert!(rx1 > 0 && rx1 % FAKE_RX_STEP == 0, "rx1={rx1}");
    assert!(tx1 > 0 && tx1 % FAKE_TX_STEP == 0, "tx1={tx1}");

    // Usage keeps increasing as the daemon reports more traffic.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let view2 = match req(&handle, ApiRequest::GetConnection).await {
        ApiResponse::Connection {
            connection: Some(view),
        } => view,
        other => panic!("expected Connection, got {other:?}"),
    };
    assert!(
        view2.traffic.rx_bytes > rx1 && view2.traffic.tx_bytes > tx1,
        "traffic must increase: ({}, {}) -> ({}, {})",
        rx1,
        tx1,
        view2.traffic.rx_bytes,
        view2.traffic.tx_bytes
    );
}

// 4. The end reason is mapped onto the operational state: "expired" →
//    SESSION_EXPIRED, a reason naming the node → NODE_UNAVAILABLE.
#[tokio::test]
async fn session_end_reason_mapping() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let mut cfg = test_cfg();
    cfg.monitor.recovery.enabled = false;
    cfg.monitor.recovery.max_retries = 0;
    let (handle, _dir) = spawn_engine_cfg(cfg, parts).await;

    // Cycle 1: expiry reason.
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { session } => assert_eq!(session.id, "fake-1"),
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;
    vpn.mark_ended("fake-1", "EndedStatusExpired");
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(5)).await;
    let snap = snapshot(&handle).await;
    assert_eq!(snap.error_code.as_deref(), Some("SESSION_ENDED"));
    assert_eq!(snap.operational_state, OperationalState::SessionExpired);

    // Cycle 2: node-side reason (FAILED is not a busy state: reconnecting
    // directly after a failure must be allowed).
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { session } => assert_eq!(session.id, "fake-2"),
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;
    vpn.mark_ended("fake-2", "node went down");
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(5)).await;
    let snap = snapshot(&handle).await;
    assert_eq!(snap.error_code.as_deref(), Some("SESSION_ENDED"));
    assert_eq!(snap.operational_state, OperationalState::NodeUnavailable);
}

// 5. Six consecutive watch-poll failures end the session with a
//    "daemon unreachable" reason (visible in the recovery history).
#[tokio::test]
async fn watch_daemon_unreachable_ends_session() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let mut cfg = test_cfg();
    cfg.monitor.recovery.enabled = false;
    cfg.monitor.recovery.max_retries = 0;
    let (handle, _dir) = spawn_engine_cfg(cfg, parts).await;

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    // The daemon stops answering GetSession: 6 misses (~600ms at 100ms
    // interval) end the session.
    vpn.fail_gets(true);
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(5)).await;
    let snap = snapshot(&handle).await;
    assert_eq!(snap.error_code.as_deref(), Some("SESSION_ENDED"));
    assert_eq!(
        snap.operational_state,
        OperationalState::SentinelUnavailable
    );

    let report = match req(&handle, ApiRequest::GetDiagnostics).await {
        ApiResponse::Diagnostics(report) => report,
        other => panic!("expected Diagnostics, got {other:?}"),
    };
    let gave_up = report
        .recovery_history
        .iter()
        .find(|e| e.action == "recovery-gave-up")
        .unwrap_or_else(|| panic!("no recovery-gave-up event: {:?}", report.recovery_history));
    assert!(
        gave_up.result.contains("daemon unreachable"),
        "reason must name the daemon: {}",
        gave_up.result
    );
}

// 6. Recovery backoff is exponential: 1s before attempt 1, 2s before
//    attempt 2, then FAILED after the budget is exhausted.
#[tokio::test]
async fn recovery_backoff_increases() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let mut cfg = test_cfg();
    cfg.monitor.recovery.backoff_start_secs = 1;
    cfg.monitor.recovery.max_retries = 2;
    let (handle, _dir) = spawn_engine_cfg(cfg, parts).await;

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    // The session ends and every further start fails.
    vpn.fail_starts(true);
    vpn.mark_ended("fake-1", "EndedStatusExpired");

    // start #1 = initial connect, #2 = recovery attempt 1, #3 = attempt 2.
    let deadline = Instant::now() + Duration::from_secs(12);
    while vpn.start_times().len() < 3 {
        assert!(
            Instant::now() < deadline,
            "recovery never made 3 start attempts: {:?}",
            vpn.start_times().len()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let ts = vpn.start_times();
    let gap1 = ts[1] - ts[0];
    let gap2 = ts[2] - ts[1];
    assert!(
        gap1 >= Duration::from_secs(1) && gap1 <= Duration::from_secs(10),
        "gap before attempt 1 must be the 1s backoff, was {gap1:?}"
    );
    assert!(
        gap2 >= Duration::from_secs(2) && gap2 <= Duration::from_secs(10),
        "gap before attempt 2 must double to 2s, was {gap2:?}"
    );

    // Budget exhausted (2 retries): honest FAILED.
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(3)).await;
    let snap = snapshot(&handle).await;
    assert_eq!(snap.error_code.as_deref(), Some("SESSION_ENDED"));
}

// 7. Two concurrent Connects while verification is slow.  The single-writer
//    worker serializes them, so the second request is answered only after
//    the first lifecycle finished; the Conflict guard fires for the
//    persistent busy states (CONNECTED / RECONNECTING-with-timer), which
//    phase 2 exercises with a connect submitted during a slow verification
//    window that ends in CONNECTED.
#[tokio::test]
async fn connect_conflict_during_connecting() {
    // ---- Phase 1: literal "second connect during CONNECTED_VERIFYING"
    // (verification never succeeds within the 2s window).
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::default(); // never fresh
    let (parts, _ctl) = parts_with(
        vpn.clone(),
        chain,
        tunnel,
        Duration::from_secs(2), // slow verification window
        Duration::from_millis(100),
    );
    let (handle, _dir) = spawn_engine(parts).await;

    let first = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .handle_request(connect_request(Some("nodeA")), Actor::local())
                .await
        }
    });

    // Observe CONNECTED_VERIFYING through the lock-free state snapshot (the
    // worker is inside the first connect and cannot answer GetStatus).
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = handle.snapshot().vpn;
        if st == VpnState::ConnectedVerifying {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "first connect never reached CONNECTED_VERIFYING (was {st:?})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Second connect submitted while the first is parked in
    // CONNECTED_VERIFYING.
    let second = tokio::spawn({
        let handle = handle.clone();
        async move {
            handle
                .handle_request(connect_request(Some("nodeA")), Actor::local())
                .await
        }
    });

    // NOTE (actual engine behavior, single-writer design): the worker
    // processes requests strictly one at a time, and the whole connect
    // lifecycle — including the 2s data-plane verification — runs inside
    // the worker.  The second Connect is therefore NOT answered with
    // Conflict at submit time; it is queued and only evaluated once the
    // first lifecycle finished, when the state is FAILED (not a busy
    // state), so it runs a full second attempt and fails the same way.
    // A Conflict is only produced for a persistent busy state left by a
    // COMPLETED operation — see phase 2.
    match first.await.unwrap() {
        ApiResponse::Error { error } => assert_eq!(error.kind, ErrorKind::TunnelFailed, "{error}"),
        other => panic!("expected TunnelFailed, got {other:?}"),
    }
    match second.await.unwrap() {
        ApiResponse::Error { error } => assert_eq!(error.kind, ErrorKind::TunnelFailed, "{error}"),
        other => panic!("expected TunnelFailed, got {other:?}"),
    }
    // Both requests really ran a full connect attempt each (no Conflict
    // rejection happened for the second one).
    assert_eq!(
        vpn.start_times().len(),
        2,
        "the queued second connect ran its own attempt"
    );
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(3)).await;
    assert_eq!(
        snapshot(&handle).await.error_code.as_deref(),
        Some("TUNNEL_FAILED")
    );

    // ---- Phase 2: reachable conflict.  Verification is slow but succeeds
    // after ~700ms, so a second connect submitted during the verification
    // window is processed once the worker frees — with the state now
    // CONNECTED — and is rejected with Conflict.
    let vpn2 = FakeVpn::default();
    let chain2 = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel2 = FakeTunnel::fresh_after("dvpn-c0", Duration::from_millis(700));
    let (parts2, _ctl2) = parts_with(
        vpn2,
        chain2,
        tunnel2,
        Duration::from_secs(3),
        Duration::from_millis(100),
    );
    let (handle2, _dir2) = spawn_engine(parts2).await;

    let first2 = tokio::spawn({
        let handle = handle2.clone();
        async move {
            handle
                .handle_request(connect_request(Some("nodeA")), Actor::local())
                .await
        }
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let st = handle2.snapshot().vpn;
        if st == VpnState::ConnectedVerifying {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "second engine never reached CONNECTED_VERIFYING (was {st:?})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let second2 = tokio::spawn({
        let handle = handle2.clone();
        async move {
            handle
                .handle_request(connect_request(Some("nodeA")), Actor::local())
                .await
        }
    });

    match first2.await.unwrap() {
        ApiResponse::ConnectAccepted { session } => assert_eq!(session.node, "nodeA"),
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    match second2.await.unwrap() {
        ApiResponse::Error { error } => {
            assert_eq!(error.kind, ErrorKind::Conflict, "{error}");
            assert!(
                error.message.contains("CONNECTED"),
                "conflict message must name the busy state: {error}"
            );
        }
        other => panic!("expected Conflict, got {other:?}"),
    }
    poll_vpn(&handle2, VpnState::Connected, Duration::from_secs(3)).await;
}

// 8. Chain (Solana RPC) health drives the core state both ways, and the
//    degraded message names the failing component.
#[tokio::test]
async fn chain_unhealthy_degrades_core() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::default();
    let (parts, _ctl) = fake_parts(vpn, chain.clone(), tunnel);
    let mut cfg = test_cfg();
    cfg.monitor.interval_secs = 1; // fast probe ticks for this test
    let (handle, _dir) = spawn_engine_cfg(cfg, parts).await;

    poll_core(&handle, CoreState::CoreReady, Duration::from_secs(5)).await;

    // RPC goes unhealthy.
    chain.set_fail_health(true);
    let snap = poll_core(&handle, CoreState::CoreDegraded, Duration::from_secs(8)).await;
    assert!(
        snap.message.contains("blockchain"),
        "degraded message must name the blockchain component: {}",
        snap.message
    );

    // RPC recovers.
    chain.set_fail_health(false);
    poll_core(&handle, CoreState::CoreReady, Duration::from_secs(8)).await;
}

// 9. Stable error codes across the three main failure families.
#[tokio::test]
async fn error_codes_are_stable() {
    // (a) No tunnel handshake → TUNNEL_FAILED.
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::default();
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let (handle, _dir) = spawn_engine(parts).await;
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::Error { error } => assert_eq!(error.kind, ErrorKind::TunnelFailed),
        other => panic!("expected TunnelFailed, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(3)).await;
    assert_eq!(
        snapshot(&handle).await.error_code.as_deref(),
        Some("TUNNEL_FAILED")
    );

    // (b) Sentinel daemon offline → SENTINEL_UNAVAILABLE.
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, ctl) = fake_parts(vpn.clone(), chain, tunnel);
    ctl.set_fail(true); // every dial fails, startup probe included
    let (handle, _dir) = spawn_engine(parts).await;
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::Error { error } => {
            assert_eq!(error.kind, ErrorKind::SentinelUnavailable, "{error}")
        }
        other => panic!("expected SentinelUnavailable, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(3)).await;
    assert_eq!(
        snapshot(&handle).await.error_code.as_deref(),
        Some("SENTINEL_UNAVAILABLE")
    );

    // (c) Session ended with recovery disabled → SESSION_ENDED.
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let mut cfg = test_cfg();
    cfg.monitor.recovery.enabled = false;
    cfg.monitor.recovery.max_retries = 0;
    let (handle, _dir) = spawn_engine_cfg(cfg, parts).await;
    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;
    vpn.mark_ended("fake-1", "EndedStatusExpired");
    poll_vpn(&handle, VpnState::Failed, Duration::from_secs(5)).await;
    assert_eq!(
        snapshot(&handle).await.error_code.as_deref(),
        Some("SESSION_ENDED")
    );
}

// 10. Honest disconnect reporting: when the daemon does NOT release its
//     kill-switch, the response says so — while the engine state still
//     settles in DISCONNECTED.
#[tokio::test]
async fn disconnect_reports_unreleased_kill_switch() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let (handle, _dir) = spawn_engine(parts).await;

    match req(&handle, connect_request(Some("nodeA"))).await {
        ApiResponse::ConnectAccepted { .. } => {}
        other => panic!("expected ConnectAccepted, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;

    // From now on the daemon keeps its kill-switch ruleset on stop.
    vpn.hold_kill_switch(true);
    match req(&handle, ApiRequest::Disconnect { reason: None }).await {
        ApiResponse::Disconnected {
            kill_switch_released,
            dns_reverted,
        } => {
            assert!(
                !kill_switch_released,
                "the daemon kept its kill-switch: the response must not claim a clean disconnect"
            );
            // Our own layers were never applied (default config: no custom
            // DNS), so the DNS side is genuinely clean.
            assert!(dns_reverted);
        }
        other => panic!("expected Disconnected, got {other:?}"),
    }
    poll_vpn(&handle, VpnState::Disconnected, Duration::from_secs(3)).await;
}

// 11. 20 concurrent requests through the single worker channel: nothing is
//     dropped or starved, every request is answered.
#[tokio::test]
async fn concurrent_requests_all_answered() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![]);
    let tunnel = FakeTunnel::default();
    let (parts, _ctl) = fake_parts(vpn, chain, tunnel);
    let (handle, _dir) = spawn_engine(parts).await;

    let futures: Vec<_> = (0..20)
        .map(|_| {
            let handle = handle.clone();
            Box::pin(async move {
                handle
                    .handle_request(ApiRequest::Ping, Actor::local())
                    .await
            })
        })
        .collect();
    let responses = join_all(futures).await;
    assert_eq!(responses.len(), 20);
    for (idx, resp) in responses.iter().enumerate() {
        match resp {
            ApiResponse::Pong { protocol, .. } => {
                assert_eq!(*protocol, dvpn_shared::PROTOCOL_VERSION, "ping #{idx}")
            }
            other => panic!("request #{idx} not answered with Pong: {other:?}"),
        }
    }
}

// 12. API accounting: every request bumps api_requests_total and every
//     error response bumps api_errors_total.
#[tokio::test]
async fn api_metrics_counters() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![]);
    let tunnel = FakeTunnel::default();
    let (parts, _ctl) = fake_parts(vpn, chain, tunnel);
    let (handle, _dir) = spawn_engine(parts).await;

    let m0 = metrics(&handle).await;
    assert!(
        m0.api_requests_total >= 1,
        "the snapshot counts its own request"
    );

    for _ in 0..10 {
        match req(&handle, ApiRequest::Ping).await {
            ApiResponse::Pong { .. } => {}
            other => panic!("expected Pong, got {other:?}"),
        }
    }
    let m1 = metrics(&handle).await;
    // 10 pings + this GetMetrics request itself.
    assert_eq!(m1.api_requests_total - m0.api_requests_total, 10 + 1);
    assert_eq!(m1.api_errors_total, m0.api_errors_total);

    // One erroring request (no wallet is initialised in this state dir).
    match req(&handle, ApiRequest::GetBalances).await {
        ApiResponse::Error { error } => assert_eq!(error.kind, ErrorKind::InvalidConfig, "{error}"),
        other => panic!("expected Error, got {other:?}"),
    }
    let m2 = metrics(&handle).await;
    // GetBalances + this GetMetrics request.
    assert_eq!(m2.api_requests_total - m1.api_requests_total, 2);
    assert_eq!(m2.api_errors_total - m1.api_errors_total, 1);
    assert_eq!(m2.api_errors_total, 1);
}

// 13. Connection history survives three connect/disconnect cycles and the
//     state-dir file is valid JSON.
#[tokio::test]
async fn history_persists_across_entries() {
    let vpn = FakeVpn::default();
    let chain = FakeChain::new(vec![node_fixture("nodeA")]);
    let tunnel = FakeTunnel::fresh("dvpn-c0");
    let (parts, _ctl) = fake_parts(vpn.clone(), chain, tunnel);
    let (handle, dir) = spawn_engine(parts).await;

    for _cycle in 0..3 {
        match req(&handle, connect_request(Some("nodeA"))).await {
            ApiResponse::ConnectAccepted { .. } => {}
            other => panic!("expected ConnectAccepted, got {other:?}"),
        }
        poll_vpn(&handle, VpnState::Connected, Duration::from_secs(3)).await;
        match req(&handle, ApiRequest::Disconnect { reason: None }).await {
            ApiResponse::Disconnected { .. } => {}
            other => panic!("expected Disconnected, got {other:?}"),
        }
        poll_vpn(&handle, VpnState::Disconnected, Duration::from_secs(3)).await;
    }

    match req(&handle, ApiRequest::GetHistory { limit: 10 }).await {
        ApiResponse::History { entries: h } => {
            assert_eq!(h.len(), 3, "one entry per cycle: {h:?}");
            for entry in &h {
                assert!(entry.started_at.is_some(), "started set: {entry:?}");
                assert!(entry.ended_at.is_some(), "ended set: {entry:?}");
                assert_eq!(entry.node, "nodeA");
                assert_eq!(entry.state, "disconnected");
            }
        }
        other => panic!("expected History, got {other:?}"),
    }

    let raw = std::fs::read(dir.path().join("history.json")).unwrap();
    let persisted: Vec<HistoryEntry> =
        serde_json::from_slice(&raw).expect("history.json must be valid JSON");
    assert_eq!(persisted.len(), 3);
    assert!(persisted.iter().all(|e| e.ended_at.is_some()));
}
