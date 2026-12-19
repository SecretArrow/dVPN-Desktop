//! Session lifecycle: connect → verify → connected, watch, disconnect and
//! automatic recovery.
//!
//! State transitions follow the specification exactly: the engine never
//! reports `CONNECTED` until the tunnel's WireGuard handshake is fresh
//! ([`await_data_plane`]), and a failed session either schedules bounded
//! recovery (with exponential backoff) or lands in `FAILED` with a stable
//! error code.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dvpn_sentinel::StartParams;
use dvpn_shared::config::DnsPolicy;
use dvpn_shared::protocol::{ConnectionView, PaymentMode, TunnelView};
use dvpn_shared::types::{NodeEntry, RecoveryEvent, SessionInfo, TrafficStats};
use dvpn_shared::{CoreState, DvpnError, ErrorKind, NetworkEnv, OperationalState, VpnState};

use crate::ctx::{ActiveSession, Ctx, HANDSHAKE_MAX_AGE_SECS};
use crate::handle::EngineEvent;

/// Map the protocol payment mode to the Sentinel wire mode.
fn sentinel_mode(mode: PaymentMode) -> dvpn_sentinel::PaymentMode {
    match mode {
        PaymentMode::Voucher => dvpn_sentinel::PaymentMode::Voucher,
        PaymentMode::Stream => dvpn_sentinel::PaymentMode::Stream,
    }
}

fn operational_for(kind: &ErrorKind) -> OperationalState {
    match kind {
        ErrorKind::SentinelUnavailable => OperationalState::SentinelUnavailable,
        ErrorKind::NodeUnavailable => OperationalState::NodeUnavailable,
        ErrorKind::SessionExpired => OperationalState::SessionExpired,
        ErrorKind::TunnelFailed => OperationalState::TunnelFailed,
        ErrorKind::NetworkUnavailable => OperationalState::NetworkUnavailable,
        _ => OperationalState::CoreDegraded,
    }
}

fn operational_for_reason(reason: &str) -> OperationalState {
    let r = reason.to_ascii_lowercase();
    if r.contains("expired") {
        OperationalState::SessionExpired
    } else if r.contains("node") {
        OperationalState::NodeUnavailable
    } else if r.contains("daemon") || r.contains("unreachable") {
        OperationalState::SentinelUnavailable
    } else {
        OperationalState::TunnelFailed
    }
}

fn core_of(ctx: &Arc<Ctx>) -> CoreState {
    ctx.shared.state.load_full().core
}

/// Mark the VPN side failed while keeping the core health state.
fn vpn_failed(ctx: &Arc<Ctx>, message: &str, code: &str, operational: OperationalState) {
    ctx.set_state(
        core_of(ctx),
        VpnState::Failed,
        operational,
        message,
        Some(code),
    );
}

// ---------------------------------------------------------------------------
// connect
// ---------------------------------------------------------------------------

pub(crate) async fn connect(
    ctx: &Arc<Ctx>,
    node: Option<String>,
    mode: PaymentMode,
    escrow: u64,
) -> Result<SessionInfo, DvpnError> {
    connect_inner(ctx, node, mode, escrow, false).await
}

async fn connect_inner(
    ctx: &Arc<Ctx>,
    node: Option<String>,
    mode: PaymentMode,
    escrow: u64,
    via_recovery: bool,
) -> Result<SessionInfo, DvpnError> {
    // 1. Reject concurrent lifecycles.  The recovery supervisor is the
    //    single-flight owner of the Reconnecting state: a user request in
    //    that state is a conflict, the supervisor's own attempt is not.
    {
        let st = ctx.shared.state.load_full();
        let busy = matches!(
            st.vpn,
            VpnState::Connecting
                | VpnState::ConnectedVerifying
                | VpnState::Connected
                | VpnState::Disconnecting
        ) || (st.vpn == VpnState::Reconnecting && !via_recovery);
        if busy {
            return Err(DvpnError::new(
                ErrorKind::Conflict,
                format!(
                    "a session lifecycle is already active ({}) — disconnect first",
                    st.vpn.as_str()
                ),
            )
            .with_source("engine"));
        }
    }

    // 2. Pick the node.
    ctx.set_vpn(
        if via_recovery {
            VpnState::Reconnecting
        } else {
            VpnState::Connecting
        },
        "selecting exit node",
    );
    let node_entry = match select_node(ctx, node).await {
        Ok(n) => n,
        Err(e) => {
            vpn_failed(
                ctx,
                &e.message,
                "NODE_UNAVAILABLE",
                operational_for(&e.kind),
            );
            return Err(e);
        }
    };

    // 3. Dial the daemon (lazy; re-dials on the next attempt when down).
    let vpn = match ctx.ensure_vpn().await {
        Ok(v) => v,
        Err(e) => {
            vpn_failed(
                ctx,
                &e.message,
                "SENTINEL_UNAVAILABLE",
                operational_for(&e.kind),
            );
            return Err(e);
        }
    };

    // 4. Reserve the session.
    let params = StartParams {
        node: node_entry.address.clone(),
        mode: sentinel_mode(mode),
        escrow_base_units: ctx.effective_escrow(escrow),
        channel: None,
        terms: None,
    };
    let session = match vpn.start_session(params).await {
        Ok(s) => s,
        Err(e) => {
            vpn_failed(
                ctx,
                &e.message,
                "SESSION_START_FAILED",
                operational_for(&e.kind),
            );
            return Err(e);
        }
    };

    // 5. Register the active session and start the watch task.
    let iface = ctx.tunnel_iface();
    let started = chrono::Utc::now().timestamp();
    *ctx.conn.lock() = Some(ActiveSession {
        session: session.clone(),
        node: node_entry.clone(),
        iface: iface.clone(),
        started_unix: started,
    });
    ctx.history.lock().push_open(&node_entry.address);
    ctx.set_vpn(
        VpnState::ConnectedVerifying,
        "tunnel up; verifying data plane",
    );
    spawn_watch(ctx.clone(), session.id.clone(), iface.clone());

    // 6. Verify the data plane (fresh WireGuard handshake).
    if let Err(e) = await_data_plane(ctx, &iface).await {
        cleanup_failed_connect(ctx, &session.id, &e).await;
        return Err(e);
    }

    // 7. Network reconciliation (split excludes, leak-protection firewall,
    //    custom DNS).  Failures degrade, they never abort the connection:
    //    the tunnel itself is up.
    let reconcile_issue = reconcile_up(ctx, &iface).await;

    // 8. Connected.
    ctx.metrics
        .connections_total
        .fetch_add(1, Ordering::Relaxed);
    let mut message = format!(
        "connected to {} ({})",
        node_entry.address,
        node_entry
            .protocols
            .first()
            .cloned()
            .unwrap_or_else(|| "vpn".into())
    );
    if let Some(issue) = reconcile_issue {
        ctx.send_probe("network", false, issue.clone());
        message.push_str(&format!("; network reconciliation degraded: {issue}"));
    }
    ctx.set_vpn(VpnState::Connected, &message);
    ctx.history.lock().persist();
    Ok(session)
}

/// Choose the exit node: an explicit address wins; automatic selection
/// prefers live nodes serving a configured preferred protocol, then any
/// live node, then any listed node.
async fn select_node(ctx: &Arc<Ctx>, preferred: Option<String>) -> Result<NodeEntry, DvpnError> {
    let chain = ctx.chain.read().clone();
    if let Some(addr) = preferred {
        let addr = addr.trim().to_string();
        if addr.is_empty() {
            return Err(
                DvpnError::new(ErrorKind::InvalidConfig, "node address must not be empty")
                    .with_source("engine"),
            );
        }
        return chain.get_node(&addr).await;
    }
    let (country, protocols) = {
        let cfg = ctx.cfg.read();
        (
            cfg.sentinel.preferred_country.clone(),
            cfg.sentinel.preferred_protocols.clone(),
        )
    };
    let nodes = chain.list_nodes(50, country.as_deref(), None).await?;
    let pick = nodes
        .iter()
        .find(|n| n.live && n.protocols.iter().any(|p| protocols.contains(p)))
        .or_else(|| nodes.iter().find(|n| n.live))
        .or_else(|| nodes.first());
    pick.cloned().ok_or_else(|| {
        DvpnError::new(
            ErrorKind::NodeUnavailable,
            "no nodes available on the registry",
        )
        .retryable(true)
        .with_source("engine")
    })
}

/// Poll the tunnel until the handshake is fresh, bounded by
/// `ctx.verify_timeout`.
async fn await_data_plane(ctx: &Arc<Ctx>, iface: &str) -> Result<(), DvpnError> {
    let deadline = Instant::now() + ctx.verify_timeout;
    loop {
        let ts = ctx.tunnel.status(iface).await;
        if let Some(hs) = ts.latest_handshake_unix.filter(|h| *h > 0) {
            let now = chrono::Utc::now().timestamp();
            if now >= hs && (now - hs) as u64 <= HANDSHAKE_MAX_AGE_SECS {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(DvpnError::new(
                ErrorKind::TunnelFailed,
                format!(
                    "tunnel {iface} never showed a fresh WireGuard handshake within {}s",
                    ctx.verify_timeout.as_secs()
                ),
            )
            .retryable(true)
            .with_source("engine"));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Roll back a half-open connect: stop the session, drop our network
/// layers, close the history entry, mark FAILED.
async fn cleanup_failed_connect(ctx: &Arc<Ctx>, session_id: &str, err: &DvpnError) {
    let vpn = ctx.vpn.read().clone();
    if let Some(vpn) = vpn {
        if let Err(e) = vpn.stop_session(session_id).await {
            tracing::warn!(error = %e.message, "stop_session during failed connect cleanup");
        }
    }
    ctx.conn.lock().take();
    let _ = reconcile_down(ctx).await;
    ctx.history.lock().close_last("failed", &err.message, 0, 0);
    ctx.history.lock().persist();
    vpn_failed(
        ctx,
        &format!("connection failed: {}", err.message),
        "TUNNEL_FAILED",
        operational_for(&err.kind),
    );
}

// ---------------------------------------------------------------------------
// disconnect / reconnect
// ---------------------------------------------------------------------------

/// End the active session and roll back every layer the engine applied.
///
/// Returns `(kill_switch_released, dns_reverted)`.  `kill_switch_released`
/// is true only when BOTH the daemon confirmed releasing its ruleset AND
/// our own `dvpn_mgmt` table was removed — honest reporting, no optimism.
pub(crate) async fn disconnect(
    ctx: &Arc<Ctx>,
    reason: Option<String>,
) -> Result<(bool, bool), DvpnError> {
    let active = ctx.conn.lock().clone();
    let Some(active) = active else {
        // No active session: still roll back leftovers (idempotent).
        let (fw, dns) = reconcile_down(ctx).await;
        ctx.set_vpn(VpnState::Disconnected, "disconnected (no active session)");
        return Ok((fw, dns));
    };

    ctx.set_vpn(VpnState::Disconnecting, "disconnecting");
    let reason_text = reason.unwrap_or_else(|| "user requested".to_string());

    // Stop the session on the daemon (authoritative for ITS kill-switch).
    let mut daemon_released = false;
    let mut dns_revert_failed = false;
    match ctx.ensure_vpn().await {
        Ok(vpn) => match vpn.stop_session(&active.session.id).await {
            Ok(outcome) => {
                daemon_released = outcome.kill_switch_released;
                dns_revert_failed = outcome.dns_revert_failed;
            }
            Err(e) => tracing::warn!(
                error = %e.message,
                "stop_session failed; treating the daemon kill-switch as NOT released"
            ),
        },
        Err(e) => tracing::warn!(error = %e.message, "daemon unreachable during disconnect"),
    }

    // Our own layers.
    let (fw_removed, dns_restored) = reconcile_down(ctx).await;

    // Finalize.
    ctx.conn.lock().take();
    let rx = ctx.metrics.rx_bytes.load(Ordering::Relaxed);
    let tx = ctx.metrics.tx_bytes.load(Ordering::Relaxed);
    ctx.metrics
        .disconnects_total
        .fetch_add(1, Ordering::Relaxed);
    ctx.history
        .lock()
        .close_last("disconnected", &reason_text, rx, tx);
    ctx.history.lock().persist();
    ctx.metrics.set_traffic(0, 0);
    {
        let mut since = ctx.metrics.traffic_since.lock();
        *since = None;
    }

    let kill = daemon_released && fw_removed;
    let dns_ok = dns_restored && !dns_revert_failed;
    ctx.set_vpn(
        VpnState::Disconnected,
        &format!("disconnected ({reason_text})"),
    );
    Ok((kill, dns_ok))
}

pub(crate) async fn reconnect(ctx: &Arc<Ctx>) -> Result<SessionInfo, DvpnError> {
    let node = ctx.conn.lock().as_ref().map(|c| c.node.address.clone());
    let _ = disconnect(ctx, Some("reconnect requested".to_string())).await?;
    connect_inner(ctx, node, ctx.default_mode(), 0, false).await
}

// ---------------------------------------------------------------------------
// session watch
// ---------------------------------------------------------------------------

/// Poll the daemon for the session until it ends (or the daemon is
/// unreachable for ~6 consecutive polls).
fn spawn_watch(ctx: Arc<Ctx>, session_id: String, _iface: String) {
    tokio::spawn(async move {
        let interval = ctx.watch_interval;
        let mut misses = 0u32;
        loop {
            let current = {
                let conn = ctx.conn.lock();
                matches!(&*conn, Some(c) if c.session.id == session_id)
            };
            if !current {
                break;
            }
            let Some(vpn) = ctx.vpn.read().clone() else {
                break;
            };
            match vpn.get_session(&session_id).await {
                Ok(s) => {
                    misses = 0;
                    let ended = s.ended_at.is_some()
                        || s.status.contains("Ended")
                        || s.status.contains("Expired");
                    let _ = ctx
                        .event_tx
                        .send(EngineEvent::SessionUpdate { session: s.clone() })
                        .await;
                    if ended {
                        let reason = s.error.clone().unwrap_or_else(|| s.status.clone());
                        let _ = ctx
                            .event_tx
                            .send(EngineEvent::SessionEnded {
                                id: session_id.clone(),
                                reason,
                            })
                            .await;
                        break;
                    }
                }
                Err(e) => {
                    misses += 1;
                    tracing::debug!(error = %e.message, "session poll failed");
                    if misses >= 6 {
                        let _ = ctx
                            .event_tx
                            .send(EngineEvent::SessionEnded {
                                id: session_id.clone(),
                                reason: format!("daemon unreachable: {}", e.message),
                            })
                            .await;
                        break;
                    }
                }
            }
            tokio::time::sleep(interval).await;
        }
    });
}

// ---------------------------------------------------------------------------
// recovery
// ---------------------------------------------------------------------------

/// The active session ended: finalize and schedule bounded recovery.
pub(crate) async fn on_session_ended(ctx: &Arc<Ctx>, reason: &str) {
    let conn = ctx.conn.lock().take();
    let rx = ctx.metrics.rx_bytes.load(Ordering::Relaxed);
    let tx = ctx.metrics.tx_bytes.load(Ordering::Relaxed);
    ctx.history.lock().close_last("ended", reason, rx, tx);
    ctx.history.lock().persist();
    let node = conn.as_ref().map(|c| c.node.address.clone());
    let _ = reconcile_down(ctx).await;
    schedule_recovery(ctx, node, reason);
}

/// Schedule the next recovery attempt (or give up honestly).
fn schedule_recovery(ctx: &Arc<Ctx>, node: Option<String>, reason: &str) {
    let rec_cfg = ctx.cfg.read().monitor.recovery.clone();
    let mut rec = ctx.recovery.lock();
    if !rec_cfg.enabled || rec.attempts >= rec_cfg.max_retries {
        rec.recovering = false;
        drop(rec);
        push_recovery_event(
            ctx,
            "session",
            "recovery-gave-up",
            &format!("recovery budget exhausted (reason: {reason})"),
            0,
        );
        vpn_failed(
            ctx,
            &format!("session ended: {reason}"),
            "SESSION_ENDED",
            operational_for_reason(reason),
        );
        return;
    }
    let next = rec.attempts + 1;
    rec.recovering = true;
    rec.last_node = node.clone();
    drop(rec);

    let delay = ctx.backoff_secs(next).max(1);
    ctx.metrics
        .recovery_attempts
        .fetch_add(1, Ordering::Relaxed);
    push_recovery_event(
        ctx,
        "session",
        "reconnect-scheduled",
        &format!("attempt {next} in {delay}s (reason: {reason})"),
        next,
    );
    ctx.set_vpn(
        VpnState::Reconnecting,
        &format!("session ended ({reason}); recovery attempt {next} in {delay}s"),
    );
    let ctx2 = ctx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let _ = ctx2.event_tx.send(EngineEvent::RecoveryTick { node }).await;
    });
}

/// A recovery timer fired: try to reconnect to the remembered node.
pub(crate) async fn recovery_attempt(ctx: &Arc<Ctx>, node: Option<String>) {
    let mode = ctx.default_mode();
    let escrow = ctx.effective_escrow(0);
    let attempt = ctx.recovery.lock().attempts;
    match connect_inner(ctx, node.clone(), mode, escrow, true).await {
        Ok(session) => {
            {
                let mut rec = ctx.recovery.lock();
                rec.attempts = 0;
                rec.recovering = false;
            }
            push_recovery_event(
                ctx,
                "session",
                "reconnected",
                &format!("recovered to {}", session.node),
                attempt.max(1),
            );
            tracing::info!(node = %session.node, "recovery succeeded");
        }
        Err(e) => {
            {
                let mut rec = ctx.recovery.lock();
                rec.attempts += 1;
            }
            push_recovery_event(ctx, "session", "reconnect-failed", &e.message, attempt + 1);
            schedule_recovery(ctx, node, &e.message);
        }
    }
}

fn push_recovery_event(ctx: &Arc<Ctx>, component: &str, action: &str, result: &str, attempt: u32) {
    let mut ev = ctx.recovery_events.lock();
    ev.push(RecoveryEvent {
        timestamp_unix: chrono::Utc::now().timestamp(),
        component: component.to_string(),
        action: action.to_string(),
        result: result.to_string(),
        attempt,
    });
    let len = ev.len();
    if len > 100 {
        ev.drain(0..len - 100);
    }
}

// ---------------------------------------------------------------------------
// network reconciliation (the engine's own layers only)
// ---------------------------------------------------------------------------

/// Apply split-tunnel excludes, the leak-protection firewall table and the
/// custom DNS policy.  Returns the first issue found (None = fully
/// applied).  The Sentinel daemon owns its own kill-switch; we never touch
/// its table.
async fn reconcile_up(ctx: &Arc<Ctx>, iface: &str) -> Option<String> {
    let cfg = ctx.cfg.read().clone();
    let mut issue: Option<String> = None;

    // 1. Exclude routes (needs the pre-connect default route).
    let need_excludes = !cfg.routing.exclude_cidrs.is_empty() && !ctx.net_applied.lock().excludes;
    if need_excludes {
        match dvpn_net::routing::capture_default_route(dvpn_net::routing::RouteFamily::V4).await {
            Ok(route) => {
                match dvpn_net::routing::apply_excludes(&cfg.routing.exclude_cidrs, &route).await {
                    Ok(()) => ctx.net_applied.lock().excludes = true,
                    Err(e) => issue = Some(format!("exclude routes: {}", e.message)),
                }
            }
            Err(e) => issue = Some(format!("default route: {}", e.message)),
        }
    }

    // 2. Leak-protection firewall (our table only).
    if !ctx.net_applied.lock().firewall {
        let mut hosts = Vec::new();
        if let Some(host) = url_host(&cfg.rpc_url()) {
            hosts.push(host);
        }
        let rpc_addresses = dvpn_net::firewall::resolve_hosts(&hosts).await;
        let spec = dvpn_net::firewall::FirewallSpec {
            tunnel_iface: iface.to_string(),
            allow_cidrs: cfg.routing.management_cidrs.clone(),
            rpc_addresses,
            block_plain_dns: cfg.dns.leak_protection,
            block_ipv6_egress: !cfg.routing.ipv6,
        };
        match dvpn_net::firewall::apply(&spec).await {
            Ok(()) => ctx.net_applied.lock().firewall = true,
            Err(e) => issue = issue.or(Some(format!("firewall: {}", e.message))),
        }
    }

    // 3. Custom DNS policy.
    let need_dns = cfg.dns.policy == DnsPolicy::Custom
        && !cfg.dns.servers.is_empty()
        && !ctx.net_applied.lock().dns;
    if need_dns {
        let backend = dvpn_net::dns::detect_backend().await;
        if let Some(plan) =
            dvpn_net::dns::plan_dns_apply(cfg.dns.policy, &cfg.dns.servers, iface, backend)
        {
            match dvpn_net::dns::apply_dns(&plan).await {
                Ok(()) => ctx.net_applied.lock().dns = true,
                Err(e) => issue = issue.or(Some(format!("dns: {}", e.message))),
            }
        }
    }

    issue
}

/// Roll back every layer the engine applied.
/// Returns `(firewall_removed, dns_restored)`.
async fn reconcile_down(ctx: &Arc<Ctx>) -> (bool, bool) {
    let cfg = ctx.cfg.read().clone();
    let applied = *ctx.net_applied.lock();
    let mut fw = true;
    let mut dns = true;

    if applied.firewall || dvpn_net::firewall::loaded().await {
        fw = dvpn_net::firewall::remove().await.is_ok();
    }
    if applied.excludes {
        // Rollback must proceed even when a route is already gone.
        let _ = dvpn_net::routing::remove_excludes(&cfg.routing.exclude_cidrs).await;
    }
    if applied.dns {
        dns = dvpn_net::dns::restore_dns(&ctx.tunnel_iface())
            .await
            .is_ok();
    }
    *ctx.net_applied.lock() = crate::ctx::NetApplied::default();
    (fw, dns)
}

/// Host part of an `http(s)://host:port/path` URL.
pub(crate) fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let host = rest.split('/').next()?;
    let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

// ---------------------------------------------------------------------------
// views
// ---------------------------------------------------------------------------

/// The current connection as the protocol sees it (session + tunnel +
/// verification in one view).
pub(crate) async fn connection_view(ctx: &Arc<Ctx>) -> Option<ConnectionView> {
    let conn = ctx.conn.lock().clone()?;
    let st = ctx.shared.state.load_full();
    let ts = ctx.tunnel.status(&conn.iface).await;
    let now = chrono::Utc::now().timestamp();
    let verdict = dvpn_net::verify::evaluate(&ts, now, HANDSHAKE_MAX_AGE_SECS);
    Some(ConnectionView {
        vpn_state: st.vpn.as_str().to_string(),
        session: Some(conn.session.clone()),
        node: Some(conn.node.clone()),
        tunnel: TunnelView {
            interface: ts.interface.clone(),
            transport: ts.transport.clone(),
            handshake_latest_unix: ts.latest_handshake_unix,
            endpoint: ts.endpoint.clone().unwrap_or_default(),
            data_plane_verified: verdict.verified,
            public_ip: None,
        },
        traffic: TrafficStats {
            rx_bytes: ctx.metrics.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: ctx.metrics.tx_bytes.load(Ordering::Relaxed),
            since: Some(conn.started_unix),
        },
    })
}

/// Sessions known to the daemon (falls back to the local one).
pub(crate) async fn daemon_sessions(ctx: &Arc<Ctx>) -> Vec<SessionInfo> {
    let vpn = ctx.vpn.read().clone();
    if let Some(vpn) = vpn {
        if let Ok(list) = vpn.list_sessions().await {
            return list;
        }
    }
    ctx.conn
        .lock()
        .as_ref()
        .map(|c| vec![c.session.clone()])
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// network switch
// ---------------------------------------------------------------------------

pub(crate) async fn set_network(
    ctx: &Arc<Ctx>,
    network: NetworkEnv,
    confirm: bool,
) -> Result<NetworkEnv, DvpnError> {
    if !confirm {
        return Err(DvpnError::new(
            ErrorKind::Conflict,
            "network switching wipes cached nodes/sessions and affects billing; pass confirm=true",
        )
        .with_source("engine"));
    }
    let current = ctx.cfg.read().network;
    if current == network {
        return Ok(network);
    }
    let connected = ctx.conn.lock().is_some();
    if connected {
        let _ = disconnect(ctx, Some("network switch".to_string())).await;
    }

    let mut new_cfg = ctx.cfg.read().clone();
    new_cfg.network = network;
    let chain = (ctx.chain_factory)(&new_cfg)?;
    *ctx.chain.write() = Arc::from(chain);
    *ctx.cfg.write() = new_cfg;
    if let Err(e) = ctx.cfg.read().save_atomic(&ctx.paths.config_path) {
        tracing::warn!(error = %e.message, "cannot persist network switch to the config file");
    }
    let st = ctx.shared.state.load_full();
    ctx.set_state(
        st.core,
        st.vpn,
        st.operational,
        &format!("network switched to {}", network.as_str()),
        None,
    );
    ctx.push_log(
        "info",
        "engine",
        &format!("network switched to {}", network.as_str()),
    );
    Ok(network)
}
