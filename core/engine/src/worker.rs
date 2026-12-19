//! The single-writer engine worker loop: requests, background events and
//! monitor ticks all funnel through here so state transitions stay
//! serialized.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use dvpn_shared::{ApiResponse, CoreState, OperationalState, VpnState};
use tokio::sync::mpsc;

use crate::ctx::Ctx;
use crate::handle::{EngineCmd, EngineEvent};

pub(crate) async fn run(
    ctx: Arc<Ctx>,
    mut rx: mpsc::Receiver<EngineCmd>,
    mut event_rx: mpsc::Receiver<EngineEvent>,
) {
    ctx.set_state(
        CoreState::CoreStarting,
        VpnState::Disconnected,
        OperationalState::CoreStarting,
        "engine starting; probing subsystems",
        None,
    );
    // Crash recovery: if a previous engine instance died while connected,
    // its dvpn_mgmt firewall table (plain-DNS/IPv6 leak protection) may
    // still be loaded while no session is active — remove it so the host is
    // not silently degraded.  The Sentinel daemon's own table is never
    // touched.
    let no_session = ctx.conn.lock().is_none();
    if no_session && dvpn_net::firewall::loaded().await {
        tracing::warn!(
            "stale dvpn_mgmt firewall table without an active session; removing (crash recovery)"
        );
        match dvpn_net::firewall::remove().await {
            Ok(()) => ctx.push_log(
                "info",
                "engine",
                "removed a stale dvpn_mgmt table at startup",
            ),
            Err(e) => {
                tracing::warn!(error = %e.message, "cannot remove the stale firewall table; manual cleanup may be needed");
                ctx.send_probe("firewall-cleanup", false, e.message.clone());
            }
        }
    }

    crate::probe::spawn_all(&ctx);

    let interval_secs = ctx.cfg.read().monitor.interval_secs.max(1);
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // consume the immediate first tick (probes already ran)

    loop {
        let cmd = tokio::select! {
                maybe = rx.recv() => match maybe {
                    None => break,
                    Some(cmd) => cmd,
                },
                ev = event_rx.recv() => match ev {
                    None => break,
                    Some(ev) => {
                        crate::events::handle(&ctx, ev).await;
                        continue;
                    }
                },
                _ = ticker.tick() => {
                    // Crash recovery: if a previous engine instance died while connected,
        // its dvpn_mgmt firewall table (plain-DNS/IPv6 leak protection) may
        // still be loaded while no session is active — remove it so the host is
        // not silently degraded.  The Sentinel daemon's own table is never
        // touched.
        let no_session = ctx.conn.lock().is_none();
        if no_session && dvpn_net::firewall::loaded().await {
            tracing::warn!("stale dvpn_mgmt firewall table without an active session; removing (crash recovery)");
            match dvpn_net::firewall::remove().await {
                Ok(()) => ctx.push_log("info", "engine", "removed a stale dvpn_mgmt table at startup"),
                Err(e) => {
                    tracing::warn!(error = %e.message, "cannot remove the stale firewall table; manual cleanup may be needed");
                    ctx.send_probe("firewall-cleanup", false, e.message.clone());
                }
            }
        }

        crate::probe::spawn_all(&ctx);
                    continue;
                }
            };
        match cmd {
            EngineCmd::Request { req, actor, reply } => {
                ctx.metrics
                    .api_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                let resp = crate::dispatch::handle(&ctx, req, actor).await;
                if matches!(resp, ApiResponse::Error { .. }) {
                    ctx.metrics.api_errors_total.fetch_add(1, Ordering::Relaxed);
                }
                let _ = reply.send(resp);
            }
            EngineCmd::Event(ev) => crate::events::handle(&ctx, ev).await,
            EngineCmd::Shutdown => break,
        }
    }

    let _ = crate::session::disconnect(&ctx, Some("engine shutdown".to_string())).await;
    ctx.set_state(
        CoreState::CoreOffline,
        VpnState::Disconnected,
        OperationalState::CoreOffline,
        "engine stopped",
        None,
    );
    ctx.history.lock().persist();
    tracing::info!("engine worker stopped");
}
