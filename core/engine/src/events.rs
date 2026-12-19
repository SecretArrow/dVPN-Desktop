//! Background event handling: probe aggregation, session updates, recovery
//! ticks.

use std::sync::Arc;

use dvpn_shared::types::ComponentHealth;
use dvpn_shared::{CoreState, VpnState};

use crate::ctx::Ctx;
use crate::handle::EngineEvent;

pub(crate) async fn handle(ctx: &Arc<Ctx>, ev: EngineEvent) {
    match ev {
        EngineEvent::ComponentProbe {
            name,
            healthy,
            detail,
        } => on_probe(ctx, name, healthy, detail),
        EngineEvent::SessionUpdate { session } => on_session_update(ctx, session),
        EngineEvent::SessionEnded { id, reason } => {
            // Only act if it is still the active session (a stale watch
            // task must not tear down a newer connection).
            let active = ctx.conn.lock().as_ref().map(|c| c.session.id.clone());
            if active.as_deref() == Some(id.as_str()) {
                crate::session::on_session_ended(ctx, &reason).await;
            }
        }
        EngineEvent::RecoveryTick { node } => {
            crate::session::recovery_attempt(ctx, node).await;
        }
    }
}

fn on_probe(ctx: &Arc<Ctx>, name: String, healthy: bool, detail: String) {
    // Upsert the component entry.
    {
        let mut health = ctx.health.write();
        let state = if healthy { "ok" } else { "degraded" };
        match health.iter_mut().find(|h| h.component == name) {
            Some(h) => {
                h.healthy = healthy;
                h.state = state.to_string();
                h.detail = detail.clone();
            }
            None => health.push(ComponentHealth {
                component: name.clone(),
                healthy,
                state: state.to_string(),
                detail: detail.clone(),
            }),
        }
    }

    // A dead daemon means the client handle is stale: force a re-dial on
    // the next use.
    if name == "sentinel" && !healthy {
        *ctx.vpn.write() = None;
    }

    // Recompute the core state, but only when it actually changes (the
    // monitor ticks every few seconds; the log must not flap).
    let all_ok = ctx.health.read().iter().all(|h| h.healthy);
    let st = ctx.shared.state.load_full();
    let target = if all_ok {
        CoreState::CoreReady
    } else {
        CoreState::CoreDegraded
    };
    if st.core != target
        && !matches!(st.vpn, VpnState::Failed)
        && !matches!(st.core, CoreState::CoreOffline)
    {
        let message = if all_ok {
            format!("all subsystems healthy ({name} ok)")
        } else {
            format!("{name} unhealthy: {detail}")
        };
        ctx.set_core(target, &message);
    }
}

fn on_session_update(ctx: &Arc<Ctx>, session: dvpn_shared::types::SessionInfo) {
    let mut conn = ctx.conn.lock();
    if let Some(active) = &mut *conn {
        if active.session.id == session.id {
            let (rx, tx) = (session.usage.rx_bytes, session.usage.tx_bytes);
            active.session = session;
            ctx.metrics.set_traffic(rx, tx);
        }
    }
}
