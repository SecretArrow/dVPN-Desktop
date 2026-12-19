//! Periodic component health probes.  Each probe runs as its own task and
//! reports through the event channel so request handling never waits on a
//! slow RPC.

use std::sync::Arc;

use crate::ctx::Ctx;

/// Probe every component once.  Called at startup and on every monitor
/// tick.
pub(crate) fn spawn_all(ctx: &Arc<Ctx>) {
    spawn_sentinel_probe(ctx);
    spawn_chain_probe(ctx);
    if ctx.conn.lock().is_some() {
        spawn_tunnel_probe(ctx);
    }
}

fn spawn_sentinel_probe(ctx: &Arc<Ctx>) {
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let vpn = ctx.vpn.read().clone();
        match vpn {
            Some(vpn) => match vpn.version().await {
                Ok(info) => ctx.send_probe(
                    "sentinel",
                    true,
                    format!("daemon {} ({}, {})", info.tag, info.network, info.commit),
                ),
                Err(e) => ctx.send_probe("sentinel", false, e.message),
            },
            None => {
                // No handle yet: dial once for the startup health picture.
                // A dial failure means the daemon is not running —
                // degraded, not fatal.
                let factory = ctx.vpn_factory.clone();
                match factory().await {
                    Ok(vpn) => {
                        let vpn: Arc<dyn crate::vpn::VpnDaemon> = Arc::from(vpn);
                        *ctx.vpn.write() = Some(vpn.clone());
                        match vpn.version().await {
                            Ok(info) => ctx.send_probe(
                                "sentinel",
                                true,
                                format!("daemon {} ({})", info.tag, info.network),
                            ),
                            Err(e) => ctx.send_probe("sentinel", false, e.message),
                        }
                    }
                    Err(e) => ctx.send_probe("sentinel", false, e.message),
                }
            }
        }
    });
}

fn spawn_chain_probe(ctx: &Arc<Ctx>) {
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let chain = ctx.chain.read().clone();
        let h = chain
            .health()
            .await
            .unwrap_or_else(|e| dvpn_shared::protocol::RpcStatusInfo {
                network: ctx.cfg.read().network,
                endpoint: "unavailable".into(),
                healthy: false,
                slot: None,
                latency_ms: None,
                version: Some(e.message),
            });
        let detail = format!(
            "rpc {} (slot {:?}, {:?} ms)",
            h.endpoint, h.slot, h.latency_ms
        );
        ctx.send_probe("blockchain", h.healthy, detail);
    });
}

fn spawn_tunnel_probe(ctx: &Arc<Ctx>) {
    let ctx = ctx.clone();
    let (iface, rx_hint) = {
        let conn = ctx.conn.lock();
        match &*conn {
            Some(c) => (c.iface.clone(), c.session.usage.rx_bytes),
            None => return,
        }
    };
    tokio::spawn(async move {
        let ts = ctx.tunnel.status(&iface).await;
        let now = chrono::Utc::now().timestamp();
        let verdict = dvpn_net::verify::evaluate(&ts, now, crate::ctx::HANDSHAKE_MAX_AGE_SECS);
        // Prefer interface counters, fall back to the daemon-reported
        // usage when the interface is not observable.
        let rx = if ts.rx_bytes > 0 {
            ts.rx_bytes
        } else {
            rx_hint
        };
        ctx.metrics.set_traffic(rx, ts.tx_bytes);
        ctx.send_probe("tunnel", verdict.verified, verdict.detail);
    });
}
