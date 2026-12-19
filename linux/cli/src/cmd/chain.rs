//! Wallet / blockchain commands: `wallet`, `balance`, `transactions`,
//! `rpc`, `network get|set`.

use crate::api::Ctl;
use crate::cmd::{kv, to_json, unexpected, Output};
use crate::fmt::{
    fmt_base_units, fmt_ms, fmt_table, fmt_ts, mark, opt_dash, or_dash, truncate_mid,
};
use dvpn_shared::protocol::{RpcStatusInfo, WalletStatusInfo};
use dvpn_shared::types::BalanceInfo;
use dvpn_shared::{ApiRequest, ApiResponse, DvpnError, ErrorKind, NetworkEnv};

pub async fn wallet(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::WalletStatus).await? {
        ApiResponse::Wallet(w) => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&w)?));
            }
            Ok(Output::plain(render_wallet(&w)))
        }
        other => Err(unexpected("wallet", &other)),
    }
}

fn render_wallet(w: &WalletStatusInfo) -> String {
    let mut out = String::new();
    kv(
        &mut out,
        "initialized:",
        if w.initialized { "yes" } else { "no" },
    );
    kv(&mut out, "owner:", opt_dash(&w.owner_address));
    kv(&mut out, "locked:", if w.locked { "yes" } else { "no" });
    kv(&mut out, "token account:", opt_dash(&w.token_account));
    kv(
        &mut out,
        "delegate:",
        match w.delegate_approved_base_units {
            None => "—".to_string(),
            Some(u) => fmt_base_units(u),
        },
    );
    kv(&mut out, "network:", w.network.as_str());
    out
}

pub async fn balance(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetBalances).await? {
        ApiResponse::Balances(b) => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&b)?));
            }
            Ok(Output::plain(render_balance(&b)))
        }
        other => Err(unexpected("balance", &other)),
    }
}

fn render_balance(b: &BalanceInfo) -> String {
    let mut out = String::new();
    kv(&mut out, "owner:", or_dash(&b.owner));
    kv(&mut out, "SOL:", fmt_base_units(b.sol_lamports));
    let dvpn = if b.dvpn_decimals == 9 {
        fmt_base_units(b.dvpn_base_units)
    } else {
        format!(
            "{} base units ({} decimals)",
            b.dvpn_base_units, b.dvpn_decimals
        )
    };
    kv(&mut out, "DVPN:", dvpn);
    out
}

pub async fn transactions(ctl: &Ctl, limit: u32) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::ListTransactions { limit }).await? {
        ApiResponse::Transactions { transactions: list } => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&list)?));
            }
            if list.is_empty() {
                return Ok(Output::plain("no transactions\n"));
            }
            let mut rows = vec![vec![
                "SIGNATURE".into(),
                "TIME".into(),
                "STATUS".into(),
                "FEE".into(),
            ]];
            for t in &list {
                rows.push(vec![
                    truncate_mid(&t.signature, 8, 8),
                    fmt_ts(t.block_time),
                    crate::fmt::chip(&t.status),
                    fmt_base_units(t.fee_lamports),
                ]);
            }
            Ok(Output::plain(fmt_table(rows)))
        }
        other => Err(unexpected("transactions", &other)),
    }
}

pub async fn rpc(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetRpcStatus).await? {
        ApiResponse::RpcStatus(r) => {
            if ctl.json() {
                return Ok(Output::plain(to_json(&r)?));
            }
            Ok(Output::plain(render_rpc(&r)))
        }
        other => Err(unexpected("rpc", &other)),
    }
}

fn render_rpc(r: &RpcStatusInfo) -> String {
    let mut out = String::new();
    kv(&mut out, "network:", r.network.as_str());
    kv(&mut out, "endpoint:", or_dash(&r.endpoint));
    kv(&mut out, "healthy:", mark(r.healthy));
    kv(
        &mut out,
        "slot:",
        match r.slot {
            None => "—".to_string(),
            Some(s) => s.to_string(),
        },
    );
    kv(&mut out, "latency:", fmt_ms(r.latency_ms.map(u64::from)));
    kv(&mut out, "version:", opt_dash(&r.version));
    out
}

/// `network get` — reads the active environment from the status snapshot.
pub async fn network_get(ctl: &Ctl) -> Result<Output, DvpnError> {
    match ctl.request(ApiRequest::GetStatus).await? {
        ApiResponse::Status(s) => {
            if ctl.json() {
                return Ok(Output::plain(
                    to_json(&serde_json::json!({ "network": s.network.as_str() }))? + "\n",
                ));
            }
            Ok(Output::plain(format!("network: {}\n", s.network.as_str())))
        }
        other => Err(unexpected("network get", &other)),
    }
}

/// `network set <devnet|mainnet> [--confirm]`.
///
/// Without `--confirm` the CLI refuses locally (exit 71) with the same
/// warning the server would answer: switching wipes cached nodes/sessions.
pub async fn network_set(
    ctl: &Ctl,
    network: NetworkEnv,
    confirm: bool,
) -> Result<Output, DvpnError> {
    if !confirm {
        return Err(DvpnError::new(
            ErrorKind::Conflict,
            format!(
                "switching to {} wipes cached nodes and sessions — pass --confirm to apply",
                network.as_str()
            ),
        ));
    }
    match ctl
        .request(ApiRequest::SetNetwork {
            network,
            confirm: true,
        })
        .await?
    {
        ApiResponse::NetworkChanged { network: n } => {
            if ctl.json() {
                return Ok(Output::plain(
                    to_json(&serde_json::json!({ "network": n.as_str() }))? + "\n",
                ));
            }
            Ok(Output::plain(format!("network changed: {}\n", n.as_str())))
        }
        other => Err(unexpected("network set", &other)),
    }
}
