//! The chain seam: what the engine needs from the Sentinel on-chain
//! registry on Solana, as a trait for test injection.
//!
//! The production implementation wraps [`SentinelRegistry`] behind an
//! internal `Arc` because trait methods return `'static` futures while the
//! registry itself is not `Clone`.

use std::sync::Arc;
use std::time::Duration;

use dvpn_shared::protocol::RpcStatusInfo;
use dvpn_shared::types::{BalanceInfo, NodeEntry, TransactionInfo};
use dvpn_shared::DvpnConfig;
use dvpn_solana::SentinelRegistry;

use crate::parts::BoxFut;

/// Read-only view of the Sentinel registry + wallet state on one network.
pub trait ChainSource: Send + Sync + 'static {
    fn list_nodes(
        &self,
        limit: usize,
        country: Option<&str>,
        protocol: Option<&str>,
    ) -> BoxFut<Vec<NodeEntry>>;
    fn get_node(&self, address: &str) -> BoxFut<NodeEntry>;
    /// Health probe (slot/latency/endpoint); never fails at our level —
    /// an unhealthy RPC is reported inside the value.
    fn health(&self) -> BoxFut<RpcStatusInfo>;
    fn wallet_balances(&self, owner: &str) -> BoxFut<BalanceInfo>;
    fn wallet_delegate(&self, owner: &str) -> BoxFut<Option<(String, u64)>>;
    fn transactions(&self, owner: &str, limit: u16) -> BoxFut<Vec<TransactionInfo>>;
    fn rpc_url(&self) -> String;
}

/// Production [`ChainSource`] over the HTTP RPC transport.
pub struct RegistryChain {
    inner: Arc<SentinelRegistry>,
}

impl RegistryChain {
    pub fn new(registry: SentinelRegistry) -> Self {
        Self {
            inner: Arc::new(registry),
        }
    }
}

impl ChainSource for RegistryChain {
    fn list_nodes(
        &self,
        limit: usize,
        country: Option<&str>,
        protocol: Option<&str>,
    ) -> BoxFut<Vec<NodeEntry>> {
        let inner = self.inner.clone();
        let country = country.map(str::to_string);
        let protocol = protocol.map(str::to_string);
        Box::pin(async move {
            inner
                .list_nodes(limit, country.as_deref(), protocol.as_deref())
                .await
        })
    }

    fn get_node(&self, address: &str) -> BoxFut<NodeEntry> {
        let inner = self.inner.clone();
        let address = address.to_string();
        Box::pin(async move { inner.get_node(&address).await })
    }

    fn health(&self) -> BoxFut<RpcStatusInfo> {
        let inner = self.inner.clone();
        Box::pin(async move { Ok(inner.health().await) })
    }

    fn wallet_balances(&self, owner: &str) -> BoxFut<BalanceInfo> {
        let inner = self.inner.clone();
        let owner = owner.to_string();
        Box::pin(async move { inner.wallet_balances(&owner).await })
    }

    fn wallet_delegate(&self, owner: &str) -> BoxFut<Option<(String, u64)>> {
        let inner = self.inner.clone();
        let owner = owner.to_string();
        Box::pin(async move { inner.wallet_delegate(&owner).await })
    }

    fn transactions(&self, owner: &str, limit: u16) -> BoxFut<Vec<TransactionInfo>> {
        let inner = self.inner.clone();
        let owner = owner.to_string();
        Box::pin(async move { inner.transactions(&owner, limit).await })
    }

    fn rpc_url(&self) -> String {
        self.inner.profile().rpc_url.clone()
    }
}

/// Production chain factory: builds an HTTP RPC reader for the given
/// network, using the operator's RPC overrides/timeout/retry settings.
pub fn chain_factory() -> crate::parts::ChainFactory {
    Arc::new(|cfg: &DvpnConfig| {
        let registry = SentinelRegistry::http(
            cfg.network,
            Duration::from_secs(cfg.rpc.timeout_secs),
            cfg.rpc.max_retries,
        )?;
        Ok(Box::new(RegistryChain::new(registry)) as Box<dyn ChainSource>)
    })
}
