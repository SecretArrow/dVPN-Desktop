//! High-level, read-only Sentinel on-chain registry.
//!
//! [`SentinelRegistry`] turns raw RPC traffic into the shared
//! `NodeEntry` / `ProviderEntry` / `BalanceInfo` / `TransactionInfo` /
//! `RpcStatusInfo` types.  Node discovery mirrors the official client:
//! `getProgramAccounts` with a discriminator memcmp at offset 0, a
//! data-size filter and (when provided) status / country memcmp filters,
//! then client-side protocol filtering and price sorting
//! (`sentinel-dvpn/internal/cli/query.go`, `FindNodeAccounts`).
//!
//! The `live` flag on nodes is computed with the exact on-chain predicate
//! (`listed_at > 0 && now < listed_at + node_listing_ttl_seconds`) using
//! the TTL from the on-chain program `Config` account, fetched the same
//! way (program-accounts scan; the config is a singleton).

use std::time::Duration;

use dvpn_shared::protocol::RpcStatusInfo;
use dvpn_shared::{
    BalanceInfo, DvpnError, ErrorKind, NetworkEnv, NodeEntry, ProviderEntry, TransactionInfo,
};
use tracing::{debug, warn};

use crate::accounts::{
    decode_config, decode_node, decode_provider, protocol_bit, ConfigAccount, CONFIG_ACCOUNT_SIZE,
    LISTING_STATUS_LISTED, NODE_ACCOUNT_SIZE, PROVIDER_ACCOUNT_SIZE,
};
use crate::network::{profile, NetworkProfile};
use crate::rpc::{Filter, SolanaClient};

/// Default transaction history page size.
pub const DEFAULT_TX_LIMIT: u16 = 25;

/// High-level Sentinel registry facade (read-only).
pub struct SentinelRegistry {
    client: SolanaClient,
}

impl SentinelRegistry {
    /// Wrap an existing client.
    pub fn new(client: SolanaClient) -> Self {
        Self { client }
    }

    /// HTTP-backed registry for a network profile.
    pub fn http(net: NetworkEnv, timeout: Duration, retries: u32) -> Result<Self, DvpnError> {
        Self::http_with_profile(profile(net), timeout, retries)
    }

    /// HTTP-backed registry with an explicit profile (app config path).
    pub fn http_with_profile(
        profile: NetworkProfile,
        timeout: Duration,
        retries: u32,
    ) -> Result<Self, DvpnError> {
        if !profile.is_fully_configured() {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "network {} is not fully configured: program id / mint missing \
                     (mainnet constants are not shipped; set them in the config)",
                    profile.name_str()
                ),
            ));
        }
        let client = SolanaClient::http(&profile, timeout, retries)?;
        Ok(Self { client })
    }

    /// Underlying Solana client (for lower-level reads).
    pub fn client(&self) -> &SolanaClient {
        &self.client
    }

    /// Network profile in use.
    pub fn profile(&self) -> &NetworkProfile {
        self.client.profile()
    }

    /// List Sentinel nodes.
    ///
    /// * RPC-side filtering (mirrors the official client): discriminator
    ///   memcmp @0, data size 337, listing status = `Listed`, and the
    ///   country memcmp when `country` is given (two letters, e.g. "DE").
    /// * Client-side filtering: `protocol` (transport name, e.g.
    ///   "wireguard") via the on-chain bitmask.
    /// * Sorting: by per-GB price, then per-hour price (ascending).
    /// * `live` uses the config TTL via the exact on-chain predicate.
    /// * `limit` caps the result (0 = unlimited).
    pub async fn list_nodes(
        &self,
        limit: usize,
        country: Option<&str>,
        protocol: Option<&str>,
    ) -> Result<Vec<NodeEntry>, DvpnError> {
        let protocol_bit_value = match protocol {
            Some(name) => protocol_bit(name).ok_or_else(|| {
                DvpnError::new(
                    ErrorKind::InvalidConfig,
                    format!(
                        "unknown protocol '{name}' (supported: wireguard, v2ray, openvpn, \
                         amneziawg, xray, hysteria2)"
                    ),
                )
            })?,
            None => 0,
        };

        let mut filters = vec![
            Filter::memcmp(0, crate::network::program_discriminator("Node")),
            Filter::data_size(NODE_ACCOUNT_SIZE),
            Filter::memcmp(72, [LISTING_STATUS_LISTED]), // listed only
        ];
        if let Some(country) = country {
            let code = parse_country(country)?;
            filters.push(Filter::memcmp(109, code));
        }

        let accounts = self
            .client
            .get_program_accounts(&self.client.profile().program_id, Some(filters))
            .await?;

        let ttl = match self.fetch_config().await {
            Ok(config) => Some(config.node_listing_ttl_seconds),
            Err(e) => {
                warn!(error = %e.message, "fetching program config failed; live flag degrades to listed_at > 0");
                None
            }
        };
        let now = chrono::Utc::now().timestamp();

        let mut nodes: Vec<NodeEntry> = Vec::with_capacity(accounts.len());
        for (address, data) in accounts {
            let node = decode_node(&data)?;
            if protocol_bit_value != 0
                && node.protocols_mask & protocol_bit_value != protocol_bit_value
            {
                continue;
            }
            let live = ttl
                .map(|ttl| node.is_live(ttl, now))
                .unwrap_or(node.listed_at > 0);
            nodes.push(node.to_entry(&address, live));
        }

        nodes.sort_by(|a, b| {
            a.prices
                .price_per_gb_base_units
                .cmp(&b.prices.price_per_gb_base_units)
                .then(
                    a.prices
                        .price_per_hour_base_units
                        .cmp(&b.prices.price_per_hour_base_units),
                )
                .then(a.address.cmp(&b.address))
        });

        if limit > 0 && nodes.len() > limit {
            nodes.truncate(limit);
        }
        debug!(count = nodes.len(), "listed sentinel nodes");
        Ok(nodes)
    }

    /// Fetch a single node by its account address.
    ///
    /// Missing or undecodable accounts map to [`ErrorKind::NodeUnavailable`].
    pub async fn get_node(&self, address: &str) -> Result<NodeEntry, DvpnError> {
        let accounts = self
            .client
            .get_multiple_accounts(&[address.to_string()])
            .await?;
        let data = accounts
            .into_iter()
            .next()
            .flatten()
            .ok_or_else(|| node_unavailable(format!("node account {address} not found")))?;
        let node = decode_node(&data)
            .map_err(|e| node_unavailable(format!("address {address}: {}", e.message)))?;
        let ttl = self
            .fetch_config()
            .await
            .map(|c| c.node_listing_ttl_seconds)
            .ok();
        let now = chrono::Utc::now().timestamp();
        let live = ttl
            .map(|ttl| node.is_live(ttl, now))
            .unwrap_or(node.listed_at > 0);
        Ok(node.to_entry(address, live))
    }

    /// List listed Sentinel providers, sorted by address for stable output.
    pub async fn list_providers(&self) -> Result<Vec<ProviderEntry>, DvpnError> {
        let filters = vec![
            Filter::memcmp(0, crate::network::program_discriminator("Provider")),
            Filter::data_size(PROVIDER_ACCOUNT_SIZE),
            Filter::memcmp(72, [LISTING_STATUS_LISTED]),
        ];
        let accounts = self
            .client
            .get_program_accounts(&self.client.profile().program_id, Some(filters))
            .await?;

        let mut providers: Vec<ProviderEntry> = Vec::with_capacity(accounts.len());
        for (address, data) in accounts {
            let provider = decode_provider(&data)?;
            providers.push(provider.to_entry(&address));
        }
        providers.sort_by(|a, b| a.address.cmp(&b.address));
        Ok(providers)
    }

    /// RPC health snapshot for the dashboard: health probe, current slot
    /// and node version.  Unhealthy endpoints still produce a status
    /// struct (with `healthy = false`) — never an error, so the monitor
    /// can trend it.
    pub async fn health(&self) -> RpcStatusInfo {
        let started = std::time::Instant::now();
        let healthy = self.client.get_health().await;
        let latency_ms = u32::try_from(started.elapsed().as_millis()).ok();

        let (slot, version) = if healthy {
            (
                self.client.get_slot().await.ok(),
                self.client.get_version().await.ok(),
            )
        } else {
            (None, None)
        };

        RpcStatusInfo {
            network: self.profile().name,
            endpoint: self.profile().rpc_url.clone(),
            healthy,
            slot,
            latency_ms,
            version,
        }
    }

    /// Wallet balances: native SOL (lamports) plus the dVPN token amount
    /// summed over every token account of the configured mint owned by
    /// `owner`.
    pub async fn wallet_balances(&self, owner: &str) -> Result<BalanceInfo, DvpnError> {
        let sol_lamports = self.client.get_balance(owner).await?;
        let token_accounts = self
            .client
            .get_token_accounts_by_owner(owner, &self.profile().mint)
            .await?;
        let dvpn_base_units: u64 = token_accounts
            .iter()
            .map(|t| t.amount)
            .fold(0u64, |acc, x| acc.saturating_add(x));
        Ok(BalanceInfo {
            sol_lamports,
            dvpn_base_units,
            dvpn_decimals: self.profile().token_decimals,
            owner: owner.to_string(),
        })
    }

    /// Amount currently approved to a delegate across the owner's dVPN
    /// token accounts, and who the delegate is.  `None` when nothing is
    /// delegated.  The Windows wallet status page surfaces this as
    /// `delegate_approved_base_units`.
    pub async fn wallet_delegate(&self, owner: &str) -> Result<Option<(String, u64)>, DvpnError> {
        let token_accounts = self
            .client
            .get_token_accounts_by_owner(owner, &self.profile().mint)
            .await?;
        for account in token_accounts {
            if let Some(delegate) = &account.delegate {
                if account.delegated_amount > 0 {
                    return Ok(Some((delegate.clone(), account.delegated_amount)));
                }
            }
        }
        Ok(None)
    }

    /// Recent transactions involving `owner` (newest first).
    pub async fn transactions(
        &self,
        owner: &str,
        limit: u16,
    ) -> Result<Vec<TransactionInfo>, DvpnError> {
        let limit = if limit == 0 { DEFAULT_TX_LIMIT } else { limit };
        self.client.get_signatures_for_address(owner, limit).await
    }

    /// On-chain program configuration (singleton account, discovered via a
    /// discriminator + size scan instead of PDA derivation).
    pub async fn fetch_config(&self) -> Result<ConfigAccount, DvpnError> {
        let filters = vec![
            Filter::memcmp(0, crate::network::program_discriminator("Config")),
            Filter::data_size(CONFIG_ACCOUNT_SIZE),
        ];
        let accounts = self
            .client
            .get_program_accounts(&self.client.profile().program_id, Some(filters))
            .await?;
        let (_, data) = accounts.into_iter().next().ok_or_else(|| {
            DvpnError::new(
                ErrorKind::RpcUnavailable,
                "program config account not found — program not initialized?",
            )
            .retryable(true)
        })?;
        let config = decode_config(&data)?;
        Ok(config)
    }
}

fn node_unavailable(message: impl Into<String>) -> DvpnError {
    DvpnError::new(ErrorKind::NodeUnavailable, message).with_source("dvpn-solana/registry")
}

/// Parse a two-letter country code into its on-chain form (mirrors
/// `program.ParseCountry`: strict uppercase A-Z, we accept lower case).
fn parse_country(country: &str) -> Result<[u8; 2], DvpnError> {
    let upper = country.trim().to_ascii_uppercase();
    let bytes = upper.as_bytes();
    if bytes.len() == 2 && bytes.iter().all(u8::is_ascii_uppercase) {
        Ok([bytes[0], bytes[1]])
    } else {
        Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("country must be a two-letter ISO code, got '{country}'"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::{ConfigAccountRaw, NodeAccountRaw, ProviderAccountRaw};
    use crate::network::program_discriminator;
    use crate::rpc::RpcTransport;
    use async_trait::async_trait;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    use serde_json::{json, Value};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct MockTransport {
        responses: Mutex<VecDeque<Result<Value, DvpnError>>>,
        calls: Mutex<Vec<(String, Value)>>,
    }

    impl MockTransport {
        fn with(responses: Vec<Result<Value, DvpnError>>) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            })
        }

        fn calls(&self) -> Vec<(String, Value)> {
            self.calls.lock().unwrap().clone()
        }

        fn params_of(&self, idx: usize) -> Value {
            self.calls()[idx].1.clone()
        }
    }

    #[async_trait]
    impl RpcTransport for MockTransport {
        async fn request(&self, method: &str, params: Value) -> Result<Value, DvpnError> {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_string(), params));
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(DvpnError::new(ErrorKind::RpcUnavailable, "mock empty")))
        }
    }

    fn registry(transport: Arc<MockTransport>) -> SentinelRegistry {
        let client = SolanaClient::new(transport, profile(NetworkEnv::Devnet));
        SentinelRegistry::new(client)
    }

    fn node_data(
        price_gb: u64,
        price_hour: u64,
        protocols: u32,
        country: &[u8; 2],
        listed_at: i64,
    ) -> Vec<u8> {
        let mut uri = [0u8; 128];
        let endpoint = b"https://node.example.com";
        uri[..endpoint.len()].copy_from_slice(endpoint);
        let raw = NodeAccountRaw {
            node_id: [0x11; 32],
            owner: [0x22; 32],
            status: crate::accounts::LISTING_STATUS_LISTED,
            listed_at,
            channel_price_per_gb: price_gb,
            channel_price_per_hour: price_hour,
            lease_price_per_hour: 1,
            protocols,
            country: *country,
            uri_len: endpoint.len() as u8,
            uri,
            bond: 0,
            revenue: 0,
            fees_accrued: 0,
            rent_recipient: [0x33; 32],
            opened_at: 1_600_000_000,
            bump: 255,
            reserved: [0; 32],
        };
        let mut data = program_discriminator("Node").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        data
    }

    fn valid_addr(seed: u8) -> String {
        bs58::encode([seed; 32]).into_string()
    }

    fn gpa_response(accounts: Vec<(String, Vec<u8>)>) -> Result<Value, DvpnError> {
        let arr: Vec<Value> = accounts
            .into_iter()
            .map(|(pk, data)| {
                json!({
                    "pubkey": pk,
                    "account": { "data": [BASE64.encode(data), "base64"] }
                })
            })
            .collect();
        Ok(Value::Array(arr))
    }

    fn ok(v: Value) -> Result<Value, DvpnError> {
        Ok(v)
    }

    #[test]
    fn country_parsing() {
        assert_eq!(parse_country("de").unwrap(), *b"DE");
        assert_eq!(parse_country(" US ").unwrap(), *b"US");
        assert!(parse_country("usa").is_err());
        assert!(parse_country("D1").is_err());
        assert!(parse_country("").is_err());
    }

    #[tokio::test]
    async fn http_registry_requires_configured_profile() {
        let err = match SentinelRegistry::http_with_profile(
            profile(NetworkEnv::Mainnet),
            Duration::from_secs(5),
            1,
        ) {
            Err(e) => e,
            Ok(_) => panic!("mainnet without program id / mint must be rejected"),
        };
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        assert!(err.message.contains("not fully configured"));
    }

    #[tokio::test]
    async fn list_nodes_filters_sorts_and_fills_live() {
        // 1) config scan, 2) node scan
        let config = ConfigAccountRaw {
            authority: [1; 32],
            pending_authority: [0; 32],
            mint: [2; 32],
            decimals: 9,
            vault: [3; 32],
            treasury: [4; 32],
            fee_bps: 25,
            min_node_bond: 1,
            min_provider_bond: 1,
            unbonding_seconds: 3600,
            channel_close_grace_seconds: 300,
            lease_close_grace_seconds: 300,
            node_listing_ttl_seconds: 3600,
            paused_mask: 0,
            bump: 253,
            fees_accrued: 0,
            reserved: [0; 64],
        };
        let mut config_data = program_discriminator("Config").to_vec();
        config_data.extend_from_slice(&borsh::to_vec(&config).unwrap());
        let config_response = gpa_response(vec![(
            "Config11111111111111111111111111111111111111".into(),
            config_data,
        )]);

        let now = chrono::Utc::now().timestamp();
        let nodes = vec![
            (
                "ExpensiveNode1111111111111111111111111111111".to_string(),
                node_data(
                    9_000,
                    90,
                    crate::accounts::PROTOCOL_WIREGUARD,
                    b"US",
                    now - 10,
                ),
            ),
            (
                "CheapNode1111111111111111111111111111111111111".to_string(),
                node_data(
                    1_000,
                    10,
                    crate::accounts::PROTOCOL_WIREGUARD,
                    b"DE",
                    now - 10,
                ),
            ),
            (
                "V2RayOnly111111111111111111111111111111111111".to_string(),
                node_data(2_000, 20, crate::accounts::PROTOCOL_V2RAY, b"DE", now - 10),
            ),
            (
                "StaleNode1111111111111111111111111111111111111".to_string(),
                node_data(
                    3_000,
                    30,
                    crate::accounts::PROTOCOL_WIREGUARD,
                    b"DE",
                    now - 100_000,
                ),
            ),
        ];
        let node_response = gpa_response(nodes);

        // Call 0 = node scan, call 1 = config scan (for the live TTL).
        let mock = MockTransport::with(vec![node_response, config_response]);
        let reg = registry(mock.clone());

        let listed = reg.list_nodes(0, None, Some("wireguard")).await.unwrap();
        // v2ray-only node filtered out by protocol; stale node kept but not live.
        assert_eq!(listed.len(), 3);
        assert_eq!(
            listed[0].address,
            "CheapNode1111111111111111111111111111111111111"
        );
        assert_eq!(
            listed[1].address,
            "StaleNode1111111111111111111111111111111111111"
        );
        assert!(listed[0].live);
        assert!(
            !listed[1].live,
            "listed_at 100000s ago with 3600s TTL must be dead"
        );
        assert_eq!(listed[0].country, "DE");
        assert_eq!(listed[0].prices.price_per_gb_base_units, 1_000);
        assert_eq!(listed[0].endpoint, "https://node.example.com");
        assert!(listed.iter().all(|n| n.status == "Active"));

        // RPC filters: discriminator @0 + size + listed status (+ no country).
        let node_params = mock.params_of(0);
        assert_eq!(node_params[0], crate::network::DEVNET_PROGRAM_ID);
        let filters = &node_params[1]["filters"];
        assert_eq!(filters[0]["memcmp"]["offset"], 0);
        assert_eq!(
            filters[0]["memcmp"]["bytes"],
            BASE64.encode(program_discriminator("Node"))
        );
        assert_eq!(filters[1]["dataSize"], 337);
        assert_eq!(filters[2]["memcmp"]["offset"], 72);
    }

    #[tokio::test]
    async fn list_nodes_with_country_filter_pushes_memcmp() {
        // Call 0: node scan; call 1: config scan fails (RpcUnavailable) →
        // live falls back to listed_at > 0.
        let node_scan = gpa_response(vec![(
            "GermanNode11111111111111111111111111111111111".to_string(),
            node_data(1, 1, 0, b"DE", 1_700_000_000),
        )]);
        let mock = MockTransport::with(vec![
            node_scan,
            Err(DvpnError::new(ErrorKind::RpcUnavailable, "config missing").retryable(true)),
        ]);
        let reg = registry(mock.clone());

        let listed = reg.list_nodes(10, Some("de"), None).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].country, "DE");
        // live falls back when config unavailable
        assert!(listed[0].live, "listed_at > 0 keeps fallback live=true");

        let node_params = mock.params_of(0);
        let filters = &node_params[1]["filters"];
        assert_eq!(filters[3]["memcmp"]["offset"], 109);
        assert_eq!(filters[3]["memcmp"]["bytes"], BASE64.encode(*b"DE"));
    }

    #[tokio::test]
    async fn list_nodes_limit_applies_after_sort() {
        let node_scan = gpa_response(vec![
            (
                "A111111111111111111111111111111111111111111".to_string(),
                node_data(5, 5, 0, b"US", 1),
            ),
            (
                "B111111111111111111111111111111111111111111".to_string(),
                node_data(1, 1, 0, b"US", 1),
            ),
            (
                "C111111111111111111111111111111111111111111".to_string(),
                node_data(3, 3, 0, b"US", 1),
            ),
        ]);
        let mock = MockTransport::with(vec![
            node_scan,
            Err(DvpnError::new(ErrorKind::RpcUnavailable, "no config").retryable(true)),
        ]);
        let reg = registry(mock);

        let top2 = reg.list_nodes(2, None, None).await.unwrap();
        assert_eq!(top2.len(), 2);
        assert_eq!(
            top2[0].address,
            "B111111111111111111111111111111111111111111"
        );
        assert_eq!(
            top2[1].address,
            "C111111111111111111111111111111111111111111"
        );
    }

    #[tokio::test]
    async fn list_nodes_rejects_unknown_protocol() {
        let mock = MockTransport::with(vec![]);
        let reg = registry(mock.clone());
        let err = reg
            .list_nodes(0, None, Some("carrier-pigeon"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        assert!(mock.calls().is_empty());
    }

    #[tokio::test]
    async fn get_node_missing_is_node_unavailable() {
        let mock = MockTransport::with(vec![Ok(json!({ "value": [null] }))]);
        let reg = registry(mock);
        let err = reg.get_node(&valid_addr(0x0A)).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::NodeUnavailable);
    }

    #[tokio::test]
    async fn get_node_decodes() {
        let data = node_data(
            7,
            8,
            crate::accounts::PROTOCOL_HYSTERIA2,
            b"SG",
            1_700_000_000,
        );
        let mock = MockTransport::with(vec![
            Ok(json!({ "value": [ { "data": [BASE64.encode(data), "base64"] } ] })),
            gpa_response(vec![]), // config scan fails → fallback
        ]);
        let reg = registry(mock);
        let node = reg.get_node(&valid_addr(0x0B)).await.unwrap();
        assert_eq!(node.id, hex::encode([0x11u8; 32]));
        assert_eq!(node.country, "SG");
        assert_eq!(node.protocols, vec!["hysteria2".to_string()]);
    }

    #[tokio::test]
    async fn get_node_wrong_discriminator_is_node_unavailable() {
        // Provider bytes at a node address → decode error → NodeUnavailable.
        let raw = ProviderAccountRaw {
            provider_id: [1; 32],
            owner: [2; 32],
            status: 1,
            uri_len: 0,
            uri: [0; 128],
            bond: 0,
            revenue: 0,
            fees_accrued: 0,
            balance: 0,
            open_plans: 0,
            open_leases: 0,
            rent_recipient: [3; 32],
            opened_at: 0,
            bump: 1,
            reserved: [0; 32],
        };
        let mut data = program_discriminator("Provider").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        let mock = MockTransport::with(vec![Ok(json!({ "value": [
            { "data": [BASE64.encode(data), "base64"] }
        ] }))]);
        let reg = registry(mock);
        let err = reg.get_node(&valid_addr(0x0A)).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::NodeUnavailable);
    }

    #[tokio::test]
    async fn list_providers_decodes_and_sorts() {
        let raw = ProviderAccountRaw {
            provider_id: [0x44; 32],
            owner: [0x55; 32],
            status: 1,
            uri_len: 0,
            uri: [0; 128],
            bond: 1,
            revenue: 2,
            fees_accrued: 3,
            balance: 4,
            open_plans: 9,
            open_leases: 13,
            rent_recipient: [0x66; 32],
            opened_at: 1_600_000_000,
            bump: 1,
            reserved: [0; 32],
        };
        let mut data = program_discriminator("Provider").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());

        let mock = MockTransport::with(vec![gpa_response(vec![(
            "ProvAAA1111111111111111111111111111111111111".to_string(),
            data,
        )])]);
        let reg = registry(mock);

        let providers = reg.list_providers().await.unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].nodes, 9);
        assert_eq!(providers[0].leases, 13);
        assert_eq!(providers[0].status, "Active");
    }

    #[tokio::test]
    async fn health_snapshot_reports_unhealthy_without_error() {
        let mock =
            MockTransport::with(vec![Err(DvpnError::new(ErrorKind::RpcUnavailable, "down"))]);
        let reg = registry(mock);
        let status = reg.health().await;
        assert!(!status.healthy);
        assert_eq!(status.network, NetworkEnv::Devnet);
        assert_eq!(status.endpoint, crate::network::DEVNET_RPC_URL);
        assert!(status.slot.is_none());
        assert!(status.version.is_none());

        let mock2 = MockTransport::with(vec![
            Ok(json!("ok")),
            Ok(json!(12345)),
            Ok(json!({ "solana-core": "2.0.1" })),
        ]);
        let reg2 = registry(mock2);
        let status2 = reg2.health().await;
        assert!(status2.healthy);
        assert_eq!(status2.slot, Some(12345));
        assert_eq!(status2.version.as_deref(), Some("2.0.1"));
        assert!(status2.latency_ms.is_some());
    }

    #[tokio::test]
    async fn wallet_balances_sum_token_accounts() {
        // 1) getBalance, 2) getTokenAccountsByOwner
        let mut token = vec![0u8; 165];
        token[64..72].copy_from_slice(&3_000_000u64.to_le_bytes());
        let mut token2 = token.clone();
        token2[64..72].copy_from_slice(&2_000_000u64.to_le_bytes());

        let mock = MockTransport::with(vec![
            Ok(json!({ "context": { "slot": 1 }, "value": 500_000_000 })),
            Ok(json!({ "value": [
                { "pubkey": "Ta11111111111111111111111111111111111111111",
                  "account": { "data": [BASE64.encode(&token), "base64"] } },
                { "pubkey": "Tb11111111111111111111111111111111111111111",
                  "account": { "data": [BASE64.encode(&token2), "base64"] } },
            ] })),
        ]);
        let reg = registry(mock.clone());

        let balances = reg
            .wallet_balances(crate::network::DEVNET_PROGRAM_ID)
            .await
            .unwrap();
        assert_eq!(balances.sol_lamports, 500_000_000);
        assert_eq!(balances.dvpn_base_units, 5_000_000);
        assert_eq!(balances.dvpn_decimals, 9);
        assert_eq!(balances.owner, crate::network::DEVNET_PROGRAM_ID);

        // Call 2 is getTokenAccountsByOwner with the profile mint.
        let params = mock.params_of(1);
        assert_eq!(mock.calls()[1].0, "getTokenAccountsByOwner");
        assert_eq!(params[1]["mint"], crate::network::DEVNET_MINT);
    }

    #[tokio::test]
    async fn wallet_delegate_reports_approved_amount() {
        let mut token = vec![0u8; 165];
        token[64..72].copy_from_slice(&1_000u64.to_le_bytes());
        token[72..76].copy_from_slice(&1u32.to_le_bytes());
        token[76..108].copy_from_slice(&[0xAB; 32]);
        token[121..129].copy_from_slice(&777_000u64.to_le_bytes());

        let mock = MockTransport::with(vec![
            Ok(json!({ "context": { "slot": 1 }, "value": 0 })),
            Ok(json!({ "value": [
                { "pubkey": "Ta11111111111111111111111111111111111111111",
                  "account": { "data": [BASE64.encode(&token), "base64"] } },
            ] })),
        ]);
        let reg = registry(mock);

        let balances = reg
            .wallet_balances(crate::network::DEVNET_PROGRAM_ID)
            .await
            .unwrap();
        assert_eq!(balances.dvpn_base_units, 1_000);

        // Reuse another mock round for the delegate query.
        let mock2 = MockTransport::with(vec![Ok(json!({ "value": [
                { "pubkey": "Ta11111111111111111111111111111111111111111",
                  "account": { "data": [BASE64.encode(&token), "base64"] } },
            ] }))]);
        let reg2 = registry(mock2);
        let delegated = reg2
            .wallet_delegate(crate::network::DEVNET_PROGRAM_ID)
            .await
            .unwrap();
        let (delegate, amount) = delegated.expect("delegation expected");
        assert_eq!(delegate, bs58::encode([0xABu8; 32]).into_string());
        assert_eq!(amount, 777_000);
    }

    #[tokio::test]
    async fn transactions_maps_to_transaction_info() {
        let mock = MockTransport::with(vec![Ok(json!([
            { "signature": "sig1", "slot": 10, "blockTime": 1700000001, "err": null }
        ]))]);
        let reg = registry(mock.clone());
        let txs = reg
            .transactions(crate::network::DEVNET_PROGRAM_ID, 0)
            .await
            .unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].status, "confirmed");
        assert_eq!(txs[0].block_time, Some(1700000001));
        // limit 0 falls back to the default
        assert_eq!(mock.calls()[0].0, "getSignaturesForAddress");
        assert_eq!(mock.params_of(0)[1]["limit"], DEFAULT_TX_LIMIT);
    }

    #[tokio::test]
    async fn fetch_config_returns_program_config() {
        let raw = ConfigAccountRaw {
            authority: [1; 32],
            pending_authority: [0; 32],
            mint: [9; 32],
            decimals: 9,
            vault: [3; 32],
            treasury: [4; 32],
            fee_bps: 100,
            min_node_bond: 1,
            min_provider_bond: 1,
            unbonding_seconds: 3600,
            channel_close_grace_seconds: 300,
            lease_close_grace_seconds: 300,
            node_listing_ttl_seconds: 7200,
            paused_mask: 0,
            bump: 1,
            fees_accrued: 0,
            reserved: [0; 64],
        };
        let mut data = program_discriminator("Config").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        let mock = MockTransport::with(vec![gpa_response(vec![(
            "Config11111111111111111111111111111111111111".to_string(),
            data,
        )])]);
        let reg = registry(mock);
        let config = reg.fetch_config().await.unwrap();
        assert_eq!(config.node_listing_ttl_seconds, 7200);
        assert_eq!(config.decimals, 9);
        assert_eq!(config.mint, bs58::encode([9u8; 32]).into_string());
    }

    #[tokio::test]
    async fn config_missing_is_retryable_rpc_error() {
        let mock = MockTransport::with(vec![gpa_response(vec![])]);
        let reg = registry(mock);
        let err = reg.fetch_config().await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::RpcUnavailable);
        assert!(err.retryable);
    }

    #[tokio::test]
    async fn config_failure_degrades_gracefully() {
        // Node scan succeeds; config fetch fails → live falls back.
        let mock = MockTransport::with(vec![
            gpa_response(vec![(
                "ANode111111111111111111111111111111111111111".to_string(),
                node_data(1, 1, 0, b"US", 1_500_000_000),
            )]),
            Err(DvpnError::new(ErrorKind::RpcUnavailable, "no config").retryable(true)),
        ]);
        let reg = registry(mock);
        let nodes = reg.list_nodes(0, None, None).await.unwrap();
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].live, "fallback heuristic: listed_at > 0");
    }

    #[test]
    fn default_tx_limit_sane() {
        assert!(DEFAULT_TX_LIMIT > 0 && DEFAULT_TX_LIMIT <= 1000);
    }
}
