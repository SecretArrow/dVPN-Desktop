//! JSON-RPC 2.0 transport and the Solana RPC methods this project needs.
//!
//! * [`RpcTransport`] — pluggable async JSON-RPC transport trait.
//! * [`HttpRpc`] — reqwest-backed implementation: timeouts, retries with
//!   exponential backoff, JSON-RPC error mapping (all failures surface as
//!   [`ErrorKind::RpcUnavailable`], which is retryable from the caller's
//!   point of view).
//! * [`SolanaClient`] — typed, read-only Solana calls on top of a transport.
//!
//! Commitment level is fixed to `confirmed`, mirroring the official client
//! default (`sentinel-go-sdk/cli/rpc.go`: `DefaultRPCConfig`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use dvpn_shared::{DvpnError, ErrorKind, TransactionInfo};
use serde_json::{json, Value};
use tracing::debug;

use crate::accounts::{decode_token_account, TokenAccountState};
use crate::network::NetworkProfile;

/// Commitment used for every call (official client default).
pub const COMMITMENT: &str = "confirmed";
/// First backoff delay between HTTP retry attempts.
pub const RETRY_BACKOFF_START: Duration = Duration::from_millis(250);
/// Upper bound for a single backoff sleep.
pub const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(4);

/// getProgramAccounts filter, serialized to the Solana RPC JSON format.
///
/// `Memcmp.bytes` is emitted base64-encoded (the RPC also accepts base58;
/// base64 was chosen here so raw on-chain field bytes round-trip unchanged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    /// Compare raw account data bytes at `offset`.
    Memcmp { offset: u64, bytes: Vec<u8> },
    /// Match accounts whose data is exactly `size` bytes.
    DataSize(u64),
}

impl Filter {
    /// Compare raw account data bytes at `offset`.
    pub fn memcmp(offset: u64, bytes: impl Into<Vec<u8>>) -> Self {
        Self::Memcmp {
            offset,
            bytes: bytes.into(),
        }
    }

    /// Match accounts whose data is exactly `size` bytes.
    pub fn data_size(size: u64) -> Self {
        Self::DataSize(size)
    }

    /// RPC JSON representation: `{"memcmp":{"offset":N,"bytes":"<base64>"}}`
    /// or `{"dataSize":N}`.
    pub fn to_json(&self) -> Value {
        match self {
            Self::Memcmp { offset, bytes } => json!({
                "memcmp": {
                    "offset": offset,
                    "bytes": BASE64.encode(bytes),
                }
            }),
            Self::DataSize(size) => json!({ "dataSize": size }),
        }
    }
}

/// Pluggable async JSON-RPC 2.0 transport.
///
/// `request` sends the envelope and returns the `result` field on success;
/// JSON-RPC error objects and transport failures surface as [`DvpnError`].
#[async_trait]
pub trait RpcTransport: Send + Sync {
    async fn request(&self, method: &str, params: Value) -> Result<Value, DvpnError>;
}

/// HTTP JSON-RPC transport over reqwest with timeout, retry and exponential
/// backoff (250ms * 2^attempt, capped).
pub struct HttpRpc {
    base_url: String,
    timeout: Duration,
    retries: u32,
    client: reqwest::Client,
    next_id: AtomicU64,
}

impl HttpRpc {
    /// Build the transport.  `retries` counts RETRIES after the initial
    /// attempt (0 = single attempt).  `timeout` bounds every HTTP request
    /// including connection and body read.
    pub fn new(
        base_url: impl Into<String>,
        timeout: Duration,
        retries: u32,
    ) -> Result<Self, DvpnError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| rpc_unavailable(format!("building http client: {e}"), true))?;
        Ok(Self {
            base_url: base_url.into(),
            timeout,
            retries,
            client,
            next_id: AtomicU64::new(1),
        })
    }

    /// Configured endpoint.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Configured per-request timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Configured retry count.
    pub fn retries(&self) -> u32 {
        self.retries
    }

    /// JSON-RPC 2.0 request envelope.
    fn request_body(&self, method: &str, params: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": self.next_id.fetch_add(1, Ordering::Relaxed),
            "method": method,
            "params": params,
        })
    }

    /// One HTTP attempt: returns the `result` field or a classified error.
    async fn post_once(&self, body: &Value) -> Result<Value, DvpnError> {
        let resp = self
            .client
            .post(&self.base_url)
            .json(body)
            .send()
            .await
            .map_err(|e| rpc_unavailable(format!("transport error: {e}"), true))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| rpc_unavailable(format!("reading response body: {e}"), true))?;

        if !status.is_success() {
            let retry = status.as_u16() == 429 || status.is_server_error();
            let code = status.as_u16();
            let snippet = truncate(&text, 200);
            return Err(rpc_unavailable(
                format!("http {code} from rpc endpoint: {snippet}"),
                retry,
            ));
        }

        let v: Value = serde_json::from_str(&text)
            .map_err(|e| rpc_unavailable(format!("malformed json-rpc response: {e}"), false))?;

        parse_response(&v)
    }
}

/// Extract `result` or turn the JSON-RPC `error` object into a `DvpnError`.
fn parse_response(v: &Value) -> Result<Value, DvpnError> {
    if let Some(err) = v.get("error") {
        if !err.is_null() {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown rpc error");
            return Err(rpc_unavailable(
                format!("json-rpc error {code}: {message}"),
                false,
            ));
        }
    }
    match v.get("result") {
        Some(result) => Ok(result.clone()),
        None => Err(rpc_unavailable(
            "json-rpc response missing result field",
            false,
        )),
    }
}

#[async_trait]
impl RpcTransport for HttpRpc {
    async fn request(&self, method: &str, params: Value) -> Result<Value, DvpnError> {
        let body = self.request_body(method, params);
        let started = std::time::Instant::now();
        let mut attempt: u32 = 0;
        loop {
            match self.post_once(&body).await {
                Ok(result) => {
                    debug!(
                        method = method,
                        latency_ms = started.elapsed().as_millis() as u64,
                        attempt = attempt,
                        "rpc ok"
                    );
                    return Ok(result);
                }
                Err(e) if e.retryable && attempt < self.retries => {
                    let backoff = backoff_for(attempt);
                    debug!(
                        method = method,
                        attempt = attempt,
                        backoff_ms = backoff.as_millis() as u64,
                        error = %e.message,
                        "rpc retry"
                    );
                    tokio::time::sleep(backoff).await;
                    attempt += 1;
                }
                Err(e) => {
                    debug!(
                        method = method,
                        latency_ms = started.elapsed().as_millis() as u64,
                        attempt = attempt,
                        "rpc failed"
                    );
                    return Err(e.with_source("dvpn-solana"));
                }
            }
        }
    }
}

/// Exponential backoff for retry `attempt` (0-based), capped.
fn backoff_for(attempt: u32) -> Duration {
    let shift = attempt.min(16) as u32;
    let raw = RETRY_BACKOFF_START.as_millis() as u64;
    let scaled = raw.saturating_mul(1u64 << shift);
    Duration::from_millis(scaled.min(RETRY_BACKOFF_MAX.as_millis() as u64))
}

fn rpc_unavailable(message: impl Into<String>, retryable: bool) -> DvpnError {
    DvpnError::new(ErrorKind::RpcUnavailable, message).retryable(retryable)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let cut = s
            .char_indices()
            .take(max)
            .map(|(i, _)| i)
            .last()
            .unwrap_or(0);
        format!("{}…", &s[..cut])
    }
}

/// Epoch information from `getEpochInfo`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EpochInfo {
    pub absolute_slot: u64,
    pub block_height: u64,
    pub slot_index: u64,
    pub slots_in_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_count: Option<u64>,
}

/// Typed, read-only Solana JSON-RPC facade bound to one network profile.
pub struct SolanaClient {
    transport: Arc<dyn RpcTransport>,
    profile: NetworkProfile,
}

impl SolanaClient {
    /// Bind a custom transport (tests, alternate transports).
    pub fn new(transport: Arc<dyn RpcTransport>, profile: NetworkProfile) -> Self {
        Self { transport, profile }
    }

    /// HTTP transport bound to the profile's RPC endpoint.
    pub fn http(
        profile: &NetworkProfile,
        timeout: Duration,
        retries: u32,
    ) -> Result<Self, DvpnError> {
        let transport = Arc::new(HttpRpc::new(&profile.rpc_url, timeout, retries)?);
        Ok(Self::new(transport, profile.clone()))
    }

    /// Network profile in use.
    pub fn profile(&self) -> &NetworkProfile {
        &self.profile
    }

    /// Underlying transport (for diagnostics).
    pub fn transport(&self) -> &Arc<dyn RpcTransport> {
        &self.transport
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, DvpnError> {
        let started = std::time::Instant::now();
        let result = self.transport.request(method, params).await;
        debug!(
            method = method,
            latency_ms = started.elapsed().as_millis() as u64,
            "solana call"
        );
        result
    }

    /// Balance of a native account in lamports.
    pub async fn get_balance(&self, pubkey: &str) -> Result<u64, DvpnError> {
        validate_address(pubkey)?;
        let result = self
            .call("getBalance", json!([pubkey, { "commitment": COMMITMENT }]))
            .await?;
        let value = result
            .get("value")
            .ok_or_else(|| rpc_unavailable("getBalance response missing value", false))?;
        u64_from_json(value, "balance")
    }

    /// Token-2022 accounts of `owner` holding `mint`, with parsed state
    /// (amount, delegate, delegated amount).
    pub async fn get_token_accounts_by_owner(
        &self,
        owner: &str,
        mint: &str,
    ) -> Result<Vec<TokenAccountState>, DvpnError> {
        validate_address(owner)?;
        validate_address(mint)?;
        let result = self
            .call(
                "getTokenAccountsByOwner",
                json!([
                    owner,
                    { "mint": mint },
                    { "encoding": "base64", "commitment": COMMITMENT },
                ]),
            )
            .await?;
        let value = result
            .get("value")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                rpc_unavailable("getTokenAccountsByOwner response missing value", false)
            })?;

        let mut out = Vec::with_capacity(value.len());
        for entry in value {
            let address = entry
                .get("pubkey")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let data = account_data_base64(entry.get("account"))?;
            let state = decode_token_account(&data).map_err(|e| {
                rpc_unavailable(
                    format!("decoding token account {address}: {}", e.message),
                    false,
                )
            })?;
            out.push(TokenAccountState {
                address,
                amount: state.amount,
                delegate: state.delegate.clone(),
                delegated_amount: state.delegated_amount,
                data_len: state.data_len,
            });
        }
        Ok(out)
    }

    /// Accounts owned by a program, decoded: `(pubkey, raw data)` pairs.
    ///
    /// Filters are emitted in the official client's order (discriminator
    /// memcmp first, then data size, then caller filters).
    pub async fn get_program_accounts(
        &self,
        program_id: &str,
        filters: Option<Vec<Filter>>,
    ) -> Result<Vec<(String, Vec<u8>)>, DvpnError> {
        validate_address(program_id)?;
        let mut filter_json = Vec::new();
        if let Some(filters) = &filters {
            for f in filters {
                filter_json.push(f.to_json());
            }
        }
        let mut opts = json!({ "encoding": "base64", "commitment": COMMITMENT });
        if !filter_json.is_empty() {
            opts["filters"] = Value::Array(filter_json);
        }
        let result = self
            .call("getProgramAccounts", json!([program_id, opts]))
            .await?;
        let accounts = result
            .as_array()
            .ok_or_else(|| rpc_unavailable("getProgramAccounts response is not an array", false))?;

        let mut out = Vec::with_capacity(accounts.len());
        for entry in accounts {
            let pubkey = entry
                .get("pubkey")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let data = account_data_base64(entry.get("account"))?;
            out.push((pubkey, data));
        }
        Ok(out)
    }

    /// Raw data of up to 100 accounts; `None` where the account does not exist.
    pub async fn get_multiple_accounts(
        &self,
        pubkeys: &[String],
    ) -> Result<Vec<Option<Vec<u8>>>, DvpnError> {
        for key in pubkeys {
            validate_address(key)?;
        }
        if pubkeys.is_empty() {
            return Ok(Vec::new());
        }
        let result = self
            .call(
                "getMultipleAccounts",
                json!([pubkeys, { "encoding": "base64", "commitment": COMMITMENT }]),
            )
            .await?;
        let value = result
            .get("value")
            .and_then(Value::as_array)
            .ok_or_else(|| rpc_unavailable("getMultipleAccounts response missing value", false))?;

        let mut out = Vec::with_capacity(value.len());
        for entry in value {
            if entry.is_null() {
                out.push(None);
            } else {
                out.push(Some(account_data_base64(Some(entry))?));
            }
        }
        Ok(out)
    }

    /// Recent transaction signatures involving `address`, newest first.
    ///
    /// `fee_lamports` stays 0: `getSignaturesForAddress` does not report
    /// fees (that would need per-signature `getTransaction` calls).
    pub async fn get_signatures_for_address(
        &self,
        address: &str,
        limit: u16,
    ) -> Result<Vec<TransactionInfo>, DvpnError> {
        validate_address(address)?;
        let limit = limit.clamp(1, 1000);
        let result = self
            .call(
                "getSignaturesForAddress",
                json!([address, { "limit": limit }]),
            )
            .await?;
        let sigs = result.as_array().ok_or_else(|| {
            rpc_unavailable("getSignaturesForAddress response is not an array", false)
        })?;

        let mut out = Vec::with_capacity(sigs.len());
        for s in sigs {
            let signature = s
                .get("signature")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let slot = s.get("slot").and_then(Value::as_u64).unwrap_or(0);
            let block_time = s.get("blockTime").and_then(Value::as_i64);
            let err = s.get("err");
            let (status, error) = match err {
                None | Some(Value::Null) => ("confirmed".to_string(), None),
                Some(e) => ("failed".to_string(), Some(compact_json(e))),
            };
            out.push(TransactionInfo {
                signature,
                block_time,
                status,
                fee_lamports: 0,
                slot,
                error,
            });
        }
        Ok(out)
    }

    /// Current slot at `confirmed` commitment.
    pub async fn get_slot(&self) -> Result<u64, DvpnError> {
        let result = self
            .call("getSlot", json!([{ "commitment": COMMITMENT }]))
            .await?;
        u64_from_json(&result, "slot")
    }

    /// Current epoch progress.
    pub async fn get_epoch_info(&self) -> Result<EpochInfo, DvpnError> {
        let result = self
            .call("getEpochInfo", json!([{ "commitment": COMMITMENT }]))
            .await?;
        let field = |name: &str| -> Result<u64, DvpnError> {
            let v = result
                .get(name)
                .ok_or_else(|| rpc_unavailable(format!("getEpochInfo missing {name}"), false))?;
            u64_from_json(v, name)
        };
        Ok(EpochInfo {
            absolute_slot: field("absolute_slot")?,
            block_height: field("block_height")?,
            slot_index: field("slot_index")?,
            slots_in_epoch: field("slots_in_epoch")?,
            transaction_count: result.get("transactionCount").and_then(|v| {
                if v.is_null() {
                    None
                } else {
                    v.as_u64()
                }
            }),
        })
    }

    /// RPC node software version (e.g. `1.18.15`).
    pub async fn get_version(&self) -> Result<String, DvpnError> {
        let result = self.call("getVersion", json!([])).await?;
        let core = result
            .get("solana-core")
            .and_then(Value::as_str)
            .ok_or_else(|| rpc_unavailable("getVersion response missing solana-core", false))?;
        Ok(core.to_string())
    }

    /// RPC health probe.  Unreachable endpoint or an unhealthy node both
    /// yield `false` — that is the point of a health check.
    pub async fn get_health(&self) -> bool {
        self.call("getHealth", json!([])).await.is_ok()
    }
}

/// Decode the base64 data field of an account-info style JSON object:
/// `{"data": ["<base64>", "base64"], ...}`.
fn account_data_base64(account: Option<&Value>) -> Result<Vec<u8>, DvpnError> {
    let account =
        account.ok_or_else(|| rpc_unavailable("account object missing in response", false))?;
    let data = account
        .get("data")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| rpc_unavailable("account data field missing in response", false))?;
    let encoded = data
        .first()
        .and_then(Value::as_str)
        .ok_or_else(|| rpc_unavailable("account data is not a string", false))?;
    BASE64
        .decode(encoded)
        .map_err(|e| rpc_unavailable(format!("invalid base64 account data: {e}"), false))
}

/// Parse a JSON number or decimal string into u64.
fn u64_from_json(v: &Value, label: &str) -> Result<u64, DvpnError> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str() {
        if let Ok(n) = s.parse::<u64>() {
            return Ok(n);
        }
    }
    Err(rpc_unavailable(
        format!("field '{label}' is not a u64"),
        false,
    ))
}

/// Compact JSON for error details (e.g. the `err` object of a signature).
fn compact_json(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| v.to_string())
}

/// Validate a base58 Solana address (32 bytes after decoding).
pub fn validate_address(address: &str) -> Result<(), DvpnError> {
    if address.is_empty() {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            "solana address is empty",
        ));
    }
    let decoded = bs58::decode(address)
        .into_vec()
        .map_err(|_| DvpnError::new(ErrorKind::InvalidConfig, "invalid base58 solana address"))?;
    if decoded.len() != 32 {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            format!(
                "solana address must decode to 32 bytes, got {}",
                decoded.len()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{DEVNET_MINT, DEVNET_PROGRAM_ID};
    use dvpn_shared::NetworkEnv;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// Offline transport serving queued `result` payloads and recording calls.
    struct MockTransport {
        responses: Mutex<VecDeque<Result<Value, DvpnError>>>,
        calls: Mutex<Vec<(String, Value)>>,
    }

    impl MockTransport {
        fn new(responses: Vec<Result<Value, DvpnError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, Value)> {
            self.calls.lock().unwrap().clone()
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
                .unwrap_or_else(|| Err(rpc_unavailable("mock queue empty", false)))
        }
    }

    fn devnet_client(responses: Vec<Result<Value, DvpnError>>) -> SolanaClient {
        devnet_client_with_mock(responses).0
    }

    /// Build a client over a mock transport, returning both so tests can
    /// inspect the recorded RPC calls.
    fn devnet_client_with_mock(
        responses: Vec<Result<Value, DvpnError>>,
    ) -> (SolanaClient, Arc<MockTransport>) {
        let mock = Arc::new(MockTransport::new(responses));
        let client = SolanaClient::new(mock.clone(), crate::network::profile(NetworkEnv::Devnet));
        (client, mock)
    }

    fn nth_call(mock: &MockTransport, idx: usize) -> (String, Value) {
        mock.calls().into_iter().nth(idx).unwrap()
    }

    fn ok(v: Value) -> Result<Value, DvpnError> {
        Ok(v)
    }

    // ---- Filter serialization ----

    #[test]
    fn filter_memcmp_serializes_with_base64_bytes() {
        let f = Filter::memcmp(0, [208u8, 53, 1, 3, 49, 122, 180, 49]);
        let v = f.to_json();
        assert_eq!(v["memcmp"]["offset"], 0);
        assert_eq!(v["memcmp"]["bytes"], "0DUBAzF6tDE="); // base64 of the Node discriminator
        assert!(v.get("dataSize").is_none());
    }

    #[test]
    fn filter_data_size_serializes() {
        let f = Filter::data_size(337);
        assert_eq!(f.to_json(), json!({ "dataSize": 337 }));
    }

    #[test]
    fn filter_memcmp_struct_matches() {
        let f = Filter::Memcmp {
            offset: 72,
            bytes: vec![1],
        };
        assert_eq!(
            f.to_json(),
            json!({ "memcmp": { "offset": 72, "bytes": "AQ==" } })
        );
        assert_eq!(Filter::memcmp(72, vec![1u8]), f);
    }

    // ---- Envelope and response parsing ----

    #[test]
    fn request_body_is_jsonrpc2_envelope() {
        let rpc = HttpRpc::new("http://127.0.0.1:8899", Duration::from_secs(1), 0).unwrap();
        let body = rpc.request_body("getSlot", json!([]));
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["method"], "getSlot");
        assert_eq!(body["params"], json!([]));
        let id = body["id"].as_u64().unwrap();
        assert!(id >= 1);

        let body2 = rpc.request_body("getBalance", json!(["x"]));
        assert_ne!(body["id"], body2["id"], "ids must increment");
    }

    #[test]
    fn parse_response_returns_result_field() {
        let v = json!({ "jsonrpc": "2.0", "id": 1, "result": { "slot": 42 } });
        let result = parse_response(&v).unwrap();
        assert_eq!(result["slot"], 42);
    }

    #[test]
    fn parse_response_maps_jsonrpc_error() {
        let v = json!({ "jsonrpc": "2.0", "id": 1,
            "error": { "code": -32005, "message": "Node is behind by 12 slots" } });
        let err = parse_response(&v).unwrap_err();
        assert_eq!(err.kind, ErrorKind::RpcUnavailable);
        assert!(!err.retryable);
        assert!(err.message.contains("-32005"));
        assert!(err.message.contains("Node is behind"));
    }

    #[test]
    fn parse_response_rejects_missing_result() {
        let v = json!({ "jsonrpc": "2.0", "id": 1 });
        assert!(parse_response(&v).is_err());
    }

    // ---- Backoff ----

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(backoff_for(0), RETRY_BACKOFF_START);
        assert_eq!(backoff_for(1), Duration::from_millis(500));
        assert_eq!(backoff_for(2), Duration::from_millis(1000));
        assert_eq!(backoff_for(3), Duration::from_millis(2000));
        // capped even for absurd attempt counts
        assert_eq!(backoff_for(20), RETRY_BACKOFF_MAX);
    }

    // ---- u64 parsing ----

    #[test]
    fn u64_from_json_accepts_number_and_string() {
        assert_eq!(u64_from_json(&json!(1234), "x").unwrap(), 1234);
        assert_eq!(u64_from_json(&json!("1234"), "x").unwrap(), 1234);
        assert!(u64_from_json(&json!(-1), "x").is_err());
        assert!(u64_from_json(&json!("abc"), "x").is_err());
    }

    // ---- Address validation ----

    #[test]
    fn validate_address_accepts_devnet_constants() {
        assert!(validate_address(DEVNET_PROGRAM_ID).is_ok());
        assert!(validate_address(DEVNET_MINT).is_ok());
        assert!(validate_address("").is_err());
        assert!(validate_address("not-a-key!!").is_err());
        // 31 bytes worth of base58 ('1' decodes to a zero byte) must fail.
        assert!(validate_address("1111111111111111111111111111111").is_err());
    }

    // ---- SolanaClient methods over the mock ----

    #[tokio::test]
    async fn get_balance_parses_context_value() {
        let (client, mock) = devnet_client_with_mock(vec![ok(
            json!({ "context": { "slot": 7 }, "value": 123456789 }),
        )]);
        let lamports = client.get_balance(DEVNET_PROGRAM_ID).await.unwrap();
        assert_eq!(lamports, 123456789);
        let (method, params) = nth_call(&mock, 0);
        assert_eq!(method, "getBalance");
        assert_eq!(params[0], DEVNET_PROGRAM_ID);
        assert_eq!(params[1]["commitment"], COMMITMENT);
    }

    #[tokio::test]
    async fn get_token_accounts_by_owner_decodes_token_state() {
        // Token-2022 base account (165 bytes): mint(32) owner(32) amount u64
        // LE at offset 64, COption delegate at 72 (u32 tag + 32), state u8 at
        // 108, COption is_native 109, delegated_amount u64 at 121.
        let mut data = vec![0u8; 165];
        data[64..72].copy_from_slice(&5_000_000_000u64.to_le_bytes());
        data[72..76].copy_from_slice(&1u32.to_le_bytes()); // delegate: Some
        data[76..108].copy_from_slice(&[7u8; 32]); // delegate pubkey
        data[121..129].copy_from_slice(&1_500_000_000u64.to_le_bytes()); // delegated amount
        let b64 = BASE64.encode(&data);

        let (client, mock) = devnet_client_with_mock(vec![ok(json!({ "value": [
            { "pubkey": "TokenAcct1111111111111111111111111111111111111",
              "account": { "data": [b64, "base64"], "owner": "TokenzQdBNbLqP5VEhVkASqGjNmtdktf92TcKqiiGtA" } }
        ] }))]);
        let accounts = client
            .get_token_accounts_by_owner(DEVNET_PROGRAM_ID, DEVNET_MINT)
            .await
            .unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].amount, 5_000_000_000);
        assert_eq!(accounts[0].delegated_amount, 1_500_000_000);
        assert!(accounts[0].delegate.is_some());

        let (method, params) = nth_call(&mock, 0);
        assert_eq!(method, "getTokenAccountsByOwner");
        assert_eq!(params[1]["mint"], DEVNET_MINT);
        assert_eq!(params[2]["encoding"], "base64");
    }

    #[tokio::test]
    async fn get_program_accounts_parses_pairs() {
        let data = vec![0u8, 1, 2, 3];
        let b64 = BASE64.encode(&data);
        let (client, mock) = devnet_client_with_mock(vec![ok(json!([
            { "pubkey": "Node11111111111111111111111111111111111111111",
              "account": { "data": [b64, "base64"] } }
        ]))]);
        let out = client
            .get_program_accounts(DEVNET_PROGRAM_ID, Some(vec![Filter::data_size(337)]))
            .await
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "Node11111111111111111111111111111111111111111");
        assert_eq!(out[0].1, data);

        let (method, params) = nth_call(&mock, 0);
        assert_eq!(method, "getProgramAccounts");
        assert_eq!(params[1]["encoding"], "base64");
        assert_eq!(params[1]["filters"][0], json!({ "dataSize": 337 }));
    }

    #[tokio::test]
    async fn get_multiple_accounts_handles_null_slots() {
        let b64 = BASE64.encode(vec![9u8, 9]);
        let client = devnet_client(vec![ok(json!({ "value": [
            { "data": [b64, "base64"] },
            null
        ] }))]);
        let out = client
            .get_multiple_accounts(&[DEVNET_PROGRAM_ID.to_string(), DEVNET_MINT.to_string()])
            .await
            .unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].as_deref(), Some(&[9u8, 9][..]));
        assert!(out[1].is_none());
    }

    #[tokio::test]
    async fn get_signatures_for_address_maps_status() {
        let client = devnet_client(vec![ok(json!([
            { "signature": "sigA", "slot": 100, "blockTime": 1700000000, "err": null },
            { "signature": "sigB", "slot": 99, "blockTime": null,
              "err": { "InstructionError": [0, "Custom(6001)"] } }
        ]))]);
        let txs = client
            .get_signatures_for_address(DEVNET_PROGRAM_ID, 10)
            .await
            .unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].signature, "sigA");
        assert_eq!(txs[0].status, "confirmed");
        assert_eq!(txs[0].block_time, Some(1700000000));
        assert_eq!(txs[0].slot, 100);
        assert_eq!(txs[0].fee_lamports, 0);

        assert_eq!(txs[1].status, "failed");
        assert!(txs[1]
            .error
            .as_deref()
            .unwrap()
            .contains("InstructionError"));
        assert_eq!(txs[1].block_time, None);
    }

    #[tokio::test]
    async fn health_and_version_and_epoch() {
        let client = devnet_client(vec![
            ok(json!("ok")),
            ok(json!({ "solana-core": "2.1.6", "feature-set": 123456 })),
            ok(json!({
                "absolute_slot": 300_000,
                "block_height": 299_000,
                "slot_index": 4096,
                "slots_in_epoch": 432000,
                "transactionCount": 1000000
            })),
            ok(json!(300_001)),
        ]);
        assert!(client.get_health().await);
        assert_eq!(client.get_version().await.unwrap(), "2.1.6");
        let epoch = client.get_epoch_info().await.unwrap();
        assert_eq!(epoch.absolute_slot, 300_000);
        assert_eq!(epoch.slots_in_epoch, 432000);
        assert_eq!(epoch.slot_index, 4096);
        assert_eq!(epoch.transaction_count, Some(1000000));
        assert_eq!(client.get_slot().await.unwrap(), 300_001);
    }

    #[tokio::test]
    async fn get_health_false_on_rpc_error() {
        let client = devnet_client(vec![Err(rpc_unavailable("node is behind", false))]);
        assert!(!client.get_health().await);
    }

    #[tokio::test]
    async fn rpc_errors_surface_as_rpc_unavailable() {
        let client = devnet_client(vec![Err(rpc_unavailable("boom", true))]);
        let err = client.get_slot().await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::RpcUnavailable);
        assert!(err.message.contains("boom"));
    }

    #[tokio::test]
    async fn invalid_addresses_rejected_before_rpc() {
        let (client, mock) = devnet_client_with_mock(vec![]);
        let err = client.get_balance("not-a-key!!").await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        assert!(mock.calls().is_empty(), "no RPC call must be issued");
    }
}
