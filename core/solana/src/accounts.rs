//! Borsh decoders for the on-chain Sentinel accounts and the Token-2022
//! token account.
//!
//! Every Anchor account begins with an 8-byte discriminator equal to
//! `sha256("account:<Name>")[..8]`; the decoders validate it before borsh
//! parsing and reject mismatches with a clear
//! [`ErrorKind::InvalidConfig`] message (a wrong discriminator means we are
//! looking at a foreign account or a layout drift, never a transient
//! network problem).
//!
//! Field order and sizes are the authoritative ones from
//! `sentinel-programs/programs/dvpn/src/state/{node,provider,config}.rs`
//! (cross-checked against the Anchor IDL and the generated Go filters);
//! see `docs/blockchain.md` for the full tables.

use borsh::{BorshDeserialize, BorshSerialize};
use dvpn_shared::{DvpnError, ErrorKind, NodeEntry, NodePrices, ProviderEntry};

use crate::network::program_discriminator;

/// Total on-chain size of a Node account (8 discriminator + 329 payload).
/// Source: `Node::LEN` (Rust) / `NodeAccountSizeBytes` (Go).
pub const NODE_ACCOUNT_SIZE: u64 = 337;
/// Total on-chain size of a Provider account (8 + 305).
pub const PROVIDER_ACCOUNT_SIZE: u64 = 313;
/// Total on-chain size of the program Config account (8 + 269).
pub const CONFIG_ACCOUNT_SIZE: u64 = 277;

/// Node listing status byte (source: `dvpn.ListingStatus*` constants,
/// `clients/go/dvpn/constants.go`).
pub const LISTING_STATUS_DELISTED: u8 = 0;
/// Node/provider listing status byte for "listed".
pub const LISTING_STATUS_LISTED: u8 = 1;

/// Protocol bitmask bits (source: `protocolBit` constants in
/// sentinel-go-sdk: `wireguard/wireguard.go` 1<<0, `v2ray` 1<<1,
/// `openvpn` 1<<2, `amneziawg` 1<<3, `xray` 1<<4, `hysteria2` 1<<5).
pub const PROTOCOL_WIREGUARD: u32 = 1 << 0;
pub const PROTOCOL_V2RAY: u32 = 1 << 1;
pub const PROTOCOL_OPENVPN: u32 = 1 << 2;
pub const PROTOCOL_AMNEZIAWG: u32 = 1 << 3;
pub const PROTOCOL_XRAY: u32 = 1 << 4;
pub const PROTOCOL_HYSTERIA2: u32 = 1 << 5;

/// Service name of a protocol bit, as used by the official daemon
/// (service.Name strings: "wireguard", "v2ray", "openvpn", "amneziawg",
/// "xray", "hysteria2").
pub const PROTOCOL_NAMES: &[(u32, &str)] = &[
    (PROTOCOL_WIREGUARD, "wireguard"),
    (PROTOCOL_V2RAY, "v2ray"),
    (PROTOCOL_OPENVPN, "openvpn"),
    (PROTOCOL_AMNEZIAWG, "amneziawg"),
    (PROTOCOL_XRAY, "xray"),
    (PROTOCOL_HYSTERIA2, "hysteria2"),
];

/// Bit of a protocol by its name (case-insensitive), `None` if unknown.
pub fn protocol_bit(name: &str) -> Option<u32> {
    let lowered = name.to_ascii_lowercase();
    PROTOCOL_NAMES
        .iter()
        .find(|(_, n)| *n == lowered)
        .map(|(bit, _)| *bit)
}

/// Names served by a protocol bitmask (in canonical order).
pub fn protocols_to_names(mask: u32) -> Vec<String> {
    PROTOCOL_NAMES
        .iter()
        .filter(|(bit, _)| mask & bit == *bit)
        .map(|(_, name)| name.to_string())
        .collect()
}

/// Raw borsh mirror of the on-chain Node account payload (after the
/// 8-byte discriminator).  Field order is load-bearing.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NodeAccountRaw {
    /// Node identity (hex-encoded on display).
    pub node_id: [u8; 32],
    /// Owner authority (base58 on display).
    pub owner: [u8; 32],
    /// Listing status: 0 = delisted, 1 = listed.
    pub status: u8,
    /// Unix seconds of the last listing refresh; 0 = never listed.
    pub listed_at: i64,
    /// Pay-per-use channel price, DVPN base units per GiB.
    pub channel_price_per_gb: u64,
    /// Pay-per-use channel price, DVPN base units per hour.
    pub channel_price_per_hour: u64,
    /// Subscription lease price, DVPN base units per hour.
    pub lease_price_per_hour: u64,
    /// Served-transport bitmask (see PROTOCOL_* constants).
    pub protocols: u32,
    /// ISO 3166-1 alpha-2 country code, two uppercase ASCII letters.
    pub country: [u8; 2],
    /// Valid prefix length of `uri`.
    pub uri_len: u8,
    /// Node API endpoint URI (right-padded with zeroes).
    pub uri: [u8; 128],
    /// Staked bond in base units.
    pub bond: u64,
    /// Lifetime revenue in base units.
    pub revenue: u64,
    /// Program fees accrued on this account, base units.
    pub fees_accrued: u64,
    /// Rent refund recipient.
    pub rent_recipient: [u8; 32],
    /// Unix seconds of account creation.
    pub opened_at: i64,
    /// PDA bump seed.
    pub bump: u8,
    /// Reserved for future use.
    pub reserved: [u8; 32],
}

/// Raw borsh mirror of the on-chain Provider account payload.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProviderAccountRaw {
    /// Provider identity (hex-encoded on display).
    pub provider_id: [u8; 32],
    /// Owner authority (base58 on display).
    pub owner: [u8; 32],
    /// Listing status: 0 = delisted, 1 = listed.
    pub status: u8,
    /// Valid prefix length of `uri`.
    pub uri_len: u8,
    /// Provider API endpoint URI (right-padded with zeroes).
    pub uri: [u8; 128],
    /// Staked bond in base units.
    pub bond: u64,
    /// Lifetime revenue in base units.
    pub revenue: u64,
    /// Program fees accrued on this account, base units.
    pub fees_accrued: u64,
    /// Subscription balance held by the account, base units.
    pub balance: u64,
    /// Currently open plans.
    pub open_plans: u16,
    /// Currently open leases.
    pub open_leases: u32,
    /// Rent refund recipient.
    pub rent_recipient: [u8; 32],
    /// Unix seconds of account creation.
    pub opened_at: i64,
    /// PDA bump seed.
    pub bump: u8,
    /// Reserved for future use.
    pub reserved: [u8; 32],
}

/// Raw borsh mirror of the on-chain program Config account payload.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ConfigAccountRaw {
    pub authority: [u8; 32],
    pub pending_authority: [u8; 32],
    /// dVPN mint address.
    pub mint: [u8; 32],
    /// dVPN token decimals.
    pub decimals: u8,
    /// Program vault PDA (token account).
    pub vault: [u8; 32],
    /// Fee treasury.
    pub treasury: [u8; 32],
    /// Program fee in basis points.
    pub fee_bps: u16,
    /// Minimum bond to list a node, base units.
    pub min_node_bond: u64,
    /// Minimum bond to list a provider, base units.
    pub min_provider_bond: u64,
    /// Bond unbonding window, seconds.
    pub unbonding_seconds: u32,
    /// Payment-channel close grace window, seconds.
    pub channel_close_grace_seconds: u32,
    /// Lease close grace window, seconds.
    pub lease_close_grace_seconds: u32,
    /// How long a node stays "live" after its last listing refresh,
    /// seconds.  Used by [`NodeAccount::is_live`].
    pub node_listing_ttl_seconds: u32,
    /// Pause mask (PAUSE_* bits).
    pub paused_mask: u8,
    /// PDA bump seed.
    pub bump: u8,
    /// Program fees accrued and not yet swept, base units.
    pub fees_accrued: u64,
    /// Reserved for future use.
    pub reserved: [u8; 64],
}

/// Decoded Sentinel Node account (display-ready).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAccount {
    /// Hex-encoded node id (matches the official CLI display).
    pub id: String,
    /// Base58 owner address.
    pub owner: String,
    /// True when the listing status byte is `Listed`.
    pub listed: bool,
    pub listed_at: i64,
    pub channel_price_per_gb: u64,
    pub channel_price_per_hour: u64,
    pub lease_price_per_hour: u64,
    /// Served transport bitmask.
    pub protocols_mask: u32,
    /// Served transport names.
    pub protocols: Vec<String>,
    /// Country code (e.g. "DE"), empty when undecodable.
    pub country: String,
    /// Node API endpoint URI.
    pub endpoint: String,
    pub bond: u64,
    pub revenue: u64,
    pub fees_accrued: u64,
    /// Base58 rent recipient.
    pub rent_recipient: String,
    pub opened_at: i64,
}

/// Decoded Sentinel Provider account (display-ready).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAccount {
    pub id: String,
    pub owner: String,
    pub listed: bool,
    pub endpoint: String,
    pub bond: u64,
    pub revenue: u64,
    pub fees_accrued: u64,
    pub balance: u64,
    pub open_plans: u16,
    pub open_leases: u32,
    pub rent_recipient: String,
    pub opened_at: i64,
}

/// Decoded program Config account (the fields the registry needs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigAccount {
    /// dVPN mint (base58).
    pub mint: String,
    pub decimals: u8,
    pub fee_bps: u16,
    pub node_listing_ttl_seconds: u32,
    pub paused_mask: u8,
    pub authority: String,
}

/// Decoded Token-2022 token account state (base layout; extensions after
/// 165 bytes are ignored by design — we only need amount + delegation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenAccountState {
    /// Token account address (base58).
    pub address: String,
    /// Balance in base units of the mint.
    pub amount: u64,
    /// Approved delegate (base58) when delegation is active.
    pub delegate: Option<String>,
    /// Amount approved to the delegate, base units.
    pub delegated_amount: u64,
    /// Full on-chain data length (for diagnostics; 165 + extensions).
    pub data_len: usize,
}

impl NodeAccount {
    /// Status string for the shared [`NodeEntry`] ("Active"/"Inactive").
    pub fn status_str(&self) -> &'static str {
        if self.listed {
            "Active"
        } else {
            "Inactive"
        }
    }

    /// Liveness predicate, mirroring the on-chain check exactly:
    /// `listed_at > 0 && now < listed_at + node_listing_ttl_seconds`
    /// (`program.Live` in the Go SDK; `deadline::is_live` in the program).
    pub fn is_live(&self, node_listing_ttl_seconds: u32, now_unix: i64) -> bool {
        self.listed_at > 0
            && now_unix
                < self
                    .listed_at
                    .checked_add(i64::from(node_listing_ttl_seconds))
                    .unwrap_or(i64::MAX)
    }

    /// Convert to the shared [`NodeEntry`] for `address`.
    ///
    /// `moniker` and `peers` are NOT on-chain fields (moniker lives in the
    /// node's off-chain metadata API) and default to empty/0; `live` is
    /// filled by the registry which knows the config TTL.
    pub fn to_entry(&self, address: &str, live: bool) -> NodeEntry {
        NodeEntry {
            address: address.to_string(),
            id: self.id.clone(),
            owner: self.owner.clone(),
            status: self.status_str().to_string(),
            live,
            moniker: String::new(),
            protocols: self.protocols.clone(),
            country: self.country.clone(),
            endpoint: self.endpoint.clone(),
            prices: NodePrices {
                price_per_gb_base_units: self.channel_price_per_gb,
                price_per_hour_base_units: self.channel_price_per_hour,
            },
            peers: 0,
            latency_ms: None,
            verified: None,
        }
    }
}

impl ProviderAccount {
    /// Status string for the shared [`ProviderEntry`].
    pub fn status_str(&self) -> &'static str {
        if self.listed {
            "Active"
        } else {
            "Inactive"
        }
    }

    /// Convert to the shared [`ProviderEntry`] for `address`.
    pub fn to_entry(&self, address: &str) -> ProviderEntry {
        ProviderEntry {
            address: address.to_string(),
            id: self.id.clone(),
            owner: self.owner.clone(),
            status: self.status_str().to_string(),
            nodes: u32::from(self.open_plans),
            leases: self.open_leases,
        }
    }
}

/// Decode a Node account (discriminator + borsh payload).
pub fn decode_node(data: &[u8]) -> Result<NodeAccount, DvpnError> {
    let expected = program_discriminator("Node");
    check_discriminator(data, &expected, "Node")?;
    let raw = NodeAccountRaw::try_from_slice(&data[8..]).map_err(decode_err("node"))?;
    Ok(NodeAccount {
        id: hex::encode(raw.node_id),
        owner: bs58::encode(raw.owner).into_string(),
        listed: raw.status == LISTING_STATUS_LISTED,
        listed_at: raw.listed_at,
        channel_price_per_gb: raw.channel_price_per_gb,
        channel_price_per_hour: raw.channel_price_per_hour,
        lease_price_per_hour: raw.lease_price_per_hour,
        protocols_mask: raw.protocols,
        protocols: protocols_to_names(raw.protocols),
        country: decode_country(&raw.country),
        endpoint: decode_fixed_str(&raw.uri, raw.uri_len as usize),
        bond: raw.bond,
        revenue: raw.revenue,
        fees_accrued: raw.fees_accrued,
        rent_recipient: bs58::encode(raw.rent_recipient).into_string(),
        opened_at: raw.opened_at,
    })
}

/// Decode a Provider account (discriminator + borsh payload).
pub fn decode_provider(data: &[u8]) -> Result<ProviderAccount, DvpnError> {
    let expected = program_discriminator("Provider");
    check_discriminator(data, &expected, "Provider")?;
    let raw = ProviderAccountRaw::try_from_slice(&data[8..]).map_err(decode_err("provider"))?;
    Ok(ProviderAccount {
        id: hex::encode(raw.provider_id),
        owner: bs58::encode(raw.owner).into_string(),
        listed: raw.status == LISTING_STATUS_LISTED,
        endpoint: decode_fixed_str(&raw.uri, raw.uri_len as usize),
        bond: raw.bond,
        revenue: raw.revenue,
        fees_accrued: raw.fees_accrued,
        balance: raw.balance,
        open_plans: raw.open_plans,
        open_leases: raw.open_leases,
        rent_recipient: bs58::encode(raw.rent_recipient).into_string(),
        opened_at: raw.opened_at,
    })
}

/// Decode the program Config account (discriminator + borsh payload).
pub fn decode_config(data: &[u8]) -> Result<ConfigAccount, DvpnError> {
    let expected = program_discriminator("Config");
    check_discriminator(data, &expected, "Config")?;
    let raw = ConfigAccountRaw::try_from_slice(&data[8..]).map_err(decode_err("config"))?;
    Ok(ConfigAccount {
        mint: bs58::encode(raw.mint).into_string(),
        decimals: raw.decimals,
        fee_bps: raw.fee_bps,
        node_listing_ttl_seconds: raw.node_listing_ttl_seconds,
        paused_mask: raw.paused_mask,
        authority: bs58::encode(raw.authority).into_string(),
    })
}

/// Decode the base Token-2022 token account (works for the classic
/// spl-token layout too — they share the first 165 bytes).
///
/// Layout (spl-token / Token-2022 base account, 165 bytes):
/// `mint(32) owner(32) amount(u64 LE) delegate(COption<Pubkey>:
/// u32 tag + 32) state(u8) is_native(COption<u64>) delegated_amount(u64)
/// close_authority(COption<Pubkey>)`.
pub fn decode_token_account(data: &[u8]) -> Result<TokenAccountState, DvpnError> {
    if data.len() < 72 {
        return Err(DvpnError::new(
            ErrorKind::Internal,
            format!(
                "token account data too short: {} bytes (need 72)",
                data.len()
            ),
        ));
    }
    let amount = u64::from_le_bytes(data[64..72].try_into().map_err(internal)?);

    // COption<Pubkey>: 4-byte LE tag (0 = none, 1 = some) + 32-byte pubkey.
    let mut delegate = None;
    let mut delegated_amount = 0u64;
    if data.len() >= 129 {
        let tag = u32::from_le_bytes(data[72..76].try_into().map_err(internal)?);
        if tag == 1 && data.len() >= 108 {
            delegate = Some(bs58::encode(&data[76..108]).into_string());
        }
        delegated_amount = u64::from_le_bytes(data[121..129].try_into().map_err(internal)?);
    }

    Ok(TokenAccountState {
        address: String::new(),
        amount,
        delegate,
        delegated_amount,
        data_len: data.len(),
    })
}

fn internal(e: std::array::TryFromSliceError) -> DvpnError {
    DvpnError::new(ErrorKind::Internal, format!("slice conversion failed: {e}"))
}

fn decode_err(kind: &str) -> impl Fn(borsh::io::Error) -> DvpnError + '_ {
    move |e| {
        DvpnError::new(
            ErrorKind::InvalidConfig,
            format!("{kind} account payload does not match the expected layout: {e}"),
        )
    }
}

fn check_discriminator(data: &[u8], expected: &[u8; 8], name: &str) -> Result<(), DvpnError> {
    if data.len() < 8 {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            format!(
                "{name} account too short: {} bytes (need at least 8)",
                data.len()
            ),
        ));
    }
    if &data[..8] != expected {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            format!(
                "{name} account discriminator mismatch: expected {} got {} — \
                 foreign account or program layout changed",
                hex::encode(expected),
                hex::encode(&data[..8])
            ),
        ));
    }
    Ok(())
}

/// Fixed-size on-chain string: `uri[..uri_len]`, right-padded with zeroes.
fn decode_fixed_str(buf: &[u8], len: usize) -> String {
    let len = len.min(buf.len());
    String::from_utf8_lossy(&buf[..len])
        .trim_end_matches('\0')
        .to_string()
}

/// Country code: two ASCII letters, else empty.
fn decode_country(code: &[u8; 2]) -> String {
    let text = String::from_utf8_lossy(code).to_string();
    if text.len() == 2 && text.chars().all(|c| c.is_ascii_alphabetic()) {
        text.to_ascii_uppercase()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::program_discriminator;

    fn node_fixture() -> NodeAccountRaw {
        let mut uri = [0u8; 128];
        let endpoint = b"https://node1.example.com:443";
        uri[..endpoint.len()].copy_from_slice(endpoint);
        NodeAccountRaw {
            node_id: [0x11; 32],
            owner: [0x22; 32],
            status: LISTING_STATUS_LISTED,
            listed_at: 1_700_000_000,
            channel_price_per_gb: 1_000_000_000,
            channel_price_per_hour: 500_000_000,
            lease_price_per_hour: 250_000_000,
            protocols: PROTOCOL_WIREGUARD | PROTOCOL_V2RAY,
            country: *b"DE",
            uri_len: endpoint.len() as u8,
            uri,
            bond: 1_000,
            revenue: 2_000,
            fees_accrued: 3,
            rent_recipient: [0x33; 32],
            opened_at: 1_699_000_000,
            bump: 255,
            reserved: [0; 32],
        }
    }

    fn provider_fixture() -> ProviderAccountRaw {
        let mut uri = [0u8; 128];
        let endpoint = b"https://provider.example.com";
        uri[..endpoint.len()].copy_from_slice(endpoint);
        ProviderAccountRaw {
            provider_id: [0x44; 32],
            owner: [0x55; 32],
            status: LISTING_STATUS_LISTED,
            uri_len: endpoint.len() as u8,
            uri,
            bond: 1_000,
            revenue: 2_000,
            fees_accrued: 3,
            balance: 4_000,
            open_plans: 7,
            open_leases: 12,
            rent_recipient: [0x66; 32],
            opened_at: 1_699_000_000,
            bump: 254,
            reserved: [0; 32],
        }
    }

    fn config_fixture() -> ConfigAccountRaw {
        ConfigAccountRaw {
            authority: [0x01; 32],
            pending_authority: [0; 32],
            mint: [0x02; 32],
            decimals: 9,
            vault: [0x03; 32],
            treasury: [0x04; 32],
            fee_bps: 25,
            min_node_bond: 1000,
            min_provider_bond: 1000,
            unbonding_seconds: 3600,
            channel_close_grace_seconds: 300,
            lease_close_grace_seconds: 300,
            node_listing_ttl_seconds: 3600,
            paused_mask: 0,
            bump: 253,
            fees_accrued: 0,
            reserved: [0; 64],
        }
    }

    #[test]
    fn node_roundtrip_from_fixture_bytes() {
        let raw = node_fixture();
        let mut data = program_discriminator("Node").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        assert_eq!(data.len(), NODE_ACCOUNT_SIZE as usize);

        let node = decode_node(&data).unwrap();
        assert_eq!(node.id, hex::encode([0x11u8; 32]));
        assert_eq!(node.owner, bs58::encode([0x22u8; 32]).into_string());
        assert!(node.listed);
        assert_eq!(node.listed_at, 1_700_000_000);
        assert_eq!(node.channel_price_per_gb, 1_000_000_000);
        assert_eq!(node.channel_price_per_hour, 500_000_000);
        assert_eq!(node.lease_price_per_hour, 250_000_000);
        assert_eq!(node.protocols_mask, PROTOCOL_WIREGUARD | PROTOCOL_V2RAY);
        assert_eq!(
            node.protocols,
            vec!["wireguard".to_string(), "v2ray".to_string()]
        );
        assert_eq!(node.country, "DE");
        assert_eq!(node.endpoint, "https://node1.example.com:443");
        assert_eq!(
            node.rent_recipient,
            bs58::encode([0x33u8; 32]).into_string()
        );
    }

    #[test]
    fn node_fixture_byte_offsets_match_go_filters() {
        // Cross-check the serialized offsets against the generated Go
        // filter offsets (NodeOwnerFilter @40, NodeStatusFilter @72, ...).
        let raw = node_fixture();
        let payload = borsh::to_vec(&raw).unwrap();
        let disc = program_discriminator("Node");
        let mut data = disc.to_vec();
        data.extend_from_slice(&payload);

        assert_eq!(&data[0..8], &disc[..], "discriminator @0");
        assert_eq!(&data[8..40], &[0x11; 32], "node_id @8");
        assert_eq!(&data[40..72], &[0x22; 32], "owner @40");
        assert_eq!(data[72], LISTING_STATUS_LISTED, "status @72");
        assert_eq!(
            u64::from_le_bytes(data[81..89].try_into().unwrap()),
            1_000_000_000,
            "channel_price_per_gb @81"
        );
        assert_eq!(
            u32::from_le_bytes(data[105..109].try_into().unwrap()),
            PROTOCOL_WIREGUARD | PROTOCOL_V2RAY,
            "protocols @105"
        );
        assert_eq!(&data[109..111], b"DE", "country @109");
        assert_eq!(data[111], 29, "uri_len @111");
        assert_eq!(
            &data[112..112 + 29],
            b"https://node1.example.com:443",
            "uri @112"
        );
    }

    #[test]
    fn node_wrong_discriminator_is_rejected() {
        let raw = node_fixture();
        let mut data = program_discriminator("Provider").to_vec(); // wrong account
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        let err = decode_node(&data).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        assert!(
            err.message.contains("discriminator mismatch"),
            "{}",
            err.message
        );
        assert!(err.message.contains("Node"));
    }

    #[test]
    fn node_truncated_data_is_rejected() {
        let err = decode_node(&[1u8, 2, 3]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        let err = decode_node(&program_discriminator("Node").to_vec()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn node_entry_conversion() {
        let raw = node_fixture();
        let mut data = program_discriminator("Node").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        let node = decode_node(&data).unwrap();

        let entry = node.to_entry("NodeAddr1111111111111111111111111111111111111", true);
        assert_eq!(
            entry.address,
            "NodeAddr1111111111111111111111111111111111111"
        );
        assert_eq!(entry.status, "Active");
        assert!(entry.live);
        assert_eq!(entry.moniker, "");
        assert_eq!(entry.peers, 0);
        assert_eq!(entry.prices.price_per_gb_base_units, 1_000_000_000);
        assert_eq!(entry.prices.price_per_hour_base_units, 500_000_000);
        assert_eq!(entry.protocols.len(), 2);

        let delisted = NodeAccount {
            listed: false,
            ..node.clone()
        };
        assert_eq!(delisted.status_str(), "Inactive");
    }

    #[test]
    fn node_live_predicate_mirrors_on_chain_logic() {
        let raw = node_fixture();
        let mut data = program_discriminator("Node").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        let node = decode_node(&data).unwrap();

        let ttl = 3600;
        assert!(node.is_live(ttl, 1_700_000_000 + 3599));
        assert!(
            !node.is_live(ttl, 1_700_000_000 + 3600),
            "boundary is exclusive"
        );
        assert!(!node.is_live(ttl, 1_700_000_000 + 3601));
        // never listed
        let dead = NodeAccount {
            listed_at: 0,
            ..node
        };
        assert!(!dead.is_live(ttl, 1_700_000_000));
    }

    #[test]
    fn provider_roundtrip_and_entry() {
        let raw = provider_fixture();
        let mut data = program_discriminator("Provider").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        assert_eq!(data.len(), PROVIDER_ACCOUNT_SIZE as usize);

        let provider = decode_provider(&data).unwrap();
        assert_eq!(provider.id, hex::encode([0x44u8; 32]));
        assert_eq!(provider.owner, bs58::encode([0x55u8; 32]).into_string());
        assert!(provider.listed);
        assert_eq!(provider.endpoint, "https://provider.example.com");
        assert_eq!(provider.balance, 4_000);
        assert_eq!(provider.open_plans, 7);
        assert_eq!(provider.open_leases, 12);

        let entry = provider.to_entry("ProvAddr11111111111111111111111111111111111111");
        assert_eq!(entry.status, "Active");
        assert_eq!(entry.nodes, 7);
        assert_eq!(entry.leases, 12);
    }

    #[test]
    fn provider_wrong_discriminator_is_rejected() {
        let raw = provider_fixture();
        let mut data = program_discriminator("Node").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        let err = decode_provider(&data).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn config_roundtrip() {
        let raw = config_fixture();
        let mut data = program_discriminator("Config").to_vec();
        data.extend_from_slice(&borsh::to_vec(&raw).unwrap());
        assert_eq!(data.len(), CONFIG_ACCOUNT_SIZE as usize);

        let config = decode_config(&data).unwrap();
        assert_eq!(config.mint, bs58::encode([0x02u8; 32]).into_string());
        assert_eq!(config.decimals, 9);
        assert_eq!(config.fee_bps, 25);
        assert_eq!(config.node_listing_ttl_seconds, 3600);
        assert_eq!(config.authority, bs58::encode([0x01u8; 32]).into_string());
    }

    #[test]
    fn token_account_decode_full_layout() {
        let mut data = vec![0u8; 165];
        data[64..72].copy_from_slice(&1_234_567_890u64.to_le_bytes());
        data[72..76].copy_from_slice(&1u32.to_le_bytes()); // delegate: Some
        data[76..108].copy_from_slice(&[0x77; 32]);
        data[108] = 1; // state: initialized
        data[121..129].copy_from_slice(&987_654_321u64.to_le_bytes());

        let state = decode_token_account(&data).unwrap();
        assert_eq!(state.amount, 1_234_567_890);
        let expected_delegate = bs58::encode([0x77u8; 32]).into_string();
        assert_eq!(state.delegate.as_deref(), Some(expected_delegate.as_str()));
        assert_eq!(state.delegated_amount, 987_654_321);
        assert_eq!(state.data_len, 165);
    }

    #[test]
    fn token_account_decode_without_delegate() {
        let mut data = vec![0u8; 165];
        data[64..72].copy_from_slice(&42u64.to_le_bytes());
        let state = decode_token_account(&data).unwrap();
        assert_eq!(state.amount, 42);
        assert!(state.delegate.is_none());
        assert_eq!(state.delegated_amount, 0);
    }

    #[test]
    fn token_account_with_extensions_still_decodes() {
        // Token-2022 extension data is appended after the 165-byte base.
        let mut data = vec![0u8; 165 + 64];
        data[64..72].copy_from_slice(&7u64.to_le_bytes());
        let state = decode_token_account(&data).unwrap();
        assert_eq!(state.amount, 7);
        assert_eq!(state.data_len, 229);
    }

    #[test]
    fn token_account_too_short_is_rejected() {
        let err = decode_token_account(&[0u8; 16]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal);
    }

    #[test]
    fn protocol_helpers() {
        assert_eq!(protocol_bit("wireguard"), Some(PROTOCOL_WIREGUARD));
        assert_eq!(protocol_bit("WireGuard"), Some(PROTOCOL_WIREGUARD));
        assert_eq!(protocol_bit("hysteria2"), Some(PROTOCOL_HYSTERIA2));
        assert_eq!(protocol_bit("nope"), None);

        assert_eq!(protocols_to_names(0), Vec::<String>::new());
        assert_eq!(
            protocols_to_names(PROTOCOL_XRAY | PROTOCOL_AMNEZIAWG | 1),
            vec![
                "wireguard".to_string(),
                "amneziawg".to_string(),
                "xray".to_string()
            ]
        );
    }

    #[test]
    fn country_decoding() {
        assert_eq!(decode_country(b"de"), "DE");
        assert_eq!(decode_country(b"US"), "US");
        assert_eq!(decode_country(b"1!"), "");
    }

    #[test]
    fn fixed_string_decoding_respects_len() {
        let mut uri = [0u8; 128];
        uri[0] = b'a';
        uri[1] = b'b';
        assert_eq!(decode_fixed_str(&uri, 2), "ab");
        assert_eq!(decode_fixed_str(&uri, 0), "");
        assert_eq!(decode_fixed_str(&uri, 255), "ab", "len clamped to buffer");
    }
}
