//! Network profiles (devnet / mainnet) and Anchor account discriminators.
//!
//! Constants provenance (see `docs/blockchain.md` for details):
//! * RPC / WS endpoints — `sentinel-go-sdk/cli/rpc.go` (`defaultURLs` map).
//! * Devnet program id + dVPN mint — project specification (verified from
//!   Sentinel docs); the official Go builds inject them at compile time via
//!   ldflags (`sentinel-dvpn/Makefile`, `version.Mint` / `version.ProgramID`),
//!   so they do not appear literally in the source tree.
//! * Mainnet program id + mint — NOT present in the sentinel sources; left
//!   empty with a loud TODO and configurable through
//!   [`NetworkProfile::with_program_id`] / [`NetworkProfile::with_mint`].
//!   We refuse to invent mainnet addresses.
//! * dVPN token decimals — 9 on both networks (shared `BalanceInfo` doc).

use dvpn_shared::{DvpnError, ErrorKind, NetworkEnv};
use sha2::{Digest, Sha256};

/// dVPN program id on devnet (Token-2022 mint below).
pub const DEVNET_PROGRAM_ID: &str = "J52dyXW3a6mkatvrQct3fo6dA9vqUtcsdBt5gGqrTBXs";
/// dVPN mint (Token-2022) on devnet.
pub const DEVNET_MINT: &str = "Hen2LVP6KooGaXEvdSyCHWghsEY4gLLn7wix8z6zHFSa";
/// Public devnet RPC endpoint (sentinel-go-sdk/cli/rpc.go).
pub const DEVNET_RPC_URL: &str = "https://api.devnet.solana.com";
/// Public devnet websocket endpoint (sentinel-go-sdk/cli/rpc.go).
pub const DEVNET_WS_URL: &str = "wss://api.devnet.solana.com";

// TODO(mainnet): the mainnet dVPN program id is NOT in the sentinel sources —
// official builds inject it via ldflags (SENTINEL_PROGRAM_ID, see
// sentinel-dvpn/Makefile and sentinel-go-sdk/version/version.go).  It must be
// supplied through configuration (NetworkProfile::with_program_id) before any
// mainnet registry call.  Deliberately left empty: we never invent addresses.
pub const MAINNET_PROGRAM_ID: &str = "";
// TODO(mainnet): same as MAINNET_PROGRAM_ID — injected via SENTINEL_MINT at
// official build time, absent from the repo.  Fill from config, not here.
pub const MAINNET_MINT: &str = "";
/// Public mainnet RPC endpoint (sentinel-go-sdk/cli/rpc.go).
pub const MAINNET_RPC_URL: &str = "https://api.mainnet-beta.solana.com";
/// Public mainnet websocket endpoint (sentinel-go-sdk/cli/rpc.go).
pub const MAINNET_WS_URL: &str = "wss://api.mainnet-beta.solana.com";

/// dVPN token decimals on both networks.
pub const DVPN_TOKEN_DECIMALS: u8 = 9;

/// Token-2022 on-chain program address (reference / diagnostics only).
pub const TOKEN_2022_PROGRAM_ID: &str = "TokenzQdBNbLqP5VEhvkASqGjNmtdktf92TcKqiiGtA";

/// Connection parameters for one Solana network environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkProfile {
    /// Network tag (devnet / mainnet).
    pub name: NetworkEnv,
    /// JSON-RPC HTTP endpoint.
    pub rpc_url: String,
    /// Websocket endpoint (subscriptions; reserved for future use).
    pub ws_url: String,
    /// Sentinel dVPN program address (base58).
    pub program_id: String,
    /// dVPN mint address (base58, Token-2022).
    pub mint: String,
    /// dVPN token decimals (9).
    pub token_decimals: u8,
}

impl NetworkProfile {
    /// Override the program id (used to configure mainnet from the app
    /// config, since the constant is not shipped).
    pub fn with_program_id(mut self, program_id: impl Into<String>) -> Self {
        self.program_id = program_id.into();
        self
    }

    /// Override the dVPN mint (same rationale as `with_program_id`).
    pub fn with_mint(mut self, mint: impl Into<String>) -> Self {
        self.mint = mint.into();
        self
    }

    /// Override the RPC endpoint (mirrors `rpc.url` in the app config).
    pub fn with_rpc_url(mut self, rpc_url: impl Into<String>) -> Self {
        self.rpc_url = rpc_url.into();
        self
    }

    /// Override the websocket endpoint (mirrors `rpc.ws_url`).
    pub fn with_ws_url(mut self, ws_url: impl Into<String>) -> Self {
        self.ws_url = ws_url.into();
        self
    }

    /// True when program id and mint are both populated.  A mainnet profile
    /// built from the built-in constants is NOT usable until configured.
    pub fn is_fully_configured(&self) -> bool {
        !self.program_id.is_empty() && !self.mint.is_empty() && !self.rpc_url.is_empty()
    }

    /// Human-readable network tag.
    pub fn name_str(&self) -> &'static str {
        self.name.as_str()
    }
}

impl std::fmt::Display for NetworkProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} rpc={}", self.name.as_str(), self.rpc_url)
    }
}

/// Built-in profile for a network environment.
///
/// Devnet returns fully working constants.  Mainnet returns the official
/// public endpoints but an EMPTY program id / mint: those values are not in
/// the Sentinel sources (they are ldflags-injected in official builds), so
/// they must be provided through the app configuration before use — see the
/// TODO constants above.
pub fn profile(net: NetworkEnv) -> NetworkProfile {
    match net {
        NetworkEnv::Devnet => NetworkProfile {
            name: NetworkEnv::Devnet,
            rpc_url: DEVNET_RPC_URL.into(),
            ws_url: DEVNET_WS_URL.into(),
            program_id: DEVNET_PROGRAM_ID.into(),
            mint: DEVNET_MINT.into(),
            token_decimals: DVPN_TOKEN_DECIMALS,
        },
        NetworkEnv::Mainnet => NetworkProfile {
            name: NetworkEnv::Mainnet,
            rpc_url: MAINNET_RPC_URL.into(),
            ws_url: MAINNET_WS_URL.into(),
            program_id: MAINNET_PROGRAM_ID.into(),
            mint: MAINNET_MINT.into(),
            token_decimals: DVPN_TOKEN_DECIMALS,
        },
    }
}

/// Build a profile from a network tag with optional explicit overrides
/// (`None` keeps the built-in constant; empty-string overrides are rejected
/// with [`ErrorKind::InvalidConfig`]).  This is the entry point the app
/// config feeds: `rpc.url` / `rpc.ws_url` and (future) mainnet program/mint.
pub fn profile_with(
    net: NetworkEnv,
    rpc_url: Option<&str>,
    ws_url: Option<&str>,
    program_id: Option<&str>,
    mint: Option<&str>,
) -> Result<NetworkProfile, DvpnError> {
    let mut p = profile(net);
    for (label, given) in [
        ("rpc.url", rpc_url),
        ("rpc.ws_url", ws_url),
        ("program id", program_id),
        ("mint", mint),
    ] {
        if let Some(value) = given {
            if value.trim().is_empty() {
                return Err(DvpnError::new(
                    ErrorKind::InvalidConfig,
                    format!(
                        "network {}: {label} override must not be empty",
                        net.as_str()
                    ),
                ));
            }
        }
    }

    if let Some(v) = rpc_url {
        p = p.with_rpc_url(v);
    }
    if let Some(v) = ws_url {
        p = p.with_ws_url(v);
    }
    if let Some(v) = program_id {
        p = p.with_program_id(v);
    }
    if let Some(v) = mint {
        p = p.with_mint(v);
    }
    Ok(p)
}

/// Anchor account discriminator: first 8 bytes of `sha256("account:<Name>")`.
///
/// Mirrors `anchor_lang` account seeding; cross-checked against the generated
/// Go constants in `sentinel-programs/clients/go/dvpn/discriminators.go`
/// (Node = [208, 53, 1, 3, 49, 122, 180, 49], Provider = [164, 180, 71, 17,
/// 75, 216, 80, 195]).
pub fn program_discriminator(name: &str) -> [u8; 8] {
    let preimage = format!("account:{name}");
    let hash = Sha256::digest(preimage.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash[..8]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devnet_profile_constants() {
        let p = profile(NetworkEnv::Devnet);
        assert_eq!(p.name, NetworkEnv::Devnet);
        assert_eq!(p.rpc_url, "https://api.devnet.solana.com");
        assert_eq!(p.ws_url, "wss://api.devnet.solana.com");
        assert_eq!(p.program_id, "J52dyXW3a6mkatvrQct3fo6dA9vqUtcsdBt5gGqrTBXs");
        assert_eq!(p.mint, "Hen2LVP6KooGaXEvdSyCHWghsEY4gLLn7wix8z6zHFSa");
        assert_eq!(p.token_decimals, 9);
        assert!(p.is_fully_configured());
    }

    #[test]
    fn mainnet_profile_endpoints_present_but_chain_ids_unconfigured() {
        let p = profile(NetworkEnv::Mainnet);
        assert_eq!(p.rpc_url, "https://api.mainnet-beta.solana.com");
        assert_eq!(p.ws_url, "wss://api.mainnet-beta.solana.com");
        // Honest: mainnet program id / mint are NOT in the sentinel sources.
        assert_eq!(p.program_id, "");
        assert_eq!(p.mint, "");
        assert!(!p.is_fully_configured(), "mainnet must be configured first");
    }

    #[test]
    fn mainnet_profile_is_configurable() {
        let p = profile(NetworkEnv::Mainnet)
            .with_program_id("SomeProgramId1111111111111111111111111111111")
            .with_mint("SomeMint11111111111111111111111111111111111111");
        assert!(p.is_fully_configured());
        assert_eq!(p.name_str(), "mainnet");
    }

    #[test]
    fn profile_with_overrides() {
        let p = profile_with(
            NetworkEnv::Devnet,
            Some("https://my-rpc.example.com"),
            None,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("profile_with failed: {e}"));
        assert_eq!(p.rpc_url, "https://my-rpc.example.com");
        assert_eq!(p.ws_url, DEVNET_WS_URL);
        assert_eq!(p.program_id, DEVNET_PROGRAM_ID);

        let err = profile_with(NetworkEnv::Devnet, Some("  "), None, None, None)
            .err()
            .expect("empty override must fail");
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[test]
    fn discriminator_matches_sha256_preimage() {
        // Recompute with sha2 directly, independent of the implementation.
        let expected: [u8; 8] = {
            use sha2::Digest;
            let h = Sha256::digest(b"account:Node");
            let mut out = [0u8; 8];
            out.copy_from_slice(&h[..8]);
            out
        };
        assert_eq!(program_discriminator("Node"), expected);
    }

    #[test]
    fn node_discriminator_matches_official_go_constant() {
        // sentinel-programs/clients/go/dvpn/discriminators.go:
        // NodeAccountDiscriminator = [8]byte{208, 53, 1, 3, 49, 122, 180, 49}
        assert_eq!(
            program_discriminator("Node"),
            [208, 53, 1, 3, 49, 122, 180, 49]
        );
    }

    #[test]
    fn provider_discriminator_matches_official_go_constant() {
        // ProviderAccountDiscriminator = [8]byte{164, 180, 71, 17, 75, 216, 80, 195}
        assert_eq!(
            program_discriminator("Provider"),
            [164, 180, 71, 17, 75, 216, 80, 195]
        );
    }

    #[test]
    fn config_discriminator_matches_official_go_constant() {
        // ConfigAccountDiscriminator = [8]byte{155, 12, 170, 224, 30, 250, 204, 130}
        assert_eq!(
            program_discriminator("Config"),
            [155, 12, 170, 224, 30, 250, 204, 130]
        );
    }

    #[test]
    fn different_names_give_different_discriminators() {
        let a = program_discriminator("Node");
        let b = program_discriminator("NodeUnbonding");
        assert_ne!(a, b);
    }
}
