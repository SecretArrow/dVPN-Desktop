//! dvpn-solana — lightweight native Rust Solana JSON-RPC client, on-chain
//! Sentinel registry decoder and wallet keypair handling.
//!
//! Deliberately free of `solana-sdk`/`anchor`: build speed and zero heavy
//! dependencies.  Chain access is strictly READ-ONLY; money movement happens
//! elsewhere through the official Sentinel Go daemon (`sentinel-dvpn`).
//!
//! Layout:
//! * [`network`] — per-network profiles (devnet/mainnet) and Anchor
//!   account discriminators.
//! * [`rpc`] — JSON-RPC 2.0 transport (`RpcTransport` / `HttpRpc`) and
//!   `SolanaClient` with the Solana RPC methods this project needs.
//! * [`accounts`] — borsh decoders for the on-chain Sentinel `Node`,
//!   `Provider` and `Config` accounts plus the Token-2022 token account.
//! * [`wallet`] — Solana CLI-compatible ed25519 keypair files.
//! * [`registry`] — high-level registry API producing the shared
//!   `NodeEntry` / `ProviderEntry` / `BalanceInfo` / `TransactionInfo` types.
//!
//! Account layouts and network constants were extracted from the official
//! Sentinel sources (see `docs/blockchain.md` for the full field tables and
//! provenance).

pub mod accounts;
pub mod network;
pub mod registry;
pub mod rpc;
pub mod wallet;

pub use accounts::{
    decode_config, decode_node, decode_provider, decode_token_account, ConfigAccount, NodeAccount,
    NodeAccountRaw, ProviderAccount, ProviderAccountRaw, TokenAccountState, CONFIG_ACCOUNT_SIZE,
    NODE_ACCOUNT_SIZE, PROVIDER_ACCOUNT_SIZE,
};
pub use network::{profile, program_discriminator, NetworkProfile};
pub use registry::SentinelRegistry;
pub use rpc::{Filter, HttpRpc, RpcTransport, SolanaClient};
pub use wallet::{
    generate_keypair, load_keypair_json, pubkey_base58, pubkey_base64, save_keypair_json,
};
