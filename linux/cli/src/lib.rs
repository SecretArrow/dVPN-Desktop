//! dvpnctl library — the headless management CLI for the Decentralized VPN
//! Linux core.
//!
//! The binary in `main.rs` is a thin clap front-end over these modules:
//!
//! * [`api`] — the [`Ctl`] helper that resolves the management socket and
//!   wraps [`dvpn_api::ApiUnixClient`];
//! * [`cmd`] — one renderer per command (each returns an [`cmd::Output`]
//!   instead of printing, so tests can assert on the rendered text);
//! * [`fmt`] — human formatting helpers (bytes, base units, timestamps,
//!   tables, state chips);
//! * [`exit`] — the `DvpnError` → process exit code mapping.

pub mod api;
pub mod cmd;
pub mod exit;
pub mod fmt;
