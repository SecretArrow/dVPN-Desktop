//! Command renderers.
//!
//! Every command is implemented as an `async fn(&Ctl, …) -> Result<Output,
//! DvpnError>` that **returns** its rendered text instead of printing, so
//! integration tests can assert on real output.  `main.rs` turns the
//! [`Output`] into stdout/stderr writes and errors into exit codes.

pub mod chain;
pub mod client;
pub mod config;
pub mod nodes;
pub mod security;
pub mod status;
pub mod vpn;

pub use chain::{balance, network_get, network_set, rpc, transactions, wallet};
pub use client::{register_device, RegisterArgs};
pub use config::{config_get, config_set, config_validate, devices, devices_revoke};
pub use nodes::{inspect, node, nodes, sentinel};
pub use security::{audit, certs, security};
pub use status::{connectivity_test, diagnostics, health, history, logs, metrics, status};
pub use vpn::{channels, connect, connection, disconnect, reconnect, sessions, tickets};

use dvpn_shared::{ApiResponse, DvpnError, ErrorKind};
use serde::Serialize;

/// Rendered command output: `stdout` is the payload, `stderr` carries
/// warnings and hints (both already newline-terminated where non-empty).
#[derive(Debug, Default, Clone)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// Output that only writes to stdout.
    pub fn plain(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Attaches a stderr warning/hint (newline-terminated).
    pub fn with_stderr(mut self, stderr: impl Into<String>) -> Self {
        let mut s: String = stderr.into();
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        self.stderr.push_str(&s);
        self
    }
}

/// Error for a response variant that does not match the command.
pub(crate) fn unexpected(cmd: &str, resp: &ApiResponse) -> DvpnError {
    DvpnError::new(
        ErrorKind::Internal,
        format!("unexpected response for `{cmd}`: {resp:?}"),
    )
    .with_source("dvpnctl")
}

/// Pretty JSON for `--json` output.
pub(crate) fn to_json(v: &(impl Serialize + ?Sized)) -> Result<String, DvpnError> {
    serde_json::to_string_pretty(v).map_err(|e| {
        DvpnError::new(
            ErrorKind::Internal,
            format!("json serialization failed: {e}"),
        )
        .with_source("dvpnctl")
    })
}

/// Appends `line` to the buffer with a trailing newline (never fails).
pub(crate) fn line(out: &mut String, content: impl std::fmt::Display) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "{content}");
}

/// Appends an aligned `"label:      value"` row; `label` should include the
/// colon.  Labels longer than the 14-column gutter simply overflow.
pub(crate) fn kv(out: &mut String, label: &str, value: impl std::fmt::Display) {
    line(out, format!("{label:<14}{value}"));
}
