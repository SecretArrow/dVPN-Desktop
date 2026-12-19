//! `DvpnError` → process exit code mapping for `dvpnctl`.
//!
//! The mapping is part of the CLI contract (documented in `--help`): scripts
//! key on these codes to distinguish "core down, retry" from "bad config"
//! from "conflict".  It intentionally differs from the coarse codes on
//! `ErrorKind` used elsewhere in the workspace.

use dvpn_shared::DvpnError;

/// Exit code for an error.  70..81 are stable dvpnctl codes; anything
/// unmapped (rpc/wallet/insufficient_funds/…) falls back to 1.
pub fn exit_code(e: &DvpnError) -> i32 {
    use dvpn_shared::ErrorKind::*;
    match e.kind {
        CoreOffline => 70,
        Conflict | ReplayDetected => 71,
        InvalidConfig => 72,
        CoreStarting | CoreDegraded | CoreUnavailable => 73,
        NodeUnavailable => 74,
        SentinelUnavailable => 75,
        TunnelFailed => 76,
        AuthenticationFailed | DeviceUnauthorized => 77,
        RateLimited => 78,
        SessionExpired => 79,
        NetworkUnavailable => 80,
        Internal => 81,
        RpcUnavailable | WalletUnavailable | InsufficientFunds => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dvpn_shared::ErrorKind;

    fn code(kind: ErrorKind) -> i32 {
        exit_code(&DvpnError::new(kind, "x"))
    }

    #[test]
    fn maps_every_documented_kind() {
        assert_eq!(code(ErrorKind::CoreOffline), 70);
        assert_eq!(code(ErrorKind::Conflict), 71);
        assert_eq!(code(ErrorKind::ReplayDetected), 71);
        assert_eq!(code(ErrorKind::InvalidConfig), 72);
        assert_eq!(code(ErrorKind::CoreStarting), 73);
        assert_eq!(code(ErrorKind::CoreDegraded), 73);
        assert_eq!(code(ErrorKind::CoreUnavailable), 73);
        assert_eq!(code(ErrorKind::NodeUnavailable), 74);
        assert_eq!(code(ErrorKind::SentinelUnavailable), 75);
        assert_eq!(code(ErrorKind::TunnelFailed), 76);
        assert_eq!(code(ErrorKind::AuthenticationFailed), 77);
        assert_eq!(code(ErrorKind::DeviceUnauthorized), 77);
        assert_eq!(code(ErrorKind::RateLimited), 78);
        assert_eq!(code(ErrorKind::SessionExpired), 79);
        assert_eq!(code(ErrorKind::NetworkUnavailable), 80);
        assert_eq!(code(ErrorKind::Internal), 81);
        // fall-through bucket
        assert_eq!(code(ErrorKind::RpcUnavailable), 1);
        assert_eq!(code(ErrorKind::WalletUnavailable), 1);
        assert_eq!(code(ErrorKind::InsufficientFunds), 1);
    }
}
