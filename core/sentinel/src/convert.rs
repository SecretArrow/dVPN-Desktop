//! Conversions between the gRPC wire types (`crate::proto::daemonv1`) and the
//! shared value types (`dvpn_shared::types`), plus the request-side mapping
//! for `StartSession`.
//!
//! Enum values were verified against the official Go source:
//! * channel mode — `sentinel-programs/clients/go/dvpn/constants.go`:
//!   `PositionModeVoucher = 0x0`, `PositionModeStream = 0x1`;
//! * terms basis — `sentinel-go-sdk/v3/session/session.go`:
//!   `BasisPerGB = 1` (`"per_gb"`), `BasisPerHour = 2` (`"per_hour"`).

use dvpn_shared::types::{ChannelInfo, SessionInfo, TicketInfo, UsageInfo};

use crate::proto::daemonv1 as pb;

/// Payment mode for a new channel (proto `NewChannel.mode`).
///
/// Values match the on-chain position mode: `voucher = 0`, `stream = 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentMode {
    /// Escrowed lump sum spent down by signed vouchers (mode `0`).
    Voucher,
    /// Continuous per-block streaming payments (mode `1`).
    Stream,
}

impl PaymentMode {
    /// Proto/wire value of the mode.
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Voucher => 0,
            Self::Stream => 1,
        }
    }

    /// Stable name used in our configuration (`sentinel.payment_mode`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Voucher => "voucher",
            Self::Stream => "stream",
        }
    }

    /// Parses the configuration name (`"voucher"` / `"stream"`).
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "voucher" => Some(Self::Voucher),
            "stream" => Some(Self::Stream),
            _ => None,
        }
    }
}

/// Billing basis for session terms (proto `Terms.basis`).
///
/// Values match the official `session.Basis`: `per_gb = 1`, `per_hour = 2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// Pay per gigabyte transferred (`1`).
    PerGb,
    /// Pay per second connected (`2`).
    PerHour,
}

impl Basis {
    /// Proto/wire value of the basis.
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::PerGb => 1,
            Self::PerHour => 2,
        }
    }

    /// Name used in the daemon's `config.toml` and our config.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerGb => "per_gb",
            Self::PerHour => "per_hour",
        }
    }

    /// Parses `"per_gb"` / `"per_hour"`.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "per_gb" => Some(Self::PerGb),
            "per_hour" => Some(Self::PerHour),
            _ => None,
        }
    }
}

/// Session terms (proto `Terms`).
///
/// Note: the official client-role daemon currently derives the terms itself
/// from its `basis` config and the node's on-chain prices
/// (`internal/client/connect.go` `Runtime.terms`); the `terms` field on
/// `StartSessionRequest` is only consumed by the node-role service. We still
/// populate it for forward compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermsParams {
    pub basis: Basis,
    /// Price in DVPN base units (1 DVPN = 1e9) per billing unit.
    pub price: u64,
    /// Optional prepay amount in billing units.
    pub prepay: u64,
}

/// Parameters for `ClientService.StartSession`.
///
/// Credential selection mirrors the official CLI (`sentinel-dvpn/internal/cli/client.go`
/// `buildCredential`): an existing channel address wins over opening a new
/// channel; the two are mutually exclusive.
#[derive(Debug, Clone)]
pub struct StartParams {
    /// Node address (base58) to connect to.
    pub node: String,
    /// Mode for the new channel (ignored when `channel` is set).
    pub mode: PaymentMode,
    /// Escrow for the new channel in DVPN base units. `0` makes the daemon
    /// fall back to its own `escrow_base_units` config default
    /// (`internal/client/connect.go` `prepareCredential`).
    pub escrow_base_units: u64,
    /// Reuse an existing open channel address instead of opening a new one.
    pub channel: Option<String>,
    /// Optional explicit terms (see [`TermsParams`] note).
    pub terms: Option<TermsParams>,
}

impl StartParams {
    /// Builds the proto `StartSessionRequest`.
    pub fn to_request(&self) -> pb::StartSessionRequest {
        let credential = match &self.channel {
            Some(addr) if !addr.is_empty() => pb::Credential {
                kind: Some(pb::credential::Kind::Channel(addr.clone())),
            },
            _ => pb::Credential {
                kind: Some(pb::credential::Kind::NewChannel(pb::NewChannel {
                    mode: self.mode.as_u32(),
                    escrow: self.escrow_base_units,
                })),
            },
        };
        let terms = self.terms.map(|t| pb::Terms {
            basis: t.basis.as_u32(),
            price: t.price,
            prepay: t.prepay,
        });
        pb::StartSessionRequest {
            node: self.node.clone(),
            credential: Some(credential),
            terms,
        }
    }
}

/// Daemon build/network identity from `DaemonService.GetVersion`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DaemonVersionInfo {
    pub commit: String,
    pub tag: String,
    /// `"devnet"` / `"mainnet"` the daemon is pinned to.
    pub network: String,
    /// dVPN program id the daemon targets.
    pub program_id: String,
    /// Payment mint (DVPN) the daemon targets.
    pub mint: String,
}

impl From<pb::Version> for DaemonVersionInfo {
    fn from(v: pb::Version) -> Self {
        Self {
            commit: v.commit,
            tag: v.tag,
            network: v.network,
            program_id: v.program_id,
            mint: v.mint,
        }
    }
}

/// `google.protobuf.Timestamp` (optional) → unix seconds.
fn ts_to_unix(ts: Option<&prost_types::Timestamp>) -> Option<i64> {
    ts.map(|t| t.seconds)
}

/// proto `Usage` → shared `UsageInfo`.
impl From<pb::Usage> for UsageInfo {
    fn from(u: pb::Usage) -> Self {
        Self {
            rx_bytes: u.rx_bytes,
            tx_bytes: u.tx_bytes,
            seconds: u.seconds,
        }
    }
}

/// proto `Session` → shared `SessionInfo`.
///
/// The daemon always sets `started_at`; `ended_at` is only present once the
/// session has ended (`internal/client/grpc.go` `toProtoSession`).
impl From<pb::Session> for SessionInfo {
    fn from(s: pb::Session) -> Self {
        Self {
            id: s.id,
            node: s.node,
            status: s.status,
            service: s.service,
            usage: s.usage.map(Into::into).unwrap_or_default(),
            spent: s.spent,
            started_at: ts_to_unix(s.started_at.as_ref()),
            ended_at: ts_to_unix(s.ended_at.as_ref()),
            error: non_empty(s.error),
            channel: non_empty(s.channel),
            proxy_endpoint: non_empty(s.proxy_endpoint),
        }
    }
}

/// proto `Channel` → shared `ChannelInfo` (mode kept as the raw wire value:
/// `0` = voucher, `1` = stream).
impl From<pb::Channel> for ChannelInfo {
    fn from(c: pb::Channel) -> Self {
        Self {
            address: c.address,
            node: c.node,
            mode: c.mode,
            escrow: c.escrow,
            cumulative: c.cumulative,
            opened_at: c.opened_at,
            status: c.status,
        }
    }
}

/// proto `Ticket` → shared `TicketInfo`.
impl From<pb::Ticket> for TicketInfo {
    fn from(t: pb::Ticket) -> Self {
        Self {
            hash: t.hash,
            provider: t.provider,
            node: t.node,
            subscription: t.subscription,
            expires_at: t.expires_at,
            data_cap_bytes: t.data_cap_bytes,
        }
    }
}

/// Empty proto strings become `None` on the shared side (proto3 cannot express
/// "unset" for scalars, but the daemon leaves these empty when not applicable).
fn non_empty(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_fixture() -> pb::Session {
        pb::Session {
            id: "sess-1".into(),
            node: "node-addr".into(),
            status: "StartedStatusPending".into(),
            service: "wireguard".into(),
            usage: Some(pb::Usage {
                rx_bytes: 100,
                tx_bytes: 40,
                seconds: 12,
            }),
            spent: 5_000,
            started_at: Some(prost_types::Timestamp {
                seconds: 1_730_000_000,
                nanos: 0,
            }),
            ended_at: None,
            error: String::new(),
            channel: "chan-addr".into(),
            ticket_hash: "tickethash".into(),
            proxy_endpoint: "10.114.0.2:3333".into(),
        }
    }

    #[test]
    fn session_maps_every_field() {
        let info: SessionInfo = session_fixture().into();
        assert_eq!(info.id, "sess-1");
        assert_eq!(info.node, "node-addr");
        assert_eq!(info.status, "StartedStatusPending");
        assert_eq!(info.service, "wireguard");
        assert_eq!(info.usage.rx_bytes, 100);
        assert_eq!(info.usage.tx_bytes, 40);
        assert_eq!(info.usage.seconds, 12);
        assert_eq!(info.spent, 5_000);
        assert_eq!(info.started_at, Some(1_730_000_000));
        assert_eq!(info.ended_at, None);
        // Empty proto string -> None, non-empty -> Some.
        assert_eq!(info.error, None);
        assert_eq!(info.channel.as_deref(), Some("chan-addr"));
        assert_eq!(info.proxy_endpoint.as_deref(), Some("10.114.0.2:3333"));
    }

    #[test]
    fn session_with_end_and_error_maps_both() {
        let mut s = session_fixture();
        s.ended_at = Some(prost_types::Timestamp {
            seconds: 1_730_000_060,
            nanos: 5,
        });
        s.error = "escrow exhausted".into();
        let info: SessionInfo = s.into();
        assert_eq!(info.ended_at, Some(1_730_000_060));
        assert_eq!(info.error.as_deref(), Some("escrow exhausted"));
    }

    #[test]
    fn session_without_usage_defaults_to_zero() {
        let mut s = session_fixture();
        s.usage = None;
        let info: SessionInfo = s.into();
        let default = UsageInfo::default();
        assert_eq!(info.usage.rx_bytes, default.rx_bytes);
        assert_eq!(info.usage.tx_bytes, default.tx_bytes);
        assert_eq!(info.usage.seconds, default.seconds);
    }

    #[test]
    fn channel_maps_mode_escrow_and_times() {
        let c = pb::Channel {
            address: "chan".into(),
            node: "node".into(),
            mode: 0,
            escrow: 1_000_000_000,
            cumulative: 123,
            opened_at: 1_700_000_000,
            status: "open".into(),
        };
        let info: ChannelInfo = c.into();
        assert_eq!(info.address, "chan");
        assert_eq!(info.mode, 0);
        assert_eq!(info.escrow, 1_000_000_000);
        assert_eq!(info.cumulative, 123);
        assert_eq!(info.opened_at, 1_700_000_000);
        assert_eq!(info.status, "open");
    }

    #[test]
    fn ticket_maps_all_fields() {
        let t = pb::Ticket {
            hash: "h".into(),
            provider: "p".into(),
            node: "n".into(),
            subscription: "s".into(),
            expires_at: 1_800_000_000,
            data_cap_bytes: 5_000_000_000,
        };
        let info: TicketInfo = t.into();
        assert_eq!(info.hash, "h");
        assert_eq!(info.provider, "p");
        assert_eq!(info.subscription, "s");
        assert_eq!(info.expires_at, 1_800_000_000);
        assert_eq!(info.data_cap_bytes, 5_000_000_000);
    }

    #[test]
    fn version_maps_all_fields() {
        let v = pb::Version {
            commit: "abcdef".into(),
            tag: "v1.2.3".into(),
            network: "devnet".into(),
            program_id: "progid".into(),
            mint: "mintid".into(),
        };
        let info: DaemonVersionInfo = v.into();
        assert_eq!(info.commit, "abcdef");
        assert_eq!(info.tag, "v1.2.3");
        assert_eq!(info.network, "devnet");
        assert_eq!(info.program_id, "progid");
        assert_eq!(info.mint, "mintid");
    }

    #[test]
    fn payment_mode_wire_values_match_go_chain() {
        // dvpn.PositionModeVoucher = 0x0, dvpn.PositionModeStream = 0x1.
        assert_eq!(PaymentMode::Voucher.as_u32(), 0);
        assert_eq!(PaymentMode::Stream.as_u32(), 1);
        assert_eq!(PaymentMode::parse("voucher"), Some(PaymentMode::Voucher));
        assert_eq!(PaymentMode::parse("stream"), Some(PaymentMode::Stream));
        assert_eq!(PaymentMode::parse("bogus"), None);
        assert_eq!(PaymentMode::Voucher.as_str(), "voucher");
        assert_eq!(PaymentMode::Stream.as_str(), "stream");
    }

    #[test]
    fn basis_wire_values_match_go_session() {
        // session.BasisPerGB = 1, session.BasisPerHour = 2.
        assert_eq!(Basis::PerGb.as_u32(), 1);
        assert_eq!(Basis::PerHour.as_u32(), 2);
        assert_eq!(Basis::parse("per_gb"), Some(Basis::PerGb));
        assert_eq!(Basis::parse("per_hour"), Some(Basis::PerHour));
        assert_eq!(Basis::parse("per_minute"), None);
    }

    #[test]
    fn start_params_new_channel_request() {
        let p = StartParams {
            node: "nodeaddr".into(),
            mode: PaymentMode::Voucher,
            escrow_base_units: 10_000_000_000,
            channel: None,
            terms: Some(TermsParams {
                basis: Basis::PerGb,
                price: 500,
                prepay: 1_000,
            }),
        };
        let req = p.to_request();
        assert_eq!(req.node, "nodeaddr");
        match req.credential.and_then(|c| c.kind) {
            Some(pb::credential::Kind::NewChannel(nc)) => {
                assert_eq!(nc.mode, 0);
                assert_eq!(nc.escrow, 10_000_000_000);
            }
            other => panic!("expected NewChannel credential, got {other:?}"),
        }
        let terms = req.terms.expect("terms set");
        assert_eq!(terms.basis, 1);
        assert_eq!(terms.price, 500);
        assert_eq!(terms.prepay, 1_000);
    }

    #[test]
    fn start_params_stream_mode_and_daemon_default_escrow() {
        let p = StartParams {
            node: "n".into(),
            mode: PaymentMode::Stream,
            // 0 => the daemon applies its configured escrow_base_units.
            escrow_base_units: 0,
            channel: None,
            terms: None,
        };
        let req = p.to_request();
        match req.credential.and_then(|c| c.kind) {
            Some(pb::credential::Kind::NewChannel(nc)) => {
                assert_eq!(nc.mode, 1);
                assert_eq!(nc.escrow, 0);
            }
            other => panic!("expected NewChannel credential, got {other:?}"),
        }
        assert!(req.terms.is_none());
    }

    #[test]
    fn start_params_existing_channel_wins_over_new_channel() {
        let p = StartParams {
            node: "n".into(),
            mode: PaymentMode::Stream,
            escrow_base_units: 1,
            channel: Some("chan-addr".into()),
            terms: None,
        };
        let req = p.to_request();
        match req.credential.and_then(|c| c.kind) {
            Some(pb::credential::Kind::Channel(addr)) => assert_eq!(addr, "chan-addr"),
            other => panic!("expected Channel credential, got {other:?}"),
        }
    }

    #[test]
    fn start_params_empty_channel_string_falls_back_to_new_channel() {
        let p = StartParams {
            node: "n".into(),
            mode: PaymentMode::Voucher,
            escrow_base_units: 7,
            channel: Some(String::new()),
            terms: None,
        };
        let req = p.to_request();
        assert!(matches!(
            req.credential.and_then(|c| c.kind),
            Some(pb::credential::Kind::NewChannel(_))
        ));
    }
}
