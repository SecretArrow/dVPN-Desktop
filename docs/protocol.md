# dvpn-sentinel protocol notes

Engineering reference for `core/sentinel` — the Rust gRPC client that drives
the OFFICIAL Sentinel daemon. We never reimplement the Sentinel protocol;
everything below was verified by reading the official Go sources at
`/home/z/my-project/work-dvpn/sentinel-src` (paths cited inline).

## 1. Real connect flow

The end-to-end flow as our Linux core executes it (see `docs/ARCHITECTURE.md`
§3 for the engine view):

1. **search** — `dvpn-solana` reads the on-chain node registry (read-only
   RPC); the engine picks a node (`preferred_country`/`preferred_protocols`,
   latency probe).
2. **inspect** — node liveness/prices are read from chain + node API by the
   official daemon itself at start time; we do not probe the node API
   directly.
3. **health** — `dvpn_sentinel::health::check(socket)` → `DaemonService.GetVersion`
   (5s timeout); the engine verifies `version.network` matches the configured
   `network` (devnet/mainnet) before anything else.
4. **start** — `SentinelClient::start_session(StartParams)` →
   `ClientService.StartSession`. The daemon resolves the credential (opens a
   new payment channel or reuses the given one), connects to the node,
   creates the tunnel interface `dvpn-c0`, installs its nftables kill-switch
   and switches DNS. Returns the initial `Session`.
5. **watch** — `SentinelClient::watch_session(id)` → server stream of session
   snapshots (status, usage, spent). The stream ENDS by itself when the
   session reaches `Ended`; usage updates arrive on state changes, not on a
   fixed interval (see `internal/client/grpc.go` `WatchSession`).
6. **stop** — `SentinelClient::stop_session(id)` → `ClientService.StopSession`.
   Returns the final session plus `kill_switch_released` and
   `dns_revert_failed`; the engine must treat `kill_switch_released == false`
   as "still locked down" (retry StopSession / alert) and
   `dns_revert_failed == true` as "host DNS needs repair".

## 2. gRPC surface we use

Package `sentinel.daemon.v1` (`sentinel-go-sdk/daemon/v1/daemon.proto`; our
trimmed copy: `core/sentinel/proto/daemon.proto`, compiled by
`build.rs` via `protox` + `tonic-build` — no `protoc` binary needed):

| RPC | Request | Response | Our API |
| --- | --- | --- | --- |
| `DaemonService.GetVersion` | `{}` | `Version{commit, tag, network, program_id, mint}` | `health::check`, `SentinelClient::version` |
| `ClientService.StartSession` | `{node, Credential, Terms}` | `{Session}` | `start_session(StartParams)` |
| `ClientService.StopSession` | `{id}` | `{Session, kill_switch_released, dns_revert_failed}` | `stop_session(id) -> StopOutcome` |
| `ClientService.GetSession` | `{id}` | `{Session}` | `get_session(id)` |
| `ClientService.WatchSession` | `{id}` (empty = all) | stream `{Session}` | `watch_session(id)` |
| `ClientService.ListSessions` | `{}` | `repeated Session` (≤200, newest first) | `list_sessions()` |
| `ClientService.ListChannels` | `{}` | `repeated Channel` | `list_channels()` |
| `ClientService.ListTickets` | `{}` | `repeated Ticket` | `list_tickets()` |

`Credential` is a oneof: `channel` (reuse an open channel address),
`new_channel{mode, escrow}`, `ticket_request{provider, subscription}`,
`ticket_hash` (see `sentinel-dvpn/internal/cli/client.go` `buildCredential` —
mutually exclusive, one required). `StartParams` covers the two flows our
engine uses (`channel` / `new_channel`).

Transport: plain h2c over the instance unix socket, exactly like the
official CLI (`sentinel-dvpn/internal/cli/cli_unix.go`, gRPC over
`unix://<path>` with insecure credentials; the CLI also sets keepalive
10s/20s permit-without-stream — `dialer.go`).

## 3. Enum values (verified from Go source)

| Concept | Value | Source |
| --- | --- | --- |
| channel mode `voucher` | `0` (`PositionModeVoucher = 0x0`) | `sentinel-programs/clients/go/dvpn/constants.go` |
| channel mode `stream` | `1` (`PositionModeStream = 0x1`) | idem |
| terms basis `per_gb` | `1` (`BasisPerGB = 1`) | `sentinel-go-sdk/v3/session/session.go` |
| terms basis `per_hour` | `2` (`BasisPerHour = 2`) | idem |

Mapped in Rust by `PaymentMode::as_u32()` / `Basis::as_u32()`
(`core/sentinel/src/convert.rs`).

Escrow semantics: `NewChannel.escrow == 0` makes the daemon fall back to its
`escrow_base_units` config; non-zero escrow must cover at least half the
node's minimum prepay block, else StartSession fails
(`sentinel-dvpnd/internal/client/connect.go` `prepareCredential` /
`checkNewChannelEscrow`).

Terms caveat: the CLIENT-role daemon derives session terms itself — basis
from its `config.toml` `basis`, price from the node's on-chain prices
(`internal/client/connect.go` `Runtime.terms`); the `terms` field of
`StartSessionRequest` is only consumed by the node-role service
(`internal/node/admission.go`). We still populate `terms` when given, for
forward compatibility, but the engine must not rely on it today.

## 4. Instance filesystem layout

From `sentinel-go-sdk/daemon/instance/instance.go` and
`sentinel-dvpnd/internal/config/config.go` (Linux):

```
/var/lib/sentinel-dvpn/            # state root (instance.go StateRoot)
└── c0/                            # client instance tag c<N>, pattern ^c(0|[1-9][0-9]{0,8})$
    ├── daemon.sock                # gRPC UDS (endpoint = <root>/<tag>/daemon.sock)
    ├── config.toml                # written by `sentinel-dvpnd init`
    ├── keys/operator.json          # operator key (cli.KeyPath: <keys>/<name>.json)
    ├── wireguard/config.toml      # per-service client configs (all drivers)
    ├── v2ray/config.toml ...      # amnezia-wg / v2ray / xray / hysteria2
    └── daemon.log                 # (windows/darwin only)
/etc/sentinel-dvpn/c0.env          # systemd EnvironmentFile (Tag.EnvPath(); fixed path)
/etc/systemd/system/sentinel-dvpnd@.service   # unit template (systemd.go)
/etc/systemd/system/sentinel-dvpnd@.socket    # socket unit, SocketMode=0660, group sentinel-dvpn
```

The instance `config.toml` (client role) supports — from
`sentinel-dvpnd/internal/config/client.go` (role config, written first in the
file) and `config.go` (`File`: shared sections appended after):

```toml
basis = "per_gb"              # or "per_hour" — billing basis
escrow_base_units = 1000000000
max_prepay_bytes = 2000000000
max_prepay_seconds = 14400
node_timeout_seconds = 30
prepay_bytes = 100000000
prepay_seconds = 60
tolerance_percent = 5
owner = "<base58 pubkey>"     # required
services = ["wireguard", ...] # service drivers the client may use

[key]
name = "operator"
passphrase_file = "/etc/sentinel-dvpn/c0.pass"   # optional; else SENTINEL_DVPND_PASSPHRASE env

[network]
allow_lan = false
dns_backend = "resolvectl"    # linux: resolvectl | resolvconf | none
dns_servers = ["1.1.1.1", "1.0.0.1"]
kill_switch = "on"            # off | on | persist

[daemon]
role = "client"               # must match the instance tag role

[rpc]                         # shared section (cli.RPCConfig): rpc url/ws overrides
[log] / [metrics] / [peer] / [tx]   # shared sections
```

systemd: unit `sentinel-dvpnd@c0`
(`systemd.go`: `ExecStart=<binary> run --instance %i`, `Type=notify`,
`Restart=always`, `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`,
`EnvironmentFile=-/etc/sentinel-dvpn/%i.env`, `Requires=sentinel-dvpnd.socket`).
Tunnel interface: `dvpn-c0` (`Tag.Interface()`).

## 5. Kill-switch / DNS notes

* Kill-switch ruleset (`network.kill_switch`): `off` (no rules), `on`
  (default; rules installed for the session, released on stop),
  `persist` (rules survive daemon restarts — meant for "always-on" hosts;
  on daemon stop with `persist`, the rules are kept and StopSession will NOT
  release them) — `internal/client/session.go` `teardown`.
* StopSession semantics: `kill_switch_released=false` means the release
  failed (StopSession retries it); `dns_revert_failed=true` means the DNS
  revert (resolvectl/resolvconf) failed and the host resolver config may be
  stale. Both are surfaced in our `StopOutcome`.
* On `connection lost` the daemon does NOT release the kill-switch
  (`teardown`: only user-initiated or non-persist daemon stops release it) —
  reconnect logic must account for a still-locked firewall.
* After a crash/restart the daemon recovers ("kill switch and sessions a
  previous run left are still being recovered"); until recovery finishes,
  StartSession/StopSession answer `Unavailable` — mapped to
  `ErrorKind::SentinelUnavailable` (retryable) — see `internal/client/grpc.go`.

## 6. Error mapping

Daemon statuses are produced by `daemonv1.ToStatus`
(`sentinel-go-sdk/daemon/v1/daemon.go`): `InvalidArgument`,
`FailedPrecondition`, `NotFound`, `Unavailable`, `Canceled`,
`DeadlineExceeded`, default `Internal`. Our mapping
(`core/sentinel/src/client.rs` `status_error`):

| gRPC code | `ErrorKind` | Retryable | Typical cause |
| --- | --- | --- | --- |
| connect / transport | `SentinelUnavailable` | yes | daemon down, socket missing |
| `Unavailable` | `SentinelUnavailable` | yes | recovery pending, daemon stopping |
| `DeadlineExceeded` | `SentinelUnavailable` | yes | call timed out |
| `NotFound` (StartSession) | `NodeUnavailable` | no | unknown node address |
| `NotFound` (Get/Watch/Stop) | `SessionExpired` | no | unknown/ended session id |
| `FailedPrecondition` | `Conflict` | no | "a session is already active", escrow too small, wallet errors |
| `Unimplemented` | `Conflict` | no | instance does not serve the client role |
| `InvalidArgument` | `InvalidConfig` | no | malformed request (bad pubkey, mode) |
| anything else | `Internal` | no | daemon bugs |

Every error carries `source: "dvpn-sentinel"` and details
`{grpc_code, method}`; messages are the daemon's own text (never secrets).

## 7. Instance lifecycle (InstanceManager)

* `is_initialized(instance)` — `<state_root>/<tag>/config.toml` exists.
* `init(instance, owner_pubkey)` — runs
  `sentinel-dvpnd init --instance <tag> --owner <pubkey>`
  (`cmd/sentinel-dvpnd/init.go`; refuses to overwrite: already-initialized
  returns `ErrorKind::Conflict` — we never pass `--force`). The operator key
  passphrase is forwarded via the `SENTINEL_DVPND_PASSPHRASE` env var
  (`internal/config/config.go` `PassphraseEnv`) or written to
  `key.passphrase_file` afterwards; stdout JSON (`public_key`, `key_name`) is
  parsed into `InitOutcome`.
* Unit files are installed by the official
  `sentinel-dvpnd service install` (`cmd/sentinel-dvpnd/systemd.go` +
  `service.go`; writes `sentinel-dvpnd@.service/.socket` + `daemon-reload`).
  `ensure_systemd_enabled(unit)` then runs `systemctl enable --now <unit>`
  and fails with `ErrorKind::Internal` when systemctl is missing.
* The manager never blocks on the daemon; runtime calls are
  `SentinelClient`'s job.
