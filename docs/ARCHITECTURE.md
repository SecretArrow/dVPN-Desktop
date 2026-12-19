# Decentralized VPN — Architecture

One Linux Network Core (mandatory, systemd-managed, headless-capable) + exactly
one Windows desktop management application. No other clients exist.

## 1. Components

```
┌──────────────────────────── Linux host ────────────────────────────┐
│                                                                    │
│  dvpnctl (CLI) ──unix sock──► dvpn-api ◄── systemd (supervision)   │
│  Windows app (mTLS/TLS1.3) ─► dvpn-api                             │
│                                │                                   │
│                          dvpn-engine  (state machine, orchestrator,│
│                        ┌─────────┼──────────────┐ monitoring,      │
│                  dvpn-sentinel  dvpn-solana  dvpn-security recovery)│
│                        │             │            │                 │
│      official sentinel-dvpnd   Solana RPC   CA/certs device         │
│      (Go, systemd unit          (devnet/    registry audit          │
│       sentinel-dvpnd@c0,         mainnet)                            │
│       gRPC UDS: /var/lib/sentinel-dvpn/c0/daemon.sock)             │
│                        │                                           │
│                     dvpn-net (nftables/ip rules/DNS/split-tunnel)  │
└────────────────────────────────────────────────────────────────────┘
```

## 2. Division of responsibility (no duplication)

* **official `sentinel-dvpnd` (Go, upstream)** — the REAL Sentinel protocol:
  on-chain channels/leases payments, session lifecycle, tunnel transports
  (wireguard/amnezia/v2ray/xray/hysteria2), its own nftables kill-switch,
  DNS revert, interface `dvpn-c0`. We never reimplement its crypto/protocol.
* **dvpn-sentinel (Rust)** — gRPC *client* for the official daemon
  (ClientService: StartSession/StopSession/Get/Watch/List*) + instance
  lifecycle management (init instance, systemd enable, health via
  DaemonService.GetVersion).
* **dvpn-solana (Rust)** — read-only native Solana JSON-RPC (balances, node
  registry decode via borsh, tx history, health) + wallet keypair handling.
  All money-movement goes through the official daemon/CLI only.
* **dvpn-net (Rust)** — reconciliation layer *around* the tunnel:
  split-tunnel routes, IPv6 leak protection, DNS policy application,
  firewall consistency checks + safe rollback of OUR OWN rules only.
* **dvpn-security (Rust)** — private CA, device certificates, mTLS config,
  audit trail, permission checks.
* **dvpn-engine (Rust)** — the only component allowed to change state;
  everyone else reports/observes. Exposes `EngineHandle` to the API. Owns
  monitoring probes and the deterministic, single-flight, bounded recovery.
* **dvpn-api (Rust)** — hand-rolled minimal HTTP/1.1 (the API is a single
  POST endpoint; no framework); UNIX socket (local, root-only by default)
  + TLS 1.3 mTLS TCP endpoint for Windows; envelope auth, replay
  protection, rate limiting, audit logging. See `shared/src/protocol.rs`.
* **dvpnctl (Rust CLI)** — every Linux feature; talks to the API only
  (never side-channel networking logic).
* **Windows desktop (Tauri 2)** — management GUI + tray; Windows service
  (`DVPNCoreSvc`) for autostart, tray lifetime, secure config storage and
  the mTLS channel to Linux. No VPN networking on Windows.

## 3. Connect flow (authoritative)

1. CLI/GUI → `Connect{node?, mode, escrow}` → engine (state Connecting).
2. Engine: verify core healthy → `dvpn-solana` node selection (chain read)
   → `dvpn-sentinel.start_session(node, NewChannel{mode, escrow}, terms)`.
3. Official daemon: opens/funds channel, registers with node, brings up
   tunnel `dvpn-c0`.
4. Engine: `ConnectedVerifying` → dvpn-net verifies data plane
   (`wg show` handshake + through-tunnel request) → only then `Connected`.
5. Watch loop consumes daemon stream; on session end/expiry → state
   `SessionExpired`/`TunnelFailed` → recovery policy.

Failure of any step surfaces the explicit states in `shared/src/states.rs`
(`CORE_*`, `SENTINEL_UNAVAILABLE`, `NODE_UNAVAILABLE`, `SESSION_EXPIRED`,
`TUNNEL_FAILED`, `NETWORK_UNAVAILABLE`, `AUTHENTICATION_FAILED`).
Fail-closed: without a verified core the engine refuses new protected
sessions; no direct/bypass connections are ever attempted.

## 4. Linux services

`dvpn-core.service` (main, Type=notify, this repo) supervises everything
Rust-side. The official daemon runs as the upstream unit
`sentinel-dvpnd@c0.service` (installed by the official Sentinel
installer/CLI), ordered `After=network-online.target`, wanted by dvpn-core.
One helper unit exists where an independent failure/restart domain is
justified: `dvpn-monitor.service` (watchdog polling the management socket).
No duplicate engines: `dvpn-core api` is an alias of `run`, not a separate
unit. No duplicate tunnels: the engine is the single state owner; a stale
`dvpn-c0` interface belongs to the daemon (its unit restarts clean it) and
a stale `dvpn_mgmt` nft table is removed idempotently at engine start.

## 5. Security model

* TLS 1.3 + mutual x509 auth for Windows→Linux; device certs signed by
  per-installation CA (`/var/lib/dvpn/tls`), revocation by device registry.
* Replay protection: strictly increasing per-device nonce + timestamp
  window (`PROTOCOL_VERSION` gates schema).
* Rate limiting per device; audit log (JSONL, append-only) for every
  privileged operation.
* Least privilege: `dvpn-core` runs as root (network control requires it)
  and the management socket is root-only by default (0660 root:root);
  operators can `chgrp dvpn` the socket to grant group access. Wallet keys
  0600 root; no secrets in logs.
* Kill-switch: official daemon ruleset + our leak-protection rules;
  management CIDRs + RPC endpoints are always exempted so recovery and
  chain access never wedge the host; rollback restores previous state.

## 6. Repos/crates

See `Cargo.toml` workspace members. Interfaces are the types in
`shared/src/*` — changing them is an architecture decision.

## 7. Builds

All builds on GitHub Actions (never local). Linux: x86_64 + aarch64
(deb, rpm, portable tar). Windows: x86_64 (NSIS installer + portable),
aarch64 where dependencies allow. Releases are tagged, checksummed
(SHA256SUMS) and attached to GitHub Releases.
