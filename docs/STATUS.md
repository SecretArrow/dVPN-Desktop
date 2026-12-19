# Implementation status (authoritative)

Updated: 2026-12-19.  Everything below reflects what is actually in the tree
and passing tests; nothing is claimed beyond that.

## Done and verified (unit level, CI-verified)

| Component | What exists | Tests |
|---|---|---|
| `shared` | Cross-component contracts: explicit operational states (`CORE_*`, `TUNNEL_FAILED`, …), management protocol envelope (`ApiRequest`/`ApiResponse`, v1), typed+validated+atomic TOML config with migration & backup, structured error model with stable codes and CLI exit codes | 7 |
| `core/solana` | Native Solana JSON-RPC client (balance, token accounts incl. COption delegate parsing, program accounts with memcmp/dataSize filters, signatures, health), borsh decoders for on-chain Sentinel `Node` (337B) / `Provider` (313B) / `Config` (277B) accounts with discriminator validation, protocol bitmask mapping (wireguard/v2ray/openvpn/amneziawg/xray/hysteria2), wallet keypair generate/save/load (standard Solana JSON, atomic, 0600), network profiles (devnet verified; mainnet program id/mint NOT in upstream repo — configurable, fail-fast until set) | 68 |
| `core/sentinel` | gRPC client of the official `sentinel-dvpnd` daemon over its unix socket (DaemonService.GetVersion + full ClientService: StartSession/StopSession/Get/Watch stream/ListSessions/ListChannels/ListTickets), conversions to shared types, InstanceManager (init via official binary, systemd enable), health check with timeout; verified enum values voucher=0/stream=1, basis per_gb=1/per_hour=2 | 25 |
| `linux/daemon` (`dvpn-core`) | Service binary: `run`/`monitor`/`api` subcommands, config load, journald-friendly tracing, systemd `sd_notify` READY handshake, SIGTERM/SIGINT graceful shutdown | smoke |
| `linux/cli` (`dvpnctl`) | `version`, `status` (systemd + socket probe → CORE_* states), `nodes` (live on-chain registry read), `balance`, `rpc-status`, `config show/validate`, JSON output, stable exit codes | smoke |
| packaging | systemd units (core/monitor/api), nfpm config (deb+rpm), pre/post scripts with safe defaults, portable installer `install.sh` | — |
| CI/CD | GitHub Actions: fmt+clippy+test+audit (linux), windows check+build, tag-driven release with deb/rpm/portable artifacts + SHA256SUMS | — |

## Not finished yet (next milestones)

* `core/engine` — state machine, connect orchestration, session watch loop,
  recovery policy (scaffolded crate exists; no logic).
* `linux/net` — routing/DNS/firewall reconciliation around the tunnel
  (split tunnel, leak protection, rollback safeguards).
* `linux/api` — axum mTLS server (envelope auth, replay protection, rate
  limiting, audit log) exposing `ApiRequest`/`ApiResponse`.
* `core/security` — CA, device certificates, revocation registry, audit
  trail; `core/monitor` recovery loops.
* `dvpnctl` — connect/disconnect/sessions/wallet-pay/devices/security
  commands (blocked on engine/api).
* Windows desktop (Tauri 2) + Windows service — scaffolding only.
* End-to-end verification against live devnet/mainnet (needs a host with
  TUN privileges, a funded wallet, and the official sentinel-dvpnd binary).

## Integration honesty

* Sentinel protocol correctness is delegated to the official Go daemon by
  design; our Rust client was written from the actual upstream proto and Go
  sources, and is unit-tested, but has **not yet** been exercised against a
  live daemon instance.
* On-chain account layouts were extracted from the upstream IDL + Go code
  and round-trip tested against mirrored borsh structs; they have **not yet**
  been validated against live devnet account bytes.

## Known dependency advisories (cargo audit, triage pending)

* RUSTSEC-2026-0620 (vulnerability) — curve25519-dalek 1.1.0–5.0.0 AVX-512 backend arithmetic bug; our dependency tree uses the default (AVX2/serial) backend, which the advisory marks unaffected; permanent fix = bump to curve25519-dalek >= 5.1.0 once ed25519-dalek picks it up. https://rustsec.org/advisories/RUSTSEC-2026-0620
* Warnings: RUSTSEC-2026-0543, RUSTSEC-2026-0542, RUSTSEC-2025-0134

The CI audit job runs on every push and is reported; it does not block
releases while these are under triage. Each must be either fixed by a
dependency bump or explicitly assessed before v1.
