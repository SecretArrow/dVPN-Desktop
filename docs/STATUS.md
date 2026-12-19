# Implementation status (authoritative)

Updated: 2026-12-19 (v0.2.0).  Everything below reflects what is actually in
the tree and passing tests; nothing is claimed beyond that.

## Done and verified (CI on every push: fmt, clippy -D correctness/suspicious
## on all 9 Linux crates, full test suite, cargo audit)

| Component | What exists | Tests |
|---|---|---|
| `shared` | contracts: explicit operational states, management protocol v1 (JSON round-trip test of EVERY `ApiResponse` variant — wire-format regression), typed+validated+atomic TOML config with migration/backup, structured errors + CLI exit codes | 10 |
| `core/solana` | native Solana JSON-RPC, borsh decoders for on-chain Sentinel Node/Provider/Config accounts, protocol bitmask, wallet keypair handling, network profiles (devnet verified; mainnet ids configurable, fail-fast) | 68 |
| `core/sentinel` | gRPC client of the official `sentinel-dvpnd` (GetVersion + full ClientService), StartParams + enum values verified against upstream Go sources, instance manager, health check | 25 |
| `core/security` | private CA (rcgen, reload-safe), device certificate issuance, device registry (JSON, atomic writes, dir-fsync), TLS 1.3 mTLS configs (client auth REQUIRED), audit log (JSONL) + redact, permission checks; `#[cfg(unix)]`-gated so Windows crates link | 28 |
| `linux/net` | tunnel observation (`wg show dump` parsing), data-plane verification (handshake freshness), default-route capture, split-tunnel excludes, OUR `dvpn_mgmt` nft table (leak protection, order-safety tested, never touches the daemon's table), DNS policy (resolvectl + resolv.conf fallback), idempotent rollback | 38 |
| `core/engine` | single-writer state machine: all 32 protocol ops dispatched, connect → verify (fresh WireGuard handshake) → connected, session watch, bounded exponential-backoff recovery (single-flight, honest give-up), monitor probes, stale-firewall crash recovery at startup, capped history + metrics (/proc cpu/rss), DI seams (`Parts`, `testkit`) | 8 + 13 |
| `linux/api` | management API: hand-rolled HTTP/1.1 (single POST endpoint) over a unix socket (0660, umask-guarded bind, liveness-probed stale removal) and TCP mTLS TLS 1.3 (device certificate required, peer fingerprint → registry); gatekeeper (version, clock skew, strictly-increasing nonce, sliding-window rate limit); server identity provisioning; `ApiUnixClient` (time-based nonces + bounded replay retry); graceful TLS close | 33 |
| `linux/daemon` (`dvpn-core`) | `run`/`api` (engine + both API transports, `sd_notify` only after listeners are up, graceful SIGTERM teardown), `monitor` (watchdog with escalation) | — |
| `linux/cli` (`dvpnctl`) | full command surface: status/health/metrics/diagnostics/connectivity-test/history, nodes/node/inspect, sessions/channels/tickets/sentinel, connect/disconnect/reconnect/connection, wallet/balance/transactions/rpc, network get/set(+confirm), devices/revoke, config get/validate/set, security/certs/audit/logs, `client register` (local CA issuance, audited, 0600 outputs), exit-code table, `--json` | 18 |
| `windows/common` | `CoreClient` (mTLS over tokio-rustls, minimal HTTP/1.1, timeouts, error mapping), `WinSettings`, service status file | 36 |
| `windows/service` (`dvpn-winsvc`) | real `windows-service` 0.7 integration (install/uninstall/run/console/status), 30 s health loop, status file + log | 3 |
| `windows/desktop` (`dvpn-desktop`) | Tauri 2 app: 21 commands backed by `CoreClient`, 7-tab responsive UI (dashboard/nodes/wallet/sessions/devices/settings/diagnostics), dark/light theme, mainnet connect confirmation modal; verified on Windows runners | — |
| packaging | systemd units (dvpn-core/dvpn-monitor), nfpm deb+rpm (amd64/arm64), install scripts with safe defaults, portable `install.sh` | — |
| CI/CD | fmt + clippy (9 crates) + tests + audit (linux), windows check+build (incl. the Tauri app), tag-driven release (deb/rpm/portable/win zip + SHA256SUMS) | — |

**Total: 240+ tests, all green locally and in CI.**

## Not done / next milestones

* End-to-end verification against live devnet/mainnet (needs a host with TUN
  privileges, a funded wallet, and the official `sentinel-dvpnd` binary).
  The gRPC client and on-chain decoders are unit-verified against upstream
  sources but have not yet been exercised against live services.
* Windows NSIS installer (the portable zip ships; Tauri bundling is off).
* End-to-end node metadata signature check (`InspectNode` reports
  chain-sourced data with an honest detail string).

## Known limitations (accepted for v0.2.0)

* Device-registry mutations are read-modify-write without file locking;
  running `dvpnctl client register` while the core is serving can race a
  `touch()` write. Register with the core stopped, or re-run on 401.
* The audit log grows unboundedly (`logging.retention_days` is a config
  placeholder, not yet enforced); `audit` reads are bounded.
* `redact()` is implemented and tested but not yet wired into a logging
  path (no current path logs secret-bearing content).
* The management socket is root-only by default (0660 root:root under a
  0755 `/run/dvpn`); operators can `chgrp dvpn` the socket for group access.

## Known dependency advisories (cargo audit, triage pending)

* RUSTSEC-2026-0620 (vulnerability) — curve25519-dalek AVX-512 backend bug;
  our tree uses the default (AVX2/serial) backend, which the advisory marks
  unaffected; permanent fix = bump once ed25519-dalek picks up
  curve25519-dalek >= 5.1.0.
* Warnings: RUSTSEC-2026-0543, RUSTSEC-2026-0542, RUSTSEC-2025-0134.

The CI audit job runs on every push; it does not block releases while these
are under triage.
