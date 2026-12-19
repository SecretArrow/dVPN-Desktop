# Decentralized VPN (dVPN-Desktop)

A Linux-centered **Sentinel Solana decentralized VPN ecosystem**:

- **Linux Network Core** (Rust, `dvpn-core`) — the mandatory, systemd-managed
  network foundation: Sentinel integration, Solana registry access, node
  discovery, session orchestration, routing/DNS/firewall reconciliation,
  mTLS management API, monitoring and bounded recovery. Fully operable via
  the headless CLI **`dvpnctl`**.
- **Windows desktop application** (Tauri 2) — the single graphical
  management application for the Linux core, plus the `DVPNCoreSvc`
  background service.

No mobile/Android clients, no alternative VPN backends, no browser apps.

## Status

See [docs/STATUS.md](docs/STATUS.md) for the authoritative per-component
status.  Highlights (v0.2.0):

| Component | State |
|---|---|
| `shared` contracts + wire-tested protocol v1 | **done, 10 tests** |
| `core/solana` on-chain registry + wallet | **done, 68 tests** |
| `core/sentinel` gRPC client of the official daemon | **done, 25 tests** |
| `core/security` CA / device certs / mTLS / audit | **done, 28 tests** |
| `linux/net` routing / DNS / leak-protection firewall | **done, 38 tests** |
| `core/engine` single-writer state machine + recovery | **done, 21 tests** |
| `linux/api` unix-socket + mTLS management API | **done, 33 tests** |
| `linux/cli` `dvpnctl` full command surface | **done, 18 tests** |
| Windows service + Tauri 2 app + UI | **done (built on Windows runners)** |

**240+ tests green.**  Builds happen only on GitHub Actions (CI on every
push, releases on tags `v*`): Linux deb/rpm/portable (x86_64, aarch64) and
a Windows portable archive.

## Architecture

```
dvpnctl ──unix sock──► dvpn-api ◄── mTLS/TLS 1.3 ── Windows app (Tauri 2)
                         │                              + DVPNCoreSvc
                     dvpn-engine ──► official sentinel-dvpnd (Go, systemd unit
                   │      │      │    sentinel-dvpnd@c0, gRPC UDS, tunnel dvpn-c0)
          dvpn-sentinel dvpn-solana dvpn-security dvpn-net
```

The **official Sentinel daemon** implements the real protocol (payment
channels/leases, sessions, WireGuard/V2Ray/Xray/Hysteria2 transports, its
own nftables kill-switch).  Our Rust core drives it via its documented
gRPC API (`ClientService`), reads the chain natively for node
discovery/balances, and adds the service/management/recovery
infrastructure.  Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
protocol notes [docs/protocol.md](docs/protocol.md), chain notes
[docs/blockchain.md](docs/blockchain.md).

## Install (Linux)

Debian/RPM packages and portable archives are attached to every
[release](https://github.com/SecretArrow/dVPN-Desktop/releases).  Portable:

```bash
curl -L -o dvpn.tar.gz <release-url>
tar xzf dvpn.tar.gz && cd dvpn-*
sudo ./install.sh          # binaries + systemd units + default config
sudo dvpnctl version
```

## Build from source

```bash
cargo build --release -p dvpn-daemon -p dvpnctl   # Linux core + CLI
cargo test                                       # full Linux test suite
```

Windows app: build `dvpn-desktop` on a Windows host (WebView2 SDK needed;
CI does this on every push).

Requires Rust stable (see `rust-toolchain.toml`).

## Security

TLS 1.3 mutual auth for the Windows→Linux management channel, per-device
certificates with revocation, replay protection (strictly-increasing
nonces + clock-skew window), rate limiting, audit logging, fail-closed
states (`CORE_OFFLINE`, `TUNNEL_FAILED`, …), no secrets in logs.  The
management socket is root-only by default (see docs/STATUS.md "Known
limitations").

## License

Apache-2.0 — same as the upstream Sentinel components we integrate.
