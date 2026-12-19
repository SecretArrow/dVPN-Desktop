# Decentralized VPN (dVPN-Desktop)

A Linux-centered **Sentinel Solana decentralized VPN ecosystem**:

- **Linux Network Core** (Rust, `dvpn-core`) — the mandatory, systemd-managed
  network foundation: Sentinel integration, Solana registry access, node
  discovery, session orchestration, routing/DNS/firewall control, mTLS
  management API, monitoring and deterministic recovery. Fully operable via
  the headless CLI **`dvpnctl`**.
- **Windows desktop application** (Tauri 2, planned component) — the single
  graphical management application for the Linux core.

No mobile/Android clients, no alternative VPN backends, no browser apps.

## Status

See [docs/STATUS.md](docs/STATUS.md) for the authoritative, per-component
implementation status.  Highlights:

| Component | State |
|---|---|
| `shared` (contracts: states, protocol, config, errors) | **implemented, 7 unit tests** |
| `core/solana` (native Solana RPC, on-chain registry borsh decode, wallet) | **implemented, 68 unit tests** |
| `core/sentinel` (gRPC client of the official `sentinel-dvpnd` daemon) | **implemented, 25 unit tests** |
| `linux/daemon` (`dvpn-core` systemd service binary) | implemented (lifecycle, sd_notify, signals) |
| `linux/cli` (`dvpnctl`) | implemented core commands; VPN/session commands land with the engine |
| `core/engine`, `linux/net`, `linux/api`, Windows app | scaffolding — see STATUS.md |

Builds happen **only on GitHub Actions** (CI on every push, releases on tags
`v*`).  All release artifacts: Linux deb/rpm/portable (x86_64, aarch64) and
Windows portable/installer.

## Architecture

```
dvpnctl ──unix sock──► dvpn-api ◄── mTLS/TLS 1.3 ── Windows app
                         │
                     dvpn-engine ──► official sentinel-dvpnd (Go, systemd unit
                   │      │      │      sentinel-dvpnd@c0, gRPC UDS, tunnel dvpn-c0)
             dvpn-sentinel dvpn-solana dvpn-security dvpn-monitor dvpn-net
```

The **official Sentinel daemon** implements the real protocol (payment
channels/leases, sessions, WireGuard/V2Ray/Xray/Hysteria2 transports, its own
nftables kill-switch).  Our Rust core drives it via its documented gRPC API
(`ClientService`), reads the chain natively for node discovery/balances, and
adds the service/management/recovery infrastructure.  Details:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), protocol notes
[docs/protocol.md](docs/protocol.md), chain notes
[docs/blockchain.md](docs/blockchain.md).

## Install (Linux)

Debian/RPM packages and portable archives are attached to every
[release](https://github.com/SecretArrow/dVPN-Desktop/releases).  Portable:

```bash
curl -L -o dvpn.tar.gz <release-url>
tar xzf dvpn.tar.gz && cd dvpn-*
sudo ./install.sh          # installs binaries + systemd units + default config
sudo dvpnctl version
```

## Build from source

```bash
cargo build --release -p dvpn-core -p dvpnctl   # Linux core + CLI
cargo test --workspace                          # full test suite
```

Requires Rust stable (see `rust-toolchain.toml`).

## Security

TLS 1.3 mutual auth for the Windows→Linux management channel, per-device
certificates with revocation, replay protection, rate limiting, audit
logging, fail-closed states (`CORE_OFFLINE`, `TUNNEL_FAILED`, …), no secrets
in logs.  Threat model and guarantees: [docs/SECURITY.md](docs/SECURITY.md) (in progress).

## License

Apache-2.0 — same as the upstream Sentinel components we integrate.
