# dvpn-solana — Blockchain Layer Reference

Read-only native Rust Solana client for the Sentinel dVPN registry
(`core/solana`, crate `dvpn-solana`).  No `solana-sdk`/`anchor` — account
layouts are hand-decoded with `borsh`.  All facts below were extracted from
the official Sentinel sources checked out at
`/home/z/my-project/work-dvpn/sentinel-src`.

---

## 1. Network profiles

| Constant | Devnet | Mainnet | Source |
|---|---|---|---|
| RPC URL | `https://api.devnet.solana.com` | `https://api.mainnet-beta.solana.com` | `sentinel-go-sdk/cli/rpc.go` (`defaultURLs`) |
| WS URL | `wss://api.devnet.solana.com` | `wss://api.mainnet-beta.solana.com` | same file |
| Program id | `J52dyXW3a6mkatvrQct3fo6dA9vqUtcsdBt5gGqrTBXs` | **NOT FOUND — empty, TODO** | devnet: project spec (verified from Sentinel docs); mainnet: absent |
| dVPN mint (Token-2022) | `Hen2LVP6KooGaXEvdSyCHWghsEY4gLLn7wix8z6zHFSa` | **NOT FOUND — empty, TODO** | same |
| Token decimals | 9 | 9 | shared `BalanceInfo` doc; on-chain `Config.decimals` |

**Mainnet status (honest):** the mainnet program id and mint do **not**
appear anywhere in the sentinel sources.  Official builds inject them at
compile time through ldflags:

```
sentinel-dvpn/Makefile:
  SENTINEL_NETWORK    ?= mainnet
  SENTINEL_PROGRAM_ID ?=
  SENTINEL_MINT       ?=
  -X $(SDK)/version.ProgramID=$(SENTINEL_PROGRAM_ID)
  -X $(SDK)/version.Mint=$(SENTINEL_MINT)
```

We therefore ship `MAINNET_PROGRAM_ID = ""` and `MAINNET_MINT = ""`
(`src/network.rs`) with loud TODO comments, and never invent addresses.
`NetworkProfile::is_fully_configured()` returns `false` for a stock mainnet
profile and `SentinelRegistry::http_with_profile` refuses to build — the
integrator must fill them via `NetworkProfile::with_program_id` /
`with_mint` (or `profile_with(...)`) from the app config.  The devnet
endpoints above also deviate slightly from the project brief: the brief
said `wss://api.devnet-solana.com`, the official repo uses
`wss://api.devnet.solana.com` — we follow the repo.

Token-2022 program (reference): `TokenzQdBNbLqP5VEhVkASqGjNmtdktf92TcKqiiGtA`.

---

## 2. Anchor account discriminators

Each Anchor account starts with 8 bytes = `sha256("account:<Name>")[..8]`
(`crate::network::program_discriminator`).  Cross-checked byte-for-byte
against the generated Go constants in
`sentinel-programs/clients/go/dvpn/discriminators.go`:

| Account | Bytes (decimal) | Go constant |
|---|---|---|
| Node | `208 53 1 3 49 122 180 49` | `NodeAccountDiscriminator` |
| Provider | `164 180 71 17 75 216 80 195` | `ProviderAccountDiscriminator` |
| Config | `155 12 170 224 30 250 204 130` | `ConfigAccountDiscriminator` |

A decoder that sees a different first 8 bytes rejects the account with
`ErrorKind::InvalidConfig` ("discriminator mismatch") — this is a layout
drift or foreign account, never a transient RPC problem.

---

## 3. On-chain account layouts

Borsh: integers little-endian, fixed arrays inline, no field tags.  Offsets
include the 8-byte discriminator.  Authoritative sources: Rust structs
`sentinel-programs/programs/dvpn/src/state/{node,provider,config}.rs`
(verified identical to the Anchor IDL `idl/dvpn.json` and to the generated
Go filter offsets `clients/go/dvpn/filters.go`).

### 3.1 Node — 337 bytes (`Node::LEN` / `NodeAccountSizeBytes`)

| # | Field | Type | Offset | Notes |
|---|---|---|---|---|
| 1 | node_id | `[u8; 32]` | 8 | hex on display (official CLI convention, `program.ParseID`) |
| 2 | owner | pubkey | 40 | base58 |
| 3 | status | u8 | 72 | 0 = Delisted, 1 = Listed (`ListingStatus*`) |
| 4 | listed_at | i64 | 73 | unix seconds; 0 = never listed |
| 5 | channel_price_per_gb | u64 | 81 | DVPN base units per GiB |
| 6 | channel_price_per_hour | u64 | 89 | base units per hour |
| 7 | lease_price_per_hour | u64 | 97 | subscription leases |
| 8 | protocols | u32 | 105 | bitmask, see §3.4 |
| 9 | country | `[u8; 2]` | 109 | ISO 3166-1 alpha-2, uppercase |
| 10 | uri_len | u8 | 111 | valid prefix of `uri` |
| 11 | uri | `[u8; 128]` | 112 | zero-padded node API endpoint |
| 12 | bond | u64 | 240 | staked bond |
| 13 | revenue | u64 | 248 | |
| 14 | fees_accrued | u64 | 256 | program fees |
| 15 | rent_recipient | pubkey | 264 | |
| 16 | opened_at | i64 | 296 | unix seconds |
| 17 | bump | u8 | 304 | PDA bump |
| 18 | reserved | `[u8; 32]` | 305 | |

There is **no** moniker and **no** peers field on-chain: `NodeEntry.moniker`
stays empty (moniker lives in the node's off-chain metadata API) and
`peers` stays 0 (filled by local probes).  `NodeEntry.live` is computed
with the exact on-chain predicate
(`sentinel-go-sdk/program/program.go: Live`):
`listed_at > 0 && now < listed_at + config.node_listing_ttl_seconds`
(the TTL comes from the program Config account; if the config fetch fails
we degrade to `listed_at > 0` and log a warning).
`NodeEntry.status` maps 1 → `"Active"`, 0 → `"Inactive"`.
Prices map to `NodePrices { price_per_gb_base_units,
price_per_hour_base_units }` (channel prices — the pay-per-use flow our
client uses; `lease_price_per_hour` is kept on the decoded struct for
future subscription support).

### 3.2 Provider — 313 bytes (`ProviderAccountSizeBytes`)

| # | Field | Type | Offset |
|---|---|---|---|
| 1 | provider_id | `[u8; 32]` | 8 |
| 2 | owner | pubkey | 40 |
| 3 | status | u8 | 72 (0 Delisted / 1 Listed) |
| 4 | uri_len | u8 | 73 |
| 5 | uri | `[u8; 128]` | 74 |
| 6 | bond | u64 | 202 |
| 7 | revenue | u64 | 210 |
| 8 | fees_accrued | u64 | 218 |
| 9 | balance | u64 | 226 |
| 10 | open_plans | u16 | 234 → `ProviderEntry.nodes` |
| 11 | open_leases | u32 | 236 → `ProviderEntry.leases` |
| 12 | rent_recipient | pubkey | 240 |
| 13 | opened_at | i64 | 272 |
| 14 | bump | u8 | 280 |
| 15 | reserved | `[u8; 32]` | 281 |

### 3.3 Program Config — 277 bytes (singleton, `ConfigAccountSizeBytes`)

| # | Field | Type | Offset |
|---|---|---|---|
| 1 | authority | pubkey | 8 |
| 2 | pending_authority | pubkey | 40 |
| 3 | mint | pubkey | 72 |
| 4 | decimals | u8 | 104 |
| 5 | vault | pubkey | 105 |
| 6 | treasury | pubkey | 137 |
| 7 | fee_bps | u16 | 169 |
| 8 | min_node_bond | u64 | 171 |
| 9 | min_provider_bond | u64 | 179 |
| 10 | unbonding_seconds | u32 | 187 |
| 11 | channel_close_grace_seconds | u32 | 191 |
| 12 | lease_close_grace_seconds | u32 | 195 |
| 13 | node_listing_ttl_seconds | u32 | 199 |
| 14 | paused_mask | u8 | 203 |
| 15 | bump | u8 | 204 |
| 16 | fees_accrued | u64 | 205 |
| 17 | reserved | `[u8; 64]` | 213 |

We discover it without PDA math via a discriminator + data-size
`getProgramAccounts` scan (it is the only account of that shape) and use
`node_listing_ttl_seconds` for the node `live` flag.  Bond/TTL bounds live
in `sentinel-programs/crates/dvpn/core/src/constants.rs`
(`MIN_NODE_LISTING_TTL_SECONDS = 300`, `MAX = 7_776_000`).

### 3.4 Node `protocols` bitmask (u32)

Bits from the `protocolBit` constants in the Go SDK:

| Bit | Value | Protocol | Go source |
|---|---|---|---|
| 1 << 0 | 0x01 | wireguard | `wireguard/wireguard.go:22` |
| 1 << 1 | 0x02 | v2ray | `v2ray/v2ray.go:39` |
| 1 << 2 | 0x04 | openvpn | `openvpn/openvpn.go:30` |
| 1 << 3 | 0x08 | amneziawg | `amneziawg/amneziawg.go:26` |
| 1 << 4 | 0x10 | xray | `xray/xray.go:48` |
| 1 << 5 | 0x20 | hysteria2 | `hysteria2/hysteria2.go:18` |

Service names are the `service.Name` strings (`wireguard`, `v2ray`,
`openvpn`, `amneziawg`, `xray`, `hysteria2`) — note the on-chain ecosystem
name is **`amneziawg`**, not the `amnezia-wg` spelling used in some
comments.  A node serves a protocol when `protocols & bit == bit` (same
check as the official `nodePredicate`, `sentinel-dvpn/internal/cli/query.go`).

### 3.5 Token-2022 token account (base layout, 165 bytes)

The first 165 bytes are shared with the classic spl-token layout
(`spl_token::state::Account`); Token-2022 extensions are appended after
byte 165 and are ignored by our decoder.

| Field | Type | Offset | Notes |
|---|---|---|---|
| mint | pubkey | 0 | |
| owner | pubkey | 32 | |
| amount | u64 LE | 64 | |
| delegate | COption\<pubkey\> | 72 | **4-byte LE tag (0/1) + 32 bytes**, not a 1-byte borsh option |
| state | u8 | 108 | |
| is_native | COption\<u64\> | 109 | 4 + 8 |
| delegated_amount | u64 LE | **121** | |
| close_authority | COption\<pubkey\> | 129 | 4 + 32 |

**Correction vs. the task brief:** the brief guessed "offset 72: option(1)
then 32 pubkey + u64".  The real spl-token layout uses a 4-byte `COption`
tag, and `delegated_amount` sits at offset 121 (after `is_native`), not
immediately after the delegate pubkey.  `decode_token_account` implements
the real layout: `amount` @64, delegate tag @72 (+1 ⇒ pubkey @76..108),
`delegated_amount` @121 — and safely ignores trailing extension bytes.
The delegated amount is exposed through
`SentinelRegistry::wallet_delegate(owner)` as
`(delegate_address, delegated_amount)` for the wallet status page's
`delegate_approved_base_units`.

---

## 4. RPC methods used

Transport: JSON-RPC 2.0 over HTTP (`HttpRpc`: reqwest, per-request
timeout, `retries` retries with 250ms·2^attempt exponential backoff capped
at 4s; HTTP 429/5xx and transport errors are retried, JSON-RPC error
objects are not).  Commitment is fixed to `confirmed` — the official
client default (`DefaultRPCConfig` in `sentinel-go-sdk/cli/rpc.go`).
Every call logs `method` + latency via `tracing::debug!`.

| Method | Params | Used for |
|---|---|---|
| `getBalance` | `[address, {commitment}]` | SOL balance (lamports) |
| `getTokenAccountsByOwner` | `[owner, {mint}, {encoding: "base64", commitment}]` | dVPN token accounts (amount + delegation) |
| `getProgramAccounts` | `[program, {encoding: "base64", commitment, filters}]` | node / provider / config discovery |
| `getMultipleAccounts` | `[[keys], {encoding, commitment}]` | single node fetch (`get_node`) |
| `getSignaturesForAddress` | `[address, {limit}]` | wallet transaction history |
| `getSlot` | `[{commitment}]` | health / status |
| `getEpochInfo` | `[{commitment}]` | health detail |
| `getVersion` | `[]` | RPC node version |
| `getHealth` | `[]` | health probe (bool; "node is behind" errors ⇒ false) |

Filters are serialized as `{"memcmp": {"offset": N, "bytes": "<base64>"}}`
and `{"dataSize": N}`.  Base64 was chosen so raw field bytes round-trip
unchanged (the JSON-RPC API also accepts base58; the official Go client
emits base58 — both are accepted by RPC nodes).

Node discovery mirrors the official `FindNodeAccounts`
(`sentinel-programs/clients/go/dvpn/fetch.go:86`):

```
getProgramAccounts(program, [
  { memcmp: { offset: 0,     bytes: discriminator("Node") } },
  { dataSize: 337 },
  { memcmp: { offset: 72,    bytes: [1] } },        // status = Listed
  { memcmp: { offset: 109,   bytes: "DE" } },       // optional country
])
```

then client-side protocol filtering (`protocols & bit == bit`), exact
on-chain liveness, and sorting by per-GB price, then per-hour price, then
address.  Provider listing is analogous (size 313, status @72).

`TransactionInfo.fee_lamports` stays 0: `getSignaturesForAddress` does not
report fees (they would need per-signature `getTransaction` calls).
Status mapping: `err == null` → `"confirmed"`, otherwise `"failed"` with
the error object serialized as compact JSON.

---

## 5. Wallet file format

Standard solana CLI keygen format, byte-compatible with the official
daemon's unlocked key files (`sentinel-go-sdk/key/key.go` →
`solana.PrivateKeyFromSolanaKeygenFileBytes`):

* content: JSON array of 64 integers = `seed (32) ‖ public key (32)`
  (ed25519; the public half MUST equal the key derived from the seed —
  verified on load, mismatch ⇒ `ErrorKind::WalletUnavailable`)
* file mode `0600`, parent directories `0700`
* written atomically: temp file in the same directory → fsync → chmod →
  rename → fsync directory (crash never leaves a truncated key)

API: `generate_keypair()`, `save_keypair_json(path, &SigningKey)`,
`load_keypair_json(path)`, `keypair_bytes`, `pubkey_base58`,
`pubkey_base64`, `sign_message`.  Key material never appears in errors or
logs.

---

## 6. Error mapping

| Condition | `ErrorKind` | Retryable | Notes |
|---|---|---|---|
| transport error, HTTP 429/5xx, timeout (after retries) | `RpcUnavailable` | yes | message carries the last failure |
| JSON-RPC error object | `RpcUnavailable` | no | includes server code + message |
| malformed RPC response | `RpcUnavailable` | no | |
| invalid base58 address / empty override / bad protocol or country filter | `InvalidConfig` | no | validated before any RPC call |
| account discriminator mismatch / payload shorter than layout | `InvalidConfig` | no | "InvalidConfig-style clear message" per spec |
| node account missing or undecodable in `get_node` | `NodeUnavailable` | no | |
| key file missing / malformed / tail mismatch | `WalletUnavailable` | no | |
| token account data < 72 bytes | `Internal` | no | defensive |
| program config account missing | `RpcUnavailable` | yes | program not initialized yet? |

Retry policy: `HttpRpc::request` performs 1 + `retries` attempts with
`250ms · 2^attempt` (capped at 4s) sleeps between retries, only for
retryable failures (transport / 429 / 5xx).  All network calls carry a
reqwest-level timeout.

## 7. Testing

68 offline unit tests (no live network): borsh round-trips through
`NodeAccountRaw` / `ProviderAccountRaw` / `ConfigAccountRaw` mirrors with
byte-offset assertions against the Go filter table, discriminator checks
against the Go constants and a recomputed sha256, Token-2022 layout decode
(amount / delegate / delegated_amount / extensions), filter JSON
serialization, JSON-RPC envelope + error parsing, backoff curve, mock
transport for every `SolanaClient` method, registry behavior (filtering,
sorting, liveness, degradation when the config fetch fails, balances,
delegate, transactions, health snapshot), and wallet round-trips
(generate → save → load, permissions 0600, tampered-tail rejection,
fixed-seed pubkey self-consistency).

Dev loop (as specified):

```
export PATH=/home/z/my-project/work-dvpn/.cargo/bin:$PATH \
       CARGO_HOME=/home/z/my-project/work-dvpn/.cargo \
       RUSTUP_HOME=/home/z/my-project/work-dvpn/.rustup
cargo check -p dvpn-solana --target-dir .tcB
cargo test  -p dvpn-solana --target-dir .tcB   # 68 passed, 0 failed
```
