//! Typed, schema-validated, atomically-written configuration.
//!
//! Single source of truth for both `dvpn-core` and `dvpnctl`.  The file lives
//! at `/etc/dvpn/config.toml` (0600 root:root).  Rules:
//! * `version` gates migrations (`DvpnConfig::migrate`).
//! * Writes are atomic: temp file in the same directory + fsync + rename.
//! * Validation never panics; it returns a list of human-readable issues.

use crate::error::{DvpnError, ErrorKind, Result};
use crate::states::NetworkEnv;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const CONFIG_VERSION: u32 = 1;
pub const DEFAULT_CONFIG_PATH: &str = "/etc/dvpn/config.toml";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/dvpn";
pub const DEFAULT_RUN_DIR: &str = "/run/dvpn";
pub const DEFAULT_LOG_DIR: &str = "/var/log/dvpn";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DvpnConfig {
    #[serde(default = "d_version")]
    pub version: u32,
    #[serde(default)]
    pub network: NetworkEnv,
    #[serde(default)]
    pub rpc: RpcSection,
    #[serde(default)]
    pub api: ApiSection,
    #[serde(default)]
    pub sentinel: SentinelSection,
    #[serde(default)]
    pub routing: RoutingSection,
    #[serde(default)]
    pub dns: DnsSection,
    #[serde(default)]
    pub wallet: WalletSection,
    #[serde(default)]
    pub monitor: MonitorSection,
    #[serde(default)]
    pub logging: LogSection,
}

fn d_version() -> u32 {
    CONFIG_VERSION
}

impl Default for DvpnConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            network: NetworkEnv::Devnet,
            rpc: RpcSection::default(),
            api: ApiSection::default(),
            sentinel: SentinelSection::default(),
            routing: RoutingSection::default(),
            dns: DnsSection::default(),
            wallet: WalletSection::default(),
            monitor: MonitorSection::default(),
            logging: LogSection::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcSection {
    /// Overrides per-network defaults (devnet/mainnet official endpoints).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_url: Option<String>,
    #[serde(default = "d_u16_30")]
    pub timeout_secs: u64,
    #[serde(default = "d_u8_3")]
    pub max_retries: u32,
}

impl Default for RpcSection {
    fn default() -> Self {
        Self {
            url: None,
            ws_url: None,
            timeout_secs: 30,
            max_retries: 3,
        }
    }
}

fn d_u16_30() -> u64 {
    30
}

fn d_u8_3() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSection {
    #[serde(default = "d_unix_sock")]
    pub unix_socket: String,
    /// Bind address for the Windows-facing mTLS endpoint.
    #[serde(default = "d_bind")]
    pub bind: String,
    #[serde(default = "d_api_port")]
    pub port: u16,
    #[serde(default = "d_tls_cert")]
    pub tls_cert: String,
    #[serde(default = "d_tls_key")]
    pub tls_key: String,
    #[serde(default = "d_ca_cert")]
    pub ca_cert: String,
    /// Concurrent authenticated sessions per device.
    #[serde(default = "d_sessions")]
    pub max_sessions_per_device: u32,
    /// Requests per minute per device (management API rate limit).
    #[serde(default = "d_rate")]
    pub rate_limit_per_minute: u32,
    /// Certificate validity for issued device certs, in days.
    #[serde(default = "d_cert_days")]
    pub device_cert_days: u32,
}

impl Default for ApiSection {
    fn default() -> Self {
        Self {
            unix_socket: format!("{DEFAULT_RUN_DIR}/api.sock"),
            bind: "0.0.0.0".into(),
            port: 7443,
            tls_cert: format!("{DEFAULT_STATE_DIR}/tls/server.crt"),
            tls_key: format!("{DEFAULT_STATE_DIR}/tls/server.key"),
            ca_cert: format!("{DEFAULT_STATE_DIR}/tls/ca.crt"),
            max_sessions_per_device: 2,
            rate_limit_per_minute: 120,
            device_cert_days: 397,
        }
    }
}

fn d_unix_sock() -> String {
    format!("{DEFAULT_RUN_DIR}/api.sock")
}

fn d_bind() -> String {
    "0.0.0.0".into()
}

fn d_api_port() -> u16 {
    7443
}

fn d_tls_cert() -> String {
    format!("{DEFAULT_STATE_DIR}/tls/server.crt")
}

fn d_tls_key() -> String {
    format!("{DEFAULT_STATE_DIR}/tls/server.key")
}

fn d_ca_cert() -> String {
    format!("{DEFAULT_STATE_DIR}/tls/ca.crt")
}

fn d_sessions() -> u32 {
    2
}

fn d_rate() -> u32 {
    120
}

fn d_cert_days() -> u32 {
    397
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentinelSection {
    /// Official daemon instance tag; clients are `c<N>`.
    #[serde(default = "d_instance")]
    pub instance: String,
    /// voucher or stream (new-channel mode).
    #[serde(default = "d_mode")]
    pub payment_mode: String,
    /// Default escrow in base units (1 DVPN = 1e9).
    #[serde(default = "d_escrow")]
    pub default_escrow_base_units: u64,
    /// Let the official daemon apply its kill-switch ruleset.
    #[serde(default = "d_true")]
    pub kill_switch: bool,
    #[serde(default)]
    pub allow_lan: bool,
    /// Preferred node filters for automatic selection.
    #[serde(default)]
    pub preferred_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_country: Option<String>,
    /// Base directory of the official Sentinel daemon state.
    #[serde(default = "d_sentinel_root")]
    pub state_root: String,
}

impl Default for SentinelSection {
    fn default() -> Self {
        Self {
            instance: "c0".into(),
            payment_mode: "voucher".into(),
            default_escrow_base_units: 10_000_000_000,
            kill_switch: true,
            allow_lan: false,
            preferred_protocols: vec!["wireguard".into()],
            preferred_country: None,
            state_root: "/var/lib/sentinel-dvpn".into(),
        }
    }
}

fn d_instance() -> String {
    "c0".into()
}

fn d_mode() -> String {
    "voucher".into()
}

fn d_escrow() -> u64 {
    10_000_000_000
}

fn d_true() -> bool {
    true
}

fn d_sentinel_root() -> String {
    "/var/lib/sentinel-dvpn".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    /// All traffic through the tunnel.
    #[default]
    Full,
    /// Only configured networks through the tunnel.
    Split,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSection {
    #[serde(default)]
    pub mode: RoutingMode,
    /// Split-mode: CIDRs routed INTO the tunnel.
    #[serde(default)]
    pub include_cidrs: Vec<String>,
    /// CIDRs explicitly kept OUT of the tunnel (split + full mode).
    #[serde(default)]
    pub exclude_cidrs: Vec<String>,
    #[serde(default)]
    pub allow_lan: bool,
    /// true = route IPv6 into tunnel where the node supports it,
    /// false = block IPv6 at the firewall (leak protection).
    #[serde(default = "d_true")]
    pub ipv6: bool,
    /// Restore these routes/cidrs management access on failure.
    #[serde(default = "d_mgnt_cidrs")]
    pub management_cidrs: Vec<String>,
}

impl Default for RoutingSection {
    fn default() -> Self {
        Self {
            mode: RoutingMode::Full,
            include_cidrs: vec![],
            exclude_cidrs: vec![],
            allow_lan: false,
            ipv6: true,
            management_cidrs: vec![
                "10.0.0.0/8".into(),
                "172.16.0.0/12".into(),
                "192.168.0.0/16".into(),
            ],
        }
    }
}

fn d_mgnt_cidrs() -> Vec<String> {
    vec![
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsPolicy {
    /// Keep using host resolvers.
    #[default]
    System,
    /// Push tunnel DNS (leak protection while connected).
    Tunnel,
    /// Use only `servers`.
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSection {
    #[serde(default)]
    pub policy: DnsPolicy,
    #[serde(default)]
    pub servers: Vec<IpAddr>,
    /// Block plain-text DNS (port 53) outside the tunnel while connected.
    #[serde(default = "d_true")]
    pub leak_protection: bool,
}

impl Default for DnsSection {
    fn default() -> Self {
        Self {
            policy: DnsPolicy::System,
            servers: Vec::new(),
            leak_protection: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletSection {
    /// Owner key file managed by the official `sentinel-dvpn` CLI.
    #[serde(default = "d_owner_key")]
    pub owner_key_path: String,
    /// dVPN-2022 token account for payments (created on first use).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_account: Option<String>,
}

impl Default for WalletSection {
    fn default() -> Self {
        Self {
            owner_key_path: "/var/lib/dvpn/wallet/owner.json".into(),
            token_account: None,
        }
    }
}

fn d_owner_key() -> String {
    "/var/lib/dvpn/wallet/owner.json".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonitorSection {
    #[serde(default = "d_u16_10")]
    pub interval_secs: u64,
    #[serde(default = "d_u16_30_2")]
    pub node_probe_secs: u64,
    #[serde(default = "d_u16_30_3")]
    pub rpc_check_secs: u64,
    #[serde(default)]
    pub recovery: RecoverySection,
}

impl Default for MonitorSection {
    fn default() -> Self {
        Self {
            interval_secs: 10,
            node_probe_secs: 30,
            rpc_check_secs: 30,
            recovery: RecoverySection::default(),
        }
    }
}

fn d_u16_30_2() -> u64 {
    30
}

fn d_u16_30_3() -> u64 {
    30
}

fn d_u16_10() -> u64 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySection {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_retries")]
    pub max_retries: u32,
    #[serde(default = "d_bo_start")]
    pub backoff_start_secs: u64,
    #[serde(default = "d_bo_max")]
    pub backoff_max_secs: u64,
    /// Only one recovery process may touch network config at a time.
    #[serde(default = "d_true")]
    pub single_flight: bool,
}

impl Default for RecoverySection {
    fn default() -> Self {
        Self {
            enabled: true,
            max_retries: 5,
            backoff_start_secs: 2,
            backoff_max_secs: 300,
            single_flight: true,
        }
    }
}

fn d_retries() -> u32 {
    5
}

fn d_bo_start() -> u64 {
    2
}

fn d_bo_max() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSection {
    /// tracing filter, e.g. "info,dvpn_engine=debug".
    #[serde(default = "d_level")]
    pub level: String,
    #[serde(default)]
    pub json: bool,
    #[serde(default = "d_retention")]
    pub retention_days: u32,
    #[serde(default = "d_true")]
    pub redact_secrets: bool,
}

impl Default for LogSection {
    fn default() -> Self {
        Self {
            level: "info".into(),
            json: false,
            retention_days: 14,
            redact_secrets: true,
        }
    }
}

fn d_level() -> String {
    "info".into()
}

fn d_retention() -> u32 {
    14
}

impl DvpnConfig {
    /// Effective RPC URL for the selected network.
    pub fn rpc_url(&self) -> String {
        if let Some(u) = &self.rpc.url {
            return u.clone();
        }
        match self.network {
            NetworkEnv::Devnet => "https://api.devnet.solana.com".into(),
            NetworkEnv::Mainnet => "https://api.mainnet-beta.solana.com".into(),
        }
    }

    /// Load and validate.  Missing file => error with a helpful message.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("cannot read config at {}: {e}", path.display()),
            )
        })?;
        let mut cfg: DvpnConfig = toml::from_str(&raw)?;
        cfg.migrate()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load, falling back to defaults when the file does not exist yet
    /// (first boot / `install`).
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load(path)
    }

    /// Version migration chain.  Future versions append steps.
    pub fn migrate(&mut self) -> Result<()> {
        if self.version > CONFIG_VERSION {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!(
                    "config version {} is newer than supported {} — upgrade dvpn-core first",
                    self.version, CONFIG_VERSION
                ),
            ));
        }
        // v0/v1: nothing to do yet.
        self.version = CONFIG_VERSION;
        Ok(())
    }

    /// Full schema validation; returns Err with all issues joined.
    pub fn validate(&self) -> Result<()> {
        let issues = self.validation_issues();
        if issues.is_empty() {
            Ok(())
        } else {
            Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                format!("invalid configuration: {}", issues.join("; ")),
            ))
        }
    }

    /// Validation without failing — used by `config validate` output.
    pub fn validation_issues(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.version > CONFIG_VERSION {
            v.push(format!("config version {} unsupported", self.version));
        }
        if self.api.port == 0 {
            v.push("api.port must be 1-65535".into());
        }
        if self.api.max_sessions_per_device == 0 {
            v.push("api.max_sessions_per_device must be >= 1".into());
        }
        if self.api.rate_limit_per_minute < 6 {
            v.push("api.rate_limit_per_minute must be >= 6".into());
        }
        let tag = &self.sentinel.instance;
        let valid_tag =
            tag.len() >= 2 && tag.starts_with('c') && tag[1..].chars().all(|c| c.is_ascii_digit());
        if !valid_tag {
            v.push(format!("sentinel.instance must match c<N>, got '{tag}'"));
        }
        if !matches!(self.sentinel.payment_mode.as_str(), "voucher" | "stream") {
            v.push(format!(
                "sentinel.payment_mode must be voucher|stream, got '{}'",
                self.sentinel.payment_mode
            ));
        }
        if self.sentinel.payment_mode == "voucher" && self.sentinel.default_escrow_base_units == 0 {
            v.push("sentinel.default_escrow_base_units must be > 0 in voucher mode".into());
        }
        if self.sentinel.default_escrow_base_units > 1_000_000_000_000_000 {
            v.push("sentinel.default_escrow_base_units is unreasonably large".into());
        }
        for c in &self.routing.include_cidrs {
            if parse_cidr(c).is_none() {
                v.push(format!("routing.include_cidrs: invalid CIDR '{c}'"));
            }
        }
        for c in &self.routing.exclude_cidrs {
            if parse_cidr(c).is_none() {
                v.push(format!("routing.exclude_cidrs: invalid CIDR '{c}'"));
            }
        }
        for c in &self.routing.management_cidrs {
            if parse_cidr(c).is_none() {
                v.push(format!("routing.management_cidrs: invalid CIDR '{c}'"));
            }
        }
        if self.routing.mode == RoutingMode::Split && self.routing.include_cidrs.is_empty() {
            v.push("routing.mode=split requires at least one include_cidrs entry".into());
        }
        if self.dns.policy == DnsPolicy::Custom && self.dns.servers.is_empty() {
            v.push("dns.policy=custom requires at least one dns.servers entry".into());
        }
        if self.monitor.interval_secs == 0 {
            v.push("monitor.interval_secs must be >= 1".into());
        }
        if self.monitor.recovery.backoff_start_secs == 0 {
            v.push("monitor.recovery.backoff_start_secs must be >= 1".into());
        }
        if self.monitor.recovery.backoff_max_secs < self.monitor.recovery.backoff_start_secs {
            v.push("monitor.recovery.backoff_max_secs must be >= backoff_start_secs".into());
        }
        if self.rpc.timeout_secs == 0 {
            v.push("rpc.timeout_secs must be >= 1".into());
        }
        let ok_level = ["error", "warn", "info", "debug", "trace"]
            .iter()
            .any(|l| self.logging.level == *l || self.logging.level.starts_with(&format!("{l},")));
        if !ok_level {
            v.push(format!("logging.level invalid: '{}'", self.logging.level));
        }
        v
    }

    /// Atomic + permission-safe save (temp file, fsync, rename).
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let body = toml::to_string_pretty(self)?;
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut tmp: PathBuf = path.to_path_buf();
        tmp.set_extension("toml.tmp");
        {
            // 0600 on unix; Windows ACLs are the OS's job.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut f = fs::File::create(&tmp)?;
                f.write_all(body.as_bytes())?;
                f.sync_all()?;
                let perms = fs::Permissions::from_mode(0o600);
                fs::set_permissions(&tmp, perms)?;
            }
            #[cfg(not(unix))]
            {
                let mut f = fs::File::create(&tmp)?;
                f.write_all(body.as_bytes())?;
                f.sync_all()?;
            }
        }
        fs::rename(&tmp, path)?;
        // fsync the directory so the rename is durable.
        if let Some(dir) = path.parent() {
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    /// Copy the current file to `<path>.bak-<timestamp>` before risky ops.
    pub fn backup(path: &Path, backup_dir: &Path) -> Result<PathBuf> {
        if !path.exists() {
            return Err(DvpnError::new(
                ErrorKind::InvalidConfig,
                "nothing to back up: config file missing",
            ));
        }
        fs::create_dir_all(backup_dir)?;
        let ts = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let dst = backup_dir.join(format!("config-{ts}.toml"));
        fs::copy(path, &dst)?;
        Ok(dst)
    }

    /// Write the built-in default configuration to disk (idempotent).
    pub fn write_default(path: &Path) -> Result<()> {
        Self::default().save_atomic(path)
    }

    pub fn serialize_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

/// Minimal CIDR parser (no external crate): "a.b.c.d/len" or "v6/len".
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = s.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if len > max {
        return None;
    }
    Some((addr, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let c = DvpnConfig::default();
        assert!(
            c.validation_issues().is_empty(),
            "{:?}",
            c.validation_issues()
        );
    }

    #[test]
    fn validate_catches_bad_instance() {
        let mut c = DvpnConfig::default();
        c.sentinel.instance = "x9".into();
        assert!(c.validation_issues().iter().any(|i| i.contains("c<N>")));
    }

    #[test]
    fn validate_catches_split_without_nets() {
        let mut c = DvpnConfig::default();
        c.routing.mode = RoutingMode::Split;
        assert!(c
            .validation_issues()
            .iter()
            .any(|i| i.contains("include_cidrs")));
    }

    #[test]
    fn roundtrip_toml() {
        let c = DvpnConfig::default();
        let s = c.serialize_toml().unwrap();
        let back: DvpnConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.sentinel.instance, "c0");
        assert_eq!(back.api.port, 7443);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_save_permissions() {
        let dir = std::env::temp_dir().join(format!("dvpn-test-{}", std::process::id()));
        let path = dir.join("config.toml");
        let c = DvpnConfig::default();
        c.save_atomic(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // reload + still valid
        let loaded = DvpnConfig::load(&path).unwrap();
        assert!(loaded.validation_issues().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cidr_parse() {
        assert!(parse_cidr("10.0.0.0/8").is_some());
        assert!(parse_cidr("fd00::/8").is_some());
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("10.0.0.0").is_none());
        assert!(parse_cidr("notacidr/8").is_none());
    }

    #[test]
    fn migrate_rejects_future_version() {
        let mut c = DvpnConfig::default();
        c.version = 99;
        assert!(c.migrate().is_err());
    }
}
