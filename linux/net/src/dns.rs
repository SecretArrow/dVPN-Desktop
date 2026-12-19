//! DNS policy application and restore.
//!
//! * `systemd-resolved` hosts: per-link DNS via `resolvectl dns <iface>
//!   <servers>` + `resolvectl domain <iface> ~.` (route ALL domains to the
//!   link), reverted with `resolvectl revert <iface>`.
//! * plain `/etc/resolv.conf` hosts: the file is replaced (header +
//!   `nameserver` lines), ATOMICALLY (temp file + rename, mode 0644) after
//!   the original content was backed up once to
//!   `/etc/resolv.conf.dvpn.bak`; restore renames the backup back.
//! * `Tunnel` and `System` policies are no-ops here: the official daemon
//!   pushes tunnel DNS itself, and "system" means "leave the host alone".

use std::net::IpAddr;
use std::path::Path;

use dvpn_shared::config::DnsPolicy;
use dvpn_shared::{DvpnError, ErrorKind, Result};
use tokio::io::AsyncWriteExt;

use crate::exec::{run_cmd, run_cmd_ignore_missing};

/// Path of the host resolver configuration.
pub const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
/// One-time backup of the pre-dvpn `/etc/resolv.conf`.
pub const RESOLV_CONF_BACKUP: &str = "/etc/resolv.conf.dvpn.bak";
/// Marker header written into managed resolv.conf files.
pub const RESOLV_CONF_HEADER: &str = "# written by dvpn";

/// Directory whose presence indicates a running systemd-resolved stub.
const SYSTEMD_RESOLVED_DIR: &str = "/run/systemd/resolve";
/// Error-source tag.
const ERROR_SOURCE: &str = "dvpn-net";

/// Which DNS mechanism the host uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBackend {
    /// `systemd-resolved` + `resolvectl` (per-link DNS).
    Resolved,
    /// Plain `/etc/resolv.conf` file.
    ResolvConf,
}

/// Detect the host DNS backend: `Resolved` when the systemd-resolved
/// runtime directory exists AND `resolvectl` runs; `ResolvConf` otherwise.
/// Never fails — detection degrades to the file backend.
pub async fn detect_backend() -> DnsBackend {
    let resolved_dir = Path::new(SYSTEMD_RESOLVED_DIR);
    if resolved_dir.exists() {
        if run_cmd(&["resolvectl", "--version"]).await.is_ok() {
            return DnsBackend::Resolved;
        }
        tracing::debug!("systemd-resolved dir present but resolvectl unusable");
    }
    DnsBackend::ResolvConf
}

/// Planned DNS changes for one policy application.
///
/// `commands` holds executable argv arrays (resolved backend); the
/// resolv.conf backend instead carries the server list to write in
/// `resolv_conf_servers` (the file write is performed by [`apply_dns`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPlan {
    /// Backend this plan was built for.
    pub backend: DnsBackend,
    /// argv arrays to execute (empty for the resolv.conf backend).
    pub commands: Vec<Vec<String>>,
    /// Servers to write into `/etc/resolv.conf` (resolv.conf backend only).
    pub resolv_conf_servers: Vec<IpAddr>,
}

/// Pure planner: what must happen to apply `policy`.
///
/// * `Custom` → resolved: `resolvectl dns <iface> <all servers>` (ONE
///   command with every server) followed by `resolvectl domain <iface>
///   ~.`; resolv.conf: no commands, servers carried in the plan.
/// * `Tunnel` / `System` → `None` (no action: the daemon owns tunnel DNS,
///   the host keeps its resolvers).
/// * `Custom` with an empty server list → `None` (nothing to apply).
pub fn plan_dns_apply(
    policy: DnsPolicy,
    servers: &[IpAddr],
    iface: &str,
    backend: DnsBackend,
) -> Option<DnsPlan> {
    match policy {
        DnsPolicy::System | DnsPolicy::Tunnel => {
            tracing::debug!(?policy, "dns policy requires no dvpn-net action");
            None
        }
        DnsPolicy::Custom => {
            if servers.is_empty() {
                tracing::warn!("dns policy custom with no servers; nothing to apply");
                return None;
            }
            match backend {
                DnsBackend::Resolved => {
                    let mut dns_cmd = vec![
                        "resolvectl".to_string(),
                        "dns".to_string(),
                        iface.to_string(),
                    ];
                    for server in servers {
                        dns_cmd.push(server.to_string());
                    }
                    let domain_cmd = vec![
                        "resolvectl".to_string(),
                        "domain".to_string(),
                        iface.to_string(),
                        "~.".to_string(),
                    ];
                    Some(DnsPlan {
                        backend,
                        commands: vec![dns_cmd, domain_cmd],
                        resolv_conf_servers: Vec::new(),
                    })
                }
                DnsBackend::ResolvConf => Some(DnsPlan {
                    backend,
                    commands: Vec::new(),
                    resolv_conf_servers: servers.to_vec(),
                }),
            }
        }
    }
}

/// Execute a [`DnsPlan`]: run the resolvectl commands, or perform the
/// backed-up atomic resolv.conf replacement.
pub async fn apply_dns(plan: &DnsPlan) -> Result<()> {
    match plan.backend {
        DnsBackend::Resolved => {
            for argv in &plan.commands {
                let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                run_cmd(&refs).await?;
            }
            Ok(())
        }
        DnsBackend::ResolvConf => {
            write_resolv_conf_at(
                Path::new(RESOLV_CONF_PATH),
                Path::new(RESOLV_CONF_BACKUP),
                &plan.resolv_conf_servers,
            )
            .await
        }
    }
}

/// Restore DNS to the pre-dvpn state.
///
/// * resolved backend: `resolvectl revert <iface>` (missing link is fine);
/// * any host: a leftover `/etc/resolv.conf.dvpn.bak` is renamed back over
///   `/etc/resolv.conf` (idempotent: absent backup → no-op).
pub async fn restore_dns(iface: &str) -> Result<()> {
    if detect_backend().await == DnsBackend::Resolved {
        run_cmd_ignore_missing(&["resolvectl", "revert", iface]).await?;
    }
    restore_resolv_conf_at(Path::new(RESOLV_CONF_PATH), Path::new(RESOLV_CONF_BACKUP)).await
}

/// Write `servers` into `path`, backing the CURRENT content up to `backup`
/// exactly once (first apply), atomically (temp + rename, 0644).
async fn write_resolv_conf_at(path: &Path, backup: &Path, servers: &[IpAddr]) -> Result<()> {
    if servers.is_empty() {
        return Ok(());
    }
    if !backup.exists() {
        if let Ok(current) = tokio::fs::read_to_string(path).await {
            atomic_write(backup, &current).await?;
            tracing::debug!(
                backup = backup.display().to_string(),
                "resolv.conf backed up"
            );
        }
    } else {
        tracing::debug!("resolv.conf backup already exists; keeping the original");
    }

    let mut body = String::new();
    body.push_str(RESOLV_CONF_HEADER);
    body.push('\n');
    for server in servers {
        body.push_str(&format!("nameserver {server}\n"));
    }
    atomic_write(path, &body).await
}

/// Rename `backup` back over `path` (no-op when the backup is absent).
async fn restore_resolv_conf_at(path: &Path, backup: &Path) -> Result<()> {
    if !backup.exists() {
        return Ok(());
    }
    tokio::fs::rename(backup, path)
        .await
        .map_err(|e| io_error("restore resolv.conf", e))?;
    tracing::debug!(
        path = path.display().to_string(),
        "resolv.conf restored from backup"
    );
    Ok(())
}

/// Atomic file replacement: same-directory temp file, fsync, chmod 0644,
/// rename, directory fsync. Renaming an open file is safe on Linux.
async fn atomic_write(path: &Path, contents: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".dvpn.tmp");
    let tmp = std::path::PathBuf::from(tmp);

    let mut file = tokio::fs::File::create(&tmp)
        .await
        .map_err(|e| io_error("create temp resolv.conf", e))?;
    file.write_all(contents.as_bytes())
        .await
        .map_err(|e| io_error("write temp resolv.conf", e))?;
    file.sync_all()
        .await
        .map_err(|e| io_error("sync temp resolv.conf", e))?;
    tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
        .await
        .map_err(|e| io_error("chmod temp resolv.conf", e))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| io_error("rename resolv.conf", e))?;
    if let Some(dir) = path.parent() {
        if let Ok(dir_file) = tokio::fs::File::open(dir).await {
            let _ = dir_file.sync_all().await;
        }
    }
    Ok(())
}

/// Wrap an io failure as [`ErrorKind::NetworkUnavailable`].
fn io_error(context: &str, e: std::io::Error) -> DvpnError {
    DvpnError::new(ErrorKind::NetworkUnavailable, format!("{context}: {e}"))
        .with_source(ERROR_SOURCE)
        .retryable(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn plan_dns_custom_resolved_backend() {
        let plan = plan_dns_apply(
            DnsPolicy::Custom,
            &[ip("1.1.1.1"), ip("8.8.8.8")],
            "dvpn-c0",
            DnsBackend::Resolved,
        )
        .unwrap();
        assert_eq!(plan.backend, DnsBackend::Resolved);
        assert!(plan.resolv_conf_servers.is_empty());
        assert_eq!(plan.commands.len(), 2);
        assert_eq!(
            plan.commands[0],
            vec![
                "resolvectl".to_string(),
                "dns".to_string(),
                "dvpn-c0".to_string(),
                "1.1.1.1".to_string(),
                "8.8.8.8".to_string()
            ]
        );
        assert_eq!(
            plan.commands[1],
            vec![
                "resolvectl".to_string(),
                "domain".to_string(),
                "dvpn-c0".to_string(),
                "~.".to_string()
            ]
        );
    }

    #[test]
    fn plan_dns_custom_resolv_conf_backend() {
        let plan = plan_dns_apply(
            DnsPolicy::Custom,
            &[ip("1.1.1.1"), ip("2606:4700:4700::1111")],
            "dvpn-c0",
            DnsBackend::ResolvConf,
        )
        .unwrap();
        assert_eq!(plan.backend, DnsBackend::ResolvConf);
        assert!(plan.commands.is_empty());
        assert_eq!(plan.resolv_conf_servers.len(), 2);
        assert_eq!(
            plan.resolv_conf_servers[1].to_string(),
            "2606:4700:4700::1111"
        );
    }

    #[test]
    fn plan_dns_tunnel_and_system_are_noops() {
        for policy in [DnsPolicy::Tunnel, DnsPolicy::System] {
            assert!(
                plan_dns_apply(policy, &[ip("1.1.1.1")], "dvpn-c0", DnsBackend::Resolved).is_none()
            );
            assert!(
                plan_dns_apply(policy, &[ip("1.1.1.1")], "dvpn-c0", DnsBackend::ResolvConf)
                    .is_none()
            );
        }
        // custom without servers → nothing applicable
        assert!(plan_dns_apply(DnsPolicy::Custom, &[], "dvpn-c0", DnsBackend::Resolved).is_none());
    }

    #[tokio::test]
    async fn resolv_conf_write_backup_and_restore_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let backup = dir.path().join("resolv.conf.dvpn.bak");
        std::fs::write(&resolv, "nameserver 192.168.1.1\nsearch lan\n").unwrap();

        // 1. apply: backup the original, replace content.
        write_resolv_conf_at(&resolv, &backup, &[ip("1.1.1.1"), ip("9.9.9.9")])
            .await
            .unwrap();
        let content = std::fs::read_to_string(&resolv).unwrap();
        assert!(content.starts_with("# written by dvpn"));
        assert!(content.contains("nameserver 1.1.1.1"));
        assert!(content.contains("nameserver 9.9.9.9"));
        assert!(!content.contains("192.168.1.1"));
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "nameserver 192.168.1.1\nsearch lan\n"
        );

        // 2. mode is 0644.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&resolv).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);

        // 3. no leftover temp file.
        let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(entries.len(), 2); // resolv.conf + backup only

        // 4. re-apply keeps the FIRST backup (original state).
        std::fs::write(&resolv, "# tampered\n").unwrap();
        write_resolv_conf_at(&resolv, &backup, &[ip("1.0.0.1")])
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "nameserver 192.168.1.1\nsearch lan\n"
        );

        // 5. restore renames the backup back and consumes it.
        restore_resolv_conf_at(&resolv, &backup).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&resolv).unwrap(),
            "nameserver 192.168.1.1\nsearch lan\n"
        );
        assert!(!backup.exists());

        // 6. restore without backup is a no-op.
        restore_resolv_conf_at(&resolv, &backup).await.unwrap();
        assert!(resolv.exists());
    }
}
