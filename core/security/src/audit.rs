//! Append-only audit trail (JSONL).
//!
//! Every security-relevant operation (device registration, revocation,
//! configuration changes, connection attempts) is recorded as one
//! [`AuditEvent`] per line. The file is created with mode 0600, the parent
//! directory with 0700, and appends go through tokio's async filesystem so
//! the API server never blocks on audit IO.

use std::fs;
use std::path::{Path, PathBuf};

use dvpn_shared::protocol::AuditEvent;
use dvpn_shared::{DvpnError, ErrorKind};
use tokio::io::AsyncWriteExt as _;

use crate::util;

/// Append-only audit log stored as JSON lines.
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    /// Creates a handle for the audit log at `path`.
    ///
    /// Nothing is written until the first [`AuditLog::append`]; use
    /// [`AuditLog::path`] for permission checks.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Path of the audit log file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one event as a JSON line.
    ///
    /// The parent directory is created (mode 0700) and the file is created
    /// with mode 0600 via `std::fs` **before** the async append open, so the
    /// final file mode is never subject to the process umask.
    pub async fn append(&self, event: &AuditEvent) -> Result<(), DvpnError> {
        if let Some(parent) = self.path.parent() {
            util::ensure_private_dir(parent)?;
        }
        if !self.path.exists() {
            match open_create_private(&self.path) {
                Ok(()) => tracing::debug!(path = %self.path.display(), "audit log created"),
                // Another task created it concurrently — fine.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(DvpnError::new(
                        ErrorKind::Internal,
                        format!("cannot create audit log {}: {e}", self.path.display()),
                    )
                    .retryable(true)
                    .with_source("security"));
                }
            }
        }

        let line = serde_json::to_string(event)?;
        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.path)
            .await
            .map_err(|e| {
                DvpnError::new(
                    ErrorKind::Internal,
                    format!("cannot open audit log {}: {e}", self.path.display()),
                )
                .retryable(true)
                .with_source("security")
            })?;
        file.write_all(line.as_bytes()).await?;
        file.write_all(b"\n").await?;
        tracing::debug!(
            actor = %event.actor,
            action = %event.action,
            outcome = %event.outcome,
            "audit event appended"
        );
        Ok(())
    }

    /// Returns the last `limit` events (oldest first).
    ///
    /// Corrupt lines are skipped with a warning; a missing file yields an
    /// empty vector.
    pub async fn tail(&self, limit: u32) -> Result<Vec<AuditEvent>, DvpnError> {
        let data = self.read_all().await?;
        let mut events = Vec::new();
        for line in data.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<AuditEvent>(line) {
                Ok(event) => events.push(event),
                Err(e) => {
                    // Never log the raw line: it may contain sensitive data.
                    tracing::warn!(error = %e, path = %self.path.display(), "skipping corrupt audit line");
                }
            }
        }
        if events.len() > limit as usize {
            let start = events.len() - limit as usize;
            events.drain(..start);
        }
        Ok(events)
    }

    /// Number of events in the log (non-empty lines); 0 when missing.
    pub async fn count(&self) -> Result<u64, DvpnError> {
        let data = self.read_all().await?;
        Ok(data.lines().filter(|l| !l.trim().is_empty()).count() as u64)
    }

    /// Reads the whole log; a missing file is an empty string.
    async fn read_all(&self) -> Result<String, DvpnError> {
        match tokio::fs::read_to_string(&self.path).await {
            Ok(data) => Ok(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(DvpnError::new(
                ErrorKind::Internal,
                format!("cannot read audit log {}: {e}", self.path.display()),
            )
            .retryable(true)
            .with_source("security")),
        }
    }
}

/// Redacts secret values from a line before it is logged or returned to a
/// client.
///
/// If the line contains one of the markers (case-insensitive `passphrase`,
/// `private key`, `secret`, `token`, `seed`), everything after the first
/// `:` or `=` following the marker is replaced with `***`. Without a
/// separator, the text from the marker onward is replaced.
pub fn redact(s: &str) -> String {
    const MARKERS: [&str; 5] = ["passphrase", "private key", "secret", "token", "seed"];
    for marker in MARKERS {
        if let Some(pos) = find_ascii_ci(s, marker) {
            let tail = &s[pos..];
            match tail.find([':', '=']) {
                Some(sep) => return format!("{}***", &s[..pos + sep + 1]),
                None => return format!("{}***", &s[..pos]),
            }
        }
    }
    s.to_string()
}

/// Case-insensitive substring search that keeps byte offsets valid in the
/// original string (all markers are ASCII).
fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// Creates the log file without truncation (0600 on unix; Windows ACLs
/// are the OS's job).
fn open_create_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn event(action: &str) -> AuditEvent {
        AuditEvent {
            timestamp_unix: 1_700_000_000,
            actor: "local".to_string(),
            action: action.to_string(),
            outcome: "ok".to_string(),
            target: None,
        }
    }

    #[tokio::test]
    async fn append_tail_count_roundtrip() {
        let dir = TempDir::new().unwrap();
        let log = AuditLog::new(dir.path().join("audit").join("audit.jsonl"));

        assert_eq!(log.count().await.unwrap(), 0, "missing file counts as zero");
        assert!(log.tail(10).await.unwrap().is_empty());

        for i in 0..5 {
            let mut ev = event(&format!("action-{i}"));
            ev.timestamp_unix += i;
            log.append(&ev).await.unwrap();
        }

        let path = dir.path().join("audit").join("audit.jsonl");
        assert!(path.is_file());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "audit log must be private"
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "audit directory must be private"
        );

        assert_eq!(log.count().await.unwrap(), 5);
        let all = log.tail(100).await.unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(all[0].action, "action-0");
        assert_eq!(all[4].action, "action-4");

        // last N
        let last = log.tail(2).await.unwrap();
        assert_eq!(last.len(), 2);
        assert_eq!(last[0].action, "action-3");
        assert_eq!(last[1].action, "action-4");

        // limit larger than the log
        assert_eq!(log.tail(1000).await.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn tail_skips_corrupt_lines() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        util::ensure_private_dir(dir.path()).unwrap();
        let mut content = String::new();
        for i in 0..3 {
            content.push_str(&serde_json::to_string(&event(&format!("ok-{i}"))).unwrap());
            content.push('\n');
        }
        content.push_str("this is not json\n");
        fs::write(&path, &content).unwrap();

        let log = AuditLog::new(&path);
        let events = log.tail(10).await.unwrap();
        assert_eq!(events.len(), 3, "corrupt line skipped");
        assert_eq!(log.count().await.unwrap(), 4, "count is raw line count");
    }

    #[test]
    fn redact_masks_secrets() {
        // The separator is kept, the entire remainder (including leading
        // whitespace) is replaced by the mask.
        assert_eq!(
            redact("wallet passphrase: hunter2"),
            "wallet passphrase:***"
        );
        assert_eq!(redact("api token=abc123"), "api token=***");
        assert_eq!(
            redact("set api.secret to 'letmein'"),
            "set api.***",
            "no separator: mask from the marker onward"
        );
        assert_eq!(redact("Private Key: -----BEGIN-----"), "Private Key:***");
        assert_eq!(redact("the SEED phrase is mango"), "the ***");
        assert_eq!(redact("nothing sensitive here"), "nothing sensitive here");
        assert_eq!(redact(""), "");
        // Longest-safe behavior: value after the marker's separator only.
        assert_eq!(redact("token"), "***");
    }
}
