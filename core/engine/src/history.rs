//! Connection history, metrics counters and process statistics.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dvpn_shared::types::{HistoryEntry, MetricsSnapshot, SessionInfo, TrafficStats};
use parking_lot::Mutex;

/// Capped connection history, persisted as JSON in the state directory.
pub(crate) struct HistoryStore {
    pub entries: Vec<HistoryEntry>,
    path: PathBuf,
}

const MAX_ENTRIES: usize = 500;

impl HistoryStore {
    pub(crate) fn load(path: &Path) -> Self {
        let entries = std::fs::read(path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<Vec<HistoryEntry>>(&raw).ok())
            .unwrap_or_default();
        Self {
            entries,
            path: path.to_path_buf(),
        }
    }

    /// Open a new entry for a connection attempt.
    pub(crate) fn push_open(&mut self, node: &str) {
        self.entries.push(HistoryEntry {
            started_at: Some(chrono::Utc::now().timestamp()),
            ended_at: None,
            node: node.to_string(),
            state: "connecting".into(),
            rx_bytes: 0,
            tx_bytes: 0,
            reason: String::new(),
        });
        if self.entries.len() > MAX_ENTRIES {
            let cut = self.entries.len() - MAX_ENTRIES;
            self.entries.drain(0..cut);
        }
    }

    /// Close the last open entry (started, not yet ended).
    pub(crate) fn close_last(&mut self, state: &str, reason: &str, rx: u64, tx: u64) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.ended_at.is_none())
        {
            entry.ended_at = Some(chrono::Utc::now().timestamp());
            entry.state = state.to_string();
            if !reason.is_empty() {
                entry.reason = reason.to_string();
            }
            entry.rx_bytes = rx;
            entry.tx_bytes = tx;
        }
    }

    pub(crate) fn tail(&self, limit: u32) -> Vec<HistoryEntry> {
        let n = (limit as usize).min(self.entries.len());
        self.entries[self.entries.len() - n..].to_vec()
    }

    /// Atomic JSON persist (temp + rename).  Best-effort: history must
    /// never take the engine down.
    pub(crate) fn persist(&self) {
        let tmp = self.path.with_extension("json.tmp");
        match serde_json::to_vec(&self.entries) {
            Ok(body) => {
                if let Err(e) =
                    std::fs::write(&tmp, &body).and_then(|_| std::fs::rename(&tmp, &self.path))
                {
                    tracing::warn!(error = %e, "cannot persist connection history");
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot serialize connection history"),
        }
    }
}

/// Engine metrics.  Atomics are updated from the worker and probe tasks;
/// the last CPU sample sits behind a mutex because it is read-modify-write.
pub(crate) struct Metrics {
    pub api_requests_total: AtomicU64,
    pub api_errors_total: AtomicU64,
    pub connections_total: AtomicU64,
    pub disconnects_total: AtomicU64,
    pub recovery_attempts: AtomicU64,
    pub daemon_watchdog_restarts: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub traffic_since: Mutex<Option<i64>>,
    cpu_last: Mutex<(u64, u64)>, // (utime+stime ticks, timestamp ms)
}

impl Metrics {
    pub(crate) fn new() -> Self {
        Self {
            api_requests_total: AtomicU64::new(0),
            api_errors_total: AtomicU64::new(0),
            connections_total: AtomicU64::new(0),
            disconnects_total: AtomicU64::new(0),
            recovery_attempts: AtomicU64::new(0),
            daemon_watchdog_restarts: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            traffic_since: Mutex::new(None),
            cpu_last: Mutex::new((0, 0)),
        }
    }

    /// Update the traffic counters (authoritative source: the daemon's
    /// session usage; interface counters as fallback).
    pub(crate) fn set_traffic(&self, rx: u64, tx: u64) {
        self.rx_bytes.store(rx, Ordering::Relaxed);
        self.tx_bytes.store(tx, Ordering::Relaxed);
        let mut since = self.traffic_since.lock();
        if since.is_none() {
            *since = Some(chrono::Utc::now().timestamp());
        }
    }

    pub(crate) fn snapshot(
        &self,
        uptime_seconds: u64,
        sessions: Vec<SessionInfo>,
    ) -> MetricsSnapshot {
        let tunnel = TrafficStats {
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            since: *self.traffic_since.lock(),
        };
        MetricsSnapshot {
            uptime_seconds,
            cpu_percent: self.cpu_percent(),
            memory_rss_kb: process_rss_kb(),
            tunnel,
            sessions,
            daemon_watchdog_restarts: self.daemon_watchdog_restarts.load(Ordering::Relaxed),
            api_requests_total: self.api_requests_total.load(Ordering::Relaxed),
            api_errors_total: self.api_errors_total.load(Ordering::Relaxed),
        }
    }

    /// CPU usage since the previous sample (percent; can exceed 100 on
    /// multi-core machines).  Zero on the first call or off-Linux.
    fn cpu_percent(&self) -> f32 {
        let (ticks, ts_ms) = proc_cpu_ticks().unwrap_or((0, 0));
        let mut last = self.cpu_last.lock();
        let (prev_ticks, prev_ms) = *last;
        *last = (ticks, ts_ms);
        if prev_ms == 0 || ts_ms <= prev_ms || ticks < prev_ticks {
            return 0.0;
        }
        let dticks = (ticks - prev_ticks) as f32;
        let dms = (ts_ms - prev_ms) as f32;
        // ticks are centiseconds (clk_tck = 100 on mainstream Linux).
        ((dticks / 100.0) / (dms / 1000.0) * 100.0).clamp(0.0, 400.0)
    }
}

#[cfg(target_os = "linux")]
fn proc_cpu_ticks() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // Fields after the comm field: split after the last ')'.
    let after = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // utime is overall field 14, stime 15; after removing "pid (comm)" that
    // is index 11 and 12.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    Some((utime + stime, ts_ms))
}

#[cfg(not(target_os = "linux"))]
fn proc_cpu_ticks() -> Option<(u64, u64)> {
    None
}

#[cfg(target_os = "linux")]
fn process_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            let rss_pages: u64 = s.split_whitespace().nth(1)?.parse().ok()?;
            Some(rss_pages.saturating_mul(4096) / 1024)
        })
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn process_rss_kb() -> u64 {
    0
}
