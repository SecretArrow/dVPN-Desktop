//! Envelope validation: protocol version, clock skew, replay protection,
//! per-actor rate limiting, device resolution and request auditing.
//!
//! [`Gatekeeper`] is the single choke point every request passes through
//! before it reaches the engine.  All checks are cheap and synchronous
//! (registry/audit IO happens outside the locks), so the locks never span
//! an await point.
//!
//! Ordering inside [`Gatekeeper::validate_envelope`] is deliberate: the rate
//! limiter runs first so that even malformed envelopes (wrong version, stale
//! timestamps, replays) are bounded per actor; only then are the protocol
//! checks applied.  Nonce tracking is keyed by actor id (`"local"` for the
//! unix socket, the device id for mTLS clients), matching
//! `shared/src/protocol.rs` rules.

use std::collections::{HashMap, VecDeque};

use dvpn_engine::Actor;
use dvpn_security::{AuditLog, DeviceRegistry};
use dvpn_shared::protocol::AuditEvent;
use dvpn_shared::protocol::MAX_CLOCK_SKEW_MS;
use dvpn_shared::{ApiEnvelope, DvpnError, ErrorKind, PROTOCOL_VERSION};
use parking_lot::Mutex;

/// Sliding-window length for the per-actor rate limit.
const RATE_WINDOW_MS: i64 = 60_000;

/// Validates envelopes and resolves device identities for the API server.
pub struct Gatekeeper {
    /// Last accepted nonce per actor id (strictly increasing).
    nonces: Mutex<HashMap<String, u64>>,
    /// Request timestamps (ms) inside the current 60 s window per actor id.
    rate: Mutex<HashMap<String, VecDeque<i64>>>,
    registry: DeviceRegistry,
    audit: AuditLog,
    rate_limit_per_minute: u32,
}

impl Gatekeeper {
    /// Builds a gatekeeper with the configured per-minute request limit.
    pub fn new(registry: DeviceRegistry, audit: AuditLog, rate_limit_per_minute: u32) -> Self {
        Self {
            nonces: Mutex::new(HashMap::new()),
            rate: Mutex::new(HashMap::new()),
            registry,
            audit,
            rate_limit_per_minute,
        }
    }

    /// Validates one envelope for `actor`:
    ///
    /// 1. rate limit (sliding 60 s window, at most `rate_limit_per_minute`
    ///    requests per actor);
    /// 2. `version == PROTOCOL_VERSION` (else `conflict`);
    /// 3. `|now - timestamp_ms| <= MAX_CLOCK_SKEW_MS` (else `conflict`);
    /// 4. `nonce` strictly greater than the last accepted nonce for the
    ///    actor (else `replay_detected`).
    ///
    /// A rejected request still counts toward the rate-limit window, so
    /// probing with invalid envelopes cannot bypass the limiter.
    pub fn validate_envelope(&self, actor: &Actor, env: &ApiEnvelope) -> Result<(), DvpnError> {
        self.check_rate(&actor.id)?;

        if env.version != PROTOCOL_VERSION {
            return Err(DvpnError::new(
                ErrorKind::Conflict,
                format!(
                    "protocol version mismatch: client sent {}, server speaks {PROTOCOL_VERSION}",
                    env.version
                ),
            )
            .with_source("api"));
        }

        let now_ms = chrono::Utc::now().timestamp_millis();
        if (now_ms - env.timestamp_ms).abs() > MAX_CLOCK_SKEW_MS {
            return Err(DvpnError::new(
                ErrorKind::Conflict,
                format!(
                    "timestamp outside the ±{MAX_CLOCK_SKEW_MS} ms clock-skew window (envelope is {} ms off)",
                    (now_ms - env.timestamp_ms).abs()
                ),
            )
            .with_source("api"));
        }

        let mut nonces = self.nonces.lock();
        if let Some(&last) = nonces.get(&actor.id) {
            if env.nonce <= last {
                return Err(DvpnError::new(
                    ErrorKind::ReplayDetected,
                    format!(
                        "nonce must be strictly increasing per actor: last accepted {last}, got {}",
                        env.nonce
                    ),
                )
                .with_source("api"));
            }
        }
        nonces.insert(actor.id.clone(), env.nonce);
        Ok(())
    }

    /// Maps a client-certificate fingerprint to the registered device id.
    ///
    /// Unknown or revoked devices fail with `authentication_failed`.
    pub fn resolve_device(&self, fingerprint: &str) -> Result<String, DvpnError> {
        match self.registry.find_by_fingerprint(fingerprint) {
            None => Err(DvpnError::new(
                ErrorKind::AuthenticationFailed,
                format!("no device registered for certificate fingerprint {fingerprint}"),
            )
            .with_source("api")),
            Some(device) if device.revoked => Err(DvpnError::new(
                ErrorKind::AuthenticationFailed,
                format!("device {} is revoked", device.device_id),
            )
            .with_source("api")),
            Some(device) => Ok(device.device_id),
        }
    }

    /// Updates `last_seen` for a device (called once per authenticated
    /// mTLS connection).
    pub fn touch_device(&self, device_id: &str) {
        self.registry
            .touch(device_id, chrono::Utc::now().timestamp());
    }

    /// Appends an audit event for a request, skipping read-only actions
    /// (`ping`, `get_*`, `list_*`).
    ///
    /// Audit write failures are logged but never fail the request: the
    /// request itself was already authorized and executed.
    pub async fn audit_request(&self, actor: &Actor, action: &str, outcome: &str) {
        if is_read_only_action(action) {
            return;
        }
        let event = AuditEvent {
            timestamp_unix: chrono::Utc::now().timestamp(),
            actor: actor.id.clone(),
            action: action.to_string(),
            outcome: outcome.to_string(),
            target: None,
        };
        if let Err(e) = self.audit.append(&event).await {
            tracing::error!(error = %e, action, "cannot append audit event");
        }
    }

    /// Sliding-window rate check.  The current request is recorded before
    /// the check, so rejected requests keep the window full.
    fn check_rate(&self, actor_id: &str) -> Result<(), DvpnError> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut rate = self.rate.lock();
        let window = rate.entry(actor_id.to_string()).or_default();
        loop {
            let front = match window.front() {
                Some(&t) => t,
                None => break,
            };
            if now_ms - front >= RATE_WINDOW_MS {
                window.pop_front();
            } else {
                break;
            }
        }
        window.push_back(now_ms);
        if window.len() > self.rate_limit_per_minute as usize {
            return Err(DvpnError::new(
                ErrorKind::RateLimited,
                format!(
                    "rate limit exceeded: more than {} requests within {} s",
                    self.rate_limit_per_minute,
                    RATE_WINDOW_MS / 1000
                ),
            )
            .retryable(true)
            .with_source("api"));
        }
        Ok(())
    }
}

/// Read-only actions are not audited (they change no state).
pub(crate) fn is_read_only_action(action: &str) -> bool {
    action.starts_with("ping") || action.starts_with("get_") || action.starts_with("list_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use dvpn_security::ca::CertificateAuthority;
    use dvpn_shared::ApiRequest;
    use std::path::Path;
    use tempfile::TempDir;

    fn gatekeeper(dir: &Path, rate_limit: u32) -> Gatekeeper {
        let registry = DeviceRegistry::load_or_init(&dir.join("devices.json")).unwrap();
        let audit = AuditLog::new(dir.join("audit").join("audit.jsonl"));
        Gatekeeper::new(registry, audit, rate_limit)
    }

    fn envelope(version: u32, nonce: u64, timestamp_ms: i64) -> ApiEnvelope {
        ApiEnvelope {
            version,
            nonce,
            timestamp_ms,
            request: ApiRequest::Ping,
        }
    }

    #[test]
    fn nonce_must_strictly_increase() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 100);
        let actor = Actor::local();

        gate.validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 1, now_ms()))
            .unwrap();
        // same nonce -> replay
        let err = gate
            .validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 1, now_ms()))
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReplayDetected, "{err}");
        // lower nonce -> replay
        let err = gate
            .validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 0, now_ms()))
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReplayDetected, "{err}");
        // higher nonce -> ok
        gate.validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 2, now_ms()))
            .unwrap();

        // nonces are tracked per actor id, not globally.
        let other = Actor::device("other-dev", "aa");
        gate.validate_envelope(&other, &envelope(PROTOCOL_VERSION, 1, now_ms()))
            .unwrap();
    }

    #[test]
    fn version_mismatch_is_conflict() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 100);
        let err = gate
            .validate_envelope(
                &Actor::local(),
                &envelope(PROTOCOL_VERSION + 1, 1, now_ms()),
            )
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict, "{err}");
        assert!(err.message.contains("protocol version mismatch"), "{err}");
    }

    #[test]
    fn stale_timestamp_is_conflict() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 100);
        let skew = MAX_CLOCK_SKEW_MS + 1;
        let err = gate
            .validate_envelope(
                &Actor::local(),
                &envelope(PROTOCOL_VERSION, 1, now_ms() - skew),
            )
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict, "{err}");
        assert!(err.message.contains("clock-skew"), "{err}");

        let err = gate
            .validate_envelope(
                &Actor::local(),
                &envelope(PROTOCOL_VERSION, 2, now_ms() + skew),
            )
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict, "{err}");

        // exactly at the bound is accepted.
        gate.validate_envelope(
            &Actor::local(),
            &envelope(PROTOCOL_VERSION, 3, now_ms() - MAX_CLOCK_SKEW_MS),
        )
        .unwrap();
    }

    #[test]
    fn rate_limit_kicks_in_inside_window() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 3);
        let actor = Actor::local();

        for nonce in 1..=3 {
            gate.validate_envelope(&actor, &envelope(PROTOCOL_VERSION, nonce, now_ms()))
                .unwrap();
        }
        let err = gate
            .validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 4, now_ms()))
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::RateLimited, "{err}");
        assert!(err.retryable, "rate limiting is retryable");
        // Still rejected on the next try (the window stays full).
        let err = gate
            .validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 5, now_ms()))
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::RateLimited, "{err}");

        // A different actor is not affected.
        let other = Actor::device("dev-x", "ff");
        gate.validate_envelope(&other, &envelope(PROTOCOL_VERSION, 1, now_ms()))
            .unwrap();
    }

    #[test]
    fn rate_limit_window_slides() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 1);
        let actor = Actor::local();
        // Seed the window with one entry that is 61 s old (beyond eviction).
        gate.rate
            .lock()
            .entry(actor.id.clone())
            .or_default()
            .push_back(now_ms() - 61_000);
        // The stale entry is evicted, so this request fits the limit of 1.
        gate.validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 1, now_ms()))
            .unwrap();
        // The window is now full of fresh entries: the next request fails.
        let err = gate
            .validate_envelope(&actor, &envelope(PROTOCOL_VERSION, 2, now_ms()))
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::RateLimited, "{err}");
    }

    #[test]
    fn resolve_device_unknown_and_revoked() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 100);

        let err = gate.resolve_device(&"0".repeat(64)).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed, "{err}");
        assert!(err.message.contains("no device registered"), "{err}");

        // Register one real device via a real CA-issued certificate.
        let ca = CertificateAuthority::init(&dir.path().join("ca"), 365).unwrap();
        let issued = ca.issue_device("win-test-01", 30).unwrap();
        let device = gate
            .registry
            .register(&issued, "windows", "TESTHOST")
            .unwrap();
        assert_eq!(
            gate.resolve_device(&issued.fingerprint).unwrap(),
            device.device_id
        );

        gate.registry.revoke(&device.device_id).unwrap();
        let err = gate.resolve_device(&issued.fingerprint).unwrap_err();
        assert_eq!(err.kind, ErrorKind::AuthenticationFailed, "{err}");
        assert!(err.message.contains("revoked"), "{err}");
    }

    #[tokio::test]
    async fn audit_skips_read_only_actions() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 100);
        let actor = Actor::local();

        gate.audit_request(&actor, "ping", "ok").await;
        gate.audit_request(&actor, "get_status", "ok").await;
        gate.audit_request(&actor, "list_nodes", "ok").await;
        assert_eq!(
            gate.audit.count().await.unwrap(),
            0,
            "read-only actions are not audited"
        );

        gate.audit_request(&actor, "connect", "ok").await;
        gate.audit_request(&actor, "set_config", "error").await;
        let events = gate.audit.tail(10).await.unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].action, "connect");
        assert_eq!(events[0].outcome, "ok");
        assert_eq!(events[0].actor, "local");
        assert_eq!(events[1].action, "set_config");
        assert_eq!(events[1].outcome, "error");
    }

    #[test]
    fn touch_device_updates_last_seen() {
        let dir = TempDir::new().unwrap();
        let gate = gatekeeper(dir.path(), 100);
        let ca = CertificateAuthority::init(&dir.path().join("ca"), 365).unwrap();
        let issued = ca.issue_device("win-touch-01", 30).unwrap();
        let device = gate
            .registry
            .register(&issued, "windows", "TOUCHHOST")
            .unwrap();
        assert!(device.last_seen.is_none());
        gate.touch_device(&device.device_id);
        let listed = gate.registry.list();
        let seen = listed[0].last_seen;
        let now = chrono::Utc::now().timestamp();
        assert!(seen.unwrap() >= now - 5 && seen.unwrap() <= now);
    }

    fn now_ms() -> i64 {
        chrono::Utc::now().timestamp_millis()
    }
}
