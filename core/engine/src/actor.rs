//! Authenticated request origin, resolved by the transport layer (API server)
//! before the request reaches the engine.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Actor {
    /// `"local"` for unix-socket/CLI origins, otherwise the device id.
    pub id: String,
    /// SHA-256 fingerprint of the client certificate (hex) for remote
    /// actors; empty for local.
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub is_local: bool,
}

impl Actor {
    pub fn local() -> Self {
        Self {
            id: "local".into(),
            fingerprint: String::new(),
            is_local: true,
        }
    }

    pub fn device(device_id: &str, fingerprint: &str) -> Self {
        Self {
            id: device_id.to_string(),
            fingerprint: fingerprint.to_string(),
            is_local: false,
        }
    }
}

impl Default for Actor {
    fn default() -> Self {
        Self::local()
    }
}
