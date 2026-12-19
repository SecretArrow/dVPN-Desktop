//! dvpn-wincommon — platform-neutral library shared by the Windows desktop
//! app (`dvpn-desktop`) and the Windows service (`dvpn-winsvc`).
//!
//! It owns the Windows-side view of the management protocol:
//!
//! * [`coreclient::CoreClient`] — mTLS (TLS 1.3) HTTPS client speaking the
//!   JSON envelope protocol of `dvpn-shared` against the Linux core.
//! * [`settings::WinSettings`] — persisted desktop/service configuration
//!   (core host/port, device certificate paths, theme).
//! * [`status::ServiceStatus`] — the JSON status file the service writes
//!   for the desktop app and installers to inspect.
//!
//! The crate must compile on every platform (the Linux CI default checks
//! it via `-p dvpn-wincommon`), so it never touches Windows-only APIs.

pub mod coreclient;
pub mod settings;
pub mod status;

pub use coreclient::{CoreClient, DisconnectOutcome, NodeInspectionInfo, PongInfo};
pub use settings::{config_dir, WinSettings};
pub use status::ServiceStatus;
