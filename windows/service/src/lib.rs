//! dvpn-winsvc — library half of the `DVPNCoreSvc` service host.
//!
//! The binary (`src/main.rs`) handles the CLI and the Windows service
//! plumbing (`windows-service` dispatcher, control handler, `sc.exe`);
//! this library holds the platform-neutral monitoring loop so it can be
//! unit-tested on any OS.

pub mod monitor;
