//! dvpn-winsvc — `DVPNCoreSvc` service host binary.
//!
//! CLI:
//! * `install`   — registers the service via `sc.exe` (auto start).
//! * `uninstall` — stops (best effort) and deletes the service.
//! * `run`       — Windows service entry point (service dispatcher).
//! * `console`   — same monitoring loop in the foreground (any OS).
//! * `status`    — `sc.exe query DVPNCoreSvc` passthrough.
//! * `version`   — prints the version.
//!
//! Exit codes follow the shared `ErrorKind` mapping where applicable.

use std::process::ExitCode;

use dvpn_winsvc::monitor;

/// Service identity — must match the name used by `sc.exe` and the
/// dispatcher.
const SERVICE_NAME: &str = "DVPNCoreSvc";
const SERVICE_DESCRIPTION: &str = "Decentralized VPN core monitor";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("install") => cmd_install(),
        Some("uninstall") => cmd_uninstall(),
        Some("run") => cmd_run(),
        Some("console") => cmd_console(),
        Some("status") => cmd_status(),
        None | Some("version") | Some("--version") | Some("-V") => {
            println!(
                "dvpn-winsvc {} — DVPNCoreSvc service host",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("dvpn-winsvc: unrecognized command {other:?}");
            eprintln!("usage: dvpn-winsvc <install|uninstall|run|console|status|version>");
            ExitCode::from(64)
        }
    }
}

// ----------------------------------------------------------------------
// sc.exe management (Windows only)
// ----------------------------------------------------------------------

#[cfg(windows)]
fn cmd_install() -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("dvpn-winsvc: cannot determine the executable path: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Quoted image path + `run` argument, exactly what SCM expects:
    //   binPath= "\"C:\...\dvpn-winsvc.exe\" run"
    let bin_path = format!("\"{}\" run", exe.display());
    let create = [
        "create",
        SERVICE_NAME,
        "binPath=",
        bin_path.as_str(),
        "start=",
        "auto",
    ];
    if let Err(e) = run_sc(&create) {
        eprintln!("dvpn-winsvc: cannot run sc.exe: {e}");
        return ExitCode::FAILURE;
    }
    let describe = ["description", SERVICE_NAME, SERVICE_DESCRIPTION];
    if let Err(e) = run_sc(&describe) {
        eprintln!("dvpn-winsvc: cannot run sc.exe: {e}");
        return ExitCode::FAILURE;
    }
    println!("service {SERVICE_NAME} installed (auto start)");
    ExitCode::SUCCESS
}

#[cfg(windows)]
fn cmd_uninstall() -> ExitCode {
    // Stopping first is best effort: the service may already be down.
    let _ = run_sc(&["stop", SERVICE_NAME]);
    match run_sc(&["delete", SERVICE_NAME]) {
        Ok(_) => {
            println!("service {SERVICE_NAME} deleted");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("dvpn-winsvc: cannot run sc.exe: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn cmd_status() -> ExitCode {
    // Passthrough: inherit stdio so `sc.exe query` output is shown as-is.
    match std::process::Command::new("sc.exe")
        .args(["query", SERVICE_NAME])
        .status()
    {
        Ok(status) => match status.code() {
            Some(code) => ExitCode::from(code.clamp(0, 255) as u8),
            None => ExitCode::FAILURE,
        },
        Err(e) => {
            eprintln!("dvpn-winsvc: cannot run sc.exe: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn run_sc(args: &[&str]) -> std::io::Result<std::process::Output> {
    let output = std::process::Command::new("sc.exe").args(args).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stdout.trim().is_empty() {
        println!("{}", stdout.trim_end());
    }
    if !stderr.trim().is_empty() {
        eprintln!("{}", stderr.trim_end());
    }
    Ok(output)
}

#[cfg(not(windows))]
fn cmd_install() -> ExitCode {
    windows_only("install")
}

#[cfg(not(windows))]
fn cmd_uninstall() -> ExitCode {
    windows_only("uninstall")
}

#[cfg(not(windows))]
fn cmd_status() -> ExitCode {
    windows_only("status")
}

#[cfg(not(windows))]
fn windows_only(what: &str) -> ExitCode {
    eprintln!("dvpn-winsvc: '{what}' is Windows-only (requires sc.exe).");
    eprintln!(
        "dvpn-winsvc: use 'console' to run the monitoring loop in the foreground on this platform."
    );
    ExitCode::from(1)
}

// ----------------------------------------------------------------------
// run — Windows service entry
// ----------------------------------------------------------------------

#[cfg(windows)]
mod service {
    use std::ffi::OsString;
    use std::process::ExitCode;
    use std::time::Duration;

    use dvpn_winsvc::monitor;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    use super::SERVICE_NAME;

    define_windows_service!(ffi_service_main, service_main);

    /// Starts the service dispatcher (blocks until the service stops).
    pub fn dispatch() -> ExitCode {
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("dvpn-winsvc: cannot start the service dispatcher: {e}");
                ExitCode::FAILURE
            }
        }
    }

    fn service_main(_arguments: Vec<OsString>) {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let event_handler = move |control_event: ServiceControl| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                ServiceControl::Stop => {
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };
        let status_handle = match service_control_handler::register(SERVICE_NAME, event_handler) {
            Ok(handle) => handle,
            Err(e) => {
                eprintln!("dvpn-winsvc: cannot register the service control handler: {e}");
                return;
            }
        };

        if let Err(e) = status_handle.set_service_status(ServiceStatus {
            process_id: Some(std::process::id()),
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP,
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 0,
            wait_hint: Duration::default(),
        }) {
            eprintln!("dvpn-winsvc: cannot report the Running state: {e}");
            return;
        }

        let config_dir = dvpn_wincommon::config_dir();
        if let Err(e) = monitor::init_logging(&config_dir) {
            // Fall back to stderr; a real service has none, but `console`
            // debugging still works.
            eprintln!("dvpn-winsvc: cannot initialise file logging: {e}");
        }

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("dvpn-winsvc: cannot build the tokio runtime: {e}");
                set_stopped(&status_handle);
                return;
            }
        };
        runtime.block_on(monitor::run_loop(shutdown_rx, &config_dir));
        set_stopped(&status_handle);
    }

    fn set_stopped(status_handle: &windows_service::service_control_handler::ServiceStatusHandle) {
        let _ = status_handle.set_service_status(ServiceStatus {
            process_id: Some(std::process::id()),
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 0,
            wait_hint: Duration::default(),
        });
    }
}

#[cfg(windows)]
fn cmd_run() -> ExitCode {
    service::dispatch()
}

#[cfg(not(windows))]
fn cmd_run() -> ExitCode {
    eprintln!("dvpn-winsvc: 'run' is Windows-only — the DVPNCoreSvc entry point requires the Windows service dispatcher.");
    eprintln!(
        "dvpn-winsvc: use 'console' to run the monitoring loop in the foreground on this platform."
    );
    ExitCode::from(1)
}

// ----------------------------------------------------------------------
// console — foreground monitor loop (any OS)
// ----------------------------------------------------------------------

fn cmd_console() -> ExitCode {
    let config_dir = dvpn_wincommon::config_dir();
    if let Err(e) = monitor::init_logging(&config_dir) {
        eprintln!("dvpn-winsvc: cannot initialise file logging: {e}");
    }
    println!(
        "dvpn-winsvc console: monitoring the Linux core every {} s (Ctrl-C to stop)",
        monitor::CHECK_INTERVAL.as_secs()
    );

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("dvpn-winsvc: cannot build the tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let loop_fut = monitor::run_loop(shutdown_rx, &config_dir);
    let ctrl_c = tokio::signal::ctrl_c();
    // The loop never ends on its own; exit on Ctrl-C.
    tokio::pin!(loop_fut);
    tokio::pin!(ctrl_c);
    runtime.block_on(async {
        tokio::select! {
            _ = &mut ctrl_c => {
                println!("dvpn-winsvc console: interrupted");
            }
            _ = &mut loop_fut => {
                println!("dvpn-winsvc console: monitoring loop ended");
            }
        }
    });
    ExitCode::SUCCESS
}
