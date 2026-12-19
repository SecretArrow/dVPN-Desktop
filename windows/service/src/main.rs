//! dvpn-winsvc — Windows service host binary.
//! Milestone-3 target: full `windows-service` crate integration
//! (install/uninstall/run + named-pipe IPC for the desktop app).
//! This entry point keeps the binary real and honest in the meantime.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        None | Some("version") | Some("--version") => {
            println!("dvpn-winsvc {} — Windows service host (full service logic: milestone 3)", env!("CARGO_PKG_VERSION"));
        }
        Some(other) => {
            eprintln!("dvpn-winsvc: unrecognized command '{other}' (available: version)");
            std::process::exit(64);
        }
    }
}
