//! Build-time gRPC code generation for the Sentinel daemon API.
//!
//! Compiles `proto/daemon.proto` with `protox` (pure-Rust protobuf compiler —
//! no `protoc` binary is available in the sandbox) and feeds the resulting
//! file descriptor set to `tonic-build` to emit client stubs into
//! `OUT_DIR/sentinel.daemon.v1.rs`. Only clients are generated: we drive the
//! official Go daemon, we never serve its API.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "proto/daemon.proto";

    // `Builder::compile_fds` does not emit rerun instructions on its own
    // (unlike `compile_protos`), so Cargo would otherwise never re-run this
    // script when the proto file changes.
    println!("cargo:rerun-if-changed=proto/daemon.proto");

    // `protox` bundles the well-known types (`google/protobuf/timestamp.proto`),
    // so the import inside daemon.proto resolves without vendoring it.
    let fds = protox::compile([proto], ["proto/"])?;

    tonic_build::configure()
        .build_client(true)
        .build_server(false)
        .compile_fds(fds)?;

    Ok(())
}
