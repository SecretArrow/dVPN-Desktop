//! `client register` integration test: local CA + registry + 0600 key files
//! in a tempdir (no network, no root).

use std::os::unix::fs::PermissionsExt;

use dvpn_security::DeviceRegistry;
use dvpn_shared::ErrorKind;
use dvpnctl::cmd::{register_device, RegisterArgs};
use tempfile::TempDir;

#[test]
fn register_creates_private_cert_key_and_registry_entry() {
    let dir = TempDir::new().unwrap();
    let out = register_device(&RegisterArgs {
        cn: "win-laptop-01".into(),
        out: Some(dir.path().join("win-laptop-01").display().to_string()),
        days: 30,
        state_dir: dir.path().to_path_buf(),
        json: false,
    })
    .unwrap();

    let crt = dir.path().join("win-laptop-01.crt");
    let key = dir.path().join("win-laptop-01.key");
    assert!(crt.is_file(), "{} must exist", crt.display());
    assert!(key.is_file(), "{} must exist", key.display());

    // both files are mode 0600
    for f in [&crt, &key] {
        let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} must be 0600, got {:o}", f.display(), mode);
    }

    // the certificate is a PEM and the key is private
    let crt_pem = std::fs::read_to_string(&crt).unwrap();
    let key_pem = std::fs::read_to_string(&key).unwrap();
    assert!(crt_pem.contains("BEGIN CERTIFICATE"));
    assert!(key_pem.contains("BEGIN PRIVATE KEY"));

    // the registry gained exactly one device for this CN
    let registry = DeviceRegistry::load_or_init(&dir.path().join("devices.json")).unwrap();
    let devices = registry.list();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].common_name, "win-laptop-01");
    assert_eq!(devices[0].os, "windows");
    assert!(!devices[0].hostname.is_empty());
    assert!(!devices[0].revoked);

    // fingerprint == SHA-256 of the certificate DER
    let fp = dvpn_security::tls::fingerprint_from_pem(&crt_pem).unwrap();
    assert_eq!(fp, devices[0].fingerprint);
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(fp.len(), 64);

    // the printed output carries the identity + instructions
    assert!(out.stdout.contains(&fp), "stdout must show the fingerprint");
    assert!(out.stdout.contains("device id:"));
    assert!(out.stdout.contains("win-laptop-01"));
    assert!(
        out.stdout.contains("Settings"),
        "must print usage instructions"
    );
    assert!(out.stdout.contains("certificate:"));
    assert!(out.stdout.contains("private key:"));
}

#[test]
fn register_rejects_duplicate_common_name() {
    let dir = TempDir::new().unwrap();
    let args = || RegisterArgs {
        cn: "win-laptop-01".into(),
        out: Some(dir.path().join("win-laptop-01").display().to_string()),
        days: 30,
        state_dir: dir.path().to_path_buf(),
        json: false,
    };
    register_device(&args()).unwrap();
    // A fresh certificate for the SAME common name: one CN = one device.
    let err = register_device(&args()).unwrap_err();
    assert_eq!(err.kind, ErrorKind::DeviceUnauthorized, "{err}");
    let registry = DeviceRegistry::load_or_init(&dir.path().join("devices.json")).unwrap();
    assert_eq!(registry.list().len(), 1);
}

#[test]
fn register_uses_default_prefix_and_second_device() {
    let dir = TempDir::new().unwrap();
    // default output prefix: ./<cn> — run with the tempdir as cwd
    let saved = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir.path()).unwrap();
    let out = register_device(&RegisterArgs {
        cn: "box-a".into(),
        out: None,
        days: 5,
        state_dir: dir.path().to_path_buf(),
        json: false,
    });
    let _ = std::env::set_current_dir(saved);
    out.unwrap();

    assert!(dir.path().join("./box-a.crt").is_file());
    assert!(dir.path().join("./box-a.key").is_file());

    // a second, different device registers fine next to the first
    register_device(&RegisterArgs {
        cn: "box-b".into(),
        out: Some(dir.path().join("box-b").display().to_string()),
        days: 5,
        state_dir: dir.path().to_path_buf(),
        json: false,
    })
    .unwrap();
    let registry = DeviceRegistry::load_or_init(&dir.path().join("devices.json")).unwrap();
    assert_eq!(registry.list().len(), 2);
}
