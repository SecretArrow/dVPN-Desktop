//! Solana wallet keypair handling — generation, storage and loading in the
//! STANDARD solana CLI format.
//!
//! File format (mirrors `sentinel-go-sdk/key/key.go`, which itself uses
//! `solana.PrivateKeyFromSolanaKeygenFileBytes`): a JSON array of 64 bytes
//! `seed (32) || public key (32)`, written as integers, file mode 0600,
//! parent directories 0700, written atomically (temp file in the same
//! directory + fsync + rename) so a crash never leaves a truncated key.
//!
//! We never log or include key material in errors.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use dvpn_shared::{DvpnError, ErrorKind};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;

/// Total key file size: seed + public key.
pub const KEYPAIR_FILE_BYTES: usize = 64;

/// Generate a fresh ed25519 keypair: the signing key and its base58
/// address.
pub fn generate_keypair() -> (SigningKey, String) {
    let signing = SigningKey::generate(&mut OsRng);
    let address = pubkey_base58(&signing);
    (signing, address)
}

/// 64-byte standard solana secret: `seed (32) || public key (32)`.
pub fn keypair_bytes(signing: &SigningKey) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&signing.to_bytes());
    out[32..].copy_from_slice(&VerifyingKey::from(signing).to_bytes());
    out
}

/// Base58 public key (solana address form).
pub fn pubkey_base58(signing: &SigningKey) -> String {
    bs58::encode(VerifyingKey::from(signing).to_bytes()).into_string()
}

/// Base64-encoded public key (used by some management payloads).
pub fn pubkey_base64(signing: &SigningKey) -> String {
    BASE64.encode(VerifyingKey::from(signing).to_bytes())
}

/// Save a keypair in the standard solana CLI JSON format (array of 64
/// ints), mode 0600, parent dirs 0700, atomic write.
pub fn save_keypair_json(path: &Path, signing: &SigningKey) -> Result<(), DvpnError> {
    let bytes = keypair_bytes(signing);
    let ints: Vec<u8> = bytes.to_vec();
    let body = serde_json::to_vec(&ints)
        .map_err(|e| DvpnError::new(ErrorKind::Internal, format!("serializing keypair: {e}")))?;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| wallet_err(format!("creating key directory: {e}")))?;
    // Best-effort tighten the directory (only the final component).
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));

    // Temp file in the same directory, then rename (atomic pattern shared
    // with the config module).
    let tmp = unique_tmp_path(path);
    write_secret_file(&tmp, &body)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(wallet_err(format!("renaming key file into place: {e}")));
    }
    // Durability of the rename itself.
    if let Some(dir) = path.parent() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Load a keypair from the standard solana CLI JSON format.  The tail of
/// the 64-byte array MUST equal the public key derived from the seed —
/// corruption or hand-edited files are rejected as
/// [`ErrorKind::WalletUnavailable`].
pub fn load_keypair_json(path: &Path) -> Result<SigningKey, DvpnError> {
    if !path.exists() {
        return Err(wallet_err(format!(
            "key file not found: {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path).map_err(|e| wallet_err(format!("reading key file: {e}")))?;
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(wallet_err("key file is empty"));
    }
    if !trimmed.starts_with('[') {
        return Err(wallet_err(
            "key file is not in the standard solana JSON array format",
        ));
    }
    let ints: Vec<u8> = serde_json::from_str(trimmed)
        .map_err(|e| wallet_err(format!("parsing key file JSON: {e}")))?;
    if ints.len() != KEYPAIR_FILE_BYTES {
        return Err(wallet_err(format!(
            "key file must hold 64 bytes, found {}",
            ints.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&ints[..32]);
    let mut tail = [0u8; 32];
    tail.copy_from_slice(&ints[32..]);

    let signing = SigningKey::from_bytes(&seed);
    let derived = VerifyingKey::from(&signing).to_bytes();
    if derived != tail {
        return Err(wallet_err(
            "key file tail does not match the public key derived from the seed",
        ));
    }
    Ok(signing)
}

/// Sign a message with a keypair (used by device auth flows; exposed for
/// completeness of wallet operations).
pub fn sign_message(signing: &SigningKey, message: &[u8]) -> Signature {
    signing.sign(message)
}

fn wallet_err(message: impl Into<String>) -> DvpnError {
    DvpnError::new(ErrorKind::WalletUnavailable, message).with_source("dvpn-solana/wallet")
}

fn write_secret_file(path: &Path, body: &[u8]) -> Result<(), DvpnError> {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|e| wallet_err(format!("creating temp key file: {e}")))?;
    f.write_all(body)
        .and_then(|_| f.sync_all())
        .map_err(|e| wallet_err(format!("writing key file: {e}")))?;
    drop(f);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| wallet_err(format!("setting key file mode: {e}")))?;
    Ok(())
}

fn unique_tmp_path(path: &Path) -> std::path::PathBuf {
    let mut tmp = path.to_path_buf();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "key.json".to_string());
    tmp.set_file_name(format!(".{}.{}.tmp", name, std::process::id()));
    tmp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("dvpn-solana-wallet-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn generate_produces_distinct_valid_keypairs() {
        let (k1, a1) = generate_keypair();
        let (k2, a2) = generate_keypair();
        assert_ne!(a1, a2);
        assert_ne!(k1.to_bytes(), k2.to_bytes());
        assert_eq!(a1, pubkey_base58(&k1));
        // Round-trip from the raw seed must restore the same key.
        let restored = SigningKey::from_bytes(&k1.to_bytes());
        assert_eq!(pubkey_base58(&restored), a1);
    }

    #[test]
    fn fixed_seed_pubkey_is_self_consistent() {
        // Deterministic vector: derive the expected base58 in-test from the
        // dalek public key (no external vectors needed).
        let seed = [7u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let verifying = VerifyingKey::from(&signing);

        let expected58 = bs58::encode(verifying.to_bytes()).into_string();
        let expected64 = BASE64.encode(verifying.to_bytes());

        assert_eq!(pubkey_base58(&signing), expected58);
        assert_eq!(pubkey_base64(&signing), expected64);

        // 64-byte standard format: seed || pubkey.
        let bytes = keypair_bytes(&signing);
        assert_eq!(&bytes[..32], &seed[..]);
        assert_eq!(&bytes[32..], &verifying.to_bytes()[..]);
    }

    #[test]
    fn roundtrip_generate_save_load() {
        let dir = tmpdir("roundtrip");
        let path = dir.join("nested").join("owner.json");

        let (signing, address) = generate_keypair();
        save_keypair_json(&path, &signing).unwrap();

        // Standard format + permissions.
        let raw = fs::read_to_string(&path).unwrap();
        let ints: Vec<u8> = serde_json::from_str(&raw).unwrap();
        assert_eq!(ints.len(), 64);
        assert_eq!(ints[..32].to_vec(), signing.to_bytes().to_vec());
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let loaded = load_keypair_json(&path).unwrap();
        assert_eq!(loaded.to_bytes(), signing.to_bytes());
        assert_eq!(pubkey_base58(&loaded), address);

        // Overwrite (save again) must succeed through the atomic path.
        save_keypair_json(&path, &signing).unwrap();
        assert!(load_keypair_json(&path).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_missing_and_garbage() {
        let dir = tmpdir("garbage");
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("nope.json");
        let err = load_keypair_json(&missing).unwrap_err();
        assert_eq!(err.kind, ErrorKind::WalletUnavailable);
        assert!(err.message.contains("not found"));

        let empty = dir.join("empty.json");
        fs::write(&empty, "   ").unwrap();
        assert!(load_keypair_json(&empty)
            .unwrap_err()
            .message
            .contains("empty"));

        let wrong_format = dir.join("vault.json");
        fs::write(&wrong_format, "{\"a\":1}").unwrap();
        assert!(load_keypair_json(&wrong_format)
            .unwrap_err()
            .message
            .contains("JSON array"));

        let short = dir.join("short.json");
        fs::write(&short, "[1,2,3]").unwrap();
        assert!(load_keypair_json(&short)
            .unwrap_err()
            .message
            .contains("64 bytes"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_tampered_tail() {
        let dir = tmpdir("tampered");
        let path = dir.join("owner.json");

        let (signing, _) = generate_keypair();
        save_keypair_json(&path, &signing).unwrap();

        // Flip a bit in the public-key half of the stored array.
        let raw = fs::read_to_string(&path).unwrap();
        let mut ints: Vec<u8> = serde_json::from_str(&raw).unwrap();
        ints[40] ^= 1;
        fs::write(&path, serde_json::to_string(&ints).unwrap()).unwrap();

        let err = load_keypair_json(&path).unwrap_err();
        assert_eq!(err.kind, ErrorKind::WalletUnavailable);
        assert!(err.message.contains("tail"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_message_produces_verifiable_signature() {
        let seed = [9u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let sig = sign_message(&signing, b"ping");
        let verifying = VerifyingKey::from(&signing);
        use ed25519_dalek::Verifier;
        assert!(verifying.verify(b"ping", &sig).is_ok());
        assert!(verifying.verify(b"pong", &sig).is_err());
    }
}
