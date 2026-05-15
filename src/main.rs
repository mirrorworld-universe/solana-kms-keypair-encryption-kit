use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Parser, Subcommand};
use kms::{decrypt_with_kms, encrypt_and_store_in_kms};
use serde_json::Value;
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signer::keypair::Keypair;
use solana_sdk::signer::Signer;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

mod kms;

/// Encrypt and decrypt Solana keypairs and arbitrary messages with AWS KMS.
///
/// Two encryption schemes are supported. Both wrap the payload in base64
/// before handing it to KMS — pick the one whose decoded plaintext matches
/// what your downstream consumer expects:
///
///   • bytes    keypair_bytes -> base64 -> KMS encrypt      (UInt8Array)
///   • base58   base58_string -> base64 -> KMS encrypt      (Phantom-style)
#[derive(Parser, Debug)]
#[command(name = "kms-encryption-kit", about, long_about, version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Encrypt a Solana keypair JSON as raw bytes (UInt8Array → base64 → KMS).
    EncryptKeypair {
        /// Path to the Solana id.json file (array of 64 bytes, or 32-byte secret).
        path: PathBuf,
        /// Expected public key. Encryption aborts if the keypair derives a different pubkey.
        pubkey: String,
        /// Existing KMS key ID. If omitted, a new symmetric key is created.
        #[arg(long)]
        kms_key_id: Option<String>,
    },

    /// Encrypt a Solana keypair JSON as a base58 string (base58 → base64 → KMS).
    ///
    /// Use this when downstream consumers expect a Phantom-style base58 private
    /// key after decryption (the format returned by `Keypair::to_base58_string`).
    EncryptKeypairBase58 {
        /// Path to the Solana id.json file.
        path: PathBuf,
        /// Expected public key. Encryption aborts if the keypair derives a different pubkey.
        pubkey: String,
        /// Existing KMS key ID. If omitted, a new symmetric key is created.
        #[arg(long)]
        kms_key_id: Option<String>,
    },

    /// Decrypt a ciphertext produced by `encrypt-keypair`.
    #[command(visible_alias = "decrypt")]
    DecryptKeypair {
        /// Base64-encoded KMS ciphertext.
        encrypted: String,
        /// KMS key ID used to encrypt.
        kms_key_id: String,
    },

    /// Decrypt a ciphertext produced by `encrypt-keypair-base58`.
    DecryptKeypairBase58 {
        /// Base64-encoded KMS ciphertext.
        encrypted: String,
        /// KMS key ID used to encrypt.
        kms_key_id: String,
    },

    /// Encrypt an arbitrary UTF-8 string (message → base64 → KMS).
    EncryptMessage {
        /// Plaintext message to encrypt.
        message: String,
        /// Existing KMS key ID. If omitted, a new symmetric key is created.
        #[arg(long)]
        kms_key_id: Option<String>,
    },

    /// Decrypt a ciphertext produced by `encrypt-message`.
    DecryptMessage {
        /// Base64-encoded KMS ciphertext.
        encrypted: String,
        /// KMS key ID used to encrypt.
        kms_key_id: String,
    },

    /// Print a Solana keypair JSON file as a base58 private key string.
    ///
    /// Equivalent to `bs58.encode(Uint8Array.from(JSON.parse(file)))` — useful
    /// for wallet imports that expect the Phantom-style format.
    SerializeBase58 {
        /// Path to the Solana id.json file.
        path: PathBuf,
    },
}

fn read_keypair_bytes<P: AsRef<Path>>(path: P) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let contents = fs::read_to_string(path)?;
    let json: Value = serde_json::from_str(&contents)?;

    if let Some(array) = json.as_array() {
        return array
            .iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| "keypair JSON contains a non-u8 value".into())
            })
            .collect();
    }

    if let Some(pk) = json.get("private_key").and_then(Value::as_str) {
        return pk
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .map(|s| s.trim().parse::<u8>().map_err(Into::into))
            .collect();
    }

    Err("keypair JSON must be an array of bytes or an object with `private_key`".into())
}

fn load_verified_keypair(
    path: &Path,
    expected_pubkey: &str,
) -> Result<Keypair, Box<dyn std::error::Error>> {
    let bytes = read_keypair_bytes(path)?;

    let keypair = if bytes.len() == 32 {
        let secret = ed25519_dalek::SecretKey::try_from(bytes.as_slice())?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&secret);
        let mut full = Vec::with_capacity(64);
        full.extend_from_slice(&bytes);
        full.extend_from_slice(signing.verifying_key().as_bytes());
        Keypair::from_bytes(&full)?
    } else {
        Keypair::from_bytes(&bytes)?
    };

    let expected = Pubkey::from_str(expected_pubkey)?;
    if keypair.pubkey() != expected {
        return Err(format!(
            "derived pubkey {} does not match expected pubkey {}",
            keypair.pubkey(),
            expected
        )
        .into());
    }

    Ok(keypair)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::EncryptKeypair {
            path,
            pubkey,
            kms_key_id,
        } => {
            let keypair = load_verified_keypair(&path, &pubkey)?;
            let base64_payload = STANDARD.encode(keypair.to_bytes());
            let encrypted =
                encrypt_and_store_in_kms(&base64_payload, kms_key_id.as_deref()).await?;
            println!("Scheme:        bytes (UInt8Array → base64 → KMS)");
            println!("Public key:    {}", keypair.pubkey());
            println!("Encrypted key: {encrypted}");
        }

        Commands::EncryptKeypairBase58 {
            path,
            pubkey,
            kms_key_id,
        } => {
            let keypair = load_verified_keypair(&path, &pubkey)?;
            let base58_payload = keypair.to_base58_string();
            let base64_payload = STANDARD.encode(base58_payload.as_bytes());
            let encrypted =
                encrypt_and_store_in_kms(&base64_payload, kms_key_id.as_deref()).await?;
            println!("Scheme:        base58 (base58 → base64 → KMS)");
            println!("Public key:    {}", keypair.pubkey());
            println!("Encrypted key: {encrypted}");
        }

        Commands::DecryptKeypair {
            encrypted,
            kms_key_id,
        } => {
            let plaintext = decrypt_with_kms(&encrypted, &kms_key_id).await?;
            let base64 = String::from_utf8(plaintext)?;
            let bytes = STANDARD.decode(base64)?;
            let keypair = Keypair::from_bytes(&bytes)?;
            println!("Scheme:          bytes (KMS → base64 → UInt8Array)");
            println!("Public key:      {}", keypair.pubkey());
            println!("Secret (base58): {}", keypair.to_base58_string());
        }

        Commands::DecryptKeypairBase58 {
            encrypted,
            kms_key_id,
        } => {
            let plaintext = decrypt_with_kms(&encrypted, &kms_key_id).await?;
            let base64 = String::from_utf8(plaintext)?;
            let base58 = String::from_utf8(STANDARD.decode(base64)?)?;
            let keypair = Keypair::from_base58_string(&base58);
            println!("Scheme:          base58 (KMS → base64 → base58)");
            println!("Public key:      {}", keypair.pubkey());
            println!("Secret (base58): {base58}");
        }

        Commands::EncryptMessage {
            message,
            kms_key_id,
        } => {
            let base64_payload = STANDARD.encode(message.as_bytes());
            let encrypted =
                encrypt_and_store_in_kms(&base64_payload, kms_key_id.as_deref()).await?;
            println!("Encrypted message: {encrypted}");
        }

        Commands::DecryptMessage {
            encrypted,
            kms_key_id,
        } => {
            let plaintext = decrypt_with_kms(&encrypted, &kms_key_id).await?;
            let base64 = String::from_utf8(plaintext)?;
            let message = String::from_utf8(STANDARD.decode(base64)?)?;
            println!("Decrypted message: {message}");
        }

        Commands::SerializeBase58 { path } => {
            let bytes = read_keypair_bytes(&path)?;
            let keypair = Keypair::from_bytes(&bytes)?;
            println!("{}", keypair.to_base58_string());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::write;
    use tempfile::NamedTempFile;

    fn write_keypair_json(keypair: &Keypair) -> NamedTempFile {
        let file = NamedTempFile::new().expect("tempfile");
        let json = serde_json::to_string(&keypair.to_bytes().to_vec()).expect("serialize");
        write(file.path(), json).expect("write");
        file
    }

    #[test]
    fn read_keypair_bytes_parses_array_format() {
        let keypair = Keypair::new();
        let file = write_keypair_json(&keypair);
        let bytes = read_keypair_bytes(file.path()).expect("parse");
        assert_eq!(bytes, keypair.to_bytes().to_vec());
    }

    #[test]
    fn load_verified_keypair_succeeds_for_matching_pubkey() {
        let keypair = Keypair::new();
        let file = write_keypair_json(&keypair);
        let loaded = load_verified_keypair(file.path(), &keypair.pubkey().to_string())
            .expect("verify");
        assert_eq!(loaded.pubkey(), keypair.pubkey());
    }

    #[test]
    fn load_verified_keypair_fails_for_mismatched_pubkey() {
        let keypair = Keypair::new();
        let file = write_keypair_json(&keypair);
        let bogus = Keypair::new().pubkey().to_string();
        assert!(load_verified_keypair(file.path(), &bogus).is_err());
    }

    #[test]
    fn bytes_scheme_round_trip_offline() {
        // Simulate: keypair_bytes -> base64 -> (KMS) -> base64 -> bytes -> keypair
        let keypair = Keypair::new();
        let base64 = STANDARD.encode(keypair.to_bytes());
        let bytes = STANDARD.decode(base64).expect("decode");
        let recovered = Keypair::from_bytes(&bytes).expect("from_bytes");
        assert_eq!(recovered.pubkey(), keypair.pubkey());
    }

    #[test]
    fn serialize_base58_matches_to_base58_string() {
        let keypair = Keypair::new();
        let file = write_keypair_json(&keypair);
        let bytes = read_keypair_bytes(file.path()).expect("parse");
        let from_file = Keypair::from_bytes(&bytes).expect("from_bytes");
        assert_eq!(from_file.to_base58_string(), keypair.to_base58_string());
    }

    #[test]
    fn base58_scheme_round_trip_offline() {
        // Simulate: base58 -> base64 -> (KMS) -> base64 -> base58 -> keypair
        let keypair = Keypair::new();
        let base58 = keypair.to_base58_string();
        let base64 = STANDARD.encode(base58.as_bytes());
        let decoded_base58 =
            String::from_utf8(STANDARD.decode(base64).expect("decode")).expect("utf8");
        let recovered = Keypair::from_base58_string(&decoded_base58);
        assert_eq!(recovered.pubkey(), keypair.pubkey());
    }

    #[ignore = "hits real AWS KMS; set KMS_TEST_KEY_ID and run with `cargo test -- --ignored`"]
    #[tokio::test]
    async fn kms_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let key_id = std::env::var("KMS_TEST_KEY_ID")
            .map_err(|_| "set KMS_TEST_KEY_ID to a symmetric KMS key id you control")?;

        let keypair = Keypair::new();
        let file = write_keypair_json(&keypair);
        let loaded = load_verified_keypair(file.path(), &keypair.pubkey().to_string())?;

        let base64 = STANDARD.encode(loaded.to_bytes());
        let encrypted = encrypt_and_store_in_kms(&base64, Some(&key_id)).await?;

        let plaintext = decrypt_with_kms(&encrypted, &key_id).await?;
        let base64_back = String::from_utf8(plaintext)?;
        let bytes = STANDARD.decode(base64_back)?;
        let recovered = Keypair::from_bytes(&bytes)?;
        assert_eq!(recovered.pubkey(), keypair.pubkey());
        Ok(())
    }
}
