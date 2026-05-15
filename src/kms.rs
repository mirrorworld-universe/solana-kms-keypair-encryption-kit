use aws_config::meta::region::RegionProviderChain;
use aws_config::Region;
use aws_sdk_kms::{types::KeySpec, Client as KmsClient};
use base64::{engine::general_purpose::STANDARD, Engine};

const DEFAULT_REGION: &str = "us-west-2";
const NEW_KEY_DESCRIPTION: &str = "Solana keypair encryption key";

async fn build_kms_client() -> KmsClient {
    let region_provider =
        RegionProviderChain::default_provider().or_else(Region::new(DEFAULT_REGION));
    let shared_config = aws_config::from_env().region(region_provider).load().await;
    KmsClient::new(&shared_config)
}

/// Encrypt a UTF-8 payload via KMS and return the ciphertext as base64.
///
/// If `key_id` is `None`, a fresh symmetric KMS key is created and its id is
/// printed to stderr so the caller can record it.
pub async fn encrypt_and_store_in_kms(
    payload: &str,
    key_id: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let kms_client = build_kms_client().await;

    let key_id = match key_id {
        Some(id) => id.to_string(),
        None => {
            let response = kms_client
                .create_key()
                .key_spec(KeySpec::SymmetricDefault)
                .description(NEW_KEY_DESCRIPTION)
                .send()
                .await?;
            let id = response
                .key_metadata()
                .ok_or("KMS create_key returned no metadata")?
                .key_id()
                .to_string();
            eprintln!("Created new KMS key: {id}");
            id
        }
    };

    let response = kms_client
        .encrypt()
        .key_id(&key_id)
        .plaintext(payload.as_bytes().into())
        .send()
        .await?;

    let ciphertext = response
        .ciphertext_blob()
        .ok_or("KMS encrypt returned no ciphertext")?;
    Ok(STANDARD.encode(ciphertext.as_ref()))
}

/// Decrypt a base64-encoded KMS ciphertext and return the raw plaintext bytes.
pub async fn decrypt_with_kms(
    encrypted: &str,
    key_id: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let kms_client = build_kms_client().await;
    let ciphertext = STANDARD.decode(encrypted)?;

    let response = kms_client
        .decrypt()
        .key_id(key_id)
        .ciphertext_blob(ciphertext.into())
        .send()
        .await?;

    let plaintext = response
        .plaintext()
        .ok_or("KMS decrypt returned no plaintext")?;
    Ok(plaintext.as_ref().to_vec())
}
