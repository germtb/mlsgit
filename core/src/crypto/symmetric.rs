use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

pub const AES_KEY_SIZE: usize = 32;
pub const IV_SIZE: usize = 12;

/// Derive a per-file AES-256 key from an epoch secret.
///
/// Uses HKDF-SHA256 with:
/// - IKM: epoch_secret
/// - Salt: file_path bytes
/// - Info: "mlsgit-file-key" || epoch as big-endian u64
pub fn derive_file_key(epoch_secret: &[u8], file_path: &str, epoch: u64) -> [u8; AES_KEY_SIZE] {
    let hk = Hkdf::<Sha256>::new(Some(file_path.as_bytes()), epoch_secret);
    let mut info = b"mlsgit-file-key".to_vec();
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut key = [0u8; AES_KEY_SIZE];
    hk.expand(&info, &mut key)
        .expect("HKDF expand should not fail for 32-byte output");
    key
}

/// AES-256-GCM encrypt. Returns (nonce, ciphertext_with_tag).
pub fn aes_gcm_encrypt(key: &[u8; AES_KEY_SIZE], plaintext: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    use rand::RngCore;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("AES key error: {}", e))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("AES-GCM encrypt error: {}", e))?;
    Ok((nonce_bytes.to_vec(), ciphertext))
}

/// AES-256-GCM decrypt.
pub fn aes_gcm_decrypt(key: &[u8; AES_KEY_SIZE], nonce: &[u8], ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("AES key error: {}", e))?;
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow::anyhow!("AES-GCM decrypt error: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_file_key_deterministic() {
        let secret = b"epoch-secret-bytes-here-32bytes!";
        let key1 = derive_file_key(secret, "src/main.rs", 0);
        let key2 = derive_file_key(secret, "src/main.rs", 0);
        assert_eq!(key1, key2);
    }

    #[test]
    fn test_derive_file_key_different_path() {
        let secret = b"epoch-secret-bytes-here-32bytes!";
        let key1 = derive_file_key(secret, "src/main.rs", 0);
        let key2 = derive_file_key(secret, "src/lib.rs", 0);
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_derive_file_key_different_epoch() {
        let secret = b"epoch-secret-bytes-here-32bytes!";
        let key1 = derive_file_key(secret, "src/main.rs", 0);
        let key2 = derive_file_key(secret, "src/main.rs", 1);
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_aes_gcm_roundtrip() {
        let key = [0x42u8; AES_KEY_SIZE];
        let plaintext = b"hello encrypted world";
        let (nonce, ct) = aes_gcm_encrypt(&key, plaintext).unwrap();
        let decrypted = aes_gcm_decrypt(&key, &nonce, &ct).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes_gcm_wrong_key() {
        let key = [0x42u8; AES_KEY_SIZE];
        let plaintext = b"secret data";
        let (nonce, ct) = aes_gcm_encrypt(&key, plaintext).unwrap();
        let wrong_key = [0x43u8; AES_KEY_SIZE];
        assert!(aes_gcm_decrypt(&wrong_key, &nonce, &ct).is_err());
    }

    #[test]
    fn test_aes_gcm_empty_plaintext() {
        let key = [0x42u8; AES_KEY_SIZE];
        let (nonce, ct) = aes_gcm_encrypt(&key, b"").unwrap();
        let decrypted = aes_gcm_decrypt(&key, &nonce, &ct).unwrap();
        assert_eq!(decrypted, b"");
    }
}
