use ed25519_dalek::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use sha2::{Digest, Sha256};

/// Generate a new Ed25519 keypair.
pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let mut rng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

/// Sign data with an Ed25519 private key.
pub fn sign(key: &SigningKey, data: &[u8]) -> Vec<u8> {
    let sig: Signature = key.sign(data);
    sig.to_bytes().to_vec()
}

/// Verify an Ed25519 signature.
pub fn verify(key: &VerifyingKey, data: &[u8], signature: &[u8]) -> anyhow::Result<bool> {
    let sig = Signature::from_slice(signature)
        .map_err(|e| anyhow::anyhow!("invalid signature bytes: {}", e))?;
    Ok(key.verify(data, &sig).is_ok())
}

/// Serialize a private key to PKCS8 PEM format.
pub fn private_key_to_pem(key: &SigningKey) -> anyhow::Result<String> {
    let pem = key
        .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("PEM encode error: {}", e))?;
    Ok(pem.to_string())
}

/// Deserialize a private key from PKCS8 PEM format.
pub fn private_key_from_pem(pem: &str) -> anyhow::Result<SigningKey> {
    SigningKey::from_pkcs8_pem(pem)
        .map_err(|e| anyhow::anyhow!("PEM decode error: {}", e))
}

/// Serialize a public key to SPKI PEM format.
pub fn public_key_to_pem(key: &VerifyingKey) -> anyhow::Result<String> {
    let pem = key
        .to_public_key_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("PEM encode error: {}", e))?;
    Ok(pem)
}

/// Deserialize a public key from SPKI PEM format.
pub fn public_key_from_pem(pem: &str) -> anyhow::Result<VerifyingKey> {
    VerifyingKey::from_public_key_pem(pem)
        .map_err(|e| anyhow::anyhow!("PEM decode error: {}", e))
}

/// Compute a fingerprint of a public key: first 16 hex chars of SHA256(PEM).
pub fn public_key_fingerprint(key: &VerifyingKey) -> anyhow::Result<String> {
    let pem = public_key_to_pem(key)?;
    let hash = Sha256::digest(pem.as_bytes());
    let hex = hex_encode(&hash);
    Ok(hex[..16].to_string())
}

/// Construct a VerifyingKey from raw 32-byte public key bytes.
pub fn verifying_key_from_bytes(bytes: &[u8]) -> anyhow::Result<VerifyingKey> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32 bytes for Ed25519 public key"))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {}", e))
}

/// Construct a SigningKey from raw bytes.
/// Accepts 32-byte seed or 64-byte expanded key (seed || public_key).
pub fn signing_key_from_seed(seed: &[u8]) -> anyhow::Result<SigningKey> {
    let bytes: [u8; 32] = match seed.len() {
        32 => seed.try_into().unwrap(),
        64 => seed[..32].try_into().unwrap(),
        n => anyhow::bail!("expected 32 or 64 bytes for Ed25519 key, got {}", n),
    };
    Ok(SigningKey::from_bytes(&bytes))
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_sign_verify() {
        let (sk, vk) = generate_keypair();
        let data = b"test message";
        let sig = sign(&sk, data);
        assert!(verify(&vk, data, &sig).unwrap());
    }

    #[test]
    fn test_invalid_signature() {
        let (_, vk) = generate_keypair();
        let data = b"test message";
        let bad_sig = vec![0u8; 64];
        assert!(!verify(&vk, data, &bad_sig).unwrap());
    }

    #[test]
    fn test_pem_roundtrip() {
        let (sk, vk) = generate_keypair();
        let sk_pem = private_key_to_pem(&sk).unwrap();
        let vk_pem = public_key_to_pem(&vk).unwrap();
        let sk2 = private_key_from_pem(&sk_pem).unwrap();
        let vk2 = public_key_from_pem(&vk_pem).unwrap();
        assert_eq!(sk.to_bytes(), sk2.to_bytes());
        assert_eq!(vk.to_bytes(), vk2.to_bytes());
    }

    #[test]
    fn test_fingerprint() {
        let (_, vk) = generate_keypair();
        let fp = public_key_fingerprint(&vk).unwrap();
        assert_eq!(fp.len(), 16);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_from_bytes_roundtrip() {
        let (sk, vk) = generate_keypair();
        let vk2 = verifying_key_from_bytes(vk.as_bytes()).unwrap();
        assert_eq!(vk, vk2);
        let sk2 = signing_key_from_seed(&sk.to_bytes()).unwrap();
        assert_eq!(sk.to_bytes(), sk2.to_bytes());
    }
}
