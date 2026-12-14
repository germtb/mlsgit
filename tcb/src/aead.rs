use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use aes_gcm_siv::Aes256GcmSiv;
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};

pub const AES_KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 12;

/// Generate N cryptographically random bytes.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Encode bytes as lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Generate a random 16-byte member ID as 32 lowercase hex characters.
pub fn generate_member_id() -> String {
    hex_encode(&random_bytes::<16>())
}

/// Parse 64 hex chars into a 32-byte key (panic-free, Kani & hax/Lean verified).
pub fn parse_hex_32(hex: &[u8]) -> Result<[u8; 32], &'static str> {
    if hex.len() != 64 {
        return Err("expected 64 hex chars for 32-byte key");
    }
    let mut out = [0u8; 32];
    let mut ok = true;
    let mut i: usize = 0;
    while i < 32 {
        match (hex_nibble(hex[i * 2]), hex_nibble(hex[i * 2 + 1])) {
            (Ok(hi), Ok(lo)) => out[i] = (hi << 4) | lo,
            _ => ok = false,
        }
        i += 1;
    }
    if ok {
        Ok(out)
    } else {
        Err("invalid hex character")
    }
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character"),
    }
}

/// Compute a 128-bit grouped-hex fingerprint for key material (KeyPackage or Ed25519 pubkey).
pub fn short_fingerprint(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let hex = hex_encode(&digest[..16]);
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(":")
}

/// Append a u32-BE length-prefixed byte slice for injective canonical framing (Lean-verified).
pub fn write_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    assert!(n <= u32::MAX as usize, "field exceeds u32::MAX");
    buf.push(((n >> 24) & 0xff) as u8);
    buf.push(((n >> 16) & 0xff) as u8);
    buf.push(((n >> 8) & 0xff) as u8);
    buf.push((n & 0xff) as u8);
    let mut i: usize = 0;
    while i < n {
        buf.push(data[i]);
        i += 1;
    }
}

/// Hash a u32-BE length-prefixed byte slice into SHA-256.
pub fn hash_len_prefixed(h: &mut Sha256, data: &[u8]) {
    let len: u32 = data.len().try_into().expect("field exceeds u32::MAX");
    h.update(len.to_be_bytes());
    h.update(data);
}

/// Encrypt `plaintext` with nonce-misuse-resistant RFC 8452 AES-256-GCM-SIV and random 96-bit nonce.
/// Used by Layer-3 `SGitChar` file blocks where multiple group members share `(epoch, file_path)`.
pub fn aead_siv_encrypt(
    key: &[u8; AES_KEY_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> anyhow::Result<([u8; NONCE_SIZE], Vec<u8>)> {
    let cipher = Aes256GcmSiv::new(key.into());
    let nonce_bytes = random_bytes::<NONCE_SIZE>();
    let nonce = aes_gcm_siv::Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV encryption failed"))?;
    Ok((nonce_bytes, ct))
}

/// Decrypt RFC 8452 AES-256-GCM-SIV ciphertext with AAD.
pub fn aead_siv_decrypt(
    key: &[u8; AES_KEY_SIZE],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if nonce.len() != NONCE_SIZE {
        anyhow::bail!("invalid nonce length: expected {}, got {}", NONCE_SIZE, nonce.len());
    }
    let cipher = Aes256GcmSiv::new(key.into());
    let n = aes_gcm_siv::Nonce::from_slice(nonce);
    cipher
        .decrypt(n, Payload { msg: ciphertext, aad })
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV decryption failed (wrong key, tampered data, or path swap)"))
}

/// Derive a 32-byte per-file AES-256-GCM-SIV key from an MLS epoch secret.
pub fn derive_file_key(
    epoch_secret: &[u8],
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
) -> [u8; AES_KEY_SIZE] {
    let hk = Hkdf::<Sha256>::new(Some(file_path.as_bytes()), epoch_secret);
    let mut info = Vec::with_capacity(19 + group_id.len() + 8);
    info.extend_from_slice(b"mlsgit-file-key");
    write_len_prefixed(&mut info, group_id);
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut key = [0u8; AES_KEY_SIZE];
    hk.expand(&info, &mut key).expect("HKDF 32B expand");
    key
}

/// Derive a sender-separated 32-byte key for standalone signed+encrypted `mlsgit box` envelopes
/// (isolating each sender's AES-256-GCM nonce space within `(group_id, context, epoch)`).
pub fn derive_box_key(
    epoch_secret: &[u8],
    group_id: &[u8],
    context: &str,
    sender_id: &str,
    epoch: u64,
) -> [u8; AES_KEY_SIZE] {
    let hk = Hkdf::<Sha256>::new(Some(context.as_bytes()), epoch_secret);
    let mut info = Vec::with_capacity(36 + group_id.len() + sender_id.len());
    info.extend_from_slice(b"mlsgit-box-key-v2");
    write_len_prefixed(&mut info, group_id);
    write_len_prefixed(&mut info, sender_id.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut key = [0u8; AES_KEY_SIZE];
    hk.expand(&info, &mut key).expect("HKDF 32B expand");
    key
}

/// AES-256-GCM encrypt with random 12-byte nonce and explicit AAD.
pub fn aead_encrypt(
    key: &[u8; AES_KEY_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> anyhow::Result<([u8; NONCE_SIZE], Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("AES key: {}", e))?;
    let nonce = random_bytes::<NONCE_SIZE>();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|e| anyhow::anyhow!("AES-GCM encrypt: {}", e))?;
    Ok((nonce, ct))
}

/// AES-256-GCM decrypt with explicit AAD.
pub fn aead_decrypt(
    key: &[u8; AES_KEY_SIZE],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if nonce.len() != NONCE_SIZE {
        anyhow::bail!("invalid nonce length: {}", nonce.len());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow::anyhow!("AES key: {}", e))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|e| anyhow::anyhow!("AES-GCM decrypt: {}", e))
}

/// Derive an Ed25519 public key deterministically from a 32-byte seed.
pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}
