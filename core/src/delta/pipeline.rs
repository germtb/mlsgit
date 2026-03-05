use serde::{Deserialize, Serialize};

use crate::config::DELTA_SEPARATOR;
use crate::crypto::encoding::{b64_decode, b64_encode};
use crate::crypto::symmetric::{aes_gcm_decrypt, aes_gcm_encrypt, derive_file_key};

use super::differ;

/// A single encrypted block in the delta chain.
///
/// Integrity is provided at the version level via Merkle root signing (seal/verify),
/// not per-block signatures. See sgit paper §4 (SGitChar construction).
#[derive(Debug, Clone)]
pub struct DeltaRecord {
    pub epoch: u64,
    pub seq: usize,
    pub iv: Vec<u8>,
    pub ct: Vec<u8>,
    pub author: String,
    pub file_path: String,
}

/// JSON wire format for DeltaRecord (with b64-encoded binary fields).
#[derive(Debug, Serialize, Deserialize)]
struct DeltaRecordJson {
    epoch: u64,
    seq: usize,
    iv: String,
    ct: String,
    author: String,
    file_path: String,
}

impl DeltaRecord {
    /// Serialize to URL-safe base64 of JSON.
    pub fn to_b64(&self) -> String {
        let json_rec = DeltaRecordJson {
            epoch: self.epoch,
            seq: self.seq,
            iv: b64_encode(&self.iv, true),
            ct: b64_encode(&self.ct, true),
            author: self.author.clone(),
            file_path: self.file_path.clone(),
        };
        let json_bytes = serde_json::to_vec(&json_rec).expect("JSON serialization should not fail");
        b64_encode(&json_bytes, true)
    }

    /// Deserialize from URL-safe base64 of JSON.
    pub fn from_b64(s: &str) -> anyhow::Result<Self> {
        let json_bytes = b64_decode(s, true)?;
        let json_rec: DeltaRecordJson = serde_json::from_slice(&json_bytes)?;
        Ok(Self {
            epoch: json_rec.epoch,
            seq: json_rec.seq,
            iv: b64_decode(&json_rec.iv, true)?,
            ct: b64_decode(&json_rec.ct, true)?,
            author: json_rec.author,
            file_path: json_rec.file_path,
        })
    }
}

/// Encrypt a plaintext as a base block (seq=0).
pub fn encrypt_base_block(
    plaintext: &[u8],
    epoch_secret: &[u8],
    file_path: &str,
    epoch: u64,
    author: &str,
) -> anyhow::Result<String> {
    let key = derive_file_key(epoch_secret, file_path, epoch);
    let (nonce, ct) = aes_gcm_encrypt(&key, plaintext)?;

    let record = DeltaRecord {
        epoch,
        seq: 0,
        iv: nonce,
        ct,
        author: author.to_string(),
        file_path: file_path.to_string(),
    };
    Ok(record.to_b64())
}

/// Encrypt a delta and append to the existing ciphertext chain.
pub fn encrypt_delta(
    delta_text: &str,
    epoch_secret: &[u8],
    file_path: &str,
    epoch: u64,
    seq: usize,
    author: &str,
    prev_ciphertext: &str,
) -> anyhow::Result<String> {
    let key = derive_file_key(epoch_secret, file_path, epoch);
    let (nonce, ct) = aes_gcm_encrypt(&key, delta_text.as_bytes())?;

    let record = DeltaRecord {
        epoch,
        seq,
        iv: nonce,
        ct,
        author: author.to_string(),
        file_path: file_path.to_string(),
    };

    Ok(format!("{}{}{}", prev_ciphertext, DELTA_SEPARATOR, record.to_b64()))
}

/// Decrypt an entire ciphertext chain.
///
/// - `get_epoch_secret`: returns the epoch secret for a given epoch
pub fn decrypt_chain(
    ciphertext: &str,
    get_epoch_secret: &dyn Fn(u64) -> anyhow::Result<Vec<u8>>,
    file_path: &str,
) -> anyhow::Result<String> {
    let blocks: Vec<&str> = ciphertext.split(DELTA_SEPARATOR).collect();
    if blocks.is_empty() {
        anyhow::bail!("empty ciphertext chain");
    }

    // Decrypt base block
    let base_record = DeltaRecord::from_b64(blocks[0])?;
    let epoch_secret = get_epoch_secret(base_record.epoch)?;
    let key = derive_file_key(&epoch_secret, file_path, base_record.epoch);

    let plaintext_bytes = aes_gcm_decrypt(&key, &base_record.iv, &base_record.ct)?;
    let mut current_text = String::from_utf8(plaintext_bytes)?;

    // Process delta blocks
    for i in 1..blocks.len() {
        let record = DeltaRecord::from_b64(blocks[i])?;

        let delta_epoch_secret = get_epoch_secret(record.epoch)?;
        let delta_key = derive_file_key(&delta_epoch_secret, file_path, record.epoch);
        let delta_bytes = aes_gcm_decrypt(&delta_key, &record.iv, &record.ct)?;
        let delta_text = String::from_utf8(delta_bytes)?;

        current_text = differ::apply_delta(&current_text, &delta_text)?;
    }

    Ok(current_text)
}

/// Count the number of deltas in a ciphertext chain (0 = base block only).
pub fn count_deltas(ciphertext: &str) -> usize {
    ciphertext.matches(DELTA_SEPARATOR).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_delta_record_roundtrip() {
        let record = DeltaRecord {
            epoch: 1,
            seq: 0,
            iv: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            ct: vec![0xab, 0xcd, 0xef],
            author: "alice".to_string(),
            file_path: "test.txt".to_string(),
        };
        let b64 = record.to_b64();
        let decoded = DeltaRecord::from_b64(&b64).unwrap();
        assert_eq!(decoded.epoch, record.epoch);
        assert_eq!(decoded.seq, record.seq);
        assert_eq!(decoded.iv, record.iv);
        assert_eq!(decoded.ct, record.ct);
        assert_eq!(decoded.author, record.author);
    }

    #[test]
    fn test_encrypt_decrypt_base_block() {
        let epoch_secret = b"test-epoch-secret-32bytes!!!!!!!";
        let plaintext = b"hello encrypted world";

        let ct = encrypt_base_block(plaintext, epoch_secret, "test.txt", 0, "alice").unwrap();

        let result = decrypt_chain(
            &ct,
            &|_epoch| Ok(epoch_secret.to_vec()),
            "test.txt",
        )
        .unwrap();

        assert_eq!(result, "hello encrypted world");
    }

    #[test]
    fn test_encrypt_decrypt_delta_chain() {
        let epoch_secret = b"test-epoch-secret-32bytes!!!!!!!";

        // Base block
        let ct = encrypt_base_block(b"version 1", epoch_secret, "test.txt", 0, "alice").unwrap();

        // Delta
        let delta = differ::compute_delta("version 1", "version 2");
        let ct = encrypt_delta(&delta, epoch_secret, "test.txt", 0, 1, "alice", &ct).unwrap();

        let result = decrypt_chain(
            &ct,
            &|_epoch| Ok(epoch_secret.to_vec()),
            "test.txt",
        )
        .unwrap();

        assert_eq!(result, "version 2");
    }

    #[test]
    fn test_count_deltas() {
        assert_eq!(count_deltas("base-block"), 0);
        assert_eq!(
            count_deltas(&format!("base{sep}d1", sep = DELTA_SEPARATOR)),
            1
        );
        assert_eq!(
            count_deltas(&format!("base{sep}d1{sep}d2", sep = DELTA_SEPARATOR)),
            2
        );
    }
}
