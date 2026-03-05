use std::collections::BTreeMap;

use crate::crypto::encoding::{b64_decode, b64_encode};
use crate::crypto::symmetric::{aes_gcm_decrypt, aes_gcm_encrypt, derive_file_key};

/// Archive of epoch secrets, keyed by epoch number.
/// Used so that old files encrypted under previous epochs can still be decrypted.
#[derive(Debug, Clone)]
pub struct EpochKeyArchive {
    secrets: BTreeMap<u64, Vec<u8>>,
}

impl EpochKeyArchive {
    /// Create a new empty archive.
    pub fn new() -> Self {
        Self {
            secrets: BTreeMap::new(),
        }
    }

    /// Create an archive with a single epoch secret.
    pub fn new_with_secret(epoch: u64, secret: Vec<u8>) -> Self {
        let mut secrets = BTreeMap::new();
        secrets.insert(epoch, secret);
        Self { secrets }
    }

    /// Add an epoch secret.
    pub fn add(&mut self, epoch: u64, secret: Vec<u8>) {
        self.secrets.insert(epoch, secret);
    }

    /// Get the secret for an epoch.
    pub fn get(&self, epoch: u64) -> Option<&Vec<u8>> {
        self.secrets.get(&epoch)
    }

    /// Check if an epoch is present.
    pub fn has(&self, epoch: u64) -> bool {
        self.secrets.contains_key(&epoch)
    }

    /// Get sorted list of epochs.
    pub fn epochs(&self) -> Vec<u64> {
        self.secrets.keys().cloned().collect()
    }

    /// Get the latest (highest) epoch, or None if empty.
    pub fn latest_epoch(&self) -> Option<u64> {
        self.secrets.keys().next_back().cloned()
    }

    /// Encrypt the archive.
    ///
    /// archive_key = derive_file_key(current_epoch_secret, "mlsgit-archive", 0)
    /// Output: nonce(12) || AES-GCM(archive_key, JSON_bytes)
    pub fn encrypt(&self, current_epoch_secret: &[u8]) -> anyhow::Result<Vec<u8>> {
        let archive_key = derive_file_key(current_epoch_secret, "mlsgit-archive", 0);
        let json_map: BTreeMap<String, String> = self
            .secrets
            .iter()
            .map(|(epoch, secret)| (epoch.to_string(), b64_encode(secret, true)))
            .collect();
        let json_bytes = serde_json::to_vec(&json_map)?;
        let (nonce, ct) = aes_gcm_encrypt(&archive_key, &json_bytes)?;
        let mut result = Vec::with_capacity(nonce.len() + ct.len());
        result.extend_from_slice(&nonce);
        result.extend_from_slice(&ct);
        Ok(result)
    }

    /// Decrypt an archive from encrypted bytes.
    pub fn decrypt(data: &[u8], current_epoch_secret: &[u8]) -> anyhow::Result<Self> {
        if data.len() < 12 {
            anyhow::bail!("epoch key archive data too short");
        }
        let archive_key = derive_file_key(current_epoch_secret, "mlsgit-archive", 0);
        let nonce = &data[..12];
        let ct = &data[12..];
        let json_bytes = aes_gcm_decrypt(&archive_key, nonce, ct)?;
        let json_map: BTreeMap<String, String> = serde_json::from_slice(&json_bytes)?;
        let mut secrets = BTreeMap::new();
        for (epoch_str, secret_b64) in json_map {
            let epoch: u64 = epoch_str.parse()?;
            let secret = b64_decode(&secret_b64, true)?;
            secrets.insert(epoch, secret);
        }
        Ok(Self { secrets })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_archive_roundtrip() {
        let mut archive = EpochKeyArchive::new();
        archive.add(0, vec![1, 2, 3]);
        archive.add(1, vec![4, 5, 6]);
        archive.add(2, vec![7, 8, 9]);

        let secret = b"test-epoch-secret-32bytes!!!!!!!";
        let encrypted = archive.encrypt(secret).unwrap();
        let decrypted = EpochKeyArchive::decrypt(&encrypted, secret).unwrap();

        assert_eq!(decrypted.epochs(), vec![0, 1, 2]);
        assert_eq!(decrypted.get(0).unwrap(), &vec![1, 2, 3]);
        assert_eq!(decrypted.get(1).unwrap(), &vec![4, 5, 6]);
        assert_eq!(decrypted.get(2).unwrap(), &vec![7, 8, 9]);
    }

    #[test]
    fn test_archive_wrong_key() {
        let mut archive = EpochKeyArchive::new();
        archive.add(0, vec![1, 2, 3]);

        let secret = b"test-epoch-secret-32bytes!!!!!!!";
        let encrypted = archive.encrypt(secret).unwrap();

        let wrong_secret = b"wrong-epoch-secret-32bytes!!!!!!";
        assert!(EpochKeyArchive::decrypt(&encrypted, wrong_secret).is_err());
    }

    #[test]
    fn test_latest_epoch() {
        let mut archive = EpochKeyArchive::new();
        assert_eq!(archive.latest_epoch(), None);
        archive.add(5, vec![]);
        archive.add(2, vec![]);
        assert_eq!(archive.latest_epoch(), Some(5));
    }
}
