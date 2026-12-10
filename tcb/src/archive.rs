use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};

use crate::aead::{aead_decrypt, aead_encrypt, derive_archive_key, write_len_prefixed, NONCE_SIZE};

const HEADER_SIZE: usize = 8 + NONCE_SIZE;

/// Archive of MLS epoch secrets keyed by epoch number, encrypted under the current epoch secret.
#[derive(Debug, Clone, Default)]
pub struct EpochKeyArchive {
    secrets: BTreeMap<u64, Vec<u8>>,
}

impl EpochKeyArchive {
    pub fn with_secret(epoch: u64, secret: Vec<u8>) -> Self {
        let mut secrets = BTreeMap::new();
        secrets.insert(epoch, secret);
        Self { secrets }
    }

    pub fn insert(&mut self, epoch: u64, secret: Vec<u8>) {
        self.secrets.insert(epoch, secret);
    }

    pub fn get(&self, epoch: u64) -> Option<&[u8]> {
        self.secrets.get(&epoch).map(|v| v.as_slice())
    }

    pub fn epochs(&self) -> Vec<u64> {
        self.secrets.keys().copied().collect()
    }

    /// Read the epoch number from the 8-byte header without decrypting (panic-free, Kani-verified).
    pub fn header_epoch_checked(data: &[u8]) -> Result<u64, &'static str> {
        if data.len() < HEADER_SIZE {
            return Err("epoch_keys.enc is too short");
        }
        Ok(u64::from_be_bytes(data[..8].try_into().unwrap()))
    }

    pub fn header_epoch(data: &[u8]) -> anyhow::Result<u64> {
        Self::header_epoch_checked(data).map_err(|e| anyhow::anyhow!(e))
    }

    fn aad(group_id: &[u8], current_epoch: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(21 + group_id.len() + 8);
        out.extend_from_slice(b"mlsgit-archive-v1");
        write_len_prefixed(&mut out, group_id);
        out.extend_from_slice(&current_epoch.to_be_bytes());
        out
    }

    /// Encrypt as: current_epoch(u64 BE) || nonce(12B) || AES-256-GCM(key, AAD, JSON).
    pub fn encrypt(
        &self,
        group_id: &[u8],
        current_epoch: u64,
        current_secret: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let key = derive_archive_key(current_secret, group_id, current_epoch);
        let json_map: BTreeMap<String, String> = self
            .secrets
            .iter()
            .map(|(e, s)| (e.to_string(), B64URL.encode(s)))
            .collect();
        let plaintext = serde_json::to_vec(&json_map)?;
        let (nonce, ct) = aead_encrypt(&key, &plaintext, &Self::aad(group_id, current_epoch))?;

        let mut out = Vec::with_capacity(HEADER_SIZE + ct.len());
        out.extend_from_slice(&current_epoch.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt an archive using the caller's epoch secret for `expected_epoch`.
    pub fn decrypt(
        data: &[u8],
        group_id: &[u8],
        expected_epoch: u64,
        epoch_secret: &[u8],
    ) -> anyhow::Result<Self> {
        let header_epoch = Self::header_epoch(data)?;
        if header_epoch != expected_epoch {
            anyhow::bail!(
                "epoch_keys.enc is at epoch {}, local MLS state is at epoch {} (run `mlsgit sync`)",
                header_epoch,
                expected_epoch
            );
        }
        let key = derive_archive_key(epoch_secret, group_id, header_epoch);
        let plaintext = aead_decrypt(
            &key,
            &data[8..HEADER_SIZE],
            &data[HEADER_SIZE..],
            &Self::aad(group_id, header_epoch),
        )?;
        let json_map: BTreeMap<String, String> = serde_json::from_slice(&plaintext)?;
        let mut secrets = BTreeMap::new();
        for (epoch_str, secret_b64) in json_map {
            secrets.insert(epoch_str.parse::<u64>()?, B64URL.decode(&secret_b64)?);
        }
        Ok(Self { secrets })
    }
}
