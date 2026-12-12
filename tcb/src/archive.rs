use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::aead::{
    aead_decrypt, aead_encrypt, derive_archive_key, hash_len_prefixed, write_len_prefixed,
    NONCE_SIZE,
};

const HEADER_SIZE: usize = 8 + NONCE_SIZE;

mod b64url {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64URL.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        B64URL.decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ArchivedMember {
    pub member_id: String,
    pub name: String,
    #[serde(with = "b64url")]
    pub signature_key: Vec<u8>,
}

/// Archive of MLS epoch secrets, tree hashes, and per-epoch authenticated rosters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EpochKeyArchive {
    #[serde(with = "b64_map")]
    secrets: BTreeMap<u64, Vec<u8>>,
    #[serde(default)]
    rosters: BTreeMap<u64, Vec<ArchivedMember>>,
    #[serde(default, with = "b64_map")]
    tree_hashes: BTreeMap<u64, Vec<u8>>,
}

mod b64_map {
    use super::*;
    pub fn serialize<S: Serializer>(m: &BTreeMap<u64, Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        let encoded: BTreeMap<u64, String> = m.iter().map(|(&k, v)| (k, B64URL.encode(v))).collect();
        encoded.serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<u64, Vec<u8>>, D::Error> {
        BTreeMap::<u64, String>::deserialize(d)?
            .into_iter()
            .map(|(k, v)| Ok((k, B64URL.decode(v).map_err(serde::de::Error::custom)?)))
            .collect()
    }
}

impl EpochKeyArchive {
    pub fn with_secret(epoch: u64, secret: Vec<u8>) -> Self {
        let mut a = Self::default();
        a.secrets.insert(epoch, secret);
        a
    }

    pub fn insert(&mut self, epoch: u64, secret: Vec<u8>) {
        self.secrets.insert(epoch, secret);
    }

    pub fn insert_roster(&mut self, epoch: u64, mut members: Vec<ArchivedMember>) {
        members.sort();
        self.rosters.insert(epoch, members);
    }

    pub fn insert_tree_hash(&mut self, epoch: u64, tree_hash: Vec<u8>) {
        self.tree_hashes.insert(epoch, tree_hash);
    }

    pub fn get(&self, epoch: u64) -> Option<&[u8]> {
        self.secrets.get(&epoch).map(Vec::as_slice)
    }

    pub fn has_roster(&self, epoch: u64) -> bool {
        self.rosters.contains_key(&epoch)
    }

    pub fn roster_member(&self, epoch: u64, member_id: &str) -> Option<&ArchivedMember> {
        self.rosters.get(&epoch)?.iter().find(|m| m.member_id == member_id)
    }

    pub fn epochs(&self) -> Vec<u64> {
        self.secrets.keys().copied().collect()
    }

    /// Deterministic SHA-256 hash chain over `(epoch, secret, tree_hash, canonical_roster)` for `0..=up_to_epoch`.
    /// Used to enforce strict append-only continuity (blocks insider roster rewriting or secret wiping).
    pub fn history_chain_hash(&self, up_to_epoch: u64) -> Option<[u8; 32]> {
        let mut chain = [0u8; 32];
        let mut saw_any = false;
        for (&ep, secret) in self.secrets.range(..=up_to_epoch) {
            saw_any = true;
            let mut h = Sha256::new();
            h.update(b"mlsgit-history-chain-v1");
            h.update(chain);
            h.update(ep.to_be_bytes());
            hash_len_prefixed(&mut h, secret);
            hash_len_prefixed(&mut h, self.tree_hashes.get(&ep).map(Vec::as_slice).unwrap_or(&[]));
            let mut members = self.rosters.get(&ep).cloned().unwrap_or_default();
            members.sort();
            h.update((members.len() as u32).to_be_bytes());
            for m in &members {
                hash_len_prefixed(&mut h, m.member_id.as_bytes());
                hash_len_prefixed(&mut h, m.name.as_bytes());
                hash_len_prefixed(&mut h, &m.signature_key);
            }
            chain = h.finalize().into();
        }
        saw_any.then_some(chain)
    }

    /// Verify that `self` matches the live OpenMLS `tree_hash` and `roster` at `epoch`.
    pub fn verify_epoch_binding(
        &self,
        epoch: u64,
        live_tree_hash: &[u8],
        live_roster: &[ArchivedMember],
    ) -> anyhow::Result<()> {
        if let Some(archived_th) = self.tree_hashes.get(&epoch) {
            if archived_th.as_slice() != live_tree_hash {
                anyhow::bail!("epoch_keys.enc tree_hash mismatch at epoch {}", epoch);
            }
        }
        if let Some(archived_roster) = self.rosters.get(&epoch) {
            let mut expected = live_roster.to_vec();
            expected.sort();
            let mut actual = archived_roster.clone();
            actual.sort();
            if actual != expected {
                anyhow::bail!(
                    "epoch_keys.enc roster at epoch {} does not match authenticated MLS ratchet tree",
                    epoch
                );
            }
        }
        Ok(())
    }

    /// Read the epoch number from the 8-byte header without decrypting (panic-free, Lean-verified).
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
        let (nonce, ct) =
            aead_encrypt(&key, &serde_json::to_vec(self)?, &Self::aad(group_id, current_epoch))?;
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
        let pt = aead_decrypt(
            &key,
            &data[8..HEADER_SIZE],
            &data[HEADER_SIZE..],
            &Self::aad(group_id, header_epoch),
        )?;
        if let Ok(archive) = serde_json::from_slice::<Self>(&pt) {
            return Ok(archive);
        }
        let legacy: BTreeMap<u64, String> = serde_json::from_slice(&pt)?;
        let secrets = legacy
            .into_iter()
            .map(|(e, s)| Ok((e, B64URL.decode(s)?)))
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            secrets,
            rosters: BTreeMap::new(),
            tree_hashes: BTreeMap::new(),
        })
    }
}
