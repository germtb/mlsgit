use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::aead::{
    aead_decrypt, aead_encrypt, derive_archive_key, hash_len_prefixed, write_len_prefixed,
    AES_KEY_SIZE, NONCE_SIZE,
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
#[serde(deny_unknown_fields)]
pub struct ArchivedMember {
    pub member_id: String,
    pub name: String,
    #[serde(with = "b64url")]
    pub signature_key: Vec<u8>,
}

/// Signed per-epoch metadata stored in `epoch_meta.json` on each commit of `refs/mlsgit/epoch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochMeta {
    pub v: u32,
    pub group_id: String,
    pub epoch: u64,
    #[serde(with = "b64url")]
    pub prev_epoch_authenticator: Vec<u8>,
    #[serde(with = "b64url")]
    pub epoch_authenticator: Vec<u8>,
    pub author_id: String,
    pub roster: Vec<ArchivedMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plaintext: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcomed_member_id: Option<String>,
    #[serde(with = "b64url")]
    pub sig: Vec<u8>,
}

impl EpochMeta {
    /// Canonical SHA-256 signing payload binding epoch metadata, roster, policy, commit.mls, and prev_key.enc.
    pub fn signing_payload(
        group_id: &[u8],
        epoch: u64,
        prev_auth: &[u8],
        auth: &[u8],
        author_id: &str,
        roster: &[ArchivedMember],
        plaintext: &[String],
        welcomed_member_id: Option<&str>,
        commit_mls: &[u8],
        prev_key_enc: &[u8],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"mlsgit-epoch-meta-v1");
        hash_len_prefixed(&mut h, group_id);
        h.update(epoch.to_be_bytes());
        hash_len_prefixed(&mut h, prev_auth);
        hash_len_prefixed(&mut h, auth);
        hash_len_prefixed(&mut h, author_id.as_bytes());
        let mut sorted = roster.to_vec();
        sorted.sort();
        h.update((sorted.len() as u32).to_be_bytes());
        for m in &sorted {
            hash_len_prefixed(&mut h, m.member_id.as_bytes());
            hash_len_prefixed(&mut h, m.name.as_bytes());
            hash_len_prefixed(&mut h, &m.signature_key);
        }
        h.update((plaintext.len() as u32).to_be_bytes());
        for p in plaintext {
            hash_len_prefixed(&mut h, p.as_bytes());
        }
        hash_len_prefixed(&mut h, welcomed_member_id.unwrap_or("").as_bytes());
        h.update(Sha256::digest(commit_mls));
        h.update(Sha256::digest(prev_key_enc));
        h.finalize().into()
    }
}

fn derive_prev_key_wrap_key(epoch_secret: &[u8], group_id: &[u8], epoch: u64) -> [u8; AES_KEY_SIZE] {
    let hk = Hkdf::<Sha256>::new(Some(group_id), epoch_secret);
    let mut info = Vec::with_capacity(28);
    info.extend_from_slice(b"mlsgit-prev-key-v1");
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut key = [0u8; AES_KEY_SIZE];
    hk.expand(&info, &mut key).expect("HKDF 32B expand");
    key
}

fn prev_key_aad(group_id: &[u8], epoch: u64, prev_epoch_authenticator: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + group_id.len() + prev_epoch_authenticator.len());
    out.extend_from_slice(b"mlsgit-prev-key-v1");
    write_len_prefixed(&mut out, group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    write_len_prefixed(&mut out, prev_epoch_authenticator);
    out
}

/// Wrap `prev_secret` (`epoch - 1`) under `current_secret` (`epoch`) for the immutable backward key ladder.
pub fn wrap_prev_epoch_secret(
    group_id: &[u8],
    epoch: u64,
    prev_epoch_authenticator: &[u8],
    current_secret: &[u8],
    prev_secret: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let key = derive_prev_key_wrap_key(current_secret, group_id, epoch);
    let aad = prev_key_aad(group_id, epoch, prev_epoch_authenticator);
    let (nonce, ct) = aead_encrypt(&key, prev_secret, &aad)?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Unwrap `prev_key.enc` at `epoch` to recover `epoch_secret[epoch - 1]`.
pub fn unwrap_prev_epoch_secret(
    data: &[u8],
    group_id: &[u8],
    epoch: u64,
    prev_epoch_authenticator: &[u8],
    current_secret: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if data.len() < NONCE_SIZE + 16 {
        anyhow::bail!("prev_key.enc at epoch {} is too short", epoch);
    }
    let key = derive_prev_key_wrap_key(current_secret, group_id, epoch);
    let aad = prev_key_aad(group_id, epoch, prev_epoch_authenticator);
    aead_decrypt(&key, &data[..NONCE_SIZE], &data[NONCE_SIZE..], &aad)
}

/// Resolved in-memory archive of verified epoch secrets, authenticators, and per-epoch rosters.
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
        Ok(serde_json::from_slice::<Self>(&pt)?)
    }
}
