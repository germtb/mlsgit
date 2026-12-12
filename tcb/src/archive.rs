use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::aead::{
    aead_decrypt, aead_encrypt, hash_len_prefixed, write_len_prefixed, AES_KEY_SIZE, NONCE_SIZE,
};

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
    /// SHA-256 of the predecessor commit's raw `epoch_meta.json` bytes (empty on genesis epoch 0).
    #[serde(default, with = "b64url")]
    pub prev_meta_hash: Vec<u8>,
    #[serde(with = "b64url")]
    pub prev_epoch_authenticator: Vec<u8>,
    #[serde(with = "b64url")]
    pub epoch_authenticator: Vec<u8>,
    /// One-way HKDF commitment to `epoch_secret[epoch]` so poisoned `prev_key.enc` is detected immediately.
    #[serde(default, with = "b64url")]
    pub secret_commitment: Vec<u8>,
    pub author_id: String,
    pub roster: Vec<ArchivedMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcomed_member_id: Option<String>,
    /// Snapshot of `refs/mlsgit/collab/*` tip OIDs at this epoch boundary (anchors pre-removal envelopes).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub collab_checkpoints: BTreeMap<String, String>,
    /// Signed snapshot of the `main` branch tip OID at this epoch transition (bounds historical roster lookup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_checkpoint: Option<String>,
    /// Signed snapshot of all active branch tips (`refs/heads/*` & `origin/*`, excluding `welcome/*`)
    /// so open PR/feature branches stay mergeable after `mlsgit update` / `remove`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub branch_checkpoints: BTreeMap<String, String>,
    #[serde(with = "b64url")]
    pub sig: Vec<u8>,
}

/// SHA-256 hash of raw `epoch_meta.json` bytes (chains `prev_meta_hash` along `refs/mlsgit/epoch`).
pub fn hash_meta_bytes(raw: &[u8]) -> Vec<u8> {
    Sha256::digest(raw).to_vec()
}

/// Derive a public one-way 32-byte commitment to `epoch_secret[epoch]` (domain-separated from all keys).
pub fn compute_secret_commitment(epoch_secret: &[u8], group_id: &[u8], epoch: u64) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::new(Some(group_id), epoch_secret);
    let mut info = Vec::with_capacity(48);
    info.extend_from_slice(b"mlsgit-secret-commit-v1");
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).expect("32-byte HKDF output");
    out.to_vec()
}

impl EpochMeta {
    /// Canonical SHA-256 signing payload binding every file in a `refs/mlsgit/epoch` commit tree.
    #[allow(clippy::too_many_arguments)]
    pub fn signing_payload(
        group_id: &[u8],
        epoch: u64,
        prev_meta_hash: &[u8],
        prev_auth: &[u8],
        auth: &[u8],
        secret_commitment: &[u8],
        author_id: &str,
        roster: &[ArchivedMember],
        welcomed_member_id: Option<&str>,
        collab_checkpoints: &BTreeMap<String, String>,
        main_checkpoint: Option<&str>,
        branch_checkpoints: &BTreeMap<String, String>,
        commit_mls: &[u8],
        welcome_mls: &[u8],
        prev_key_enc: &[u8],
        heal_keys_enc: &[u8],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"mlsgit-epoch-meta-v7");
        hash_len_prefixed(&mut h, group_id);
        h.update(epoch.to_be_bytes());
        hash_len_prefixed(&mut h, prev_meta_hash);
        hash_len_prefixed(&mut h, prev_auth);
        hash_len_prefixed(&mut h, auth);
        hash_len_prefixed(&mut h, secret_commitment);
        hash_len_prefixed(&mut h, author_id.as_bytes());
        let mut sorted = roster.to_vec();
        sorted.sort();
        h.update((sorted.len() as u32).to_be_bytes());
        for m in &sorted {
            hash_len_prefixed(&mut h, m.member_id.as_bytes());
            hash_len_prefixed(&mut h, m.name.as_bytes());
            hash_len_prefixed(&mut h, &m.signature_key);
        }
        hash_len_prefixed(&mut h, welcomed_member_id.unwrap_or("").as_bytes());
        h.update((collab_checkpoints.len() as u32).to_be_bytes());
        for (ref_name, oid) in collab_checkpoints {
            hash_len_prefixed(&mut h, ref_name.as_bytes());
            hash_len_prefixed(&mut h, oid.as_bytes());
        }
        hash_len_prefixed(&mut h, main_checkpoint.unwrap_or("").as_bytes());
        h.update((branch_checkpoints.len() as u32).to_be_bytes());
        for (br, oid) in branch_checkpoints {
            hash_len_prefixed(&mut h, br.as_bytes());
            hash_len_prefixed(&mut h, oid.as_bytes());
        }
        h.update(Sha256::digest(commit_mls));
        h.update(Sha256::digest(welcome_mls));
        h.update(Sha256::digest(prev_key_enc));
        h.update(Sha256::digest(heal_keys_enc));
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

fn derive_heal_key(current_secret: &[u8], group_id: &[u8], epoch: u64) -> [u8; AES_KEY_SIZE] {
    let hk = Hkdf::<Sha256>::new(Some(group_id), current_secret);
    let mut info = Vec::with_capacity(28);
    info.extend_from_slice(b"mlsgit-heal-keys-v1");
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut key = [0u8; AES_KEY_SIZE];
    hk.expand(&info, &mut key).expect("HKDF 32B expand");
    key
}

fn heal_keys_aad(group_id: &[u8], epoch: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + group_id.len());
    out.extend_from_slice(b"mlsgit-heal-keys-v1");
    write_len_prefixed(&mut out, group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

/// Encrypt verified historical secrets (`epoch -> secret`) under `current_secret` (`epoch`) into
/// `heal_keys.enc` so any later honest epoch automatically repairs a rogue insider's poisoned `prev_key.enc`.
pub fn wrap_heal_keys(
    group_id: &[u8],
    epoch: u64,
    current_secret: &[u8],
    healed: &BTreeMap<u64, Vec<u8>>,
) -> anyhow::Result<Vec<u8>> {
    let encoded: BTreeMap<u64, String> = healed.iter().map(|(&e, s)| (e, B64URL.encode(s))).collect();
    let plain = serde_json::to_vec(&encoded)?;
    let key = derive_heal_key(current_secret, group_id, epoch);
    let aad = heal_keys_aad(group_id, epoch);
    let (nonce, ct) = aead_encrypt(&key, &plain, &aad)?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt `heal_keys.enc` at `epoch` into candidate historical secrets (caller verifies `secret_commitment`).
pub fn unwrap_heal_keys(
    data: &[u8],
    group_id: &[u8],
    epoch: u64,
    current_secret: &[u8],
) -> anyhow::Result<BTreeMap<u64, Vec<u8>>> {
    if data.len() < NONCE_SIZE + 16 {
        anyhow::bail!("heal_keys.enc at epoch {} is too short", epoch);
    }
    let key = derive_heal_key(current_secret, group_id, epoch);
    let aad = heal_keys_aad(group_id, epoch);
    let plain = aead_decrypt(&key, &data[..NONCE_SIZE], &data[NONCE_SIZE..], &aad)?;
    let encoded: BTreeMap<u64, String> = serde_json::from_slice(&plain)?;
    let mut out = BTreeMap::new();
    for (ep, b64) in encoded {
        out.insert(ep, B64URL.decode(b64)?);
    }
    Ok(out)
}

/// Resolved in-memory table of verified epoch secrets and per-epoch authenticated rosters
/// (reconstructed strictly from the immutable `refs/mlsgit/epoch` chain + `prev_key.enc` ladder).
#[derive(Debug, Clone, Default)]
pub struct EpochKeyArchive {
    secrets: BTreeMap<u64, Vec<u8>>,
    rosters: BTreeMap<u64, Vec<ArchivedMember>>,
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

    pub fn get(&self, epoch: u64) -> Option<&[u8]> {
        self.secrets.get(&epoch).map(Vec::as_slice)
    }

    pub fn iter_secrets(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.secrets.iter().map(|(&e, v)| (e, v.as_slice()))
    }

    pub fn roster_member(&self, epoch: u64, member_id: &str) -> Option<&ArchivedMember> {
        self.rosters.get(&epoch)?.iter().find(|m| m.member_id == member_id)
    }
}
