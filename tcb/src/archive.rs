use std::collections::BTreeMap;
use crate::roster::{Roster, Change};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::aead::{
    aead_siv_decrypt as aead_decrypt, aead_siv_encrypt as aead_encrypt, hash_len_prefixed,
    write_len_prefixed, AES_KEY_SIZE, NONCE_SIZE,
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
#[derive(Clone, Serialize, Deserialize)]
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
    pub roster: Roster,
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
    pub fn welcome(&self) -> Option<&str> {
        match &self.roster.change {
            Change::Put(m) if m.member_id != self.author_id => Some(&m.member_id),
            _ => None,
        }
    }

    /// Canonical SHA-256 signing payload binding this `EpochMeta` and every blob in its `refs/mlsgit/epoch` tree.
    pub fn signing_payload_for_blobs(
        &self,
        group_id: &[u8],
        commit_mls: &[u8],
        welcome_mls: &[u8],
        prev_key_enc: &[u8],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"mlsgit-epoch-meta-v12");
        hash_len_prefixed(&mut h, group_id);
        h.update(self.epoch.to_be_bytes());
        hash_len_prefixed(&mut h, &self.prev_meta_hash);
        hash_len_prefixed(&mut h, &self.prev_epoch_authenticator);
        hash_len_prefixed(&mut h, &self.epoch_authenticator);
        hash_len_prefixed(&mut h, &self.secret_commitment);
        hash_len_prefixed(&mut h, self.author_id.as_bytes());
        hash_len_prefixed(&mut h, &serde_json::to_vec(&self.roster).expect("canonical roster"));
        h.update(Sha256::digest(commit_mls));
        h.update(Sha256::digest(welcome_mls));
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

/// Entry size inside a `prev_key.enc` bundle: `8B epoch (BE) || 32B secret`.
pub const PREV_KEY_ENTRY_SIZE: usize = 40;

fn read_u64_be(bytes: &[u8], offset: usize) -> u64 {
    ((bytes[offset] as u64) << 56)
        | ((bytes[offset + 1] as u64) << 48)
        | ((bytes[offset + 2] as u64) << 40)
        | ((bytes[offset + 3] as u64) << 32)
        | ((bytes[offset + 4] as u64) << 24)
        | ((bytes[offset + 5] as u64) << 16)
        | ((bytes[offset + 6] as u64) << 8)
        | (bytes[offset + 7] as u64)
}

/// Pure, Lean-verified canonical validator for decrypted `prev_key.enc` bundle plaintext.
/// Requires `raw` to be a non-empty sequence of 40-byte `(epoch_u64_be || secret_32B)` records
/// with strictly descending epochs `< epoch` (guaranteeing zero duplicate, out-of-range, or
/// reordered entries — unique canonical framing for self-healing backward key ladders!).
pub fn validate_prev_key_bundle_bytes(raw: &[u8], epoch: u64) -> bool {
    if raw.len() < PREV_KEY_ENTRY_SIZE || raw.len() % PREV_KEY_ENTRY_SIZE != 0 {
        return false;
    }
    let mut off: usize = 0;
    let mut has_prev = false;
    let mut prev_ep: u64 = 0;
    while off < raw.len() {
        let ep = read_u64_be(raw, off);
        if ep >= epoch {
            return false;
        }
        if has_prev && ep >= prev_ep {
            return false;
        }
        prev_ep = ep;
        has_prev = true;
        off += PREV_KEY_ENTRY_SIZE;
    }
    true
}

/// Wrap one or more historical `(target_epoch, secret_32B)` entries (strictly descending, `< epoch`)
/// under `current_secret` (`epoch`) for the self-healing immutable backward key ladder.
pub fn wrap_prev_epoch_secrets(
    group_id: &[u8],
    epoch: u64,
    prev_epoch_authenticator: &[u8],
    current_secret: &[u8],
    entries: &[(u64, &[u8])],
) -> anyhow::Result<Vec<u8>> {
    let mut pt = Vec::with_capacity(entries.len() * PREV_KEY_ENTRY_SIZE);
    for &(ep, sec) in entries {
        if sec.len() != 32 {
            anyhow::bail!("epoch {} secret must be 32 bytes (got {})", ep, sec.len());
        }
        pt.extend_from_slice(&ep.to_be_bytes());
        pt.extend_from_slice(sec);
    }
    if !validate_prev_key_bundle_bytes(&pt, epoch) {
        anyhow::bail!("invalid or non-canonical prev_key.enc bundle for epoch {}", epoch);
    }
    let key = derive_prev_key_wrap_key(current_secret, group_id, epoch);
    let aad = prev_key_aad(group_id, epoch, prev_epoch_authenticator);
    let (nonce, ct) = aead_encrypt(&key, &pt, &aad)?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Wrap `prev_secret` (`epoch - 1`) under `current_secret` (`epoch`) for the immutable backward key ladder.
pub fn wrap_prev_epoch_secret(
    group_id: &[u8],
    epoch: u64,
    prev_epoch_authenticator: &[u8],
    current_secret: &[u8],
    prev_secret: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if epoch == 0 {
        anyhow::bail!("cannot wrap prev_key.enc for epoch 0");
    }
    wrap_prev_epoch_secrets(
        group_id,
        epoch,
        prev_epoch_authenticator,
        current_secret,
        &[(epoch - 1, prev_secret)],
    )
}

/// Unwrap `prev_key.enc` at `epoch`, returning all canonical `(target_epoch, secret_32B)` records
/// (the direct predecessor `epoch - 1` plus any self-healing historical repair entries `< epoch - 1`).
pub fn unwrap_prev_epoch_secrets(
    data: &[u8],
    group_id: &[u8],
    epoch: u64,
    prev_epoch_authenticator: &[u8],
    current_secret: &[u8],
) -> anyhow::Result<Vec<(u64, Vec<u8>)>> {
    if data.len() < NONCE_SIZE + 16 {
        anyhow::bail!("prev_key.enc at epoch {} is too short", epoch);
    }
    let key = derive_prev_key_wrap_key(current_secret, group_id, epoch);
    let aad = prev_key_aad(group_id, epoch, prev_epoch_authenticator);
    let pt = aead_decrypt(&key, &data[..NONCE_SIZE], &data[NONCE_SIZE..], &aad)?;
    if !validate_prev_key_bundle_bytes(&pt, epoch) {
        anyhow::bail!("malformed or non-canonical prev_key.enc bundle at epoch {}", epoch);
    }
    let mut entries = Vec::with_capacity(pt.len() / PREV_KEY_ENTRY_SIZE);
    for chunk in pt.chunks_exact(PREV_KEY_ENTRY_SIZE) {
        let ep = read_u64_be(chunk, 0);
        entries.push((ep, chunk[8..].to_vec()));
    }
    Ok(entries)
}

/// Unwrap `prev_key.enc` at `epoch` to recover `epoch_secret[epoch - 1]`.
pub fn unwrap_prev_epoch_secret(
    data: &[u8],
    group_id: &[u8],
    epoch: u64,
    prev_epoch_authenticator: &[u8],
    current_secret: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if epoch == 0 {
        anyhow::bail!("epoch 0 has no prev_key.enc");
    }
    let entries = unwrap_prev_epoch_secrets(data, group_id, epoch, prev_epoch_authenticator, current_secret)?;
    entries
        .into_iter()
        .find(|(ep, _)| *ep == epoch - 1)
        .map(|(_, s)| s)
        .ok_or_else(|| anyhow::anyhow!("prev_key.enc at epoch {} missing direct predecessor {}", epoch, epoch - 1))
}

/// Resolved in-memory table of verified epoch secrets and per-epoch authenticated rosters
/// (reconstructed strictly from the immutable `refs/mlsgit/epoch` chain + `prev_key.enc` ladder).
#[derive(Clone, Default)]
pub struct EpochKeyArchive {
    secrets: BTreeMap<u64, Vec<u8>>,
    pub rosters: BTreeMap<u64, Roster>,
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

    pub fn get(&self, epoch: u64) -> Option<&[u8]> {
        self.secrets.get(&epoch).map(Vec::as_slice)
    }

    pub fn iter_secrets(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.secrets.iter().map(|(&e, v)| (e, v.as_slice()))
    }
}
