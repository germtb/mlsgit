use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use serde::{Deserialize, Serialize};

use crate::aead::{aead_decrypt, aead_encrypt, derive_archive_key, write_len_prefixed, NONCE_SIZE};

const HEADER_SIZE: usize = 8 + NONCE_SIZE;

/// Authenticated MLS roster member snapshot recorded for historical epoch verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedMember {
    pub member_id: String,
    pub name: String,
    pub signature_key: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct ArchivedMemberWire {
    member_id: String,
    name: String,
    signature_key: String,
}

#[derive(Serialize, Deserialize)]
struct ArchiveWire {
    secrets: BTreeMap<String, String>,
    #[serde(default)]
    rosters: BTreeMap<String, Vec<ArchivedMemberWire>>,
}

/// Archive of MLS epoch secrets and per-epoch authenticated rosters, encrypted under the current epoch secret.
#[derive(Debug, Clone, Default)]
pub struct EpochKeyArchive {
    secrets: BTreeMap<u64, Vec<u8>>,
    rosters: BTreeMap<u64, Vec<ArchivedMember>>,
}

impl EpochKeyArchive {
    pub fn with_secret(epoch: u64, secret: Vec<u8>) -> Self {
        let mut secrets = BTreeMap::new();
        secrets.insert(epoch, secret);
        Self {
            secrets,
            rosters: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, epoch: u64, secret: Vec<u8>) {
        self.secrets.insert(epoch, secret);
    }

    pub fn insert_roster(&mut self, epoch: u64, members: Vec<ArchivedMember>) {
        self.rosters.insert(epoch, members);
    }

    pub fn get(&self, epoch: u64) -> Option<&[u8]> {
        self.secrets.get(&epoch).map(|v| v.as_slice())
    }

    pub fn has_roster(&self, epoch: u64) -> bool {
        self.rosters.contains_key(&epoch)
    }

    pub fn roster_member(&self, epoch: u64, member_id: &str) -> Option<&ArchivedMember> {
        self.rosters
            .get(&epoch)?
            .iter()
            .find(|m| m.member_id == member_id)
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
        let wire = ArchiveWire {
            secrets: self
                .secrets
                .iter()
                .map(|(e, s)| (e.to_string(), B64URL.encode(s)))
                .collect(),
            rosters: self
                .rosters
                .iter()
                .map(|(e, ms)| {
                    (
                        e.to_string(),
                        ms.iter()
                            .map(|m| ArchivedMemberWire {
                                member_id: m.member_id.clone(),
                                name: m.name.clone(),
                                signature_key: B64URL.encode(&m.signature_key),
                            })
                            .collect(),
                    )
                })
                .collect(),
        };
        let plaintext = serde_json::to_vec(&wire)?;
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

        if let Ok(wire) = serde_json::from_slice::<ArchiveWire>(&plaintext) {
            let mut secrets = BTreeMap::new();
            for (epoch_str, secret_b64) in wire.secrets {
                secrets.insert(epoch_str.parse::<u64>()?, B64URL.decode(&secret_b64)?);
            }
            let mut rosters = BTreeMap::new();
            for (epoch_str, ms) in wire.rosters {
                let mut members = Vec::with_capacity(ms.len());
                for m in ms {
                    members.push(ArchivedMember {
                        member_id: m.member_id,
                        name: m.name,
                        signature_key: B64URL.decode(&m.signature_key)?,
                    });
                }
                rosters.insert(epoch_str.parse::<u64>()?, members);
            }
            return Ok(Self { secrets, rosters });
        }

        // Backwards-compatible decode for legacy `{ "<epoch>": "<b64>" }` archives.
        let json_map: BTreeMap<String, String> = serde_json::from_slice(&plaintext)?;
        let mut secrets = BTreeMap::new();
        for (epoch_str, secret_b64) in json_map {
            secrets.insert(epoch_str.parse::<u64>()?, B64URL.decode(&secret_b64)?);
        }
        Ok(Self {
            secrets,
            rosters: BTreeMap::new(),
        })
    }
}
