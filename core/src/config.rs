use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const DELTA_SEPARATOR: &str = "\n---MLSGIT-DELTA---\n";
pub const DEFAULT_COMPACTION_THRESHOLD: usize = 50;
pub const MLS_CIPHERSUITE_ID: u16 = 0x0001;

/// Tracked repository configuration (.mlsgit/config.toml).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConfig {
    pub version: u32,
    pub group_id: String, // standard base64 of 16 random bytes
    pub cipher_suite: u16,
    pub compaction_threshold: usize,
}

impl RepoConfig {
    pub fn new(group_id_bytes: &[u8]) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            group_id: B64.encode(group_id_bytes),
            cipher_suite: MLS_CIPHERSUITE_ID,
            compaction_threshold: DEFAULT_COMPACTION_THRESHOLD,
        }
    }

    pub fn group_id_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.group_id)?)
    }

    pub fn read(path: &Path) -> anyhow::Result<Self> {
        Ok(toml::from_str(&std::fs::read_to_string(path)?)?)
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }
}

/// Local untracked member identity (.git/mlsgit/identity.toml).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub member_id: String,
    pub name: String,
    pub group_id: String, // standard base64; populated on init or join phase 2
    pub public_key: String, // standard base64 of raw 32-byte Ed25519 public key
    #[serde(default)]
    pub keychain_account: String, // account ID in OS Keychain holding the 32-byte SQLite key
    #[serde(default)]
    pub require_touchid: bool, // if true, require `mlsgit unlock` (biometric) before key access
    #[serde(default)]
    pub evicted_at_epoch: Option<u64>,
    #[serde(default)]
    pub max_verified_epoch: u64,
}

impl LocalIdentity {
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        Ok(toml::from_str(&std::fs::read_to_string(path)?)?)
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }

    pub fn public_key_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.public_key)?)
    }

    pub fn group_id_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.group_id)?)
    }
}
