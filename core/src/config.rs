use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

pub use mlsgit_tcb::{
    DEFAULT_COMPACTION_THRESHOLD, DELTA_SEPARATOR, MLS_CIPHERSUITE_ID, PROTOCOL_VERSION,
};

/// Tracked repository configuration (.mlsgit/config.toml).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConfig {
    pub version: u32,
    pub group_id: String,
    pub cipher_suite: u16,
    pub compaction_threshold: usize,
    /// Pinned genesis commit OID `C_0` of `refs/mlsgit/epoch` (blocks full history rewrites).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub genesis_oid: String,
}

impl RepoConfig {
    pub fn new(group_id_bytes: &[u8]) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            group_id: B64.encode(group_id_bytes),
            cipher_suite: MLS_CIPHERSUITE_ID,
            compaction_threshold: DEFAULT_COMPACTION_THRESHOLD,
            genesis_oid: String::new(),
        }
    }

    pub fn group_id_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.group_id)?)
    }

    pub fn read(path: &Path) -> anyhow::Result<Self> {
        Ok(toml::from_str(&std::fs::read_to_string(path)?)?)
    }

    pub fn parse_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(toml::from_str(std::str::from_utf8(bytes)?)?)
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }
}

/// Local untracked member identity (~/.mlsgit/groups/<gid>/identity.toml).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub member_id: String,
    pub name: String,
    pub group_id: String,
    /// Immutable locally pinned genesis OID (`C_0`) of `refs/mlsgit/epoch` (blocks `.mlsgit/config.toml` tampering).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub genesis_oid: String,
    pub public_key: String,
    #[serde(default)]
    pub keychain_account: String,
    #[serde(default)]
    pub evicted_at_epoch: Option<u64>,
    #[serde(default)]
    pub max_verified_epoch: u64,
    /// Last verified `main` HEAD commit OID (blocks within-epoch rollback on `main`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_verified_main_oid: String,
}

impl LocalIdentity {
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            anyhow::bail!(
                "not a member of this mlsgit repository yet (no local identity found).\n\
                 Run `mlsgit join --name <your-name>` to request access, `mlsgit attach` if you already joined on this machine, or `mlsgit status` for details."
            );
        }
        Ok(toml::from_str(&std::fs::read_to_string(path)?)?)
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        crate::paths::set_mode_0600(path);
        Ok(())
    }

    /// Verify `.mlsgit/config.toml` matches this local identity's immutable `group_id` and pinned `genesis_oid`.
    /// Returns the trusted `genesis_oid` (rejecting any tampering that strips or alters `genesis_oid` in `config.toml`).
    pub fn verify_against_config<'a>(&'a self, config: &'a RepoConfig) -> anyhow::Result<Option<&'a str>> {
        if self.group_id != config.group_id {
            anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
        }
        if !self.genesis_oid.is_empty() {
            if config.genesis_oid != self.genesis_oid {
                anyhow::bail!(
                    ".mlsgit/config.toml genesis_oid ('{}') was tampered with (locally pinned: '{}')",
                    config.genesis_oid,
                    self.genesis_oid
                );
            }
            return Ok(Some(self.genesis_oid.as_str()));
        }
        Ok((!config.genesis_oid.is_empty()).then_some(config.genesis_oid.as_str()))
    }

    pub fn public_key_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.public_key)?)
    }
}
