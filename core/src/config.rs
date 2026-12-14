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

    fn validate(self) -> anyhow::Result<Self> {
        if self.version != PROTOCOL_VERSION {
            anyhow::bail!(
                "unsupported mlsgit protocol version {} in .mlsgit/config.toml (expected {})",
                self.version,
                PROTOCOL_VERSION
            );
        }
        if self.cipher_suite != MLS_CIPHERSUITE_ID {
            anyhow::bail!(
                "unsupported MLS ciphersuite 0x{:04X} in .mlsgit/config.toml (expected 0x{:04X} X-Wing ML-KEM-768+X25519; re-initialize older 0x0001 repos)",
                self.cipher_suite,
                MLS_CIPHERSUITE_ID
            );
        }
        Ok(self)
    }

    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(&std::fs::read_to_string(path)?)?;
        cfg.validate()
    }

    pub fn parse_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(std::str::from_utf8(bytes)?)?;
        cfg.validate()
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
    /// Expected Ed25519 public key of our personal `rec-<member_id>` leaf during pending join
    /// (blocks silent hostile-server `.rec.kp` substitution on TOFU `welcome`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_recovery_pk: String,
}

impl LocalIdentity {
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            anyhow::bail!(
                "not a member of this mlsgit repository yet (no local identity found).\n\
                 Run `mlsgit join --name <your-name>` to request access, `mlsgit join` if you already joined on this machine, `mlsgit join --recovery-key <key>` on a new device, or `mlsgit status` for details."
            );
        }
        Ok(toml::from_str(&std::fs::read_to_string(path)?)?)
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        crate::paths::write_file_0600(path, toml::to_string_pretty(self)?.as_bytes())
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
