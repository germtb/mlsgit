use serde::{Deserialize, Serialize};

/// Separator between delta blocks in a ciphertext chain.
pub const DELTA_SEPARATOR: &str = "\n---MLSGIT-DELTA---\n";

/// Default number of deltas before automatic compaction.
pub const DEFAULT_COMPACTION_THRESHOLD: usize = 50;

/// MLS ciphersuite identifier (MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519).
pub const MLS_CIPHERSUITE_ID: u16 = 0x0001;

/// Protocol version string.
pub const VERSION: &str = "0.1.0";

/// Configuration stored in .mlsgit/config.toml.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlsGitConfig {
    pub version: String,
    pub cipher_suite: u16,
    pub compaction_threshold: usize,
}

impl Default for MlsGitConfig {
    fn default() -> Self {
        Self {
            version: VERSION.to_string(),
            cipher_suite: MLS_CIPHERSUITE_ID,
            compaction_threshold: DEFAULT_COMPACTION_THRESHOLD,
        }
    }
}

/// Wrapper for TOML serialization: `[mlsgit] ...`
#[derive(Debug, Serialize, Deserialize)]
pub struct ConfigFile {
    pub mlsgit: MlsGitConfig,
}
