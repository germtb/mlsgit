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
    /// Explicit opt-in plaintext path patterns (e.g. `[".github/workflows/*.yml"]`), Merkle-sealed in commits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plaintext: Vec<String>,
}

impl RepoConfig {
    pub fn new(group_id_bytes: &[u8]) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            group_id: B64.encode(group_id_bytes),
            cipher_suite: MLS_CIPHERSUITE_ID,
            compaction_threshold: DEFAULT_COMPACTION_THRESHOLD,
            plaintext: Vec::new(),
        }
    }

    pub fn group_id_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.group_id)?)
    }

    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(&std::fs::read_to_string(path)?)?;
        cfg.validate_plaintext_patterns()?;
        Ok(cfg)
    }

    pub fn parse_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(std::str::from_utf8(bytes)?)?;
        cfg.validate_plaintext_patterns()?;
        Ok(cfg)
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        self.validate_plaintext_patterns()?;
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        Ok(())
    }

    /// Reject unsafe catch-all or traversal patterns in `plaintext = [...]`.
    pub fn validate_plaintext_patterns(&self) -> anyhow::Result<()> {
        for pat in &self.plaintext {
            if pat.is_empty() || pat.starts_with('/') || pat.contains('\\') || pat.contains("..") {
                anyhow::bail!("invalid plaintext pattern '{}' in .mlsgit/config.toml", pat);
            }
            if pat.contains("**") {
                anyhow::bail!(
                    "recursive wildcard '{}' is not allowed in .mlsgit/config.toml `plaintext` (use explicit directory globs like `.github/workflows/*.yml`)",
                    pat
                );
            }
            let segs: Vec<&str> = pat.split('/').collect();
            if segs.iter().any(|s| s.is_empty()) {
                anyhow::bail!("empty path segment in plaintext pattern '{}'", pat);
            }
            // Reject wildcards in directory segments (e.g. `*/*` or `*/audit.yml`).
            if segs[..segs.len() - 1].iter().any(|s| s.contains('*')) {
                anyhow::bail!(
                    "wildcard directory segment in '{}' is not allowed in .mlsgit/config.toml `plaintext`",
                    pat
                );
            }
            let file_seg = segs[segs.len() - 1];
            // Reject repo-root wildcards (`*`, `*.yml`) and bare directory catch-alls (`src/*`).
            if file_seg.contains('*') && (segs.len() == 1 || file_seg.trim_matches('*').is_empty()) {
                anyhow::bail!(
                    "overly broad wildcard '{}' is not allowed in .mlsgit/config.toml `plaintext` (use an exact filename or scoped extension glob like `.github/workflows/*.yml`)",
                    pat
                );
            }
        }
        Ok(())
    }

    /// True if `path` matches an explicit entry in `.mlsgit/config.toml`'s `plaintext = [...]`.
    pub fn is_plaintext_allowed(&self, path: &str) -> bool {
        self.plaintext.iter().any(|pat| match_path_pattern(pat, path))
    }
}

fn match_path_pattern(pat: &str, path: &str) -> bool {
    let p_segs: Vec<&str> = pat.split('/').collect();
    let s_segs: Vec<&str> = path.split('/').collect();
    if p_segs.len() != s_segs.len() {
        return false;
    }
    p_segs
        .iter()
        .zip(s_segs.iter())
        .all(|(p, s)| match_segment_glob(p, s))
}

fn match_segment_glob(pat: &str, text: &str) -> bool {
    let mut parts = pat.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let remaining: Vec<&str> = parts.collect();
    if remaining.is_empty() {
        return rest.is_empty();
    }
    let last = remaining[remaining.len() - 1];
    for mid in &remaining[..remaining.len() - 1] {
        let Some(pos) = rest.find(mid) else {
            return false;
        };
        rest = &rest[pos + mid.len()..];
    }
    rest.ends_with(last)
}

/// Local untracked member identity (~/.mlsgit/groups/<gid>/identity.toml).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub member_id: String,
    pub name: String,
    pub group_id: String,
    pub public_key: String,
    #[serde(default)]
    pub keychain_account: String,
    #[serde(default)]
    pub evicted_at_epoch: Option<u64>,
    #[serde(default)]
    pub max_verified_epoch: u64,
    #[serde(default)]
    pub verified_history_epoch: u64,
    #[serde(default)]
    pub verified_history_hash: String,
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
        Ok(())
    }

    pub fn public_key_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.public_key)?)
    }
}
