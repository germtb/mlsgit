use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityInfo {
    pub member_id: String,
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct IdentityFile {
    identity: IdentityInfo,
}

/// Read identity.toml from the local directory.
pub fn read_identity(path: &Path) -> anyhow::Result<IdentityInfo> {
    let content = std::fs::read_to_string(path)?;
    let file: IdentityFile = toml::from_str(&content)?;
    Ok(file.identity)
}

/// Write identity.toml to the local directory.
pub fn write_identity(path: &Path, info: &IdentityInfo) -> anyhow::Result<()> {
    let file = IdentityFile {
        identity: info.clone(),
    };
    let content = toml::to_string_pretty(&file)?;
    std::fs::write(path, content)?;
    Ok(())
}
