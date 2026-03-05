use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberInfo {
    pub name: String,
    /// MLS credential identity string (the name used in MLS).
    pub identity: String,
    pub joined_epoch: u64,
    pub added_by: String,
    /// Ed25519 public key (base64-encoded), used for seal/verify.
    #[serde(default)]
    pub public_key: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct MemberFile {
    member: MemberInfo,
}

/// Read a member TOML file.
pub fn read_member(path: &Path) -> anyhow::Result<MemberInfo> {
    let content = std::fs::read_to_string(path)?;
    let file: MemberFile = toml::from_str(&content)?;
    Ok(file.member)
}

/// Write a member TOML file.
pub fn write_member(path: &Path, info: &MemberInfo) -> anyhow::Result<()> {
    let file = MemberFile {
        member: info.clone(),
    };
    let content = toml::to_string_pretty(&file)?;
    std::fs::write(path, content)?;
    Ok(())
}

/// List all member IDs by scanning the members directory for *.toml files.
pub fn list_member_ids(members_dir: &Path) -> anyhow::Result<Vec<String>> {
    let mut ids = Vec::new();
    if !members_dir.exists() {
        return Ok(ids);
    }
    for entry in std::fs::read_dir(members_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(id) = name.strip_suffix(".toml") {
            ids.push(id.to_string());
        }
    }
    ids.sort();
    Ok(ids)
}
