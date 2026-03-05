use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRequestInfo {
    pub member_id: String,
    pub name: String,
    /// MLS KeyPackage as standard base64.
    pub keypackage: String,
    pub timestamp: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingFile {
    request: PendingRequestInfo,
}

/// Read a pending request TOML file.
pub fn read_pending(path: &Path) -> anyhow::Result<PendingRequestInfo> {
    let content = std::fs::read_to_string(path)?;
    let file: PendingFile = toml::from_str(&content)?;
    Ok(file.request)
}

/// Write a pending request TOML file.
pub fn write_pending(path: &Path, info: &PendingRequestInfo) -> anyhow::Result<()> {
    let file = PendingFile {
        request: info.clone(),
    };
    let content = toml::to_string_pretty(&file)?;
    std::fs::write(path, content)?;
    Ok(())
}

/// List all pending request IDs by scanning for *.request.toml files.
pub fn list_pending_ids(pending_dir: &Path) -> anyhow::Result<Vec<String>> {
    let mut ids = Vec::new();
    if !pending_dir.exists() {
        return Ok(ids);
    }
    for entry in std::fs::read_dir(pending_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(id) = name.strip_suffix(".request.toml") {
            ids.push(id.to_string());
        }
    }
    ids.sort();
    Ok(ids)
}
