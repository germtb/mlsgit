use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochInfo {
    pub current: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct EpochFile {
    epoch: EpochInfo,
}

/// Read epoch.toml.
pub fn read_epoch(path: &Path) -> anyhow::Result<EpochInfo> {
    let content = std::fs::read_to_string(path)?;
    let file: EpochFile = toml::from_str(&content)?;
    Ok(file.epoch)
}

/// Write epoch.toml.
pub fn write_epoch(path: &Path, info: &EpochInfo) -> anyhow::Result<()> {
    let file = EpochFile {
        epoch: info.clone(),
    };
    let content = toml::to_string_pretty(&file)?;
    std::fs::write(path, content)?;
    Ok(())
}
