use crate::crypto::merkle::MerkleManifest;
use std::path::Path;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct MerkleFile {
    merkle: MerkleManifest,
}

/// Read merkle.toml.
pub fn read_merkle(path: &Path) -> anyhow::Result<MerkleManifest> {
    let content = std::fs::read_to_string(path)?;
    let file: MerkleFile = toml::from_str(&content)?;
    Ok(file.merkle)
}

/// Write merkle.toml.
pub fn write_merkle(path: &Path, manifest: &MerkleManifest) -> anyhow::Result<()> {
    let file = MerkleFile {
        merkle: manifest.clone(),
    };
    let content = toml::to_string_pretty(&file)?;
    std::fs::write(path, content)?;
    Ok(())
}
