use crate::crypto::encoding::{b64_decode, b64_encode};
use std::path::Path;

/// Read the epoch key archive file (standard base64 of encrypted bytes).
pub fn read_epoch_keys(path: &Path) -> anyhow::Result<Vec<u8>> {
    let content = std::fs::read_to_string(path)?.trim().to_string();
    b64_decode(&content, false)
}

/// Write the epoch key archive file (standard base64 of encrypted bytes).
pub fn write_epoch_keys(path: &Path, encrypted: &[u8]) -> anyhow::Result<()> {
    let content = b64_encode(encrypted, false);
    std::fs::write(path, content)?;
    Ok(())
}
