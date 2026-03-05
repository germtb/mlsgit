use std::path::Path;

/// Read the committed group state (base64 file).
pub fn read_group_state(path: &Path) -> anyhow::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// Write the committed group state (base64 file).
pub fn write_group_state(path: &Path, state_b64: &str) -> anyhow::Result<()> {
    std::fs::write(path, state_b64)?;
    Ok(())
}

/// Read the local MLS state (base64 of full opaque state including secrets).
pub fn read_mls_state(path: &Path) -> anyhow::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// Write the local MLS state (base64 of full opaque state including secrets).
pub fn write_mls_state(path: &Path, state_b64: &str) -> anyhow::Result<()> {
    std::fs::write(path, state_b64)?;
    Ok(())
}
