use std::path::Path;

/// Read a welcome file (standard base64).
pub fn read_welcome(path: &Path) -> anyhow::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// Write a welcome file (standard base64).
pub fn write_welcome(path: &Path, welcome_b64: &str) -> anyhow::Result<()> {
    std::fs::write(path, welcome_b64)?;
    Ok(())
}
