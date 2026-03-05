use std::path::Path;

/// Read a commit file (standard base64).
pub fn read_commit(path: &Path) -> anyhow::Result<String> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

/// Write a commit file (standard base64).
pub fn write_commit(path: &Path, commit_b64: &str) -> anyhow::Result<()> {
    std::fs::write(path, commit_b64)?;
    Ok(())
}

/// List commit epochs by scanning for *.commit.b64 files and parsing the epoch number.
pub fn list_commit_epochs(commits_dir: &Path) -> anyhow::Result<Vec<u64>> {
    let mut epochs = Vec::new();
    if !commits_dir.exists() {
        return Ok(epochs);
    }
    for entry in std::fs::read_dir(commits_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(epoch_str) = name.strip_suffix(".commit.b64") {
            if let Ok(epoch) = epoch_str.parse::<u64>() {
                epochs.push(epoch);
            }
        }
    }
    epochs.sort();
    Ok(epochs)
}
