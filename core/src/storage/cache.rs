use crate::paths::MlsGitPaths;

/// Get cached plaintext for a file.
pub fn get_plaintext(paths: &MlsGitPaths, file_path: &str) -> Option<Vec<u8>> {
    let p = paths.cache_plain(file_path);
    std::fs::read(&p).ok()
}

/// Get cached ciphertext for a file.
pub fn get_ciphertext(paths: &MlsGitPaths, file_path: &str) -> Option<String> {
    let p = paths.cache_ct(file_path);
    std::fs::read_to_string(&p).ok()
}

/// Store both plaintext and ciphertext in cache.
pub fn put(paths: &MlsGitPaths, file_path: &str, plaintext: &[u8], ciphertext: &str) -> anyhow::Result<()> {
    let plain_path = paths.cache_plain(file_path);
    let ct_path = paths.cache_ct(file_path);
    // Ensure parent directories exist for nested file paths
    if let Some(parent) = plain_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = ct_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&plain_path, plaintext)?;
    std::fs::write(&ct_path, ciphertext)?;
    Ok(())
}

/// Invalidate all cached data.
pub fn invalidate_all(paths: &MlsGitPaths) -> anyhow::Result<()> {
    let cache = paths.cache_dir();
    if cache.exists() {
        std::fs::remove_dir_all(&cache)?;
    }
    std::fs::create_dir_all(&cache)?;
    Ok(())
}
